"""Durable endpoint receipt and local lifecycle. This module performs no delivery or execution."""

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import StrEnum
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import sqlite3
import stat
from uuid import UUID, uuid4

from app.response.action_protocol import (
    MAX_ENVELOPE_BYTES, ActionAuthorizationError, TrustedActionKeys, VerifiedActionAuthorization,
    _canonical_json, _decode_base64url, _is_digest, _parse_time, _parse_uuid, _parse_wire,
    _unique_object, _validate_authorization, _validate_header, _wire_time, _wire_uuid, verify_action_envelope,
)
from app.response.domain import ActionSpec, ActionType, AuthorizationMode, ProtectedTargets
from app.response.ip_block_receipt import MAX_IP_BLOCK_RECEIPT
from app.response.primary_completion import MAX_PRIMARY_COMPLETION, MAX_PRIMARY_OBSERVATION, verify_primary_completion
from app.response.reversal_protocol import (
    ReversalBinding, ReversalObservation, read_reversal_authorization, verify_reversal_binding, verify_reversal_completion,
    verify_reversal_observation,
)
from app.response.scan_recovery_protocol import verify_scan_reconciliation, verify_scan_release

from .config import (
    AgentConfig, AgentCredential, AgentError, SecureCredentialStore, _ca_path_info, _local_ca_path,
    _windows_drive_type, detect_platform, validate_action_platform,
)
from .timing import TimeBounds


_BUSY_MS = 250
_APPLICATION_ID = 0x49534F43
_SCHEMA_VERSION = 2
_REVERSAL_SCHEMA_VERSION = 3
_REVERSAL_COMPLETION_VERSION = 4
_PRIMARY_COMPLETION_VERSION = 5
_MAX_HISTORY_BYTES = 2048
_OBSERVED_PRIMARY_TYPES = {ActionType.KILL_PROCESS, ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN}
_PRIMARY_OBSERVATION_LIMITS = dict.fromkeys(_OBSERVED_PRIMARY_TYPES, MAX_PRIMARY_OBSERVATION)
_PRIMARY_OBSERVATION_LIMITS[ActionType.BLOCK_IP] = MAX_IP_BLOCK_RECEIPT
_SCHEMA = (
    """CREATE TABLE journal_identity (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        device TEXT NOT NULL,
        origin TEXT NOT NULL,
        instance TEXT NOT NULL
    ) STRICT""",
    f"""CREATE TABLE receipts (
        action_id TEXT PRIMARY KEY NOT NULL,
        attempt_id TEXT UNIQUE NOT NULL,
        digest TEXT UNIQUE NOT NULL,
        envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND {MAX_ENVELOPE_BYTES}),
        received_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('RECEIVED', 'ACK_PENDING', 'ACKNOWLEDGED', 'EXECUTING',
            'OUTCOME_RECORDED', 'REPORTED', 'RECOVERY_REQUIRED', 'EXPIRED')),
        history BLOB NOT NULL CHECK (length(history) BETWEEN 1 AND 2048)
    ) STRICT""",
)
_REVERSAL_SCHEMA = """CREATE TABLE reversal_claims (
    action_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT UNIQUE NOT NULL,
    original_action_id TEXT UNIQUE NOT NULL,
    digest TEXT UNIQUE NOT NULL,
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 4096),
    claimed_at TEXT NOT NULL
) STRICT"""

_REVERSAL_COMPLETION_SCHEMA = (
    """CREATE TABLE reversal_observations (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES reversal_claims(attempt_id),
        receipt BLOB NOT NULL CHECK (length(receipt) BETWEEN 1 AND 1500)
    ) STRICT""",
    """CREATE TABLE reversal_completions (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES reversal_observations(attempt_id),
        completion BLOB NOT NULL CHECK (length(completion) BETWEEN 1 AND 2000)
    ) STRICT""",
)
_PRIMARY_COMPLETION_SCHEMA = (
    f"""CREATE TABLE primary_observations (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES receipts(attempt_id),
        receipt BLOB NOT NULL CHECK (length(receipt) BETWEEN 1 AND {MAX_IP_BLOCK_RECEIPT})
    ) STRICT""",
    f"""CREATE TABLE primary_completions (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES primary_observations(attempt_id),
        completion BLOB NOT NULL CHECK (length(completion) BETWEEN 1 AND {MAX_PRIMARY_COMPLETION})
    ) STRICT""",
)


class JournalError(AgentError):
    """The journal cannot safely complete an operation."""


class JournalConflict(JournalError):
    """The requested change conflicts with recorded history or eligibility."""


class JournalAuthorizationError(JournalError):
    """The authorization failed local receipt verification."""


class JournalState(StrEnum):
    RECEIVED = "RECEIVED"
    ACK_PENDING = "ACK_PENDING"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    EXECUTING = "EXECUTING"
    OUTCOME_RECORDED = "OUTCOME_RECORDED"
    REPORTED = "REPORTED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    EXPIRED = "EXPIRED"


class LocalObservation(StrEnum):
    EFFECT_UNVERIFIED = "EFFECT_UNVERIFIED"
    HANDLER_ERROR = "HANDLER_ERROR"


_STATE = JournalState
_RECOVERY_REASON = {
    _STATE.ACK_PENDING: "ACK_UNCERTAIN",
    _STATE.ACKNOWLEDGED: "ACKNOWLEDGED_UNSTARTED",
    _STATE.EXECUTING: "EXECUTION_INTERRUPTED",
}
_NEXT = {
    _STATE.RECEIVED: {_STATE.ACK_PENDING, _STATE.EXPIRED},
    _STATE.ACK_PENDING: {_STATE.ACKNOWLEDGED, _STATE.RECOVERY_REQUIRED},
    _STATE.ACKNOWLEDGED: {_STATE.EXECUTING, _STATE.RECOVERY_REQUIRED},
    _STATE.EXECUTING: {_STATE.OUTCOME_RECORDED, _STATE.RECOVERY_REQUIRED},
    _STATE.OUTCOME_RECORDED: {_STATE.REPORTED},
}
_REQUIRES_FRESH = {_STATE.ACK_PENDING, _STATE.ACKNOWLEDGED, _STATE.EXECUTING}
_UNRESOLVED = (*_RECOVERY_REASON, _STATE.OUTCOME_RECORDED, _STATE.REPORTED, _STATE.RECOVERY_REQUIRED)


@dataclass(frozen=True)
class JournalEvent:
    state: JournalState
    at: datetime
    code: str | None = None


@dataclass(frozen=True)
class JournalEntry:
    """Historical record. Current trust is established separately before a claim."""

    authorization: VerifiedActionAuthorization = field(repr=False)
    digest: str
    history: tuple[JournalEvent, ...]
    _wire: bytes = field(repr=False)

    @property
    def state(self) -> JournalState:
        return self.history[-1].state

    @property
    def received_at(self) -> datetime:
        return self.history[0].at


@dataclass(frozen=True)
class ClaimedInstruction:
    """Typed data from a newly reverified journal claim."""

    action_id: UUID
    attempt_id: UUID
    digest: str
    action: ActionSpec = field(repr=False)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _bounded_json(raw: bytes, limit: int):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise ValueError
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if _canonical_json(value) != raw:
        raise ValueError
    return value


def _journal_path(value) -> Path:
    path = _local_ca_path(value)
    windows = isinstance(path, PureWindowsPath)
    if windows and _windows_drive_type(path.anchor) not in {2, 3, 5, 6}:
        raise ValueError
    for parent in reversed(path.parents):
        info = _ca_path_info(parent)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError
        if not windows and (info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022):
            raise ValueError
    if not windows and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError
    return Path(path)


def _check_file(path: Path):
    info = _ca_path_info(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    if os.name != "nt" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError
    return info.st_dev, info.st_ino


def _sidecars(path: Path, *, initializing: bool) -> None:
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            _check_file(path.with_name(path.name + suffix))
        except FileNotFoundError:
            continue
        if initializing or suffix != "-journal":
            raise ValueError


def _read_entry(row) -> JournalEntry:
    action_id, attempt_id, digest, wire, received, state, raw_history = row
    envelope = _parse_wire(wire)
    if not _is_digest(digest) or sha256(wire).hexdigest() != digest:
        raise ValueError
    _decode_base64url(envelope["signature"], 64)
    received = _parse_time(received)
    payload = envelope["payload"]
    _validate_header(payload)
    authorization = _validate_authorization(payload, now=received, protected_targets=ProtectedTargets())
    if (authorization.action_fingerprint != payload["action_fingerprint"]
            or authorization.action_id != _parse_uuid(action_id) or authorization.attempt_id != _parse_uuid(attempt_id)):
        raise ValueError

    raw_events = _bounded_json(raw_history, _MAX_HISTORY_BYTES)
    if type(raw_events) is not list or not 1 <= len(raw_events) <= 7:
        raise ValueError
    events = []
    for event in raw_events:
        if type(event) is not list or len(event) != 3:
            raise ValueError
        step = _STATE(event[0])
        at = _parse_time(event[1])
        code = event[2]
        if not events:
            if step is not _STATE.RECEIVED or at != received:
                raise ValueError
        else:
            previous = events[-1]
            if step not in _NEXT.get(previous.state, ()) or at < previous.at:
                raise ValueError
        if step in _REQUIRES_FRESH and at >= authorization.expires_at:
            raise ValueError
        if step is _STATE.EXPIRED and at < authorization.expires_at:
            raise ValueError
        if step is _STATE.OUTCOME_RECORDED:
            LocalObservation(code)
        elif step is _STATE.RECOVERY_REQUIRED:
            if code != _RECOVERY_REASON[events[-1].state]:
                raise ValueError
        elif code is not None:
            raise ValueError
        events.append(JournalEvent(step, at, code))
    if state != events[-1].state:
        raise ValueError
    return JournalEntry(authorization, digest, tuple(events), wire)


class ExecutionJournal:
    """Explicitly initialize or reopen a pinned journal using a current credential store."""

    def __init__(self, path, config, credentials, instance_id, clock, *, scan_release=None, scan_reconciliation=None, timing=None):
        if type(config) is not AgentConfig or not callable(clock) or not callable(getattr(credentials, "load", None)):
            raise JournalError("invalid execution journal configuration")
        try:
            self._path = _journal_path(path)
            self._identity = (_wire_uuid(config.device_id), config.server_url, _wire_uuid(instance_id))
        except (OSError, ValueError, TypeError, OverflowError):
            raise JournalError("unsafe execution journal path or identity") from None
        self._config = config
        self._credentials: SecureCredentialStore = credentials
        self._clock = clock
        if timing is not None and (not callable(timing) or scan_release is not None):
            raise JournalError("invalid authenticated journal timing configuration")
        self._timing = timing
        if scan_release is not None and (type(scan_release) is not bytes or not 0 < len(scan_release) <= 2048):
            raise JournalError("invalid signed scan release")
        self._scan_release = scan_release
        if scan_reconciliation is not None and (scan_release is not None or type(scan_reconciliation) is not bytes
                                                or not 0 < len(scan_reconciliation) <= 2048):
            raise JournalError("invalid signed scan reconciliation")
        self._scan_reconciliation = scan_reconciliation
        self._file_identity: tuple[int, int] | None = None

    @property
    def instance_id(self) -> UUID:
        return UUID(self._identity[2])

    @classmethod
    def initialize(cls, path, config: AgentConfig, credentials: SecureCredentialStore, *, clock=_now):
        journal = cls(path, config, credentials, uuid4(), clock)
        try:
            _sidecars(journal._path, initializing=True)
            fd = os.open(journal._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                if os.name != "nt":
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            journal._file_identity = _check_file(journal._path)
            with journal._transaction(initializing=True) as db:
                db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute("INSERT INTO journal_identity VALUES (1, ?, ?, ?)", journal._identity)
            if os.name != "nt":
                directory = os.open(journal._path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        except (OSError, ValueError, OverflowError):
            raise JournalError("execution journal could not be initialized") from None
        return journal

    @classmethod
    def reopen(cls, path, config: AgentConfig, credentials: SecureCredentialStore, *, expected_instance_id: UUID,
               clock=_now, scan_release: bytes | None = None, scan_reconciliation: bytes | None = None,
               timing=None, inspect_only=False):
        journal = cls(path, config, credentials, expected_instance_id, clock, scan_release=scan_release,
                      scan_reconciliation=scan_reconciliation, timing=timing)
        try:
            journal._file_identity = _check_file(journal._path)
        except (OSError, ValueError, OverflowError):
            raise JournalError("execution journal missing or unsafe") from None
        with journal._transaction(read_only=inspect_only) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise JournalError("execution journal integrity check failed")
            for row in db.execute("SELECT * FROM receipts"):
                journal._entry(row)
        return journal

    @contextmanager
    def _transaction(self, *, initializing=False, read_only=False):
        try:
            _journal_path(self._path)
            _sidecars(self._path, initializing=read_only)
            if _check_file(self._path) != self._file_identity:
                raise JournalError("execution journal file changed")
            mode = "ro" if read_only else "rw"
            db = sqlite3.connect(self._path.as_uri() + f"?mode={mode}", uri=True, timeout=_BUSY_MS / 1000,
                                 isolation_level=None)
            try:
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA temp_store = MEMORY")
                if read_only:
                    db.execute("PRAGMA query_only = ON")
                else:
                    db.execute("PRAGMA synchronous = FULL")
                if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                    raise JournalError("unsupported execution journal mode")
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
                if _check_file(self._path) != self._file_identity:
                    raise JournalError("execution journal file changed")
                if not initializing:
                    self._check_identity(db)
                yield db
                db.commit()
            finally:
                db.close()  # An active transaction is rolled back on any failure or interruption.
        except (sqlite3.Error, OSError, ValueError, TypeError, RecursionError, OverflowError, KeyError):
            raise JournalError("execution journal unavailable or inconsistent") from None

    def _check_identity(self, db):
        version, = db.execute("PRAGMA user_version").fetchone()
        if (db.execute("PRAGMA application_id").fetchone() != (_APPLICATION_ID,)
                or version not in {_SCHEMA_VERSION, _REVERSAL_SCHEMA_VERSION, _REVERSAL_COMPLETION_VERSION,
                                   _PRIMARY_COMPLETION_VERSION}):
            raise JournalError("unsupported execution journal schema")
        actual = {sql for (sql,) in db.execute("SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")}
        expected = _SCHEMA
        if version >= _REVERSAL_SCHEMA_VERSION:
            expected += (_REVERSAL_SCHEMA,)
        if version >= _REVERSAL_COMPLETION_VERSION:
            expected += _REVERSAL_COMPLETION_SCHEMA
        if version >= _PRIMARY_COMPLETION_VERSION:
            expected += _PRIMARY_COMPLETION_SCHEMA
        if actual != set(expected):
            raise JournalError("unexpected execution journal schema")
        if db.execute("SELECT singleton, device, origin, instance FROM journal_identity").fetchall() != [(1, *self._identity)]:
            raise JournalError("execution journal identity mismatch")

    def _entry(self, row) -> JournalEntry:
        entry = _read_entry(row)
        if str(entry.authorization.action.device_id) != self._identity[0]:
            raise JournalError("execution journal device mismatch")
        return entry

    def _current_credential(self) -> AgentCredential:
        try:
            credential = self._credentials.load(self._config.device_id)
        except (AgentError, OSError, ValueError, TypeError):
            raise JournalAuthorizationError("current response credential unavailable") from None
        if type(credential) is not AgentCredential:
            raise JournalAuthorizationError("current response credential unavailable")
        return credential

    def receive(self, wire: bytes) -> bool:
        """Return True for a new verified receipt, False for identical replay."""
        return self._receive(wire) is not None

    def _receive(self, wire: bytes, *, expected: VerifiedActionAuthorization | None = None) -> str | None:
        with self._transaction() as db:
            credential = self._current_credential()
            checked_at = self._checked_now()
            try:
                verified = verify_action_envelope(
                    wire, trusted_keys=self._config.trusted_keys, expected_device_id=self._config.device_id,
                    expected_credential_id=credential.identifier, now=checked_at, protected_targets=self._config.protected_targets,
                )
                validate_action_platform(verified.action, detect_platform())
            except (ActionAuthorizationError, ValueError):
                raise JournalAuthorizationError("invalid execution journal authorization") from None
            if expected is not None and verified != expected:
                raise JournalAuthorizationError("verified delivery differs from the authorized bytes")
            self._require_authenticated_window(verified)
            at = self._checked_now()
            if not checked_at <= at < verified.expires_at:
                raise JournalAuthorizationError("execution journal authorization expired or clock moved")
            digest = sha256(wire).hexdigest()
            action, attempt = str(verified.action_id), str(verified.attempt_id)
            rows = db.execute("SELECT * FROM receipts WHERE action_id = ? OR attempt_id = ? OR digest = ?",
                              (action, attempt, digest)).fetchall()
            if rows:
                entries = tuple(self._entry(row) for row in rows)
                if len(entries) == 1 and entries[0].digest == digest and entries[0].authorization == verified:
                    return None
                raise JournalConflict("execution journal authorization identity conflicts with prior receipt")
            history = _canonical_json([[_STATE.RECEIVED, _wire_time(at), None]])
            db.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?)", (
                action, attempt, digest, wire, _wire_time(at),
                _STATE.RECEIVED, history,
            ))
            return digest

    def get(self, action_id: UUID) -> JournalEntry | None:
        with self._transaction() as db:
            row = db.execute("SELECT * FROM receipts WHERE action_id = ?", (_wire_uuid(action_id),)).fetchone()
            return self._entry(row) if row is not None else None

    def begin_acknowledgement(self, action_id: UUID, attempt_id: UUID) -> bool:
        return self._change(action_id, attempt_id, _STATE.ACK_PENDING) is not None

    def begin_delivered_acknowledgement(self, wire: bytes, expected: VerifiedActionAuthorization) -> str | None:
        """Return the exact digest after journaling a new delivery and pending acknowledgement."""
        if type(expected) is not VerifiedActionAuthorization:
            raise JournalAuthorizationError("invalid typed delivery")
        digest = self._receive(wire, expected=expected)
        if digest is None:
            return None
        if not self.begin_acknowledgement(expected.action_id, expected.attempt_id):
            raise JournalConflict("journal record differs from the verified delivery")
        return digest

    def confirm_acknowledgement(self, action_id: UUID, attempt_id: UUID) -> bool:
        return self._change(action_id, attempt_id, _STATE.ACKNOWLEDGED) is not None

    def claim_execution(self, action_id: UUID, attempt_id: UUID) -> bool:
        """Persist a new claim only. An existing claim returns False and cannot be reused."""
        return self._change(action_id, attempt_id, _STATE.EXECUTING) is not None

    def claim_instruction(self, action_id: UUID, attempt_id: UUID, *, expected_digest: str) -> ClaimedInstruction | None:
        """Return the data from a new claim of this exact envelope, or None for a repeat."""
        if not _is_digest(expected_digest):
            raise JournalConflict("invalid execution journal authorization digest")
        entry = self._change(action_id, attempt_id, _STATE.EXECUTING, expected_digest=expected_digest)
        if entry is None:
            return None
        authorization = entry.authorization
        return ClaimedInstruction(authorization.action_id, authorization.attempt_id, entry.digest, authorization.action)

    def record_outcome(self, action_id: UUID, attempt_id: UUID, observation: LocalObservation) -> bool:
        if type(observation) is not LocalObservation:
            raise JournalConflict("unsupported local execution observation")
        return self._change(action_id, attempt_id, _STATE.OUTCOME_RECORDED, observation.value) is not None

    def mark_reported(self, action_id: UUID, attempt_id: UUID) -> bool:
        """Persist a future observation-delivery marker. Unverified effects remain unresolved."""
        return self._change(action_id, attempt_id, _STATE.REPORTED) is not None

    def has_unresolved_work(self, *, scan_successor_id: UUID | None = None) -> bool:
        """Report the local barrier without transitioning any attempt."""
        placeholders = ",".join("?" for _ in _UNRESOLVED)
        with self._transaction(read_only=True) as db:
            if self._has_reversal_claim(db):
                return True
            excluded = set()
            if scan_successor_id is not None:
                if db.execute("SELECT 1 FROM receipts WHERE action_id=?", (_wire_uuid(scan_successor_id),)).fetchone():
                    return True
                if self._scan_release is not None:
                    now = self._checked_now()
                    try:
                        grant = verify_scan_release(self._scan_release, self._config.trusted_keys, now=now)
                    except ValueError:
                        raise JournalConflict("signed scan release is unavailable or expired") from None
                    self._scan_release_predecessor(db, grant, scan_successor_id, self._current_credential().identifier, now)
                    excluded.add(grant.action_id)
                if self._scan_reconciliation is not None:
                    excluded.update(self._reconciled_scan_actions(db, scan_successor_id,
                                    self._current_credential().identifier, self._checked_now()))
            rows = db.execute(f"SELECT * FROM receipts WHERE state IN ({placeholders})", _UNRESOLVED)
            for row in rows:
                entry = self._entry(row)
                if entry.authorization.action_id not in excluded and self._primary_unresolved(db, entry):
                    return True
            return False

    def primary_completion_enabled(self) -> bool:
        with self._transaction(read_only=True) as db:
            return db.execute("PRAGMA user_version").fetchone() == (_PRIMARY_COMPLETION_VERSION,)

    def enable_primary_completion(self) -> None:
        """Explicit additive upgrade, including completion support for reversals."""
        with self._transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version < _REVERSAL_SCHEMA_VERSION:
                db.execute(_REVERSAL_SCHEMA)
            if version < _REVERSAL_COMPLETION_VERSION:
                for statement in _REVERSAL_COMPLETION_SCHEMA:
                    db.execute(statement)
            if version < _PRIMARY_COMPLETION_VERSION:
                for statement in _PRIMARY_COMPLETION_SCHEMA:
                    db.execute(statement)
                db.execute(f"PRAGMA user_version = {_PRIMARY_COMPLETION_VERSION}")
            self._check_identity(db)

    def _check_primary_completion(self, entry, receipt, completion):
        try:
            maximum = _PRIMARY_OBSERVATION_LIMITS.get(entry.authorization.action.action_type, 0)
            if type(receipt) is not bytes or not 0 < len(receipt) <= maximum:
                raise ValueError
            verify_primary_completion(completion, self._config.trusted_keys, authorization=entry.authorization,
                                      authorization_digest=entry.digest, receipt_digest=sha256(receipt).hexdigest())
        except ValueError:
            raise JournalAuthorizationError("primary completion does not match the durable receipt") from None

    def _primary_unresolved(self, db, entry):
        if entry.state not in _UNRESOLVED:
            return False
        if (entry.state is not _STATE.REPORTED
                or db.execute("PRAGMA user_version").fetchone() != (_PRIMARY_COMPLETION_VERSION,)):
            return True
        row = db.execute("""SELECT observation.receipt, result.completion
            FROM primary_completions result JOIN primary_observations observation USING (attempt_id)
            WHERE attempt_id=?""", (str(entry.authorization.attempt_id),)).fetchone()
        if row is None:
            return True
        self._check_primary_completion(entry, *row)
        return False

    def record_primary_observation(self, action_id: UUID, attempt_id: UUID, receipt: bytes) -> None:
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_PRIMARY_OBSERVATION or not receipt.isascii():
            raise JournalAuthorizationError("invalid primary observation size or encoding")
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone() != (_PRIMARY_COMPLETION_VERSION,):
                raise JournalConflict("primary observation requires an explicitly upgraded journal")
            row = db.execute("SELECT * FROM receipts WHERE action_id=? AND attempt_id=?",
                             (_wire_uuid(action_id), _wire_uuid(attempt_id))).fetchone()
            entry = self._entry(row) if row is not None else None
            if entry is None:
                raise JournalConflict("primary observation requires an exact executing primary claim")
            action_type = entry.authorization.action.action_type
            if len(receipt) > _PRIMARY_OBSERVATION_LIMITS.get(action_type, 0):
                raise JournalAuthorizationError("invalid primary observation for action")
            if action_type is ActionType.BLOCK_IP and entry.state is _STATE.EXECUTING:
                self._advance(db, entry, _STATE.OUTCOME_RECORDED, self._checked_now(), LocalObservation.EFFECT_UNVERIFIED)
            elif (action_type not in _OBSERVED_PRIMARY_TYPES or entry.state is not _STATE.OUTCOME_RECORDED
                  or entry.history[-1].code != LocalObservation.EFFECT_UNVERIFIED):
                raise JournalConflict("primary observation requires an exact executing primary claim")
            existing = db.execute("SELECT receipt FROM primary_observations WHERE attempt_id=?", (str(attempt_id),)).fetchone()
            if existing is not None:
                if existing == (receipt,):
                    return
                raise JournalConflict("conflicting primary observation")
            db.execute("INSERT INTO primary_observations VALUES (?, ?)", (str(attempt_id), receipt))

    def pending_primary_confirmation(self, *, action_type: ActionType | None = None) -> tuple[UUID, UUID, bytes] | None:
        """Read durable evidence only. The backend must already have committed it."""
        with self._transaction(read_only=True) as db:
            if db.execute("PRAGMA user_version").fetchone() != (_PRIMARY_COMPLETION_VERSION,):
                raise JournalConflict("primary confirmation requires an explicitly upgraded journal")
            rows = db.execute("""SELECT saved.*, observation.receipt
                FROM primary_observations observation JOIN receipts saved USING (attempt_id)
                LEFT JOIN primary_completions result USING (attempt_id)
                WHERE result.attempt_id IS NULL AND saved.state='OUTCOME_RECORDED' LIMIT 2""").fetchall()
            if not rows:
                return None
            if len(rows) != 1:
                raise JournalConflict("multiple unresolved primary observations")
            row = rows[0]
            entry = self._entry(row[:-1])
            authorization = entry.authorization
            if action_type is not None and authorization.action.action_type is not action_type:
                return None
            return authorization.action_id, authorization.attempt_id, row[-1]

    def mark_primary_completed(self, action_id: UUID, attempt_id: UUID, completion: bytes) -> bool:
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone() != (_PRIMARY_COMPLETION_VERSION,):
                raise JournalConflict("primary confirmation requires an explicitly upgraded journal")
            row = db.execute("SELECT * FROM receipts WHERE action_id=? AND attempt_id=?",
                             (_wire_uuid(action_id), _wire_uuid(attempt_id))).fetchone()
            proof = db.execute("""SELECT observation.receipt, result.completion FROM primary_observations observation
                LEFT JOIN primary_completions result USING (attempt_id) WHERE attempt_id=?""", (str(attempt_id),)).fetchone()
            if row is None or proof is None:
                raise JournalConflict("primary completion requires a durable independent observation")
            entry = self._entry(row)
            receipt, existing = proof
            self._check_primary_completion(entry, receipt, completion)
            if existing is not None:
                if existing == completion and entry.state is _STATE.REPORTED:
                    return False
                raise JournalConflict("conflicting primary completion")
            if entry.state is not _STATE.OUTCOME_RECORDED:
                raise JournalConflict("primary observation is not pending confirmation")
            # The signature establishes server closure. This timestamp records local receipt.
            try:
                received_at = self._checked_now()
            except JournalAuthorizationError:
                received_at = self._local_now()
            self._advance(db, entry, _STATE.REPORTED, received_at)
            db.execute("INSERT INTO primary_completions VALUES (?, ?)", (str(attempt_id), completion))
        return True

    def _has_reversal_claim(self, db) -> bool:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == _SCHEMA_VERSION:
            return False
        if version == _REVERSAL_SCHEMA_VERSION:
            return db.execute("SELECT 1 FROM reversal_claims LIMIT 1").fetchone() is not None
        rows = db.execute("""SELECT claim.attempt_id, claim.digest, claim.envelope, observation.receipt, result.completion
            FROM reversal_claims claim LEFT JOIN reversal_observations observation USING (attempt_id)
            LEFT JOIN reversal_completions result USING (attempt_id)""")
        for attempt, digest, authorization, receipt, completion in rows:
            if completion is None:
                return True
            if type(receipt) is not bytes:
                raise JournalAuthorizationError("completed reversal has no durable observation")
            self._verify_completed_claim(attempt, digest, authorization, completion, receipt_digest=sha256(receipt).hexdigest())
        return False

    def _verify_completed_claim(self, attempt, digest, authorization, completion, *, receipt_digest=None):
        try:
            binding = read_reversal_authorization(authorization, self._config.trusted_keys)
            if (str(binding.reversal_attempt_id) != attempt or digest != sha256(authorization).hexdigest()
                    or binding.journal_id != self.instance_id or binding.action.device_id != self._config.device_id):
                raise ValueError
            verify_reversal_completion(completion, self._config.trusted_keys, binding=binding,
                                       authorization_digest=digest, receipt_digest=receipt_digest)
        except ValueError:
            raise JournalAuthorizationError("reversal completion does not match the durable claim") from None

    def record_reversal_observation(self, attempt_id: UUID, receipt: bytes, *, observer_trust: TrustedActionKeys,
                                    observer_key_id: str) -> ReversalObservation:
        if type(attempt_id) is not UUID or type(receipt) is not bytes or not 0 < len(receipt) <= 1500:
            raise JournalAuthorizationError("invalid reversal observation identity or size")
        attempt = str(attempt_id)
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < _REVERSAL_COMPLETION_VERSION:
                raise JournalConflict("reversal observation requires an explicitly upgraded journal")
            row = db.execute("""SELECT claim.digest, claim.envelope, observation.receipt
                FROM reversal_claims claim LEFT JOIN reversal_observations observation USING (attempt_id)
                WHERE attempt_id=?""", (attempt,)).fetchone()
            if row is None:
                raise JournalConflict("reversal observation requires a durable claim")
            digest, authorization, existing = row
            try:
                binding = read_reversal_authorization(authorization, self._config.trusted_keys)
                if (digest != sha256(authorization).hexdigest() or binding.reversal_attempt_id != attempt_id
                        or binding.action.device_id != self._config.device_id or binding.journal_id != self.instance_id):
                    raise ValueError
                observed = verify_reversal_observation(receipt, authorization, binding,
                    authorization_trust=self._config.trusted_keys, observer_trust=observer_trust,
                    observer_key_id=observer_key_id, acknowledged_at=binding.acknowledged_at,
                    now=self._authenticated_bounds().latest)
            except ValueError:
                raise JournalAuthorizationError("independent reversal observation does not match the claim") from None
            if existing is None:
                db.execute("INSERT INTO reversal_observations VALUES (?, ?)", (attempt, receipt))
            elif existing != receipt:
                raise JournalConflict("conflicting reversal observation")
        return observed

    def pending_reversal_confirmation(self, *, observer_trust: TrustedActionKeys,
                                      observer_key_id: str) -> tuple[ReversalBinding, bytes, ReversalObservation] | None:
        """Read one pending signed result without granting execution eligibility."""
        with self._transaction(read_only=True) as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < _REVERSAL_COMPLETION_VERSION:
                raise JournalConflict("reversal confirmation requires an explicitly upgraded journal")
            rows = db.execute("""SELECT claim.attempt_id, claim.digest, claim.envelope, observation.receipt
                FROM reversal_claims claim LEFT JOIN reversal_observations observation USING (attempt_id)
                LEFT JOIN reversal_completions completion USING (attempt_id)
                WHERE completion.attempt_id IS NULL LIMIT 2""").fetchall()
            if not rows:
                return None
            if len(rows) != 1 or rows[0][3] is None:
                raise JournalConflict("unresolved reversal has no recoverable completion")
            attempt, digest, authorization, receipt = rows[0]
            try:
                binding = read_reversal_authorization(authorization, self._config.trusted_keys)
                if (digest != sha256(authorization).hexdigest() or attempt != str(binding.reversal_attempt_id)
                        or binding.action.device_id != self._config.device_id or binding.journal_id != self.instance_id
                        or binding.credential_id != self._current_credential().identifier):
                    raise ValueError
                checked = _parse_time(_bounded_json(receipt, 1500)["payload"]["checked_at"])
                observed = verify_reversal_observation(receipt, authorization, binding,
                    authorization_trust=self._config.trusted_keys, observer_trust=observer_trust,
                    observer_key_id=observer_key_id, acknowledged_at=binding.acknowledged_at, now=checked)
            except (AttributeError, KeyError, TypeError, ValueError):
                raise JournalAuthorizationError("reversal confirmation evidence does not match the claim") from None
            return binding, receipt, observed

    def mark_reversal_completed(self, attempt_id: UUID, completion: bytes) -> bool:
        if type(attempt_id) is not UUID:
            raise JournalAuthorizationError("invalid reversal completion identity")
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < _REVERSAL_COMPLETION_VERSION:
                raise JournalConflict("reversal completion requires an explicitly upgraded journal")
            row = db.execute("""SELECT claim.digest, claim.envelope, observation.receipt, result.completion
                FROM reversal_claims claim JOIN reversal_observations observation USING (attempt_id)
                LEFT JOIN reversal_completions result USING (attempt_id)
                WHERE attempt_id=?""", (str(attempt_id),)).fetchone()
            if row is None:
                raise JournalConflict("reversal completion requires a durable independent observation")
            digest, authorization, receipt, existing = row
            self._verify_completed_claim(str(attempt_id), digest, authorization, completion,
                                         receipt_digest=sha256(receipt).hexdigest())
            if existing is not None:
                if existing == completion:
                    return False
                raise JournalConflict("conflicting reversal completion")
            db.execute("INSERT INTO reversal_completions VALUES (?, ?)", (str(attempt_id), completion))
        return True

    def reversal_completion_enabled(self) -> bool:
        with self._transaction(read_only=True) as db:
            return db.execute("PRAGMA user_version").fetchone()[0] >= _REVERSAL_COMPLETION_VERSION

    def enable_reversal_completion(self) -> None:
        """Explicitly add signed completion history and preserve all prior claims."""
        with self._transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == _SCHEMA_VERSION:
                db.execute(_REVERSAL_SCHEMA)
            if version < _REVERSAL_COMPLETION_VERSION:
                for statement in _REVERSAL_COMPLETION_SCHEMA:
                    db.execute(statement)
                db.execute(f"PRAGMA user_version = {_REVERSAL_COMPLETION_VERSION}")
            self._check_identity(db)

    def enable_reversal_claims(self) -> None:
        """Explicit, non-destructive extension of an existing journal. Normal startup never upgrades it."""
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone() == (_SCHEMA_VERSION,):
                db.execute(_REVERSAL_SCHEMA)
                db.execute(f"PRAGMA user_version = {_REVERSAL_SCHEMA_VERSION}")
            self._check_identity(db)

    def _verify_reversal_claim(self, wire, binding, effect_digest) -> datetime:
        credential = self._current_credential()
        if (self._timing is None or binding.journal_id != self.instance_id
                or binding.action.device_id != self._config.device_id or binding.credential_id != credential.identifier
                or binding.owned_effect_digest != effect_digest):
            raise JournalAuthorizationError("reversal identity, timing or ownership is unavailable")
        bounds = self._authenticated_bounds()
        try:
            verify_reversal_binding(wire, self._config.trusted_keys, expected=binding,
                                    earliest_at=bounds.earliest, latest_at=bounds.latest)
            validate_action_platform(binding.action, detect_platform())
        except ValueError:
            raise JournalAuthorizationError("reversal authorization is not eligible") from None
        return bounds.latest

    def claim_reversal(self, wire: bytes, binding: ReversalBinding, *, observed_effect_digest: str) -> ClaimedInstruction | None:
        """Commit exactly one authorized reversal of the independently observed original mitigation."""
        if (type(binding) is not ReversalBinding or type(binding.action) is not ActionSpec
                or not _is_digest(observed_effect_digest) or type(wire) is not bytes):
            raise JournalAuthorizationError("invalid reversal claim")
        with self._transaction() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < _REVERSAL_SCHEMA_VERSION:
                raise JournalConflict("reversal claims are disabled for this journal")
            at = self._verify_reversal_claim(wire, binding, observed_effect_digest)
            action_id, attempt_id, original_id = map(str, (binding.reversal_action_id, binding.reversal_attempt_id,
                                                         binding.original_action_id))
            digest = sha256(wire).hexdigest()
            matches = db.execute("SELECT action_id, attempt_id, original_action_id, digest, envelope FROM reversal_claims "
                                 "WHERE action_id=? OR attempt_id=? OR original_action_id=? OR digest=?",
                                 (action_id, attempt_id, original_id, digest)).fetchall()
            if matches == [(action_id, attempt_id, original_id, digest, wire)]:
                return None
            if matches or self._has_reversal_claim(db):
                raise JournalConflict("another reversal is already claimed or unresolved")
            self._require_reversible_original(db, binding, observed_effect_digest)
            db.execute("INSERT INTO reversal_claims VALUES (?, ?, ?, ?, ?, ?)",
                       (action_id, attempt_id, original_id, digest, wire, _wire_time(at)))
        if self._verify_reversal_claim(wire, binding, observed_effect_digest) < at:
            raise JournalAuthorizationError("reversal timing changed after the durable claim")
        return ClaimedInstruction(binding.reversal_action_id, binding.reversal_attempt_id, digest, binding.action)

    def check_reversal_offer(self, wire: bytes, offer: ReversalBinding, *, observed_effect_digest: str) -> None:
        """Reject conflicting local work before acknowledging a non-executable delivery offer."""
        with self._transaction(read_only=True) as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < _REVERSAL_SCHEMA_VERSION or self._has_reversal_claim(db):
                raise JournalConflict("reversal journal is disabled or has unresolved work")
            try:
                decoded = read_reversal_authorization(wire, self._config.trusted_keys, offer=True)
                if (decoded != offer or self._timing is None or offer.credential_id != self._current_credential().identifier
                        or offer.journal_id != self.instance_id or offer.action.device_id != self._config.device_id
                        or not self._authenticated_bounds().fits_window(offer.issued_at, offer.expires_at)):
                    raise ValueError
                validate_action_platform(offer.action, detect_platform())
            except ValueError:
                raise JournalAuthorizationError("reversal offer is not eligible") from None
            self._require_reversible_original(db, offer, observed_effect_digest)

    def _require_reversible_original(self, db, binding, observed_effect_digest):
        original_id = str(binding.original_action_id)
        row = db.execute("SELECT * FROM receipts WHERE action_id=?", (original_id,)).fetchone()
        original = self._entry(row) if row is not None else None
        if original is None or original.state is not _STATE.REPORTED:
            raise JournalConflict("reversal requires an original reported mitigation")
        try:
            trusted_original = verify_action_envelope(
                original._wire, trusted_keys=self._config.trusted_keys, expected_device_id=self._config.device_id,
                expected_credential_id=original.authorization.credential_id, now=original.received_at,
                protected_targets=ProtectedTargets(),
            )
            binding.match_original(trusted_original, original._wire, observed_effect_digest)
        except ValueError:
            raise JournalAuthorizationError("original mitigation authorization does not match") from None
        for row in db.execute("SELECT * FROM receipts WHERE action_id != ?", (original_id,)):
            other = self._entry(row)
            if (self._primary_unresolved(db, other) or other.authorization.action_id == binding.reversal_action_id
                    or other.authorization.attempt_id == binding.reversal_attempt_id):
                raise JournalConflict("reversal conflicts with other journal work")

    def _change(self, action_id, attempt_id, state, code=None, *, expected_digest=None) -> JournalEntry | None:
        with self._transaction() as db:
            row = db.execute("SELECT * FROM receipts WHERE action_id = ? AND attempt_id = ?",
                             (_wire_uuid(action_id), _wire_uuid(attempt_id))).fetchone()
            if row is None:
                raise JournalConflict("execution journal action or attempt not found")
            entry = self._entry(row)
            if expected_digest is not None and entry.digest != expected_digest:
                raise JournalConflict("execution journal authorization digest mismatch")
            at = self._checked_now()
            applied_at = self._advance(db, entry, state, at, code)
        if applied_at is None:
            return None
        event = JournalEvent(state, applied_at, code)
        if state in _REQUIRES_FRESH:
            # A rejected post-commit check leaves the durable transition for recovery.
            with self._transaction() as db:
                row = db.execute("SELECT * FROM receipts WHERE action_id = ? AND attempt_id = ?",
                                 (_wire_uuid(action_id), _wire_uuid(attempt_id))).fetchone()
                if row is None:
                    raise JournalConflict("execution journal claim record changed")
                saved = self._entry(row)
                if (saved._wire != entry._wire or saved.history[:-1] != entry.history
                        or saved.history[-1] != event):
                    raise JournalConflict("execution journal claim record changed")
                verified, verified_at = self._verify_claim(saved, applied_at)
            self._check_claim_boundary(verified, verified_at)
            return replace(saved, authorization=verified)
        return replace(entry, history=(*entry.history, event))

    def _checked_now(self):
        try:
            if self._timing is not None:
                return self._authenticated_bounds().latest
            return self._local_now()
        except (ValueError, TypeError, OverflowError, AttributeError):
            raise JournalError("invalid execution journal clock") from None

    def _local_now(self):
        try:
            return _parse_time(_wire_time(self._clock()))
        except (ValueError, TypeError, OverflowError, AttributeError):
            raise JournalError("invalid execution journal clock") from None

    def _authenticated_bounds(self) -> TimeBounds:
        bounds = self._timing()
        if (type(bounds) is not TimeBounds or bounds.earliest.utcoffset() is None
                or bounds.latest.utcoffset() is None or bounds.earliest > bounds.latest):
            raise JournalAuthorizationError("authenticated execution timing is unavailable")
        return bounds

    def _require_authenticated_window(self, authorization) -> None:
        if self._timing is not None and not self._authenticated_bounds().fits_window(
            authorization.issued_at, authorization.expires_at,
        ):
            raise JournalAuthorizationError("authenticated execution window is unproven")

    def _verify_claim(self, entry: JournalEntry, previous: datetime) -> tuple[VerifiedActionAuthorization, datetime]:
        credential = self._current_credential()
        checked = self._checked_now()
        try:
            verified = verify_action_envelope(
                entry._wire, trusted_keys=self._config.trusted_keys, expected_device_id=self._config.device_id,
                expected_credential_id=credential.identifier, now=checked, protected_targets=self._config.protected_targets,
            )
            validate_action_platform(verified.action, detect_platform())
        except (ActionAuthorizationError, ValueError):
            raise JournalConflict("execution journal authorization is no longer eligible") from None
        if checked < previous or verified != entry.authorization:
            raise JournalConflict("execution journal authorization is no longer eligible")
        self._require_authenticated_window(verified)
        return verified, checked

    def _check_claim_boundary(self, authorization: VerifiedActionAuthorization, previous: datetime) -> None:
        self._require_authenticated_window(authorization)
        credential = self._current_credential()
        trusted = self._config.trusted_keys
        if (not previous <= self._checked_now() < authorization.expires_at
                or authorization.credential_id != credential.identifier or type(trusted) is not TrustedActionKeys
                or trusted.get(authorization.key_id) is None):
            raise JournalConflict("execution journal authorization is no longer eligible")

    def _released_predecessor(self, db, successor: VerifiedActionAuthorization, at: datetime) -> UUID | None:
        if self._scan_release is None:
            return None
        try:
            grant = verify_scan_release(self._scan_release, self._config.trusted_keys, now=at, key_id=successor.key_id)
        except ValueError:
            raise JournalConflict("signed scan release is not valid for this successor") from None
        if (successor.action.action_type is not ActionType.SCAN_ENDPOINT
                or successor.action.mode is not AuthorizationMode.MANUAL
                or successor.action.parameters.model_dump() != {"profile": "pilot-file"}):
            raise JournalConflict("signed scan release requires a manual pilot scan")
        return self._scan_release_predecessor(db, grant, successor.action_id, successor.credential_id, at)

    def _scan_release_predecessor(self, db, grant, successor_id, credential_id, at) -> UUID:
        row = db.execute("SELECT * FROM receipts WHERE action_id=?", (str(grant.action_id),)).fetchone()
        if row is None:
            raise JournalConflict("signed scan release requires its original journal record")
        older = self._entry(row)
        previous = older.authorization
        if not (
            older.state in {_STATE.EXECUTING, _STATE.RECOVERY_REQUIRED} and at >= previous.expires_at
            and (grant.action_id, grant.attempt_id, grant.authorization_digest)
            == (previous.action_id, previous.attempt_id, older.digest)
            and (grant.successor_id, grant.journal_id, grant.device_id, grant.credential_id)
            == (successor_id, self.instance_id, self._config.device_id, credential_id)
            and previous.credential_id == grant.credential_id
            and previous.action.action_type is ActionType.SCAN_ENDPOINT
            and previous.action.mode is AuthorizationMode.MANUAL
            and previous.action.parameters.model_dump() == {"profile": "pilot-file"}
        ):
            raise JournalConflict("signed scan release does not match its original journal record")
        return grant.action_id

    def _reconciled_scan_actions(self, db, next_action, credential_id, at, *, key_id=None):
        try:
            binding = verify_scan_reconciliation(self._scan_reconciliation, self._config.trusted_keys,
                                                 now=at, key_id=key_id)
            if binding.next_action != next_action:
                raise ValueError
        except ValueError:
            raise JournalConflict("signed scan reconciliation is unavailable for this action") from None
        scope = binding.scope
        self._scan_release_predecessor(db, scope, scope.successor_id, credential_id, at)
        row = db.execute("SELECT * FROM receipts WHERE action_id=?", (str(scope.successor_id),)).fetchone()
        entry = self._entry(row) if row is not None else None
        if (entry is None or entry.state is not _STATE.REPORTED
                or (entry.authorization.attempt_id, entry.digest, entry.authorization.credential_id)
                    != (binding.successor_attempt, binding.successor_digest, credential_id)
                or entry.authorization.action.action_type is not ActionType.SCAN_ENDPOINT
                or entry.authorization.action.mode is not AuthorizationMode.MANUAL
                or entry.authorization.action.parameters.model_dump() != {"profile": "pilot-file"}
                or not any(event.state is _STATE.OUTCOME_RECORDED and event.code == LocalObservation.EFFECT_UNVERIFIED.value
                           for event in entry.history)):
            raise JournalConflict("signed reconciliation does not match the reported successor")
        return {scope.action_id, scope.successor_id}

    def _advance(self, db, entry, state, at, code=None):
        for event in entry.history:
            if event.state is state:
                if event.code != code:
                    raise JournalConflict("conflicting execution journal transition")
                return None
        if state not in _NEXT.get(entry.state, ()) or at < entry.history[-1].at:
            raise JournalConflict("invalid execution journal transition")

        authorization = entry.authorization
        if state in _REQUIRES_FRESH:
            if at >= authorization.expires_at:
                raise JournalConflict("execution journal authorization is no longer eligible")
            if state in {_STATE.ACK_PENDING, _STATE.EXECUTING}:
                if self._has_reversal_claim(db):
                    raise JournalConflict("another reversal remains unresolved")
                released = self._released_predecessor(db, authorization, at)
                excluded = {released}
                if self._scan_reconciliation is not None:
                    if (authorization.action.action_type is not ActionType.SCAN_ENDPOINT
                            or authorization.action.mode is not AuthorizationMode.MANUAL
                            or authorization.action.parameters.model_dump() != {"profile": "pilot-file"}):
                        raise JournalConflict("reconciliation only admits a manual protected-file scan")
                    excluded.update(self._reconciled_scan_actions(db, authorization.action_id,
                                    authorization.credential_id, at, key_id=authorization.key_id))
                others = db.execute("SELECT * FROM receipts WHERE action_id != ?", (str(authorization.action_id),))
                for row in others:
                    older = self._entry(row)
                    if self._primary_unresolved(db, older) and older.authorization.action_id not in excluded:
                        raise JournalConflict("another execution journal action is unresolved")
            _, at = self._verify_claim(entry, at)

        history = [[event.state, _wire_time(event.at), event.code] for event in entry.history]
        history.append([state, _wire_time(at), code])
        result = db.execute("UPDATE receipts SET state = ?, history = ? WHERE action_id = ? AND state = ?",
                            (state, _canonical_json(history), str(authorization.action_id), entry.state))
        if result.rowcount != 1:
            raise JournalConflict("execution journal transition conflicted")
        return at

    def recover(self) -> int:
        """Classify durable records after restart without dispatch, reporting or OS changes."""
        with self._transaction() as db:
            now = self._checked_now()
            changed = 0
            last = ""
            while True:
                rows = db.execute("SELECT * FROM receipts WHERE action_id > ? ORDER BY action_id LIMIT 128",
                                  (last,)).fetchall()
                if not rows:
                    return changed
                for row in rows:
                    entry = self._entry(row)
                    if entry.state in _RECOVERY_REASON:
                        applied_at = self._advance(db, entry, _STATE.RECOVERY_REQUIRED, now, _RECOVERY_REASON[entry.state])
                        changed += applied_at is not None
                    elif entry.state is _STATE.RECEIVED and now >= entry.authorization.expires_at:
                        changed += self._advance(db, entry, _STATE.EXPIRED, now) is not None
                last = rows[-1][0]
