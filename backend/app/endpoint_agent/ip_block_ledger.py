"""Service-owned durable claims and expiry obligations for exact IP mitigations."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import sqlite3
from uuid import UUID

from app.response.action_protocol import _wire_time, _wire_uuid

from .config import AgentError
from .journal import _check_file, _journal_path, _sidecars


_SCHEMA = (
    "CREATE TABLE identity (device TEXT NOT NULL, journal TEXT NOT NULL) STRICT",
    "CREATE TABLE claims (attempt TEXT PRIMARY KEY NOT NULL) STRICT",
    """CREATE TABLE mitigations (attempt TEXT PRIMARY KEY NOT NULL REFERENCES claims(attempt),
        action TEXT UNIQUE NOT NULL, target TEXT NOT NULL, expires TEXT NOT NULL,
        authorization BLOB NOT NULL CHECK(length(authorization) BETWEEN 1 AND 4096),
        permit TEXT NOT NULL CHECK(length(permit) BETWEEN 1 AND 1200),
        removal_started INTEGER NOT NULL DEFAULT 0 CHECK(removal_started IN (0,1)),
        restored INTEGER NOT NULL DEFAULT 0 CHECK(restored IN (0,1))) STRICT""",
    "CREATE UNIQUE INDEX active_target ON mitigations(target) WHERE restored=0",
    "CREATE INDEX pending_expiry ON mitigations(restored,expires,attempt)",
)


class NativeIPLedgerError(AgentError):
    """Trusted native state could not be read or durably written."""


@dataclass(frozen=True)
class NativeIPMitigation:
    attempt: str
    action: str
    target: str
    expires: str
    authorization: bytes
    permit: str


class NativeIPLedger:
    """Use a pre-provisioned local directory writable only by the actuator identity."""

    def __init__(self, path: Path, *, device: UUID, journal: UUID, initialize: bool = False,
                 protected: bool = False):
        try:
            if type(protected) is not bool:
                raise ValueError
            self._protected = protected
            self.path = _journal_path(path)
            self._identity = _wire_uuid(device), _wire_uuid(journal)
            self._check_permissions(directory_only=True)
            if initialize:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            self._file = _check_file(self.path)
            with self._transaction(initializing=initialize) as db:
                if initialize:
                    for statement in _SCHEMA:
                        db.execute(statement)
                    db.execute("INSERT INTO identity VALUES (?,?)", self._identity)
                if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise ValueError
            if initialize and os.name != "nt":
                directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        except (OSError, TypeError, ValueError):
            raise NativeIPLedgerError("native IP claim store is unavailable") from None

    def _check_permissions(self, *, directory_only=False):
        if not self._protected or os.name != "nt":
            return
        from .protected_storage import verify_windows_private_storage

        verify_windows_private_storage(self.path.parent, directory=True)
        if not directory_only:
            verify_windows_private_storage(self.path)

    def check_managed_storage(self) -> None:
        if not self._protected:
            raise NativeIPLedgerError("managed native IP storage must be explicitly protected")
        with self._transaction():
            pass

    @contextmanager
    def _transaction(self, *, initializing: bool = False):
        try:
            _journal_path(self.path)
            _sidecars(self.path, initializing=initializing)
            if _check_file(self.path) != self._file:
                raise ValueError
            self._check_permissions()
            db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=0.25, isolation_level=None)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                    raise ValueError
                db.execute("BEGIN IMMEDIATE")
                if _check_file(self.path) != self._file:
                    raise ValueError
                if not initializing:
                    actual = {row[0] for row in db.execute("SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")}
                    if actual != set(_SCHEMA) or db.execute("SELECT * FROM identity").fetchall() != [self._identity]:
                        raise ValueError
                yield db
                db.commit()
            finally:
                db.close()
        except (sqlite3.Error, OSError, ValueError):
            raise NativeIPLedgerError("native IP claim store refused the operation") from None

    def matches(self, device: UUID, journal: UUID) -> bool:
        return self._identity == (_wire_uuid(device), _wire_uuid(journal))

    def consume(self, attempt: UUID) -> bool:
        with self._transaction() as db:
            return db.execute("INSERT OR IGNORE INTO claims VALUES (?)", (_wire_uuid(attempt),)).rowcount == 1

    def consume_reversal(self, attempt: UUID, original: UUID, wire: bytes) -> bool:
        with self._transaction() as db:
            original_id = _wire_uuid(original)
            if db.execute("""SELECT 1 FROM mitigations WHERE action=? AND authorization=?
                    AND restored=0 AND removal_started=0""", (original_id, wire)).fetchone() is None:
                return False
            if db.execute("INSERT OR IGNORE INTO claims VALUES (?)", (_wire_uuid(attempt),)).rowcount != 1:
                return False
            db.execute("UPDATE mitigations SET removal_started=1 WHERE action=?", (original_id,))
        return True

    def mitigation(self, action: UUID) -> NativeIPMitigation | None:
        with self._transaction() as db:
            row = db.execute("""SELECT attempt,action,target,expires,authorization,permit FROM mitigations
                WHERE action=? AND restored=0 AND removal_started=0""", (_wire_uuid(action),)).fetchone()
        return NativeIPMitigation(*row) if row is not None else None

    def mark_restored(self, action: UUID) -> bool:
        with self._transaction() as db:
            return db.execute("""UPDATE mitigations SET restored=1 WHERE action=?
                AND removal_started=1 AND restored=0""", (_wire_uuid(action),)).rowcount == 1

    def pending_mitigation(self, target: str) -> NativeIPMitigation | None:
        """Read the active obligation even after a cleanup was started."""
        with self._transaction() as db:
            row = db.execute("""SELECT attempt,action,target,expires,authorization,permit FROM mitigations
                WHERE target=? AND restored=0""", (target,)).fetchone()
        return NativeIPMitigation(*row) if row is not None else None

    def arm_recovery(self, record: NativeIPMitigation) -> bool:
        """Persist recovery before an idempotent native removal of the exact recorded scope."""
        with self._transaction() as db:
            return db.execute("""UPDATE mitigations SET removal_started=1 WHERE attempt=? AND action=?
                AND target=? AND authorization=? AND permit=? AND expires=? AND restored=0""",
                (record.attempt, record.action, record.target, record.authorization, record.permit, record.expires)).rowcount == 1

    def arm(self, *, attempt: UUID, action: UUID, target: str, expires: datetime, wire: bytes, permit: str) -> bool:
        """Commit the expiry obligation and unique claim before the first native write."""
        attempt_id = _wire_uuid(attempt)
        with self._transaction() as db:
            present = db.execute("""SELECT 1 FROM mitigations WHERE action=? OR (restored=0 AND target=?)""",
                                 (_wire_uuid(action), target)).fetchone()
            if present is not None or db.execute("SELECT count(*) FROM mitigations WHERE restored=0").fetchone()[0] >= 32:
                return False
            if db.execute("INSERT OR IGNORE INTO claims VALUES (?)", (attempt_id,)).rowcount != 1:
                return False
            db.execute("INSERT INTO mitigations VALUES (?,?,?,?,?,?,0,0)",
                       (attempt_id, _wire_uuid(action), target, _wire_time(expires), wire, permit))
        return True

    def restore_due(self, earliest: datetime, restore) -> int:
        """Persist each native cleanup claim before attempting removal."""
        restored = 0
        after = ""
        for _ in range(32):
            with self._transaction() as db:
                row = db.execute("""SELECT attempt,action,target,expires,authorization,permit FROM mitigations
                    WHERE restored=0 AND expires<=? AND attempt>? ORDER BY attempt LIMIT 1""",
                    (_wire_time(earliest), after)).fetchone()
                if row is None:
                    break
                record = NativeIPMitigation(*row)
                after = record.attempt

            def claim_cleanup() -> bool:
                with self._transaction() as db:
                    return db.execute("""UPDATE mitigations SET removal_started=1
                        WHERE attempt=? AND removal_started=0 AND restored=0""", (record.attempt,)).rowcount == 1

            if restore(record, claim_cleanup=claim_cleanup) is True:
                with self._transaction() as db:
                    db.execute("UPDATE mitigations SET restored=1 WHERE attempt=?", (record.attempt,))
                    restored += 1
        return restored
