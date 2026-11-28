"""Real local SQLite journal tests with synthetic signed authorizations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import PurePosixPath
import sqlite3
import stat
from threading import Barrier
import time
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from app.endpoint_agent import journal as local
from app.endpoint_agent.config import AgentConfig, AgentCredential
from app.endpoint_agent.journal import (
    ExecutionJournal, JournalAuthorizationError, JournalConflict, JournalError, JournalState, LocalObservation,
)
from app.response.action_protocol import _canonical_json, _fingerprint, _wire_time
from app.response.agent_secrets import CREDENTIAL_PREFIX, generate_agent_secret
from app.response.domain import ProtectedTargets
from test_endpoint_agent import credential, profile, signing
from test_response_service import NOW, setup


class Credentials:
    def __init__(self, device, credential):
        self.device = device
        self.current = credential

    def load(self, device):
        assert device == self.device
        return self.current


class Fixture:
    def __init__(self, path, profile, signing, credential):
        self.path = path
        self.profile = profile
        self.config = AgentConfig(**profile)
        self.credentials = Credentials(self.config.device_id, credential)
        self.signing = signing
        self.at = NOW
        self.journal = ExecutionJournal.initialize(path, self.config, self.credentials, clock=self.clock)
        self.ids = signing.action.action_id, signing.opts["attempt_id"]

    def clock(self):
        return self.at

    def reopen(self, **options):
        args = {"expected_instance_id": self.journal.instance_id, "clock": self.clock}
        config = options.pop("config", self.config)
        return ExecutionJournal.reopen(self.path, config, self.credentials, **(args | options))

    def wire(self, **changes):
        return self.signing.sign(**({"credential_id":self.credentials.current.identifier} | changes))

    def establish(self, state):
        self.journal.receive(self.wire())
        if state == JournalState.RECEIVED:
            return
        assert self.journal.begin_acknowledgement(*self.ids)
        if state == JournalState.ACK_PENDING:
            return
        assert self.journal.confirm_acknowledgement(*self.ids)
        if state == JournalState.ACKNOWLEDGED:
            return
        assert self.journal.claim_execution(*self.ids)
        if state == JournalState.EXECUTING:
            return
        assert self.journal.record_outcome(*self.ids, LocalObservation.EFFECT_UNVERIFIED)
        if state == JournalState.REPORTED:
            assert self.journal.mark_reported(*self.ids)


@pytest.fixture
def persisted(tmp_path, profile, signing, credential):
    # Keep all SQLite and sidecar files in an explicitly created, private directory.
    location = tmp_path / "private"
    location.mkdir(mode=0o700)
    return Fixture(location / "journal.sqlite3", profile, signing, credential)


def update_db(path, sql, params=()):
    db = sqlite3.connect(path)
    try:
        db.execute(sql, params)
        db.commit()
    finally:
        db.close()


def test_explicit_initialization_and_reopen(persisted):
    assert persisted.path.is_file()
    assert persisted.reopen().instance_id == persisted.journal.instance_id
    with pytest.raises(JournalError):
        ExecutionJournal.initialize(persisted.path, persisted.config, persisted.credentials)
    db = sqlite3.connect(persisted.path)
    try:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
    finally:
        db.close()


@pytest.mark.parametrize("mismatch", ["device", "origin", "instance"])
def test_reopen_rejects_profile_or_instance_mismatch(persisted, mismatch):
    kwargs = {}
    if mismatch == "instance":
        kwargs["expected_instance_id"] = uuid4()
    else:
        change = {"device_id":uuid4()} if mismatch == "device" else {"server_url":"https://other.invalid"}
        kwargs["config"] = AgentConfig(**(persisted.profile | change))
    with pytest.raises(JournalError):
        persisted.reopen(**kwargs)


def test_missing_journal_never_recreated_and_replacement_is_rejected(persisted):
    moved = persisted.path.with_suffix(".saved")
    persisted.path.rename(moved)
    with pytest.raises(JournalError):
        persisted.reopen()
    assert not persisted.path.exists() and moved.exists()
    new = ExecutionJournal.initialize(persisted.path, persisted.config, persisted.credentials)
    assert new.instance_id != persisted.journal.instance_id
    with pytest.raises(JournalError):
        persisted.reopen()
    with pytest.raises(JournalError):
        persisted.journal.get(persisted.ids[0])


@pytest.mark.parametrize("damage", ["version", "schema", "bytes"])
def test_corruption_or_incompatible_schema_is_not_reset(persisted, damage):
    if damage == "version":
        update_db(persisted.path, "PRAGMA user_version = 99")
    elif damage == "schema":
        update_db(persisted.path, "CREATE TABLE unexpected (value INTEGER)")
    else:
        persisted.path.write_bytes(b"synthetic non-database contents")
    before = persisted.path.read_bytes()
    with pytest.raises(JournalError):
        persisted.reopen()
    assert persisted.path.read_bytes() == before


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_unexpected_sidecar_is_refused_without_removal(persisted, suffix):
    sidecar = persisted.path.with_name(persisted.path.name + suffix)
    sidecar.write_bytes(b"synthetic unexpected sidecar")
    with pytest.raises(JournalError):
        persisted.reopen()
    assert sidecar.read_bytes() == b"synthetic unexpected sidecar"


def test_unsafe_path_and_existing_directory_fail_closed(persisted):
    real = local._ca_path_info

    def redirected(path):
        if path == persisted.path.parent:
            raise ValueError
        return real(path)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(local, "_ca_path_info", redirected)
        with pytest.raises(JournalError):
            persisted.reopen()
    with pytest.raises(JournalError):
        ExecutionJournal.initialize("relative.sqlite3", persisted.config, persisted.credentials)
    with pytest.raises(JournalError):
        ExecutionJournal.initialize(persisted.path.parent, persisted.config, persisted.credentials)


@pytest.mark.parametrize("unsafe", ["writable_parent", "wrong_owner", "public_file", "symlink"])
def test_linux_storage_permissions_and_no_redirection_with_controlled_metadata(monkeypatch, unsafe):
    monkeypatch.setattr(local, "os", SimpleNamespace(name="posix", geteuid=lambda:42))
    path = PurePosixPath("/trusted/agent/journal.sqlite3")
    monkeypatch.setattr(local, "_local_ca_path", lambda _: path)
    values = {
        "root":SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755),
        "shared":SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | (0o777 if unsafe == "writable_parent" else 0o755)),
        "private":SimpleNamespace(st_uid=43 if unsafe == "wrong_owner" else 42,
                                  st_mode=(stat.S_IFLNK if unsafe == "symlink" else stat.S_IFDIR) | 0o700),
        "file":SimpleNamespace(st_uid=42, st_mode=stat.S_IFREG | (0o644 if unsafe == "public_file" else 0o600),
                               st_nlink=1, st_dev=1, st_ino=2),
    }
    monkeypatch.setattr(local,"_ca_path_info",lambda candidate: {
        path.parent.parent.parent:values["root"],path.parent.parent:values["shared"],
        path.parent:values["private"],path:values["file"],
    }[candidate])
    with pytest.raises(ValueError):
        if unsafe == "public_file":
            local._check_file(path)
        else:
            local._journal_path(path)


def test_bound_lock_timeout_with_actual_sqlite_writer(persisted):
    db = sqlite3.connect(persisted.path, isolation_level=None)
    started = time.monotonic()
    try:
        db.execute("BEGIN IMMEDIATE")
        with pytest.raises(JournalError, match="unavailable"):
            persisted.journal.receive(persisted.wire())
    finally:
        db.close()
    assert 0.15 <= time.monotonic() - started < 3
    assert persisted.journal.receive(persisted.wire())


def test_receipt_persists_original_envelope_and_digest_without_secrets(persisted):
    wire = persisted.wire()
    assert persisted.journal.receive(wire)
    entry = persisted.reopen().get(persisted.ids[0])
    assert entry.state is JournalState.RECEIVED and entry.received_at == NOW
    assert entry.digest == sha256(wire).hexdigest()
    assert entry.authorization.action_id == persisted.ids[0] and entry.authorization.attempt_id == persisted.ids[1]
    assert entry.authorization.action.parameters.model_dump() == persisted.signing.action.parameters
    assert entry.authorization.action_fingerprint and entry.authorization.execution_deadline == persisted.signing.action.execution_deadline
    disk = persisted.path.read_bytes()
    db = sqlite3.connect(persisted.path)
    try:
        assert db.execute("SELECT envelope FROM receipts").fetchone() == (wire,)
    finally:
        db.close()
    assert all(v.encode() not in disk for v in (persisted.credentials.current.value, persisted.signing.private))
    assert "parameters" not in repr(entry) and "signature" not in repr(entry)
    assert not persisted.reopen().receive(wire)


@pytest.mark.parametrize("case", ["tampered", "non_bytes", "untrusted", "wrong_device", "wrong_credential",
                                  "expired", "store_missing", "expired_during_verification"])
def test_rejects_any_unverified_receipt(persisted, signing, case, monkeypatch):
    wire = persisted.wire()
    if case == "tampered":
        wire = wire.replace(b'"version":1',b'"version":2')
    elif case == "non_bytes":
        wire = True
    elif case == "untrusted":
        other = AgentConfig(**(persisted.profile | {"public_keys": dict([new_public_key()])}))
        journal = persisted.reopen(config=other)
    elif case == "wrong_device":
        wire = persisted.wire(candidate=replace(signing.action, device_id=uuid4()))
    elif case == "wrong_credential":
        wire = persisted.wire(credential_id=uuid4())
    elif case == "expired":
        persisted.at = signing.opts["expires_at"]
    elif case == "store_missing":
        persisted.credentials.current = None
    else:
        clock = iter((NOW, signing.opts["expires_at"]))
        monkeypatch.setattr(persisted.journal,"_clock",lambda:next(clock))
    with pytest.raises(JournalAuthorizationError):
        (journal if case == "untrusted" else persisted.journal).receive(wire)
    assert persisted.journal.get(persisted.ids[0]) is None


def new_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.response.action_protocol import _encode_base64url

    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return sha256(raw).hexdigest(), _encode_base64url(raw)


def test_conflicting_attempt_or_action_and_rotation_keep_replay_barrier(persisted, signing):
    persisted.journal.receive(persisted.wire())
    with pytest.raises(JournalConflict):
        persisted.journal.receive(persisted.wire(attempt_id=uuid4()))
    new_action = replace(signing.action, action_id=uuid4())
    with pytest.raises(JournalConflict):
        persisted.journal.receive(persisted.wire(candidate=new_action))
    persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    reloaded = persisted.reopen()
    with pytest.raises(JournalConflict):
        reloaded.receive(persisted.wire())
    with pytest.raises(JournalConflict):
        reloaded.begin_acknowledgement(*persisted.ids)
    assert reloaded.get(persisted.ids[0]).state is JournalState.RECEIVED


def test_concurrent_receipts_and_claims_create_at_most_one_new_entry(persisted):
    wire = persisted.wire()
    other = persisted.reopen()

    def compete(operation):
        barrier = Barrier(2, timeout=5)

        def worker(journal):
            barrier.wait()
            return operation(journal)

        with ThreadPoolExecutor(2) as pool:
            return sorted(pool.map(worker, (persisted.journal, other)))

    assert compete(lambda writer:writer.receive(wire)) == [False, True]
    assert other.begin_acknowledgement(*persisted.ids)
    assert other.confirm_acknowledgement(*persisted.ids)
    assert compete(lambda writer:writer.claim_execution(*persisted.ids)) == [False, True]


def test_lifecycle_requires_order_and_preserves_observation_after_expiry(persisted):
    persisted.establish(JournalState.RECEIVED)
    j, args = persisted.journal, persisted.ids
    with pytest.raises(JournalConflict):
        j.claim_execution(*args)
    with pytest.raises(JournalConflict):
        j.confirm_acknowledgement(*args)
    assert j.begin_acknowledgement(*args)
    assert not j.begin_acknowledgement(*args)
    assert j.confirm_acknowledgement(*args)
    assert j.claim_execution(*args)
    assert not j.claim_execution(*args)
    persisted.at += timedelta(minutes=5)
    with pytest.raises(JournalConflict):
        j.record_outcome(*args, True)
    assert j.record_outcome(*args, LocalObservation.HANDLER_ERROR)
    assert not j.record_outcome(*args, LocalObservation.HANDLER_ERROR)
    with pytest.raises(JournalConflict):
        j.record_outcome(*args, LocalObservation.EFFECT_UNVERIFIED)
    reloaded = persisted.reopen()
    assert reloaded.recover() == 0
    entry = reloaded.get(args[0])
    assert entry.state is JournalState.OUTCOME_RECORDED and entry.history[-1].code == "HANDLER_ERROR"
    assert entry.history[-1].at == persisted.at
    assert reloaded.mark_reported(*args) and not reloaded.mark_reported(*args)


@pytest.mark.parametrize("cause", ["expiry", "rotation", "protected"])
def test_new_claim_rechecks_freshness_and_current_binding(persisted, cause):
    persisted.establish(JournalState.ACKNOWLEDGED)
    journal = persisted.reopen()
    if cause == "expiry":
        persisted.at = persisted.signing.opts["expires_at"]
    elif cause == "rotation":
        persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    else:
        protected = AgentConfig(**(persisted.profile | {"protected_targets":ProtectedTargets(devices={persisted.config.device_id})}))
        journal = persisted.reopen(config=protected)
    with pytest.raises(JournalConflict):
        journal.claim_execution(*persisted.ids)
    assert journal.get(persisted.ids[0]).state is JournalState.ACKNOWLEDGED


@pytest.mark.parametrize("starting, code", [(JournalState.ACK_PENDING,"ACK_UNCERTAIN"),
    (JournalState.ACKNOWLEDGED,"ACKNOWLEDGED_UNSTARTED"), (JournalState.EXECUTING,"EXECUTION_INTERRUPTED")])
def test_recovery_is_idempotent_cannot_reexecute_or_claim_another_action(persisted, starting, code):
    persisted.establish(starting)
    another = replace(persisted.signing.action, action_id=uuid4())
    new_attempt = uuid4()
    persisted.journal.receive(persisted.wire(candidate=another, attempt_id=new_attempt))
    reloaded = persisted.reopen()
    persisted.at += timedelta(seconds=1)
    assert reloaded.recover() == 1 and reloaded.recover() == 0
    recovery = reloaded.get(persisted.ids[0])
    assert recovery.state is JournalState.RECOVERY_REQUIRED and recovery.history[-1].code == code
    assert recovery.history[-1].at == persisted.at
    with pytest.raises(JournalConflict):
        reloaded.begin_acknowledgement(another.action_id,new_attempt)
    if starting is JournalState.EXECUTING:
        assert not reloaded.claim_execution(*persisted.ids)
    else:
        with pytest.raises(JournalConflict):
            reloaded.claim_execution(*persisted.ids)


def test_never_acknowledged_record_expires_without_pruning_replay_history(persisted):
    persisted.establish(JournalState.RECEIVED)
    assert persisted.reopen().recover() == 0
    persisted.at = persisted.signing.opts["expires_at"]
    assert persisted.reopen().recover() == 1
    assert persisted.reopen().get(persisted.ids[0]).state is JournalState.EXPIRED
    persisted.at = NOW
    assert not persisted.reopen().receive(persisted.wire())
    with pytest.raises(JournalConflict):
        persisted.reopen().receive(persisted.wire(attempt_id=uuid4()))


def test_transition_rolls_back_if_failure_occurs_after_sql_update(persisted, monkeypatch):
    persisted.establish(JournalState.RECEIVED)
    original = persisted.journal._advance

    def fail(*args, **kwargs):
        assert original(*args, **kwargs)
        raise OSError("synthetic private details")

    monkeypatch.setattr(persisted.journal,"_advance",fail)
    with pytest.raises(JournalError) as error:
        persisted.journal.begin_acknowledgement(*persisted.ids)
    assert "private details" not in str(error.value)
    assert persisted.reopen().get(persisted.ids[0]).state is JournalState.RECEIVED


@pytest.mark.parametrize("after_commit",[False,True])
def test_interruption_around_receipt_commit(persisted, monkeypatch, after_commit):
    real = sqlite3.connect

    class Interruption:
        def __init__(self, *args, **kwargs):
            self.connection = real(*args, **kwargs)

        def __getattr__(self, name):
            return getattr(self.connection,name)

        def commit(self):
            if after_commit:
                self.connection.commit()
            raise KeyboardInterrupt

    with monkeypatch.context() as patched:
        patched.setattr(local.sqlite3,"connect",Interruption)
        with pytest.raises(KeyboardInterrupt):
            persisted.journal.receive(persisted.wire())
    reopened = persisted.reopen()
    assert (reopened.get(persisted.ids[0]) is not None) is after_commit
    assert reopened.receive(persisted.wire()) is not after_commit


@pytest.mark.parametrize("during_commit", [False, True])
def test_claim_never_returns_new_permission_if_expiry_arrives_mid_operation(persisted, monkeypatch, during_commit):
    persisted.establish(JournalState.ACKNOWLEDGED)
    expiry = persisted.signing.opts["expires_at"]
    persisted.at = expiry - timedelta(microseconds=1)
    clock = iter((persisted.at, persisted.at if during_commit else expiry, expiry))
    monkeypatch.setattr(persisted.journal, "_clock", lambda: next(clock))
    with pytest.raises(JournalConflict):
        persisted.journal.claim_execution(*persisted.ids)
    reopened = persisted.reopen()
    expected = JournalState.EXECUTING if during_commit else JournalState.ACKNOWLEDGED
    assert reopened.get(persisted.ids[0]).state is expected
    persisted.at = expiry
    assert reopened.recover() == 1
    assert reopened.get(persisted.ids[0]).state is JournalState.RECOVERY_REQUIRED


def test_semantically_corrupt_record_prevents_reopen_and_eligibility(persisted):
    persisted.establish(JournalState.ACK_PENDING)
    other = replace(persisted.signing.action, action_id=uuid4())
    attempt = uuid4()
    persisted.journal.receive(persisted.wire(candidate=other, attempt_id=attempt))
    update_db(persisted.path,"UPDATE receipts SET state='RECEIVED' WHERE action_id=?", (str(persisted.ids[0]),))
    with pytest.raises(JournalError):
        persisted.reopen()
    with pytest.raises(JournalError):
        persisted.journal.begin_acknowledgement(other.action_id, attempt)


@pytest.mark.parametrize("field", ["expiry", "credential", "bytes", "digest", "action_id", "attempt_id"])
def test_modified_stored_envelope_or_index_cannot_survive_reopen_or_claim(persisted, field):
    expiry = NOW + timedelta(seconds=20)
    wire = persisted.wire(expires_at=expiry)
    j, ids = persisted.journal, persisted.ids
    assert j.receive(wire) and j.begin_acknowledgement(*ids) and j.confirm_acknowledgement(*ids)
    envelope = json.loads(wire)
    if field == "expiry":
        persisted.at = expiry + timedelta(seconds=1)
        envelope["payload"]["expires_at"] = _wire_time(expiry + timedelta(seconds=20))
    elif field == "credential":
        persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
        envelope["payload"]["credential_id"] = str(persisted.credentials.current.identifier)
    if field in {"action_id", "attempt_id"}:
        sql, value = f"UPDATE receipts SET {field}=?", str(uuid4())
    elif field == "digest":
        sql, value = "UPDATE receipts SET digest=?", "0" * 64
    elif field == "bytes":
        sql, value = "UPDATE receipts SET envelope=?", wire + b" "
    else:
        sql, value = "UPDATE receipts SET envelope=?", _canonical_json(envelope)
    update_db(persisted.path, sql, (value,))
    with pytest.raises(JournalError):
        persisted.reopen()
    with pytest.raises(JournalError):
        j.claim_execution(*ids)


@pytest.mark.parametrize("field", ["signature", "target", "credential", "expiry"])
def test_rehashed_structurally_valid_envelope_does_not_create_new_claim(persisted, field):
    expiry = NOW + timedelta(seconds=20)
    wire = persisted.wire(expires_at=expiry)
    j, ids = persisted.journal, persisted.ids
    assert j.receive(wire) and j.begin_acknowledgement(*ids) and j.confirm_acknowledgement(*ids)
    envelope = json.loads(wire)
    payload = envelope["payload"]
    if field == "signature":
        signature = envelope["signature"]
        envelope["signature"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    elif field == "target":
        payload["parameters"]["profile"] = "inventory_only"
        payload["target_key"] = "scan:inventory_only"
        payload["action_fingerprint"] = _fingerprint(payload)
    elif field == "credential":
        persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
        payload["credential_id"] = str(persisted.credentials.current.identifier)
    else:
        payload["expires_at"] = _wire_time(expiry + timedelta(seconds=20))
        persisted.at = expiry + timedelta(seconds=1)
    modified = _canonical_json(envelope)
    update_db(persisted.path, "UPDATE receipts SET envelope=?, digest=?", (modified, sha256(modified).hexdigest()))
    independent = persisted.reopen()
    assert independent.get(ids[0]).state is JournalState.ACKNOWLEDGED
    with pytest.raises(JournalConflict):
        independent.claim_execution(*ids)
    assert independent.get(ids[0]).state is JournalState.ACKNOWLEDGED


def test_history_survives_expiry_retirement_and_credential_rotation_without_new_claim(persisted):
    persisted.establish(JournalState.ACKNOWLEDGED)
    retired = AgentConfig(**(persisted.profile | {"public_keys": dict([new_public_key()])}))
    with pytest.raises(JournalConflict):
        persisted.reopen(config=retired).claim_execution(*persisted.ids)
    assert persisted.journal.claim_execution(*persisted.ids)
    assert persisted.journal.record_outcome(*persisted.ids, LocalObservation.EFFECT_UNVERIFIED)
    persisted.at += timedelta(minutes=3)
    persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    historical = persisted.reopen(config=retired)
    assert historical.recover() == 0
    entry = historical.get(persisted.ids[0])
    assert entry.state is JournalState.OUTCOME_RECORDED and entry.history[-1].code == "EFFECT_UNVERIFIED"
    assert not historical.claim_execution(*persisted.ids)


@pytest.mark.parametrize("change", ["retired_key", "credential", "credential_store_error", "saved_digest", "clock"])
def test_post_commit_reverification_refuses_late_changes_without_rolling_back_claim(persisted, monkeypatch, change):
    persisted.establish(JournalState.ACKNOWLEDGED)
    original = persisted.journal._transaction
    armed = True

    @contextmanager
    def interrupt(**kwargs):
        nonlocal armed
        with original(**kwargs) as db:
            yield db
        if not armed:
            return
        armed = False
        if change == "retired_key":
            persisted.journal._config = AgentConfig(**(persisted.profile | {"public_keys": dict([new_public_key()])}))
        elif change == "credential":
            persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
        elif change == "credential_store_error":
            def unavailable(_):
                raise OSError("synthetic store failure")

            monkeypatch.setattr(persisted.credentials, "load", unavailable)
        elif change == "saved_digest":
            update_db(persisted.path, "UPDATE receipts SET digest=?", ("0" * 64,))
        else:
            monkeypatch.setattr(persisted.journal, "_clock", lambda: None)

    monkeypatch.setattr(persisted.journal, "_transaction", interrupt)
    with pytest.raises(JournalError):
        persisted.journal.claim_execution(*persisted.ids)
    if change == "saved_digest":
        with pytest.raises(JournalError):
            persisted.reopen()
        return
    history = persisted.reopen()
    assert history.get(persisted.ids[0]).state is JournalState.EXECUTING
    assert history.recover() == 1
    assert history.get(persisted.ids[0]).state is JournalState.RECOVERY_REQUIRED


def test_v1_payload_only_journal_is_refused_without_reset(persisted):
    persisted.establish(JournalState.RECEIVED)
    wire = persisted.wire()
    update_db(persisted.path, "ALTER TABLE receipts RENAME COLUMN envelope TO payload")
    update_db(persisted.path, "UPDATE receipts SET payload=?", (_canonical_json(json.loads(wire)["payload"]),))
    update_db(persisted.path, "PRAGMA user_version = 1")
    before = persisted.path.read_bytes()
    with pytest.raises(JournalError, match="unsupported execution journal schema"):
        persisted.reopen()
    with pytest.raises(JournalError):
        ExecutionJournal.initialize(persisted.path, persisted.config, persisted.credentials)
    assert persisted.path.read_bytes() == before


def test_complete_local_history_remains_consistent_across_reopens(persisted):
    wire = persisted.wire()
    assert persisted.journal.receive(wire)
    received = persisted.reopen().get(persisted.ids[0])
    steps = (
        ("begin_acknowledgement", JournalState.ACK_PENDING, ()),
        ("confirm_acknowledgement", JournalState.ACKNOWLEDGED, ()),
        ("claim_execution", JournalState.EXECUTING, ()),
        ("record_outcome", JournalState.OUTCOME_RECORDED, (LocalObservation.EFFECT_UNVERIFIED,)),
        ("mark_reported", JournalState.REPORTED, ()),
    )
    expected = [(JournalState.RECEIVED, NOW)]
    for second, (method, state, extra) in enumerate(steps, 1):
        persisted.at = NOW + timedelta(seconds=second)
        writer = persisted.reopen()
        assert getattr(writer, method)(*persisted.ids, *extra)
        expected.append((state, persisted.at))
        saved = persisted.reopen().get(persisted.ids[0])
        assert [(event.state, event.at) for event in saved.history] == expected
        assert saved.digest == received.digest
        assert saved.authorization == received.authorization
        assert not getattr(persisted.reopen(), method)(*persisted.ids, *extra)
        assert persisted.reopen().get(persisted.ids[0]) == saved
    assert not persisted.reopen().receive(wire)


@pytest.mark.parametrize("starting, method, extra", [
    (JournalState.RECEIVED, "mark_reported", ()),
    (JournalState.ACK_PENDING, "claim_execution", ()),
    (JournalState.ACKNOWLEDGED, "record_outcome", (LocalObservation.HANDLER_ERROR,)),
    (JournalState.EXECUTING, "mark_reported", ()),
])
def test_out_of_order_transition_cannot_change_durable_history(persisted, starting, method, extra):
    persisted.establish(starting)
    before = persisted.reopen().get(persisted.ids[0])
    with pytest.raises(JournalConflict):
        getattr(persisted.journal, method)(*persisted.ids, *extra)
    assert persisted.reopen().get(persisted.ids[0]) == before


@pytest.mark.parametrize("field", ["missing_action", "missing_attempt", "raw_action", "zero_attempt"])
def test_ack_confirmation_requires_exact_canonical_identifiers(persisted, field):
    persisted.establish(JournalState.ACK_PENDING)
    before = persisted.reopen().get(persisted.ids[0])
    action, attempt = persisted.ids
    candidate = {
        "missing_action": (uuid4(), attempt),
        "missing_attempt": (action, uuid4()),
        "raw_action": (str(action), attempt),
        "zero_attempt": (action, UUID(int=0)),
    }[field]
    with pytest.raises(JournalError):
        persisted.reopen().confirm_acknowledgement(*candidate)
    assert persisted.reopen().get(action) == before
    assert persisted.journal.confirm_acknowledgement(action, attempt)


@pytest.mark.parametrize("observation", ["EFFECT_UNVERIFIED", {"code": "HANDLER_ERROR"}, "x" * 4096])
def test_untyped_observation_cannot_change_executing_record(persisted, observation):
    persisted.establish(JournalState.EXECUTING)
    before = persisted.reopen().get(persisted.ids[0])
    with pytest.raises(JournalConflict):
        persisted.reopen().record_outcome(*persisted.ids, observation)
    assert persisted.reopen().get(persisted.ids[0]) == before
    assert persisted.journal.record_outcome(*persisted.ids, LocalObservation.HANDLER_ERROR)


@pytest.mark.parametrize("after_commit", [False, True], ids=["before-commit", "after-commit"])
@pytest.mark.parametrize("starting, method, target, extra", [
    (JournalState.RECEIVED, "begin_acknowledgement", JournalState.ACK_PENDING, ()),
    (JournalState.ACK_PENDING, "confirm_acknowledgement", JournalState.ACKNOWLEDGED, ()),
    (JournalState.ACKNOWLEDGED, "claim_execution", JournalState.EXECUTING, ()),
    (JournalState.EXECUTING, "record_outcome", JournalState.OUTCOME_RECORDED, (LocalObservation.EFFECT_UNVERIFIED,)),
    (JournalState.OUTCOME_RECORDED, "mark_reported", JournalState.REPORTED, ()),
], ids=["ack-intent", "ack-confirmation", "claim", "observation", "reported-marker"])
def test_interruption_at_local_transition_commit_preserves_recovery_state(
    persisted, monkeypatch, starting, method, target, extra, after_commit,
):
    persisted.establish(starting)
    before = persisted.reopen().get(persisted.ids[0])
    real_connect = sqlite3.connect

    class InterruptedConnection(sqlite3.Connection):
        def commit(self):
            if after_commit:
                super().commit()
            raise KeyboardInterrupt

    with monkeypatch.context() as patches:
        patches.setattr(local.sqlite3, "connect", lambda *a, **kw: real_connect(*a, **kw, factory=InterruptedConnection))
        with pytest.raises(KeyboardInterrupt):
            getattr(persisted.journal, method)(*persisted.ids, *extra)

    restarted = persisted.reopen()
    saved = restarted.get(persisted.ids[0])
    assert saved.state is (target if after_commit else starting)
    assert saved.digest == before.digest and saved.authorization == before.authorization
    if after_commit:
        assert saved.history[:-1] == before.history
    else:
        assert saved == before
    codes = {
        JournalState.ACK_PENDING: "ACK_UNCERTAIN",
        JournalState.ACKNOWLEDGED: "ACKNOWLEDGED_UNSTARTED",
        JournalState.EXECUTING: "EXECUTION_INTERRUPTED",
    }
    if saved.state in codes:
        assert restarted.recover() == 1
        reconciled = persisted.reopen().get(persisted.ids[0])
        assert reconciled.state is JournalState.RECOVERY_REQUIRED
        assert reconciled.history[:-1] == saved.history
        assert reconciled.history[-1].code == codes[saved.state]
    else:
        assert restarted.recover() == 0
        assert persisted.reopen().get(persisted.ids[0]) == saved
    assert restarted.recover() == 0


@pytest.mark.parametrize("shared", ["action", "attempt"])
def test_concurrent_conflicting_receipts_keep_one_signed_record(persisted, shared):
    original = persisted.wire()
    if shared == "action":
        alternative = persisted.wire(attempt_id=uuid4())
    else:
        candidate = replace(persisted.signing.action, action_id=uuid4())
        alternative = persisted.wire(candidate=candidate)
    rival = persisted.reopen()
    gate = Barrier(2, timeout=5)

    def receive(journal, wire):
        gate.wait()
        try:
            assert journal.receive(wire) is True
        except JournalConflict:
            return "conflict"
        return "accepted"

    with ThreadPoolExecutor(2) as pool:
        results = [pool.submit(receive, journal, wire) for journal, wire in
                   ((persisted.journal, original), (rival, alternative))]
        outcomes = [result.result(timeout=5) for result in results]
    assert sorted(outcomes) == ["accepted", "conflict"]
    accepted, rejected = (original, alternative) if outcomes[0] == "accepted" else (alternative, original)
    reopened = persisted.reopen()
    assert reopened.receive(accepted) is False
    with pytest.raises(JournalConflict):
        reopened.receive(rejected)
    with closing(sqlite3.connect(persisted.path)) as db:
        assert db.execute("SELECT digest FROM receipts").fetchall() == [(sha256(accepted).hexdigest(),)]


def test_reported_unverified_effect_still_blocks_other_acknowledgement_after_restart(persisted):
    persisted.establish(JournalState.REPORTED)
    other = replace(persisted.signing.action, action_id=uuid4())
    new_attempt = uuid4()
    assert persisted.journal.receive(persisted.wire(candidate=other, attempt_id=new_attempt))
    restarted = persisted.reopen()
    assert restarted.recover() == 0
    with pytest.raises(JournalConflict):
        restarted.begin_acknowledgement(other.action_id, new_attempt)
    assert restarted.get(other.action_id).state is JournalState.RECEIVED
    assert restarted.get(persisted.ids[0]).state is JournalState.REPORTED


def test_recovery_rolls_back_the_entire_batch_if_the_second_update_fails(persisted, monkeypatch):
    persisted.establish(JournalState.RECEIVED)
    other = replace(persisted.signing.action, action_id=uuid4())
    assert persisted.journal.receive(persisted.wire(candidate=other, attempt_id=uuid4()))
    persisted.at = persisted.signing.opts["expires_at"]
    original = persisted.journal._advance
    calls = 0

    def fail_second(*args, **kwargs):
        nonlocal calls
        result = original(*args, **kwargs)
        calls += 1
        if calls == 2:
            raise sqlite3.OperationalError("synthetic failure after recovery update")
        return result

    monkeypatch.setattr(persisted.journal, "_advance", fail_second)
    with pytest.raises(JournalError, match="unavailable or inconsistent"):
        persisted.journal.recover()
    assert calls == 2
    restarted = persisted.reopen()
    for action in (persisted.ids[0], other.action_id):
        assert restarted.get(action).state is JournalState.RECEIVED
    assert restarted.recover() == 2
    assert restarted.recover() == 0
    for action in (persisted.ids[0], other.action_id):
        assert restarted.get(action).state is JournalState.EXPIRED

def test_typed_claim_matches_verified_instruction_and_legacy_result(persisted):
    persisted.establish(JournalState.ACKNOWLEDGED)
    historical = persisted.reopen().get(persisted.ids[0])
    assert not isinstance(historical, local.ClaimedInstruction)
    digest = sha256(persisted.wire()).hexdigest()
    claim = persisted.journal.claim_instruction(*persisted.ids, expected_digest=digest)
    assert type(claim) is local.ClaimedInstruction
    assert (claim.action_id, claim.attempt_id, claim.digest, claim.action) == (
        *persisted.ids, digest, historical.authorization.action,
    )
    with pytest.raises(FrozenInstanceError):
        claim.digest = "0" * 64
    with pytest.raises(FrozenInstanceError):
        claim.action.target_key = "scan:inventory_only"
    reopened = persisted.reopen()
    assert reopened.get(persisted.ids[0]).state is JournalState.EXECUTING
    assert reopened.claim_instruction(*persisted.ids, expected_digest=digest) is None
    assert reopened.claim_execution(*persisted.ids) is False


@pytest.mark.parametrize("candidate", ["0" * 64, "A" * 64, "not-a-digest", None])
def test_typed_claim_rejects_wrong_or_invalid_expected_digest(persisted, candidate):
    persisted.establish(JournalState.ACKNOWLEDGED)
    with pytest.raises(JournalConflict, match="digest"):
        persisted.journal.claim_instruction(*persisted.ids, expected_digest=candidate)
    assert persisted.reopen().get(persisted.ids[0]).state is JournalState.ACKNOWLEDGED


def test_typed_claim_rejects_different_valid_signed_envelope_with_same_ids(persisted):
    persisted.establish(JournalState.ACKNOWLEDGED)
    original = persisted.wire()
    replacement = replace(
        persisted.signing.action, parameters={"profile": "inventory_only"}, target_key="scan:inventory_only",
    )
    substitute = persisted.wire(candidate=replacement)
    verified = persisted.signing.verify(substitute, expected_credential_id=persisted.credentials.current.identifier)
    assert (verified.action_id, verified.attempt_id) == persisted.ids
    assert verified.action.parameters.model_dump() != persisted.signing.action.parameters
    update_db(persisted.path, "UPDATE receipts SET envelope=?, digest=?",
              (substitute, sha256(substitute).hexdigest()))

    with pytest.raises(JournalConflict, match="digest mismatch"):
        persisted.journal.claim_instruction(*persisted.ids, expected_digest=sha256(original).hexdigest())
    assert persisted.reopen().get(persisted.ids[0]).state is JournalState.ACKNOWLEDGED


@pytest.mark.parametrize("use_legacy_peer", [False, True])
def test_typed_claim_contends_with_typed_and_legacy_claims(persisted, use_legacy_peer):
    persisted.establish(JournalState.ACKNOWLEDGED)
    digest = sha256(persisted.wire()).hexdigest()
    peer = persisted.reopen()
    barrier = Barrier(2, timeout=5)

    def claim(journal, legacy):
        barrier.wait()
        if legacy:
            return journal.claim_execution(*persisted.ids)
        return journal.claim_instruction(*persisted.ids, expected_digest=digest)

    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(claim, persisted.journal, False)
        second = pool.submit(claim, peer, use_legacy_peer)
        results = (first.result(timeout=5), second.result(timeout=5))
    accepted = [result for result in results if result]
    assert len(accepted) == 1
    if type(accepted[0]) is local.ClaimedInstruction:
        winner = accepted[0]
        assert (winner.action_id, winner.attempt_id, winner.digest) == (*persisted.ids, digest)
    else:
        assert use_legacy_peer and accepted[0] is True
    assert persisted.reopen().get(persisted.ids[0]).state is JournalState.EXECUTING


@pytest.mark.parametrize("change", ["expiry", "credential", "trust"])
@pytest.mark.parametrize("after_commit", [False, True])
def test_typed_claim_returns_no_data_on_loss_of_current_eligibility(persisted, monkeypatch, change, after_commit):
    persisted.establish(JournalState.ACKNOWLEDGED)
    digest = sha256(persisted.wire()).hexdigest()

    def invalidate():
        if change == "expiry":
            persisted.at = persisted.signing.opts["expires_at"]
        elif change == "credential":
            persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
        else:
            persisted.journal._config = AgentConfig(**(persisted.profile | {"public_keys": dict([new_public_key()])}))

    if after_commit:
        original = persisted.journal._transaction

        @contextmanager
        def commit_then_invalidate(**kwargs):
            with original(**kwargs) as db:
                yield db
            invalidate()

        monkeypatch.setattr(persisted.journal, "_transaction", commit_then_invalidate)
    else:
        invalidate()
    with pytest.raises(JournalConflict):
        persisted.journal.claim_instruction(*persisted.ids, expected_digest=digest)

    # Expired, retired and rotated records remain readable with the current configuration.
    reopened = persisted.reopen(config=persisted.journal._config)
    saved = reopened.get(persisted.ids[0])
    assert saved.digest == digest
    assert saved.state is (JournalState.EXECUTING if after_commit else JournalState.ACKNOWLEDGED)
    if after_commit:
        assert reopened.recover() == 1
        assert reopened.get(persisted.ids[0]).state is JournalState.RECOVERY_REQUIRED


def test_interruption_after_typed_claim_commit_leaves_record_for_reconciliation(persisted, monkeypatch):
    persisted.establish(JournalState.ACKNOWLEDGED)
    digest = sha256(persisted.wire()).hexdigest()
    original = persisted.journal._transaction

    @contextmanager
    def interrupt(**kwargs):
        with original(**kwargs) as db:
            yield db
        raise KeyboardInterrupt

    monkeypatch.setattr(persisted.journal, "_transaction", interrupt)
    with pytest.raises(KeyboardInterrupt):
        persisted.journal.claim_instruction(*persisted.ids, expected_digest=digest)
    reopened = persisted.reopen()
    assert reopened.get(persisted.ids[0]).state is JournalState.EXECUTING
    assert reopened.claim_instruction(*persisted.ids, expected_digest=digest) is None
    assert reopened.recover() == 1
