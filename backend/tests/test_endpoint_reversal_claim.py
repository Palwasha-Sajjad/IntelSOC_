"""Exercise durable reversal claims with real SQLite and separately signed input."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import sqlite3
from uuid import uuid4

import pytest

from app.endpoint_agent.journal import JournalAuthorizationError, JournalConflict, LocalObservation
from app.endpoint_agent.timing import TimeBounds
from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.reversal_protocol import ReversalBinding, sign_reversal_binding
from test_endpoint_journal import persisted, profile, credential, setup, signing


@pytest.fixture
def reversal(persisted):
    saved = persisted
    device = saved.config.device_id
    params = {"ip": "10.8.0.21"}
    spec = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, params, duration_seconds=60)
    action = replace(saved.signing.action, action_type=spec.action_type, target_key=spec.target_key,
                     parameters=params, mitigation_duration_seconds=60)
    original_wire = saved.wire(candidate=action)
    action_id, attempt_id = saved.ids
    journal = saved.journal
    assert journal.receive(original_wire)
    assert journal.begin_acknowledgement(*saved.ids)
    assert journal.confirm_acknowledgement(*saved.ids)
    assert journal.claim_execution(*saved.ids)
    assert journal.record_outcome(*saved.ids, LocalObservation.EFFECT_UNVERIFIED)
    assert journal.mark_reported(*saved.ids)
    saved.at += timedelta(seconds=2)
    now = saved.at
    rollback = validate_action(device, ActionType.UNBLOCK_IP, AuthorizationMode.MANUAL, params)
    binding = ReversalBinding(action_id, attempt_id, uuid4(), uuid4(), saved.credentials.current.identifier,
                              journal.instance_id, uuid4(), sha256(original_wire).hexdigest(), "b" * 64, rollback,
                              now, now, now + timedelta(seconds=20), now + timedelta(seconds=25),
                              now + timedelta(seconds=30))
    return saved, binding, original_wire


def test_opt_in_upgrade_preserves_history_and_reversal_claim_survives_concurrent_replay(reversal):
    saved, binding, original_wire = reversal
    before = saved.journal.get(binding.original_action_id)
    timing = lambda: TimeBounds(saved.at, saved.at + timedelta(milliseconds=10))
    grant = sign_reversal_binding(binding, saved.signing.key)
    with pytest.raises(JournalConflict, match="disabled"):
        saved.reopen(timing=timing).claim_reversal(grant, binding, observed_effect_digest=binding.owned_effect_digest)
    saved.journal.enable_reversal_claims()
    saved.journal.enable_reversal_claims()

    def claim(_):
        return saved.reopen(timing=timing).claim_reversal(grant, binding, observed_effect_digest=binding.owned_effect_digest)

    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(claim, range(2)))
    winner, = [result for result in claims if result is not None]
    assert winner.action == binding.action and winner.digest == sha256(grant).hexdigest()
    assert claim(None) is None
    assert saved.reopen().has_unresolved_work()
    assert saved.reopen().get(binding.original_action_id) == before
    assert before._wire == original_wire
    db = sqlite3.connect(saved.path)
    try:
        assert db.execute("PRAGMA user_version").fetchone() == (3,)
        assert db.execute("SELECT action_id, attempt_id, digest, envelope FROM reversal_claims").fetchall() == [
            (str(binding.reversal_action_id), str(binding.reversal_attempt_id), winner.digest, grant),
        ]
    finally:
        db.close()


@pytest.mark.parametrize("change", ["ownership", "credential", "prior_attempt", "journal", "expired", "tampered"])
def test_reversal_rejects_invalid_binding_without_writing(reversal, change):
    saved, binding, _ = reversal
    saved.journal.enable_reversal_claims()
    altered = {"credential": {"credential_id": uuid4()}, "prior_attempt": {"original_attempt_id": uuid4()},
               "journal": {"journal_id": uuid4()}}.get(change, {})
    binding = replace(binding, **altered)
    grant = sign_reversal_binding(binding, saved.signing.key)
    if change == "tampered":
        grant += b" "
    effect = "c" * 64 if change == "ownership" else binding.owned_effect_digest
    latest = binding.expires_at if change == "expired" else saved.at + timedelta(milliseconds=10)
    journal = saved.reopen(timing=lambda: TimeBounds(saved.at, latest))
    before = saved.path.read_bytes()
    with pytest.raises(JournalAuthorizationError):
        journal.claim_reversal(grant, binding, observed_effect_digest=effect)
    assert saved.path.read_bytes() == before
