from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import psycopg
import pytest

from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret
from app.response.authorization import RecommendationProducer, TRUSTED_RECOMMENDATION_PRODUCER
from app.response.domain import ActionType, Actor, ExecutionState, ProtectedTargets
from app.response.persistence import RegisteredDevice, ResponseAction, ResponseRepository
from app.response.policy import PolicySettings
from app.response.service import (
    ActionRequest, IdempotencyConflict, OperatorPrincipal, RecommendationConflict,
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseService, ResponseStorageError,
)

from test_response_authorization import authenticated_principal


NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)


def default_policy():
    migration = Path(__file__).resolve().parents[1] / "migrations/016_add_response_authorization_policy.sql"
    return json.loads(migration.read_text(encoding="utf-8").split("VALUES (1, '", 1)[1].split("'::jsonb", 1)[0])


def to_result(entry):
    spec = entry.spec
    return ResponseAction(
        uuid4(), spec.device_id, entry.incident_id, entry.alert_id, spec.action_type,
        spec.mode, entry.state, spec.target_key, spec.parameters.model_dump(),
        entry.requester, entry.reason, entry.recommendation, entry.now, entry.now,
        entry.deadline, spec.duration_seconds, entry.evidence, entry.policy, None,
    )


@pytest.fixture
def setup(monkeypatch):
    principal = authenticated_principal(uuid4())
    request = ActionRequest(uuid4(), "scan_endpoint", {"profile": "quick"},
                            "  Synthetic reason  ", NOW + timedelta(hours=1), "key")
    connection = MagicMock()
    repo = Mock()
    repo.operator.return_value = ("analyst", "active")
    repo.device.return_value = RegisteredDevice("windows", "active", "medium")
    repo.policy.return_value = {"revision": 1, "settings": default_policy()}
    repo.evidence_matches.return_value = True
    repo.alert_source_evidence.return_value = {
        "detection_id": uuid4(), "rule_id": "synthetic",
        "alert_source_ip": "8.8.8.8", "detection_source_ip": "8.8.8.8",
    }
    repo.find_by_key.return_value = None
    repo.now.return_value = NOW
    repo.insert_action.side_effect = to_result
    repo.update_state.side_effect = lambda a, target, now: replace(a, execution_state=target, updated_at=now)
    service = ResponseService(
        protected_targets=ProtectedTargets(), trusted_non_destructive_scan_profiles=frozenset({"inventory_only"}),
    )

    @contextmanager
    def transaction():
        yield connection, repo

    monkeypatch.setattr(service, "_transaction", transaction)
    return SimpleNamespace(**locals())


def test_create_manual_analyst_and_audit(setup):
    action = setup.service.create_manual(setup.request, setup.principal)
    assert action.execution_state is ExecutionState.PENDING_APPROVAL
    assert action.requested_by == setup.principal.user_id and action.reason == "Synthetic reason"
    setup.repo.insert_decision.assert_not_called()
    setup.repo.append_audit.assert_called_once_with(
        action, Actor.ANALYST, setup.principal.user_id, "created", None, NOW,
    )


def test_direct_admin_authorization_records_decision_and_audit(setup):
    setup.repo.operator.return_value = ("administrator", "active")
    action = setup.service.create_manual(setup.request, setup.principal, directly_authorized=True)
    assert action.execution_state is ExecutionState.APPROVED
    setup.repo.insert_decision.assert_called_once_with(
        action.action_id, True, setup.principal.user_id, "Synthetic reason", NOW,
        actor=Actor.ADMINISTRATOR, policy_revision=1,
    )
    assert [call.args[3] for call in setup.repo.append_audit.call_args_list] == [
        "created", "direct_authorization",
    ]


@pytest.mark.parametrize("role,status,direct", [
    ("analyst", "active", True), ("viewer", "active", False),
    ("administrator", "suspended", True), ("analyst", "invited", False),
])
def test_untrusted_role_or_inactive_operator_cannot_create(setup, role, status, direct):
    setup.repo.operator.return_value = (role, status)
    with pytest.raises(ResponseForbidden):
        setup.service.create_manual(setup.request, setup.principal, directly_authorized=direct)
    setup.repo.insert_action.assert_not_called()


def test_plain_caller_identity_is_not_a_principal(setup):
    with pytest.raises(ResponseForbidden):
        setup.service.create_manual(setup.request, setup.principal.user_id)
    setup.repo.operator.assert_not_called()


@pytest.mark.parametrize("device", [None, RegisteredDevice("linux", "revoked", "medium"), RegisteredDevice("unsupported", "active", "medium")])
def test_requires_active_registered_device(setup, device):
    setup.repo.device.return_value = device
    with pytest.raises(ValueError, match="registered endpoint"):
        setup.service.create_manual(setup.request, setup.principal)
    setup.repo.insert_action.assert_not_called()


def test_recommendation_requires_linked_evidence(setup):
    with pytest.raises(ValueError, match="requires incident and alert"):
        setup.service.create_recommendation(
            setup.request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
        )
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    setup.repo.evidence_matches.return_value = False
    with pytest.raises(ValueError, match="target device"):
        setup.service.create_recommendation(
            request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
        )
    setup.repo.evidence_matches.assert_called_once_with(request.device_id, request.incident_id, request.alert_id)


def test_recommendation_is_attributed_and_pending(setup):
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    action = setup.service.create_recommendation(
        request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
    )
    assert action.is_recommendation and action.requested_by == setup.principal.user_id
    assert action.execution_state is ExecutionState.PENDING_APPROVAL
    assert action.evidence_snapshot == {
        "incident_id": str(request.incident_id), "alert_id": str(request.alert_id),
        "detection_id": str(setup.repo.alert_source_evidence.return_value["detection_id"]),
        "rule_id": "synthetic", "source_ip": "8.8.8.8",
    }
    setup.repo.append_audit.assert_called_once_with(action, Actor.SERVICE, None, "created", None, NOW)


def test_protected_and_platform_mismatched_targets_are_rejected(setup):
    setup.service._protected_targets = ProtectedTargets(devices=frozenset({setup.request.device_id}))
    with pytest.raises(ValueError, match="protected device"):
        setup.service.create_manual(setup.request, setup.principal)
    setup.service._protected_targets = ProtectedTargets()
    request = replace(setup.request, action_type="kill_process", parameters={
        "pid": 1, "started_at": NOW.isoformat(), "executable": "/usr/bin/sample",
    })
    with pytest.raises(ValueError, match="device platform"):
        setup.service.create_manual(request, setup.principal)
    setup.repo.insert_action.assert_not_called()


@pytest.mark.parametrize("changes", [{"reason": "\t "}, {"idempotency_key": " "},
                                    {"deadline": NOW.replace(tzinfo=None)}])
def test_invalid_metadata_rejected(setup, changes):
    with pytest.raises(ValueError):
        setup.service.create_manual(replace(setup.request, **changes), setup.principal)
    setup.repo.insert_action.assert_not_called()


def test_no_automatic_or_rollback_creation_path(setup):
    with pytest.raises(TypeError):
        setup.service.create_manual(setup.request, setup.principal, mode="automatic")
    request = replace(setup.request, action_type="unblock_ip", parameters={"ip": "8.8.8.8"})
    with pytest.raises(ValueError, match="rollback creation"):
        setup.service.create_manual(request, setup.principal)


def test_canonical_idempotent_retry_and_conflicting_reuse(setup):
    request = replace(setup.request, action_type="block_ip", parameters={"ip": "::ffff:8.8.8.8"},
                      duration_seconds=60)
    action = setup.service.create_manual(request, setup.principal)
    entry = setup.repo.insert_action.call_args.args[0]
    assert entry.scope == f"response:create:manual:{setup.principal.user_id}"
    setup.repo.find_by_key.return_value = (entry.digest, action)
    assert setup.service.create_manual(
        replace(request, device_id=request.device_id.hex, parameters={"ip": "8.8.8.8"}), setup.principal,
    ) is action
    with pytest.raises(IdempotencyConflict):
        setup.service.create_manual(replace(request, reason="different"), setup.principal)
    assert setup.repo.insert_action.call_count == setup.repo.append_audit.call_count == 1


def test_recommendation_conflict_is_distinct_and_never_updates_evidence(setup):
    class Duplicate(psycopg.errors.UniqueViolation):
        diag = SimpleNamespace(constraint_name="idx_response_actions_recommendation")

    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    setup.repo.insert_action.side_effect = Duplicate()
    with pytest.raises(RecommendationConflict):
        setup.service.create_recommendation(
            request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
        )
    assert setup.repo.find_by_key.call_count == 2
    setup.repo.update_state.assert_not_called()
    setup.repo.append_audit.assert_not_called()
    setup.connection.transaction.return_value.__exit__.assert_called_once()


@pytest.fixture
def existing(setup):
    action = setup.service.create_manual(setup.request, setup.principal)
    setup.repo.get.return_value = action
    setup.repo.append_audit.reset_mock()
    return action


@pytest.mark.parametrize("operation,state,approved", [
    ("approve", ExecutionState.APPROVED, True), ("reject", ExecutionState.REJECTED, False),
])
def test_admin_decision_and_audit_use_locked_action(setup, existing, operation, state, approved):
    setup.repo.operator.return_value = ("administrator", "active")
    result = getattr(setup.service, operation)(existing.action_id, setup.principal, reason="review")
    setup.repo.get.assert_called_once_with(existing.action_id, lock=True, require_open_deadline=True)
    assert result.execution_state is state
    setup.repo.insert_decision.assert_called_once_with(
        existing.action_id, approved, setup.principal.user_id, "review", NOW,
        actor=Actor.ADMINISTRATOR, policy_revision=1,
    )
    setup.repo.append_audit.assert_called_once_with(
        result, Actor.ADMINISTRATOR, setup.principal.user_id, state.value.lower(),
        ExecutionState.PENDING_APPROVAL, NOW, reason=None, policy_revision=1,
    )


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_analyst_without_delegated_policy_cannot_decide(setup, existing, operation):
    setup.repo.get.return_value = replace(existing, requested_by=uuid4())
    with pytest.raises(ResponseForbidden):
        getattr(setup.service, operation)(existing.action_id, setup.principal, reason="review")
    setup.repo.update_state.assert_not_called()


def test_analyst_cancellation_requires_persisted_ownership(setup, existing):
    setup.repo.get.return_value = replace(existing, requested_by=uuid4())
    with pytest.raises(ResponseForbidden):
        setup.service.cancel(existing.action_id, setup.principal, reason="review")
    setup.repo.get.return_value = existing
    action = setup.service.cancel(existing.action_id, setup.principal, reason="review")
    assert action.execution_state is ExecutionState.CANCELLED
    assert setup.repo.append_audit.call_args.kwargs == {"reason": "review"}


@pytest.mark.parametrize("state", [ExecutionState.DISPATCHED, ExecutionState.EXECUTING, ExecutionState.SUCCEEDED])
def test_admin_cannot_cancel_dispatched_or_terminal_action(setup, existing, state):
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.get.return_value = replace(existing, execution_state=state)
    with pytest.raises(ResponseConflict):
        setup.service.cancel(existing.action_id, setup.principal, reason="review")
    setup.repo.update_state.assert_not_called()


def test_queue_requires_approved_and_unexpired_action(setup, existing):
    with pytest.raises(ResponseConflict):
        setup.service.queue(existing.action_id)
    approved = replace(existing, execution_state=ExecutionState.APPROVED)
    setup.repo.get.return_value = replace(approved, execution_deadline=NOW)
    with pytest.raises(ResponseConflict, match="deadline"):
        setup.service.queue(existing.action_id)
    setup.repo.get.return_value = approved
    with pytest.raises(ResponseForbidden, match="approval"):
        setup.repo.execution_approval.return_value = None
        setup.service.queue(existing.action_id)
    setup.repo.execution_approval.return_value = {
        "decision": "approved", "actor_type": "administrator", "actor_user_id": uuid4(),
        "decided_at": NOW, "authorization_policy_revision": 1,
    }
    assert setup.service.queue(existing.action_id).execution_state is ExecutionState.QUEUED


def test_expiry_uses_one_database_cutoff_and_audits(setup, existing):
    due = replace(existing, execution_deadline=NOW)
    setup.repo.lock_due.return_value = [due]
    result, = setup.service.expire_due(limit=10)
    setup.repo.lock_due.assert_called_once_with(NOW, 10)
    assert result.execution_state is ExecutionState.EXPIRED
    setup.repo.append_audit.assert_called_once_with(
        result, Actor.RECONCILER, None, "expired", ExecutionState.PENDING_APPROVAL, NOW,
    )


def test_expired_pending_cannot_be_approved(setup, existing):
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.get.return_value = replace(existing, execution_deadline=NOW)
    with pytest.raises(ResponseConflict, match="deadline"):
        setup.service.approve(existing.action_id, setup.principal, reason="review")
    setup.repo.insert_decision.assert_not_called()


def test_reads_and_pagination_have_explicit_missing_contract(setup, existing):
    assert setup.service.get_action(existing.action_id, setup.principal) == existing
    setup.repo.get.return_value = None
    with pytest.raises(ResponseNotFound):
        setup.service.get_action(existing.action_id, setup.principal)
    setup.repo.list.return_value = [existing]
    assert setup.service.list_actions(setup.principal, limit=4, offset=2) == [existing]
    setup.repo.list.assert_called_once_with(4, 2)
    with pytest.raises(ValueError):
        setup.service.list_actions(setup.principal, limit=True)


def test_database_errors_are_generic_and_allow_transaction_context_to_rollback():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.execute.side_effect = psycopg.OperationalError("private database details")
    connect = MagicMock()
    connect.return_value.__enter__.return_value = connection
    service = ResponseService(protected_targets=ProtectedTargets(), connect=connect)
    with pytest.raises(ResponseStorageError, match="^response storage operation failed$") as failure:
        service.get_action(uuid4(), authenticated_principal(uuid4()))
    assert failure.value.__suppress_context__
    assert connection.transaction.return_value.__exit__.call_args.args[0] is psycopg.OperationalError


@pytest.mark.parametrize("reason", [
    "Investigation paste\nAuthorization: Bearer SYNTHETIC-CREDENTIAL",
    '{"Authorization": "Basic SYNTHETIC-CREDENTIAL"}',
    "X-IntelSOC-Key: SYNTHETIC-CREDENTIAL",
    '"x-intelsoc-admin-key": "SYNTHETIC-CREDENTIAL"',
    "X-IntelSOC-Enrollment-Token: SYNTHETIC-CREDENTIAL",
    "Cookie: __Host-intelsoc_session=SYNTHETIC-CREDENTIAL",
    'POSTGRES_PASSWORD="SYNTHETIC-CREDENTIAL"',
    "client_secret = SYNTHETIC-CREDENTIAL",
    "access_token=SYNTHETIC-CREDENTIAL",
    "password=*SYNTHETIC-CREDENTIAL",
])
def test_credential_bearing_cancellation_never_reaches_audit_arguments(setup, existing, reason):
    with pytest.raises(ValueError, match="must not contain authentication credentials") as error:
        setup.service.cancel(existing.action_id, setup.principal, reason=reason)
    assert "SYNTHETIC-CREDENTIAL" not in repr(error.value)
    setup.repo.update_state.assert_not_called()
    setup.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("operation", ["create", "direct", "recommend", "approve", "reject"])
def test_all_other_persisted_reasons_reject_credentials_before_writes(setup, operation):
    setup.repo.operator.return_value = ("administrator", "active")
    reason = "Investigating login. client_secret=SYNTHETIC-CREDENTIAL"
    request = replace(setup.request, reason=reason, incident_id=uuid4(), alert_id=uuid4())
    with pytest.raises(ValueError, match="must not contain authentication credentials") as error:
        if operation == "recommend":
            setup.service.create_recommendation(
                request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
            )
        elif operation in {"create", "direct"}:
            setup.service.create_manual(request, setup.principal, directly_authorized=(operation == "direct"))
        else:
            getattr(setup.service, operation)(uuid4(), setup.principal, reason=reason)
    assert "SYNTHETIC-CREDENTIAL" not in repr(error.value)
    for call in (setup.repo.insert_action, setup.repo.insert_decision, setup.repo.update_state, setup.repo.append_audit):
        call.assert_not_called()


@pytest.mark.parametrize("reason", ["", " \t\n "])
def test_cancellation_requires_meaningful_rationale(setup, existing, reason):
    with pytest.raises(ValueError, match="meaningful reason"):
        setup.service.cancel(existing.action_id, setup.principal, reason=reason)
    setup.repo.append_audit.assert_not_called()


def test_non_sensitive_investigation_reason_reaches_persisted_action_decision_and_audit(setup):
    setup.repo.operator.return_value = ("administrator", "active")
    reason = "Reviewed Bearer header misuse during password rotation.\nAuthorization: Bearer [redacted]"
    created = setup.service.create_manual(
        replace(setup.request, reason=f"  {reason}  "), setup.principal, directly_authorized=True,
    )
    entry = setup.repo.insert_action.call_args.args[0]
    cursor = Mock()
    cursor.execute.return_value.fetchone.return_value = asdict(created)
    repository = ResponseRepository(cursor)
    repository.insert_action(entry)
    assert cursor.execute.call_args.args[1][10] == reason
    decision = setup.repo.insert_decision.call_args
    repository.insert_decision(*decision.args, **decision.kwargs)
    assert cursor.execute.call_args.args[1][5] == reason
    setup.repo.get.return_value = created
    setup.service.cancel(created.action_id, setup.principal, reason=f"  {reason}  ")
    call = setup.repo.append_audit.call_args
    repository.append_audit(*call.args, **call.kwargs)
    assert cursor.execute.call_args.args[1][-2].obj == {"reason": reason}


@pytest.mark.parametrize("platform,original,changed", [
    ("windows", r"C:\Tools\KAgent.exe", "C:\\Tools\\\u212aAgent.exe"),
    ("windows", r"C:\Tools\Agent.exe", r"c:\tools\agent.exe"),
    ("linux", "/usr/bin/Agent", "/usr/bin/agent"),
])
def test_executable_fingerprint_preserves_validated_path_spelling(setup, platform, original, changed):
    setup.repo.device.return_value = RegisteredDevice(platform, "active", "medium")
    request = replace(setup.request, action_type="kill_process", parameters={
        "pid": 42, "started_at": NOW.isoformat(), "executable": original,
    })
    action = setup.service.create_manual(request, setup.principal)
    entry = setup.repo.insert_action.call_args.args[0]
    assert entry.spec.parameters.model_dump()["executable"] == original
    setup.repo.find_by_key.return_value = (entry.digest, action)
    assert setup.service.create_manual(request, setup.principal) is action
    with pytest.raises(IdempotencyConflict):
        setup.service.create_manual(
            replace(request, parameters={**request.parameters, "executable": changed}), setup.principal,
        )
    setup.repo.insert_action.assert_called_once()


@pytest.mark.parametrize("deadline", [
    datetime.min.replace(tzinfo=timezone(timedelta(hours=1))),
    datetime.max.replace(tzinfo=timezone(timedelta(hours=-1))),
])
def test_unrepresentable_deadlines_raise_validation_error_without_connecting(deadline):
    connect = Mock()
    service = ResponseService(protected_targets=ProtectedTargets(), connect=connect)
    request = ActionRequest(uuid4(), "scan_endpoint", {"profile": "quick"}, "review", deadline, "key")
    with pytest.raises(ValueError, match="timezone-aware execution deadline") as error:
        service.create_manual(request, authenticated_principal(uuid4()))
    assert error.value.__suppress_context__
    connect.assert_not_called()


def test_valid_timezone_aware_deadline_is_normalized_and_same_instant_retries(setup):
    offset = timezone(timedelta(hours=5, minutes=30))
    request = replace(setup.request, deadline=setup.request.deadline.astimezone(offset))
    action = setup.service.create_manual(request, setup.principal)
    entry = setup.repo.insert_action.call_args.args[0]
    assert entry.deadline == setup.request.deadline and entry.deadline.tzinfo is timezone.utc
    setup.repo.find_by_key.return_value = (entry.digest, action)
    assert setup.service.create_manual(setup.request, setup.principal) is action


@pytest.mark.parametrize("reason", [
    'POSTGRES_PASSWORD="[redacted]SYNTHETIC-F2"',
    "client_secret=<redacted>SYNTHETIC-F2",
    "password=***SYNTHETIC-F2",
    'POSTGRES_PASSWORD="<SYNTHETIC-F2"',
    'password="[redacted] SYNTHETIC-F2"',
    "Fluent Bit config:\n    - 'X-IntelSOC-Key SYNTHETIC-F2'",
    "Header X-IntelSOC-Key SYNTHETIC-F2",
    "Authorization: Bearer\r\n SYNTHETIC-F2",
    "Authorization: Basic\n\tSYNTHETIC-F2",
    "X-IntelSOC-Enrollment-Token:\r\n\tSYNTHETIC-F2",
])
def test_labeled_credential_variants_cannot_reach_cancellation_audit(setup, existing, reason):
    with pytest.raises(ValueError, match="must not contain authentication credentials") as error:
        setup.service.cancel(existing.action_id, setup.principal, reason=reason)
    assert "SYNTHETIC-F2" not in str(error.value)
    setup.repo.update_state.assert_not_called()
    setup.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("reason", [
    "Reviewed the key after password rotation.",
    "Authorization: Bearer [REDACTED]",
    'POSTGRES_PASSWORD="<redacted>"',
    "client_secret=*****",
    "Collector config:\n    - 'X-IntelSOC-Key [redacted]'",
    "Authorization: Bearer\r\n\t[redacted]",
    "X-IntelSOC-Key:\r\n  <redacted>",
])
def test_valid_reasons_preserve_formatting_in_bound_cancellation_audit(setup, existing, reason):
    setup.service.cancel(existing.action_id, setup.principal, reason=reason)
    call = setup.repo.append_audit.call_args
    cursor = Mock()
    ResponseRepository(cursor).append_audit(*call.args, **call.kwargs)
    assert cursor.execute.call_args.args[1][-2].obj == {"reason": reason}


@pytest.mark.parametrize("reason,accepted", [
    # Assignment and JSON forms require one complete value.
    ('POSTGRES_PASSWORD="[redacted]"SYNTHETIC-F3', False),
    ("POSTGRES_PASSWORD='[redacted]'SYNTHETIC-F3", False),
    ('POSTGRES_PASSWORD="[redacted]""SYNTHETIC-F3"', False),
    ('POSTGRES_PASSWORD="[redacted] SYNTHETIC-F3"', False),
    ("POSTGRES_PASSWORD=[redacted]SYNTHETIC-F3", False),
    ("POSTGRES_PASSWORD=<redacted>SYNTHETIC-F3", False),
    ('POSTGRES_PASSWORD="<SYNTHETIC-F3"', False),
    ("POSTGRES_PASSWORD=**", False),
    ('POSTGRES_PASSWORD="[redacted]', False),
    ("POSTGRES_PASSWORD=", False),
    ('POSTGRES_PASSWORD="[redacted]"', True),
    ("POSTGRES_PASSWORD='<redacted>'", True),
    ("POSTGRES_PASSWORD=[REDACTED]", True),
    ("POSTGRES_PASSWORD=***", True),
    ('{"Authorization": "Bearer [redacted]"}', True),
    ('{"Authorization": "Bearer [redacted] SYNTHETIC-F3"}', False),
    ('"X-IntelSOC-Enrollment-Token": "[redacted]",', True),
    ('"X-IntelSOC-Enrollment-Token": "[redacted]"SYNTHETIC-F3,', False),
    # Recognize each diagnostic label on its original line.
    ("Collector:\n    - 'X-IntelSOC-Key\r\n        SYNTHETIC-F3'", False),
    ("Collector:\n    - 'X-IntelSOC-Key\r\n        [redacted]'", True),
    ("Collector:\n    - 'X-IntelSOC-Key\r\n        [redacted]'SYNTHETIC-F3", False),
    ("Collector:\n    Header X-IntelSOC-Key\n        SYNTHETIC-F3", False),
    ("Collector:\n    Header X-IntelSOC-Key\n        <redacted>", True),
    ("    - 'X-IntelSOC-Key [redacted]'\n    - 'X-IntelSOC-Admin-Key ***'", True),
    ("Collector:\n    - 'X-IntelSOC-Key [redacted]'\n    - 'X-IntelSOC-Admin-Key ***'", True),
    ("Header X-IntelSOC-Key <redacted>SYNTHETIC-F3", False),
    ("Authorization: Bearer\r\n  SYNTHETIC-F3", False),
    ("Authorization: Bearer [redacted]\r\n  SYNTHETIC-F3", False),
    ("Authorization: Bearer\r\n  [redacted]", True),
    ("Authorization: Basic\n\t<redacted>", True),
    ('Proxy-Authorization: Basic "[redacted]"', True),
    ("X-IntelSOC-Key:\r\n\t***", True),
    ("X-IntelSOC-Key:\r\n\tSYNTHETIC-F3", False),
    ("Cookie: __Host-intelsoc_session=[redacted]", True),
    ("Cookie: __Host-intelsoc_session=[redacted]SYNTHETIC-F3", False),
    ("Reviewed the credential rotation and confirmed the old key is disabled.", True),
])
def test_complete_reason_credential_format_matrix(setup, existing, reason, accepted):
    if not accepted:
        with pytest.raises(ValueError, match="must not contain authentication credentials") as error:
            setup.service.cancel(existing.action_id, setup.principal, reason=reason)
        assert "SYNTHETIC-F3" not in str(error.value)
        setup.repo.update_state.assert_not_called()
        setup.repo.append_audit.assert_not_called()
        return

    setup.service.cancel(existing.action_id, setup.principal, reason=reason)
    call = setup.repo.append_audit.call_args
    cursor = Mock()
    ResponseRepository(cursor).append_audit(*call.args, **call.kwargs)
    assert cursor.execute.call_args.args[1][-2].obj == {"reason": reason.strip()}


@pytest.fixture
def delegated(setup, existing):
    settings = default_policy()
    settings.update(
        delegated_analyst_approval=True,
        analyst_allowed_actions=["block_ip", "scan_endpoint"],
        analyst_non_destructive_scan_profiles=["inventory_only"],
    )
    setup.repo.policy.return_value = {"revision": 2, "settings": settings}
    action = replace(existing, requested_by=uuid4(),
                     parameters={"profile": "inventory_only"}, target_key="scan:inventory_only")
    setup.repo.get.return_value = action
    return action


@pytest.mark.parametrize("criticality", ["low", "medium"])
def test_analyst_temporary_ip_block_uses_persisted_device_and_evidence(setup, delegated, criticality):
    action = replace(
        delegated, action_type=ActionType.BLOCK_IP, parameters={"ip": "8.8.8.8"},
        target_key="ip:8.8.8.8", mitigation_duration_seconds=1800, incident_id=uuid4(), alert_id=uuid4(),
    )
    setup.repo.get.return_value = action
    setup.repo.device.return_value = RegisteredDevice("windows", "active", criticality)
    result = setup.service.approve(action.action_id, setup.principal, reason="Confirmed linked evidence")
    assert result.execution_state is ExecutionState.APPROVED
    assert result.policy_snapshot == action.policy_snapshot
    setup.repo.evidence_matches.assert_called_with(action.device_id, action.incident_id, action.alert_id)
    setup.repo.insert_decision.assert_called_once_with(
        action.action_id, True, setup.principal.user_id, "Confirmed linked evidence", NOW,
        actor=Actor.ANALYST, policy_revision=2,
    )


@pytest.mark.parametrize("operation,state", [("approve", ExecutionState.APPROVED), ("reject", ExecutionState.REJECTED)])
def test_analyst_scan_decision_is_audited_under_current_revision(setup, delegated, operation, state):
    result = getattr(setup.service, operation)(delegated.action_id, setup.principal, reason="Reviewed inventory scan")
    assert result.execution_state is state
    assert result.policy_snapshot["revision"] == 1
    setup.repo.append_audit.assert_called_once_with(
        result, Actor.ANALYST, setup.principal.user_id, state.value.lower(), ExecutionState.PENDING_APPROVAL, NOW,
        reason=None, policy_revision=2,
    )


@pytest.mark.parametrize("operation", ["approve", "reject"])
@pytest.mark.parametrize("case", ["self", "high", "unknown", "inactive", "unlisted", "remediate", "disabled",
                                  "missing-creator", "misbound-evidence", "protected", "higher-impact"])
def test_analyst_decisions_fail_closed_outside_delegated_scope(setup, delegated, operation, case):
    settings = setup.repo.policy.return_value["settings"]
    if case == "self":
        setup.repo.get.return_value = replace(delegated, requested_by=setup.principal.user_id)
    elif case in {"high", "unknown", "inactive"}:
        setup.repo.device.return_value = RegisteredDevice(
            "windows", "revoked" if case == "inactive" else "active", case,
        )
    elif case in {"unlisted", "remediate"}:
        setup.repo.get.return_value = replace(delegated, parameters={"profile": case}, target_key=f"scan:{case}")
        if case == "remediate":
            settings["analyst_non_destructive_scan_profiles"].append(case)
    elif case == "disabled":
        settings["delegated_analyst_approval"] = False
    elif case == "missing-creator":
        setup.repo.get.return_value = replace(delegated, requested_by=None)
    elif case == "misbound-evidence":
        setup.repo.evidence_matches.return_value = False
    elif case == "protected":
        settings["protected_device_ids"] = [str(delegated.device_id)]
    else:
        setup.repo.get.return_value = replace(
            delegated, action_type=ActionType.ISOLATE_HOST, target_key="host", mitigation_duration_seconds=600,
        )
    with pytest.raises(ResponseForbidden):
        getattr(setup.service, operation)(delegated.action_id, setup.principal, reason="Reviewed scope")
    setup.repo.update_state.assert_not_called()
    setup.repo.insert_decision.assert_not_called()
    setup.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("case", ["duration", "missing-evidence", "network", "management", "recovery", "mismatched-key"])
def test_delegated_block_rejects_unsafe_persisted_action(setup, delegated, case):
    action = replace(
        delegated, action_type=ActionType.BLOCK_IP, parameters={"ip": "8.8.8.8"},
        target_key="ip:1.1.1.1" if case == "mismatched-key" else "ip:8.8.8.8",
        mitigation_duration_seconds=1801 if case == "duration" else 600,
        incident_id=uuid4(), alert_id=None if case == "missing-evidence" else uuid4(),
    )
    settings = setup.repo.policy.return_value["settings"]
    if case == "network":
        settings["protected_networks"] = ["8.8.8.0/24"]
    if case in {"management", "recovery"}:
        settings[f"protected_{case}_endpoints"]["networks"] = ["8.8.8.8"]
    setup.repo.get.return_value = action
    with pytest.raises(ResponseForbidden):
        setup.service.approve(action.action_id, setup.principal, reason="Review")
    setup.repo.update_state.assert_not_called()


def test_admin_can_authorize_high_criticality_but_not_override_safety(setup, existing):
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.device.return_value = RegisteredDevice("windows", "active", "high")
    first = setup.service.approve(existing.action_id, setup.principal, reason="Review high criticality")
    assert first.execution_state is ExecutionState.APPROVED
    setup.repo.update_state.reset_mock()
    setup.repo.policy.return_value["settings"]["protected_device_ids"] = [str(existing.device_id)]
    with pytest.raises(ResponseForbidden):
        setup.service.approve(existing.action_id, setup.principal, reason="Review protected device")
    setup.repo.update_state.assert_not_called()


@pytest.mark.parametrize("case", ["missing", "incomplete", "automatic", "high-delegation", "malformed-network", "invalid-revision"])
def test_policy_fails_closed_before_recording_approval(setup, delegated, case):
    record = setup.repo.policy.return_value
    settings = record["settings"]
    if case == "missing":
        setup.repo.policy.return_value = None
    elif case == "incomplete":
        settings.pop("protected_recovery_endpoints")
    elif case == "automatic":
        settings["automatic_response_enabled"] = True
    elif case == "high-delegation":
        settings["analyst_device_criticalities"] = ["high"]
    elif case == "malformed-network":
        settings["protected_networks"] = ["invalid"]
    else:
        record["revision"] = True
    with pytest.raises(ResponseStorageError, match="valid current response policy"):
        setup.service.approve(delegated.action_id, setup.principal, reason="Review")
    setup.repo.update_state.assert_not_called()


def test_admin_only_policy_management_and_audit_history(setup, existing):
    settings = PolicySettings.from_document(default_policy())
    with pytest.raises(ResponseForbidden):
        setup.service.get_policy(setup.principal)
    with pytest.raises(ResponseForbidden):
        setup.service.update_policy(setup.principal, settings, expected_revision=1, reason="Review")
    with pytest.raises(ResponseForbidden):
        setup.service.get_action_audit(existing.action_id, setup.principal)
    setup.repo.update_policy.assert_not_called()
    setup.repo.action_audit.assert_not_called()
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.action_audit.return_value = [{"event_type": "created"}]
    assert setup.service.get_action_audit(existing.action_id, setup.principal) == [{"event_type": "created"}]
    assert setup.service.get_policy(setup.principal).revision == 1
    with pytest.raises(ResponseConflict):
        setup.service.update_policy(setup.principal, settings, expected_revision=2, reason="Review")
    updated = setup.service.update_policy(setup.principal, settings, expected_revision=1, reason="Review")
    setup.repo.policy.assert_called_with(write=True)
    setup.repo.update_policy.assert_called_once_with(updated, 1, setup.principal.user_id, "Review", NOW)
    assert updated.revision == 2 and updated.settings.automatic_response_enabled is False


def test_no_operator_policy_override_or_rollback_execution(setup, delegated):
    with pytest.raises(TypeError):
        setup.service.approve(delegated.action_id, setup.principal, reason="Review", verified=True)
    with pytest.raises(TypeError):
        setup.service.approve(delegated.action_id, setup.principal, reason="Review", actor="service")
    settings = setup.repo.policy.return_value["settings"]
    settings["analyst_unblock_ip_enabled"] = True
    policy = PolicySettings.from_document(settings)
    assert policy.rollback_roles(ActionType.UNBLOCK_IP) == {"administrator", "analyst"}
    assert policy.rollback_roles(ActionType.UNLOCK_USER) == {"administrator"}
    assert policy.rollback_roles(ActionType.UNISOLATE_HOST) == {"administrator"}
    assert policy.rollback_roles(ActionType.UNSINKHOLE_DOMAIN) == {"administrator"}
    with pytest.raises(ValueError, match="rollback creation"):
        setup.service.create_manual(
            replace(setup.request, action_type=ActionType.UNBLOCK_IP, parameters={"ip": "8.8.8.8"}),
            setup.principal,
        )


@pytest.mark.parametrize("role,status", [("viewer", "active"), ("analyst", "suspended"), ("service", "active")])
def test_action_reads_recheck_operator_before_querying_actions(setup, role, status):
    setup.repo.operator.return_value = (role, status)
    with pytest.raises(ResponseForbidden):
        setup.service.get_action(uuid4(), setup.principal)
    with pytest.raises(ResponseForbidden):
        setup.service.list_actions(setup.principal)
    setup.repo.get.assert_not_called()
    setup.repo.list.assert_not_called()


def test_admin_direct_authorization_cannot_override_current_policy(setup):
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.policy.return_value["settings"]["protected_device_ids"] = [str(setup.request.device_id)]
    with pytest.raises(ValueError, match="protected device"):
        setup.service.create_manual(setup.request, setup.principal, directly_authorized=True)
    setup.repo.insert_action.assert_not_called()
    setup.repo.insert_decision.assert_not_called()


def test_policy_override_cannot_enable_automatic_response(setup):
    setup.repo.operator.return_value = ("administrator", "active")
    settings = PolicySettings.from_document(default_policy()).model_copy(update={"automatic_response_enabled": True})
    with pytest.raises(ValueError, match="invalid response policy settings"):
        setup.service.update_policy(setup.principal, settings, expected_revision=1, reason="Synthetic review")
    setup.repo.update_policy.assert_not_called()


def test_review_of_already_overdue_action_leaves_row_for_expiry(setup, existing):
    setup.repo.operator.return_value = ("administrator", "active")
    setup.repo.get.side_effect = [None, replace(existing, execution_deadline=NOW)]
    with pytest.raises(ResponseConflict, match="deadline"):
        setup.service.approve(existing.action_id, setup.principal, reason="Late review")
    first, second = setup.repo.get.call_args_list
    assert first.kwargs == {"lock": True, "require_open_deadline": True}
    assert second.kwargs == {}
    setup.repo.update_state.assert_not_called()


@pytest.mark.parametrize("operation", ["approve", "reject"])
@pytest.mark.parametrize("alert_ip, detection_ip, allowed", [
    ("8.8.8.8", "8.8.8.8", True),
    ("::ffff:8.8.8.8", "8.8.8.8", True),
    ("1.1.1.1", "1.1.1.1", False),
    (None, None, False),
    ("8.8.8.8", None, False),
    ("8.8.8.8:1234", "8.8.8.8", False),
    ("8.8.8.8", "1.1.1.1", False),
])
def test_delegated_block_matches_only_authoritative_source_ip(setup, delegated, operation, alert_ip, detection_ip, allowed):
    action = replace(
        delegated, action_type=ActionType.BLOCK_IP, parameters={"ip": "8.8.8.8"}, target_key="ip:8.8.8.8",
        mitigation_duration_seconds=600, incident_id=uuid4(), alert_id=uuid4(),
        evidence_snapshot={"source_ip": "1.1.1.1" if allowed else "8.8.8.8"},
    )
    setup.repo.get.return_value = action
    setup.repo.alert_source_evidence.return_value.update(alert_source_ip=alert_ip, detection_source_ip=detection_ip)
    review = getattr(setup.service, operation)
    if allowed:
        reviewed = review(action.action_id, setup.principal, reason="Synthetic analyst review")
        assert reviewed.execution_state is (ExecutionState.APPROVED if operation == "approve" else ExecutionState.REJECTED)
        assert reviewed.evidence_snapshot == action.evidence_snapshot
    else:
        with pytest.raises(ResponseForbidden, match="target IP"):
            review(action.action_id, setup.principal, reason="Synthetic analyst review")
        setup.repo.update_state.assert_not_called()
        setup.repo.insert_decision.assert_not_called()
        setup.repo.append_audit.assert_not_called()
    setup.repo.alert_source_evidence.assert_called_once_with(action.device_id, action.alert_id)


@pytest.mark.parametrize("evidence_case", ["unlinked", "wrong-device", "wrong-alert", "no-event"])
def test_exact_ip_evidence_requires_the_linked_alert_detection_and_event(setup, delegated, evidence_case):
    action = replace(
        delegated, action_type=ActionType.BLOCK_IP, parameters={"ip": "8.8.8.8"}, target_key="ip:8.8.8.8",
        mitigation_duration_seconds=600, incident_id=uuid4(), alert_id=uuid4(),
    )
    setup.repo.get.return_value = action
    if evidence_case == "unlinked":
        setup.repo.evidence_matches.return_value = False
    else:
        lookup = Mock()
        lookup.execute.return_value.fetchone.side_effect = (
            [setup.repo.alert_source_evidence.return_value, None] if evidence_case == "no-event" else [None]
        )
        actual = ResponseRepository(lookup)
        setup.repo.alert_source_evidence.side_effect = actual.alert_source_evidence
    with pytest.raises(ResponseForbidden):
        setup.service.approve(action.action_id, setup.principal, reason="Synthetic analyst review")
    if evidence_case == "unlinked":
        setup.repo.alert_source_evidence.assert_not_called()
    else:
        sql, args = lookup.execute.call_args_list[0].args
        assert "a.alert_id = %s AND a.device_id = %s AND d.device_id = %s" in sql
        assert args == (action.alert_id, action.device_id, action.device_id)
    setup.repo.update_state.assert_not_called()


@pytest.mark.parametrize("principal_type", ["raw", "cloned", "uuid"])
def test_unissued_active_admin_identity_cannot_replace_policy(setup, principal_type):
    setup.repo.operator.return_value = ("administrator", "active")
    identifier = setup.principal.user_id
    if principal_type == "raw":
        untrusted = OperatorPrincipal(identifier)
    elif principal_type == "cloned":
        untrusted = replace(setup.principal, user_id=identifier)
    else:
        untrusted = identifier
    with pytest.raises(ResponseForbidden, match="authenticated response operator"):
        setup.service.update_policy(
            untrusted, PolicySettings.from_document(default_policy()), expected_revision=1, reason="Synthetic recovery",
        )
    setup.repo.operator.assert_not_called()
    setup.repo.update_policy.assert_not_called()


@pytest.mark.parametrize("producer_type", ["human", "unissued"])
def test_recommendation_cannot_be_created_with_human_or_unissued_principal(setup, producer_type):
    producer = setup.principal if producer_type == "human" else RecommendationProducer()
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    with pytest.raises(ResponseForbidden, match="trusted recommendation producer"):
        setup.service.create_recommendation(request, producer, attributed_operator_id=setup.principal.user_id)
    setup.repo.insert_action.assert_not_called()
    setup.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("role", ["analyst", "viewer", "administrator"])
def test_only_administrator_can_replace_invalid_policy_document(setup, delegated, role):
    setup.repo.operator.return_value = (role, "active")
    setup.repo.policy.return_value = {"revision": 2, "settings": {"automatic_response_enabled": False}}
    replacement = PolicySettings.from_document(default_policy())
    with pytest.raises((ResponseStorageError, ResponseForbidden)):
        setup.service.approve(delegated.action_id, setup.principal, reason="Synthetic review")
    setup.repo.update_state.assert_not_called()
    if role != "administrator":
        with pytest.raises(ResponseForbidden):
            setup.service.update_policy(setup.principal, replacement, expected_revision=2, reason="Synthetic recovery")
        setup.repo.update_policy.assert_not_called()
        return
    with pytest.raises(ResponseConflict):
        setup.service.update_policy(setup.principal, replacement, expected_revision=1, reason="Stale revision")
    with pytest.raises(ValueError, match="invalid response policy settings"):
        setup.service.update_policy(
            setup.principal, replacement.model_copy(update={"automatic_response_enabled": True}),
            expected_revision=2, reason="Unsafe replacement",
        )
    setup.repo.update_policy.assert_not_called()
    recovered = setup.service.update_policy(setup.principal, replacement, expected_revision=2, reason="Synthetic recovery")
    assert recovered.revision == 3 and recovered.settings.automatic_response_enabled is False
    setup.repo.policy.assert_called_with(write=True)
    setup.repo.update_policy.assert_called_once_with(recovered, 2, setup.principal.user_id, "Synthetic recovery", NOW)


def test_recommendation_retry_preserves_original_evidence_when_source_changes(setup):
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    producer = TRUSTED_RECOMMENDATION_PRODUCER
    attribution = {"attributed_operator_id": setup.principal.user_id}
    action = setup.service.create_recommendation(request, producer, **attribution)
    entry = setup.repo.insert_action.call_args.args[0]
    setup.repo.find_by_key.return_value = (entry.digest, action)
    setup.repo.alert_source_evidence.return_value = None
    assert setup.service.create_recommendation(request, producer, **attribution) is action
    with pytest.raises(IdempotencyConflict):
        setup.service.create_recommendation(replace(request, reason="Different request"), producer, **attribution)
    setup.repo.insert_action.assert_called_once()
    setup.repo.alert_source_evidence.assert_called_once()
    setup.repo.append_audit.assert_called_once()


@pytest.mark.parametrize("prefix", [CREDENTIAL_PREFIX, ENROLLMENT_PREFIX])
@pytest.mark.parametrize("recommendation", [False, True])
@pytest.mark.parametrize("target", ["executable", "domain", "account", "profile", "nested"])
def test_agent_secrets_are_rejected_before_action_fingerprinting(setup, monkeypatch, prefix, recommendation, target):
    _, token = generate_agent_secret(prefix)
    if target in {"executable", "nested"}:
        action_type = "kill_process"
        executable = rf"C:\Tools\{token}\tool.exe"
        parameters = {"pid": 42, "started_at": NOW.isoformat(),
                      "executable": executable if target == "executable" else {"path": executable}}
    elif target == "domain":
        action_type, parameters = "sinkhole_domain", {"profile": "dns", "domain": f"{token}.example.invalid"}
    elif target == "account":
        action_type, parameters = "lock_user", {"restriction": "disabled", "account_id": token}
    else:
        action_type, parameters = "scan_endpoint", {"profile": token}
    duration = 300 if target in {"domain", "account"} else None
    request = replace(setup.request, action_type=action_type, parameters=parameters, duration_seconds=duration,
                      incident_id=uuid4(), alert_id=uuid4())
    fingerprint = Mock(side_effect=AssertionError("fingerprint was calculated"))
    monkeypatch.setattr(setup.service, "_request_digest", fingerprint)
    message = "valid string" if target == "nested" else "must not contain response agent secrets"
    with pytest.raises(ValueError, match=message) as error:
        if recommendation:
            setup.service.create_recommendation(
                request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=setup.principal.user_id,
            )
        else:
            setup.service.create_manual(request, setup.principal)
    assert token not in str(error.value)
    fingerprint.assert_not_called()
    assert not setup.repo.method_calls


@pytest.mark.parametrize("action_type,parameters,duration,canonical", [
    ("kill_process", {"pid": 42, "started_at": NOW.isoformat(),
                      "executable": r"C:\Tools\isra1.helper.exe"}, None, r"C:\Tools\isra1.helper.exe"),
    ("sinkhole_domain", {"profile": "standard", "domain": "isre1.example.invalid"}, 300, "isre1.example.invalid"),
    ("lock_user", {"restriction": "disabled", "account_id": "S-1-5-21-1234"}, 300, "S-1-5-21-1234"),
    ("block_ip", {"ip": "8.8.8.8"}, 300, "8.8.8.8"),
])
def test_legitimate_action_targets_are_unchanged(setup, action_type, parameters, duration, canonical):
    request = replace(setup.request, action_type=action_type, parameters=parameters, duration_seconds=duration)
    result = setup.service.create_manual(request, setup.principal)
    assert canonical in result.parameters.values()
