from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import psycopg
import pytest

from app.response.domain import Actor, ExecutionState, ProtectedTargets
from app.response.persistence import ResponseAction, ResponseRepository
from app.response.service import (
    ActionRequest, IdempotencyConflict, OperatorPrincipal, RecommendationConflict,
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseService, ResponseStorageError,
)


NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)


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
    principal = OperatorPrincipal(uuid4())
    request = ActionRequest(uuid4(), "scan_endpoint", {"profile": "quick"},
                            "  Synthetic reason  ", NOW + timedelta(hours=1), "key")
    connection = MagicMock()
    repo = Mock()
    repo.operator.return_value = ("analyst", "active")
    repo.device.return_value = ("windows", "active")
    repo.evidence_matches.return_value = True
    repo.find_by_key.return_value = None
    repo.now.return_value = NOW
    repo.insert_action.side_effect = to_result
    repo.update_state.side_effect = lambda a, target, now: replace(a, execution_state=target, updated_at=now)
    service = ResponseService(protected_targets=ProtectedTargets())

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


@pytest.mark.parametrize("device", [None, ("linux", "revoked"), ("unsupported", "active")])
def test_requires_active_registered_device(setup, device):
    setup.repo.device.return_value = device
    with pytest.raises(ValueError, match="registered endpoint"):
        setup.service.create_manual(setup.request, setup.principal)
    setup.repo.insert_action.assert_not_called()


def test_recommendation_requires_linked_evidence(setup):
    with pytest.raises(ValueError, match="requires incident and alert"):
        setup.service.create_recommendation(setup.request, setup.principal, evidence={})
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    setup.repo.evidence_matches.return_value = False
    with pytest.raises(ValueError, match="target device"):
        setup.service.create_recommendation(request, setup.principal, evidence={})
    setup.repo.evidence_matches.assert_called_once_with(request.device_id, request.incident_id, request.alert_id)


def test_recommendation_is_attributed_and_pending(setup):
    request = replace(setup.request, incident_id=uuid4(), alert_id=uuid4())
    action = setup.service.create_recommendation(request, setup.principal, evidence={"signal": "synthetic"})
    assert action.is_recommendation and action.requested_by == setup.principal.user_id
    assert action.execution_state is ExecutionState.PENDING_APPROVAL
    assert action.evidence_snapshot == {"signal": "synthetic"}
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
        setup.service.create_recommendation(request, setup.principal, evidence={"synthetic": 1})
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
    setup.repo.get.assert_called_once_with(existing.action_id, lock=True)
    assert result.execution_state is state
    setup.repo.insert_decision.assert_called_once_with(existing.action_id, approved, setup.principal.user_id, "review", NOW)
    setup.repo.append_audit.assert_called_once_with(
        result, Actor.ADMINISTRATOR, setup.principal.user_id, state.value.lower(),
        ExecutionState.PENDING_APPROVAL, NOW, reason=None,
    )


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_analyst_cannot_decide(setup, existing, operation):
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
    assert setup.service.get_action(existing.action_id) == existing
    setup.repo.get.return_value = None
    with pytest.raises(ResponseNotFound):
        setup.service.get_action(existing.action_id)
    setup.repo.list.return_value = [existing]
    assert setup.service.list_actions(limit=4, offset=2) == [existing]
    setup.repo.list.assert_called_once_with(4, 2)
    with pytest.raises(ValueError):
        setup.service.list_actions(limit=True)


def test_database_errors_are_generic_and_allow_transaction_context_to_rollback():
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.execute.side_effect = psycopg.OperationalError("private database details")
    connect = MagicMock()
    connect.return_value.__enter__.return_value = connection
    service = ResponseService(protected_targets=ProtectedTargets(), connect=connect)
    with pytest.raises(ResponseStorageError, match="^response storage operation failed$") as failure:
        service.get_action(uuid4())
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
            setup.service.create_recommendation(request, setup.principal, evidence={})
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
    repository.insert_decision(*setup.repo.insert_decision.call_args.args)
    assert cursor.execute.call_args.args[1][4] == reason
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
    setup.repo.device.return_value = (platform, "active")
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
        service.create_manual(request, OperatorPrincipal(uuid4()))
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
