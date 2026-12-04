from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.domain import ActionType, AuthorizationMode, ExecutionState, ProtectedTargets, validate_action
from app.response.persistence import RegisteredDevice, ResponseAction
from app.response.policy import PolicySettings, ResponsePolicy
from app.response.service import ResponseForbidden
from app.response.ssh_execution import SSHClaim, SSHDevice, SSHExecutionService, SSHJob
from app.response.ssh_windows_mitigation import WindowsIPAcceptance
from test_response_service import NOW, default_policy
from test_response_ssh_worker import fixture_config


ACCEPTANCE_CONNECTION = dict(host="127.0.0.1", hostaddr="127.0.0.1", port=25433,
                             dbname="intelsoc_response_acceptance")
PROTECTED_OVERLAY = ("100.106.153.93/32", "100.116.137.102/32", "100.100.100.100/32",
                     "fd7a:115c:a1e0::ff01:99e8/128", "fd7a:115c:a1e0::ec35:8967/128")


def policy(management=(), domains=(), recovery=()):
    settings = default_policy()
    settings["protected_management_endpoints"] = {
        "networks": ["192.168.1.1/32", *management], "domains": list(domains),
    }
    settings["protected_recovery_endpoints"]["networks"] = list(recovery)
    return ResponsePolicy(1, PolicySettings.from_document(settings))


@pytest.fixture
def fixture_block(monkeypatch):
    device = SSHDevice(uuid4(), replace(fixture_config(), host="192.168.1.6"), 1)
    scope = WindowsIPAcceptance(device.device_id, "192.168.1.20")
    spec = validate_action(device.device_id, "block_ip", "manual", {"ip": scope.address}, duration_seconds=120)
    action = SimpleNamespace(action_id=uuid4(), device_id=device.device_id, execution_state=ExecutionState.QUEUED,
                             action_type=spec.action_type, authorization_mode=spec.mode,
                             parameters=spec.parameters.model_dump(), target_key=spec.target_key,
                             mitigation_duration_seconds=spec.duration_seconds, incident_id=None, alert_id=None,
                             is_recommendation=False, execution_deadline=NOW + timedelta(minutes=5))
    repo = Mock()
    repo.cursor.connection.info = SimpleNamespace(**(ACCEPTANCE_CONNECTION | {"dbname": "intelsoc"}))
    repo.configuration.return_value = device
    repo.device.return_value = RegisteredDevice("windows", "active", "low")
    repo.now.return_value = NOW
    repo.has_legacy_history.return_value = False
    repo.ssh_job.return_value = None
    service = SSHExecutionService()
    monkeypatch.setattr(service, "_transaction", lambda: nullcontext((None, repo)))
    monkeypatch.setattr(service, "_administrator", Mock(return_value=uuid4()))
    monkeypatch.setattr(service, "_reviewable_action", Mock(return_value=action))
    monkeypatch.setattr(service, "_require_execution_approval", Mock(return_value={"actor_type": "administrator"}))
    monkeypatch.setattr(service, "_require_current_deadline", Mock())
    monkeypatch.setattr(service, "_require_approval_time", Mock())
    monkeypatch.setattr(service, "_current_policy", Mock(return_value=policy()))
    return service, repo, device, scope, spec, action


@pytest.mark.parametrize("host", ["endpoint.tailfixture.ts.net", "ENDPOINT.TAILFIXTURE.TS.NET.",
                                  "100.105.22.3", "::ffff:100.105.22.3", "fd7a:115c:a1e0::3"])
def test_overlay_destination_requires_more_than_an_exact_disposable_target(fixture_block, host):
    service, repo, device, scope, spec, action = fixture_block
    repo.configuration.return_value = replace(device, configuration=replace(device.configuration, host=host))
    with pytest.raises(ResponseForbidden, match="requires isolated manual administrator acceptance"):
        service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_not_called()


@pytest.mark.parametrize("current_policy", [policy(domains=("controller.tailfixture.ts.net",)),
                                            policy(management=("100.100.100.100/32",)),
                                            policy(recovery=("fd7a:115c:a1e0::3/128",))])
def test_policy_marker_denies_primary_ip_block_even_with_ssh_alias(fixture_block, current_policy):
    service, repo, device, scope, spec, action = fixture_block
    repo.configuration.return_value = replace(device, configuration=replace(device.configuration, host="ssh.lab.test"))
    service._current_policy.return_value = current_policy
    with pytest.raises(ResponseForbidden, match="requires isolated manual administrator acceptance"):
        service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_not_called()


@pytest.mark.parametrize(("kind", "parameters"), [
    ("block_ip", {"ip": "192.168.1.1"}),
    ("block_ip", {"ip": "192.168.1.2"}),
    ("block_ip", {"ip": "192.168.1.53"}),
    ("sinkhole_domain", {"domain": "collector.lab.test", "profile": "hosts"}),
])
def test_management_recovery_dns_and_collector_remain_protected(kind, parameters):
    current = policy(management=("192.168.1.53/32",), domains=("collector.lab.test",),
                     recovery=("192.168.1.2/32",))
    spec = validate_action(uuid4(), kind, "manual", parameters, duration_seconds=120)
    with pytest.raises(ValueError, match="protected resource"):
        current.validate_primary(spec, "low", ProtectedTargets())


@pytest.fixture
def portable_block(fixture_block):
    service, repo, device, scope, spec, action = fixture_block
    device = replace(device, configuration=replace(device.configuration, host="endpoint.tailfixture.ts.net"))
    repo.configuration.return_value = device
    repo.cursor.connection.info = SimpleNamespace(**ACCEPTANCE_CONNECTION)
    service._current_policy.return_value = policy(
        management=PROTECTED_OVERLAY, domains=("endpoint.tailfixture.ts.net", "collector.lab.test"),
        recovery=("192.168.1.2/32",),
    )
    return service, repo, device, scope, spec, action


@pytest.mark.parametrize("network", (*PROTECTED_OVERLAY, "192.168.1.1/32", "192.168.1.2/32"))
def test_administrator_cannot_assign_protected_ip_in_portable_acceptance(portable_block, network):
    service, repo, _, scope, spec, action = portable_block
    action.parameters = {"ip": network.split("/")[0]}
    action.target_key = "ip:" + action.parameters["ip"]
    with pytest.raises(ResponseForbidden, match="violates the current execution policy"):
        service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_not_called()


@pytest.mark.parametrize("field,wrong", [("host", "db.lab.test"), ("hostaddr", "192.168.1.8"),
                                         ("port", 5433), ("dbname", "intelsoc")])
def test_portable_exception_requires_actual_isolated_connection(portable_block, field, wrong):
    service, repo, _, scope, spec, action = portable_block
    setattr(repo.cursor.connection.info, field, wrong)
    with pytest.raises(ResponseForbidden, match="requires isolated manual administrator acceptance"):
        service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_not_called()


@pytest.mark.parametrize("mismatch", ["no_scope", "different_peer", "different_device", "analyst", "automatic"])
def test_portable_exception_requires_exact_scope_and_manual_admin(portable_block, mismatch):
    service, repo, _, scope, spec, action = portable_block
    error = ResponseForbidden
    if mismatch == "no_scope":
        scope = None
    elif mismatch == "different_peer":
        scope = replace(scope, address="192.168.1.21")
        error = ValueError
    elif mismatch == "different_device":
        scope = replace(scope, device_id=uuid4())
        error = ValueError
    elif mismatch == "analyst":
        service._require_execution_approval.return_value = {"actor_type": "analyst"}
        # Isolate the extra portable gate even if delegated approval passes policy.
        service._validate_execution_authority = Mock(return_value=spec)
    else:
        action.authorization_mode = AuthorizationMode.AUTOMATIC
    with pytest.raises(error):
        service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_not_called()


def test_portable_disposable_ip_can_be_assigned_claimed_and_authorized(portable_block, monkeypatch):
    service, repo, device, scope, spec, action = portable_block
    queued = SSHJob(uuid4(), action.action_id, device.device_id, device.revision, "QUEUED", None,
                    None, None, None, None, None, scope.digest)
    repo.enqueue.return_value = queued
    supported = frozenset({spec.action_type})
    assert service._enqueue(None, action.action_id, supported, scope=scope) == queued

    owner = uuid4()
    claimed = replace(queued, state="CLAIMED", owner_id=owner,
                      claimed_at=NOW, claim_expires_at=NOW + timedelta(seconds=120))
    repo.ssh_job.return_value = queued
    repo.claim.return_value = claimed
    repo.has_unresolved_device_work.return_value = False
    repo._one.return_value = {}
    monkeypatch.setattr(ResponseAction, "from_row", lambda row: action)
    monkeypatch.setattr(service, "_transition", Mock())
    claim = service._claim(supported, owner, action_id=action.action_id, scope=scope)
    assert claim.job == claimed
    assert set(rule.direction for rule in claim.plan.rules()) == {"inbound", "outbound"}
    assert all(rule.remote_address == scope.address + "/32" for rule in claim.plan.rules())

    repo.ssh_job.return_value = claimed
    action.execution_state = ExecutionState.EXECUTING
    assert service._may_start(claim, scope)
    # A new management conflict must still invalidate an already claimed action.
    current_policy = service._current_policy.return_value
    management = current_policy.settings.protected_management_endpoints
    protected = management.model_copy(update={"networks": (*management.networks, scope.address + "/32")})
    service._current_policy.return_value = replace(
        current_policy, revision=current_policy.revision + 1,
        settings=current_policy.settings.model_copy(update={"protected_management_endpoints": protected}),
    )
    assert not service._may_start(claim, scope)


def test_rechecks_current_management_policy_after_assignment(fixture_block):
    service, repo, device, scope, spec, action = fixture_block
    # The registered disposable peer is unrelated on the original lab network.
    service._enqueue(None, action.action_id, frozenset({spec.action_type}), scope=scope)
    repo.enqueue.assert_called_once()
    plan, _ = service._mitigation_plan(repo, action, spec, policy(), device, scope)
    action.execution_state = ExecutionState.EXECUTING
    job = SSHJob(uuid4(), action.action_id, device.device_id, device.revision, "CLAIMED", uuid4(),
                 NOW, NOW + timedelta(seconds=120), None, None, None, scope.digest)
    repo.ssh_job.return_value = job
    claim = SSHClaim(job, device, spec, plan)
    assert service._may_start(claim, scope)

    # The same evidence and plan must not survive a switch to a portable management policy.
    service._current_policy.return_value = policy(domains=("controller.tailfixture.ts.net",))
    assert not service._may_start(claim, scope)


@pytest.mark.parametrize("removed", [False, True])
def test_pre_execution_rejects_stale_or_unavailable_ssh_configuration(fixture_block, removed):
    service, repo, device, scope, spec, action = fixture_block
    plan, _ = service._mitigation_plan(repo, action, spec, policy(), device, scope)
    action.execution_state = ExecutionState.EXECUTING
    job = SSHJob(uuid4(), action.action_id, device.device_id, device.revision, "CLAIMED", uuid4(),
                 NOW, NOW + timedelta(seconds=120), None, None, None, scope.digest)
    repo.ssh_job.return_value = job
    repo.configuration.return_value = None if removed else replace(
        device, revision=2, configuration=replace(device.configuration, host="endpoint.tailfixture.ts.net"),
    )
    assert not service._may_start(SSHClaim(job, device, spec, plan), scope)


def test_unknown_reconciliation_can_still_construct_ip_observation(fixture_block):
    service, repo, device, scope, spec, action = fixture_block
    device = replace(device, configuration=replace(device.configuration, host="endpoint.tailfixture.ts.net"))
    repo.configuration.return_value = device
    action.execution_state = ExecutionState.UNKNOWN
    job = SSHJob(uuid4(), action.action_id, device.device_id, device.revision, "UNKNOWN", uuid4(),
                 NOW - timedelta(seconds=120), NOW, "executor_unavailable", None, None, scope.digest)
    repo.ssh_job.return_value = job
    _, observation = service._reconciliation_claim(repo, action.action_id, job.job_id, scope)
    assert observation.job == job and observation.plan.original == spec


def test_overlay_does_not_block_authorized_ip_reversal(fixture_block):
    service, repo, device, scope, spec, action = fixture_block
    device = replace(device, configuration=replace(device.configuration, host="endpoint.tailfixture.ts.net"))
    reversal = validate_action(device.device_id, "unblock_ip", "manual", {"ip": scope.address})
    action.action_type = ActionType.UNBLOCK_IP
    action.target_key = reversal.target_key
    permitted, _ = service._authority(repo, action, repo.device.return_value, policy(), ExecutionState.QUEUED,
                                      scope, configured=device)
    assert permitted == reversal
