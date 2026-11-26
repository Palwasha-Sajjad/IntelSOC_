from ipaddress import ip_network
from uuid import uuid4

import pytest

from app.response.domain import (
    ActionType,
    Actor,
    AuthorizationMode,
    ExecutionState,
    InvalidTransition,
    MitigationState,
    ProtectedTargets,
    initial_execution_state,
    transition_execution,
    transition_mitigation,
    validate_action,
    validate_rollback,
)


DEVICE = uuid4()
PROCESS = {
    "pid": 42,
    "started_at": "2026-11-26T12:00:00Z",
    "executable": "/usr/bin/example",
}
REVERSIBLE = [
    ("block_ip", "unblock_ip", {"ip": "192.168.1.12"}, "ip:192.168.1.12"),
    ("lock_user", "unlock_user", {"account_id": "UID:001002", "restriction": "password"},
     "account:uid:1002"),
    ("isolate_host", "unisolate_host", {"profile": "management"}, "host"),
    ("sinkhole_domain", "unsinkhole_domain", {"domain": "BAD.Example.", "profile": "local"},
     "domain:bad.example"),
]


@pytest.mark.parametrize("primary,reverse,parameters,key", REVERSIBLE)
def test_reversible_action_catalog(primary, reverse, parameters, key):
    original = validate_action(DEVICE, primary, "manual", parameters, duration_seconds=60)
    reversal = validate_action(DEVICE, reverse, "approval_based", parameters)
    assert original.target_key == reversal.target_key == key
    assert original.duration_seconds == 60
    assert reversal.duration_seconds is None
    validate_rollback(original, reversal)


@pytest.mark.parametrize("kind,parameters,key", [
    ("kill_process", PROCESS, "process:42:2026-11-26T12:00:00+00:00"),
    ("scan_endpoint", {"profile": "quick"}, "scan:quick"),
])
def test_irreversible_action_catalog(kind, parameters, key):
    original = validate_action(DEVICE, kind, "manual", parameters)
    assert original.target_key == key
    reversal = validate_action(DEVICE, "unblock_ip", "manual", {"ip": "8.8.8.8"})
    with pytest.raises(ValueError, match="does not support rollback"):
        validate_rollback(original, reversal)


@pytest.mark.parametrize("address,manual,automatic", [
    ("8.8.8.8", True, True),
    ("2606:4700::1111", True, True),
    ("192.168.1.12", True, False),
    ("::ffff:192.168.1.12", True, False),
    ("fd00::1", True, False),
    ("127.0.0.1", False, False),
    ("169.254.1.1", False, False),
    ("100.64.0.1", False, False),
    ("224.0.0.1", False, False),
    ("192.0.2.5", False, False),
])
def test_ip_eligibility(address, manual, automatic):
    for mode, eligible in (("manual", manual), ("approval_based", manual), ("automatic", automatic)):
        if eligible:
            assert validate_action(
                DEVICE, "block_ip", mode, {"ip": address}, duration_seconds=5
            ).mode == mode
        else:
            with pytest.raises(ValueError):
                validate_action(DEVICE, "block_ip", mode, {"ip": address}, duration_seconds=5)


@pytest.mark.parametrize("kind,mode,params,duration", [
    ("shell", "manual", {}, None),
    ("scan_endpoint", "invalid", {"profile": "quick"}, None),
    ("scan_endpoint", "automatic", {"profile": "quick"}, None),
    ("scan_endpoint", "manual", {"profile": "quick", "extra": True}, None),
    ("scan_endpoint", "manual", {"profile": "quick"}, 60),
    ("isolate_host", "manual", {"profile": "management"}, None),
    ("block_ip", "automatic", {"ip": "8.8.8.8"}, None),
    ("block_ip", "manual", {"ip": "8.8.8.8"}, True),
    ("block_ip", "manual", {"ip": "8.8.8.8/32"}, 60),
    ("block_ip", "manual", {"ip": "fe80::1%eth0"}, 60),
    ("block_ip", "manual", {"ip": "8.8.8.8"}, 2**31),
    ("unblock_ip", "manual", {"ip": "8.8.8.8"}, 60),
    ("kill_process", "manual", {**PROCESS, "pid": "42"}, None),
    ("kill_process", "manual", {**PROCESS, "started_at": "2026-11-26T12:00:00"}, None),
    ("kill_process", "manual", {**PROCESS, "started_at": "2026-11-26T12:00:00+01:60"}, None),
    ("kill_process", "manual", {**PROCESS, "executable": "example"}, None),
    ("lock_user", "manual", {"account_id": "alice", "restriction": "password"}, 60),
    ("lock_user", "manual", {"account_id": "uid:4294967295", "restriction": "password"}, 60),
    ("sinkhole_domain", "manual", {"domain": "*.bad.example", "profile": "local"}, 60),
    ("sinkhole_domain", "manual", {"domain": "8.8.8.8", "profile": "local"}, 60),
])
def test_rejects_malformed_action(kind, mode, params, duration):
    with pytest.raises(ValueError):
        validate_action(DEVICE, kind, mode, params, duration_seconds=duration)


@pytest.mark.parametrize("kind,left,right,duration", [
    ("block_ip", {"ip": "::ffff:8.8.8.8"}, {"ip": "8.8.8.8"}, 60),
    ("block_ip", {"ip": "2606:4700:0000::1111"}, {"ip": "2606:4700::1111"}, 60),
    ("sinkhole_domain", {"domain": "BAD.Example.", "profile": "local"},
     {"domain": "bad.example", "profile": "local"}, 60),
    ("kill_process", {**PROCESS, "started_at": "2026-11-26T13:00:00+01:00"}, PROCESS, None),
    ("lock_user", {"account_id": "s-1-5-021", "restriction": "disabled"},
     {"account_id": "S-1-5-21", "restriction": "disabled"}, 60),
])
def test_canonical_target_equivalence(kind, left, right, duration):
    a = validate_action(DEVICE, kind, "manual", left, duration_seconds=duration)
    b = validate_action(DEVICE, kind, "manual", right, duration_seconds=duration)
    assert a.parameters == b.parameters
    assert a.target_key == b.target_key


@pytest.mark.parametrize("kind,parameters,duration,policy", [
    ("block_ip", {"ip": "::ffff:8.8.8.8"}, 60,
     ProtectedTargets(networks=(ip_network("8.8.8.0/24"),))),
    ("block_ip", {"ip": "8.8.8.8"}, 60,
     ProtectedTargets(networks=(ip_network("::ffff:8.8.8.0/120"),))),
    ("sinkhole_domain", {"domain": "child.safe.example", "profile": "local"}, 60,
     ProtectedTargets(domains=frozenset({"Safe.Example."}))),
    ("lock_user", {"account_id": "uid:1", "restriction": "password"}, 60,
     ProtectedTargets(accounts=frozenset({"UID:0001"}))),
    ("kill_process", PROCESS, None, ProtectedTargets(process_ids=frozenset({42}))),
    ("kill_process", {**PROCESS, "executable": r"C:\Windows\Example.exe"}, None,
     ProtectedTargets(executables=frozenset({"c:/windows/example.exe"}))),
    ("isolate_host", {"profile": "management"}, 60, ProtectedTargets(devices=frozenset({DEVICE}))),
])
def test_protected_targets(kind, parameters, duration, policy):
    with pytest.raises(ValueError, match="protected"):
        validate_action(DEVICE, kind, "manual", parameters, duration_seconds=duration, protected=policy)


@pytest.mark.parametrize("reverse,params,device", [
    ("unlock_user", {"account_id": "uid:2", "restriction": "password"}, DEVICE),
    ("unblock_ip", {"ip": "8.8.4.4"}, DEVICE),
    ("unblock_ip", {"ip": "8.8.8.8"}, uuid4()),
])
def test_invalid_rollback_relationship(reverse, params, device):
    original = validate_action(DEVICE, "block_ip", "manual", {"ip": "8.8.8.8"}, duration_seconds=60)
    rollback = validate_action(device, reverse, "manual", params)
    with pytest.raises(ValueError, match="rollback"):
        validate_rollback(original, rollback)


def test_rollback_remains_available_after_target_becomes_protected():
    original = validate_action(DEVICE, "block_ip", "manual", {"ip": "8.8.8.8"}, duration_seconds=60)
    rollback = validate_action(
        DEVICE, "unblock_ip", "manual", {"ip": "8.8.8.8"},
        protected=ProtectedTargets(networks=(ip_network("8.8.8.0/24"),)),
    )
    validate_rollback(original, rollback)


@pytest.mark.parametrize("mode,actor,direct,state", [
    ("manual", "analyst", False, "PENDING_APPROVAL"),
    ("approval_based", "service", False, "PENDING_APPROVAL"),
    ("manual", "administrator", True, "APPROVED"),
    ("manual", "analyst", True, None),
    ("approval_based", "administrator", True, None),
    ("manual", "service", False, None),
    ("automatic", "service", True, None),
])
def test_initial_execution_state(mode, actor, direct, state):
    args = AuthorizationMode(mode), Actor(actor)
    if state is None:
        with pytest.raises(InvalidTransition):
            initial_execution_state(*args, action_type=ActionType.BLOCK_IP, directly_authorized=direct)
    else:
        assert initial_execution_state(*args, action_type=ActionType.BLOCK_IP, directly_authorized=direct) == state


@pytest.mark.parametrize("current,target,actor", [
    ("PENDING_APPROVAL", "APPROVED", "administrator"),
    ("PENDING_APPROVAL", "REJECTED", "administrator"),
    ("PENDING_APPROVAL", "CANCELLED", "analyst"),
    ("PENDING_APPROVAL", "EXPIRED", "reconciler"),
    ("APPROVED", "QUEUED", "service"),
    ("APPROVED", "CANCELLED", "administrator"),
    ("APPROVED", "EXPIRED", "reconciler"),
    ("QUEUED", "DISPATCHED", "agent_gateway"),
    ("QUEUED", "CANCELLED", "administrator"),
    ("QUEUED", "EXPIRED", "reconciler"),
    ("DISPATCHED", "EXECUTING", "agent_gateway"),
    ("DISPATCHED", "UNKNOWN", "reconciler"),
    ("DISPATCHED", "UNKNOWN", "agent_gateway"),
    ("EXECUTING", "SUCCEEDED", "agent_gateway"),
    ("EXECUTING", "NO_OP", "agent_gateway"),
    ("EXECUTING", "FAILED", "agent_gateway"),
    ("EXECUTING", "UNKNOWN", "reconciler"),
    ("EXECUTING", "UNKNOWN", "agent_gateway"),
    ("UNKNOWN", "SUCCEEDED", "reconciler"),
    ("UNKNOWN", "FAILED", "reconciler"),
    ("UNKNOWN", "NO_OP", "reconciler"),
])
def test_allowed_execution_transitions(current, target, actor):
    assert transition_execution(
        ExecutionState(current), ExecutionState(target), Actor(actor),
        verified=True, own_request=True,
    ) == target


@pytest.mark.parametrize("current,target,actor,verified", [
    ("PENDING_APPROVAL", "SUCCEEDED", "agent_gateway", True),
    ("PENDING_APPROVAL", "APPROVED", "analyst", True),
    ("PENDING_APPROVAL", "CANCELLED", "analyst", True),
    ("DISPATCHED", "CANCELLED", "administrator", True),
    ("DISPATCHED", "EXPIRED", "reconciler", True),
    ("UNKNOWN", "DISPATCHED", "agent_gateway", True),
    ("UNKNOWN", "QUEUED", "service", True),
    ("UNKNOWN", "SUCCEEDED", "agent_gateway", True),
    ("EXECUTING", "SUCCEEDED", "agent_gateway", False),
    ("EXECUTING", "NO_OP", "agent_gateway", False),
    ("EXECUTING", "FAILED", "agent_gateway", False),
])
def test_denied_execution_transition_leaves_current_state_unchanged(current, target, actor, verified):
    state = ExecutionState(current)
    with pytest.raises(InvalidTransition):
        state = transition_execution(state, ExecutionState(target), Actor(actor), verified=verified)
    assert state == current


@pytest.mark.parametrize("current", ["SUCCEEDED", "FAILED", "NO_OP", "REJECTED", "CANCELLED", "EXPIRED"])
def test_terminal_execution_state_cannot_transition(current):
    for actor in Actor:
        for target in ExecutionState:
            with pytest.raises(InvalidTransition):
                transition_execution(ExecutionState(current), target, actor, verified=True, own_request=True)


def test_verified_mitigation_and_reversal_are_separate_from_execution():
    def move(current, target, actor, verified=False):
        return transition_mitigation(
            ActionType.BLOCK_IP, current, target, actor,
            execution_state=ExecutionState.SUCCEEDED, verified=verified,
        )

    inactive, active, pending, rolled_back, failed = MitigationState
    assert move(inactive, active, Actor.AGENT_GATEWAY, True) is active
    assert move(active, pending, Actor.RECONCILER) is pending
    assert move(active, pending, Actor.ADMINISTRATOR) is pending
    with pytest.raises(InvalidTransition):
        move(active, rolled_back, Actor.RECONCILER, True)
    with pytest.raises(InvalidTransition):
        move(pending, rolled_back, Actor.AGENT_GATEWAY)
    assert move(pending, failed, Actor.RECONCILER, True) is failed
    assert move(failed, pending, Actor.ADMINISTRATOR) is pending
    assert move(pending, rolled_back, Actor.AGENT_GATEWAY, True) is rolled_back
    with pytest.raises(InvalidTransition):
        move(rolled_back, active, Actor.RECONCILER, True)


@pytest.mark.parametrize("kind,execution", [
    (ActionType.KILL_PROCESS, ExecutionState.SUCCEEDED),
    (ActionType.UNBLOCK_IP, ExecutionState.SUCCEEDED),
    (ActionType.BLOCK_IP, ExecutionState.NO_OP),
    (ActionType.BLOCK_IP, ExecutionState.UNKNOWN),
])
def test_mitigation_requires_a_verified_successful_reversible_primary(kind, execution):
    with pytest.raises(InvalidTransition):
        transition_mitigation(
            kind, MitigationState.INACTIVE, MitigationState.ACTIVE,
            Actor.AGENT_GATEWAY, execution_state=execution, verified=True,
        )


@pytest.mark.parametrize("mode,actor,action", [
    ("automatic", "administrator", "block_ip"),
    ("Automatic", "administrator", "block_ip"),
    ("manual ", "administrator", "block_ip"),
    ("manual", " analyst", "block_ip"),
    ("manual", "viewer", "block_ip"),
    ("manual", "administrator", "shell"),
])
def test_initial_authorization_rejects_disabled_or_invalid_serialized_inputs(mode, actor, action):
    with pytest.raises(InvalidTransition):
        initial_execution_state(mode, actor, action_type=action)


def test_serialized_administrator_can_authorize_a_primary_manual_action():
    assert initial_execution_state(
        "manual", "administrator", action_type="block_ip", directly_authorized=True,
    ) is ExecutionState.APPROVED


@pytest.mark.parametrize("actor", [Actor.ANALYST, "analyst"])
def test_pending_request_cancellation_requires_analyst_ownership(actor):
    with pytest.raises(InvalidTransition, match="own pending"):
        transition_execution("PENDING_APPROVAL", "CANCELLED", actor)
    assert transition_execution(
        "PENDING_APPROVAL", "CANCELLED", actor, own_request=True,
    ) is ExecutionState.CANCELLED


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None, [], {}])
def test_authorization_and_verification_flags_require_booleans(value):
    with pytest.raises(InvalidTransition, match="directly_authorized must be a Boolean"):
        initial_execution_state(
            "manual", "administrator", action_type="block_ip", directly_authorized=value,
        )
    with pytest.raises(InvalidTransition, match="own_request must be a Boolean"):
        transition_execution("PENDING_APPROVAL", "CANCELLED", "analyst", own_request=value)
    with pytest.raises(InvalidTransition, match="verified must be a Boolean"):
        transition_execution("EXECUTING", "SUCCEEDED", "agent_gateway", verified=value)
    with pytest.raises(InvalidTransition, match="verified must be a Boolean"):
        transition_mitigation(
            "block_ip", "ROLLBACK_PENDING", "ROLLED_BACK", "agent_gateway",
            execution_state="SUCCEEDED", verified=value,
        )


def test_serialized_transition_requires_valid_actor_state_and_verification():
    with pytest.raises(InvalidTransition, match="invalid Actor"):
        transition_execution("EXECUTING", "SUCCEEDED", "agent", verified=True)
    with pytest.raises(InvalidTransition, match="invalid ExecutionState"):
        transition_execution("EXECUTING", "succeeded", "agent_gateway", verified=True)
    with pytest.raises(InvalidTransition, match="requires verification"):
        transition_execution("EXECUTING", "SUCCEEDED", "agent_gateway", verified=False)
    assert transition_execution(
        "EXECUTING", "SUCCEEDED", "agent_gateway", verified=True,
    ) is ExecutionState.SUCCEEDED
    with pytest.raises(InvalidTransition, match="requires verification"):
        transition_mitigation(
            "block_ip", "ROLLBACK_PENDING", "ROLLED_BACK", "agent_gateway",
            execution_state="SUCCEEDED", verified=False,
        )
    assert transition_mitigation(
        "block_ip", "ROLLBACK_PENDING", "ROLLED_BACK", "agent_gateway",
        execution_state="SUCCEEDED", verified=True,
    ) is MitigationState.ROLLED_BACK


@pytest.mark.parametrize("value", [DEVICE, str(DEVICE), str(DEVICE).upper(), DEVICE.hex])
@pytest.mark.parametrize("protected_id", [DEVICE, str(DEVICE).upper(), DEVICE.hex])
def test_equivalent_device_ids_get_the_same_protection(value, protected_id):
    with pytest.raises(ValueError, match="protected device"):
        validate_action(
            value, "scan_endpoint", "manual", {"profile": "quick"},
            protected=ProtectedTargets(devices=frozenset({protected_id})),
        )


@pytest.mark.parametrize("value", ["bad", " " + str(DEVICE), "{" + str(DEVICE) + "}", str(DEVICE) + "-", 1])
def test_malformed_device_identity_is_rejected_in_requests_and_policies(value):
    with pytest.raises(ValueError, match="device UUID"):
        ProtectedTargets(devices=frozenset({value}))
    with pytest.raises(ValueError, match="device UUID"):
        validate_action(value, "scan_endpoint", "manual", {"profile": "quick"})


def test_rollback_accepts_equivalent_device_uuid_formats():
    original = validate_action(DEVICE, "block_ip", "manual", {"ip": "8.8.8.8"}, duration_seconds=60)
    reversal = validate_action(DEVICE.hex, "unblock_ip", "manual", {"ip": "8.8.8.8"})
    assert reversal.device_id == DEVICE
    validate_rollback(original, reversal)


@pytest.mark.parametrize("path", [
    r"C:\Windows\System32\example.exe",
    r"c:/windows/System32/./EXAMPLE.EXE",
])
def test_windows_executable_aliases_are_protected(path):
    with pytest.raises(ValueError, match="protected resource"):
        validate_action(
            DEVICE, "kill_process", "manual", {**PROCESS, "executable": path},
            protected=ProtectedTargets(executables=frozenset({r"C:\Windows\System32\example.exe"})),
        )


@pytest.mark.parametrize("path", [
    r"C:\Windows\Temp\..\System32\example.exe",
    r"\\?\C:\Windows\System32\example.exe",
    r"\\.\C:\Windows\System32\example.exe",
    r"\\host\share\example.exe",
    r"C:\Windows\System32\EXAMPL~1.EXE",
    r"C:\Windows\System32\example.exe:stream",
    r"C:\Windows\System32\example.exe.",
    "C:\\Windows\\System32\\example.exe ",
    "/usr/bin/../bin/example",
])
def test_ambiguous_executable_paths_are_rejected_for_requests_and_policy(path):
    with pytest.raises(ValueError, match="executable path"):
        validate_action(DEVICE, "kill_process", "manual", {**PROCESS, "executable": path})
    with pytest.raises(ValueError, match="executable path"):
        validate_action(
            DEVICE, "kill_process", "manual", PROCESS,
            protected=ProtectedTargets(executables=frozenset({path})),
        )


def test_linux_executable_protection_preserves_case_and_normalizes_dot_segments():
    policy = ProtectedTargets(executables=frozenset({"/usr/bin/example"}))
    with pytest.raises(ValueError, match="protected resource"):
        validate_action(DEVICE, "kill_process", "manual", {
            **PROCESS, "executable": "/usr//bin/./example",
        }, protected=policy)
    allowed = validate_action(DEVICE, "kill_process", "manual", {
        **PROCESS, "executable": "/usr/bin/Example",
    }, protected=policy)
    assert allowed.parameters.executable == "/usr/bin/Example"


@pytest.mark.parametrize("primary,reverse,parameters,key", REVERSIBLE)
def test_operator_rollback_initiation_requires_an_administrator(primary, reverse, parameters, key):
    original = validate_action(DEVICE, primary, "manual", parameters, duration_seconds=60)
    reversal = validate_action(DEVICE, reverse, "manual", parameters)
    validate_rollback(original, reversal)
    for actor in ("analyst", "service", "reconciler", "agent_gateway"):
        with pytest.raises(InvalidTransition, match="rollback initiation requires an administrator"):
            initial_execution_state("manual", actor, action_type=reversal.action_type)
    assert initial_execution_state(
        "manual", "administrator", action_type=reversal.action_type,
    ) is ExecutionState.PENDING_APPROVAL
    assert initial_execution_state(
        "manual", "administrator", action_type=reversal.action_type, directly_authorized=True,
    ) is ExecutionState.APPROVED
