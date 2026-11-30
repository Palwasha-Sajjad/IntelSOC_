"""Admission and exact owned-rule selection for native IP block adapters."""

from dataclasses import dataclass, replace
from uuid import UUID

from app.response.domain import (
    ActionSpec, ActionType, AuthorizationMode, IPParameters, ProtectedTargets, canonical_ip,
    validate_action, validate_rollback,
)


class IPBlockRejected(ValueError):
    """The requested change or independently read rule does not match its scope."""


@dataclass(frozen=True)
class IPBlockRule:
    name: str
    remote_address: str
    direction: str
    enabled: bool
    blocks_traffic: bool


def owned_ip_block_rules(action_id: UUID, block: ActionSpec) -> tuple[IPBlockRule, IPBlockRule]:
    """Derive stable inbound and outbound identities for a single exact host."""
    if (type(action_id) is not UUID or not action_id.int or type(block) is not ActionSpec
            or block.action_type is not ActionType.BLOCK_IP or type(block.parameters) is not IPParameters):
        raise IPBlockRejected("invalid IP block rule identity")
    address = canonical_ip(block.parameters.ip)
    remote = f"{address}/{address.max_prefixlen}"
    name = "intelsoc_response_" + action_id.hex
    return (IPBlockRule(name + "_in", remote, "inbound", True, True),
            IPBlockRule(name + "_out", remote, "outbound", True, True))


def admit_ip_block(action_id: UUID, block: ActionSpec, *, protected: ProtectedTargets,
                   management: ProtectedTargets) -> tuple[IPBlockRule, IPBlockRule]:
    """Require a provisioned management network set and revalidate exact target scope locally."""
    if (type(block) is not ActionSpec or block.mode not in {AuthorizationMode.MANUAL, AuthorizationMode.APPROVAL_BASED}
            or type(protected) is not ProtectedTargets or type(management) is not ProtectedTargets
            or not management.networks):
        raise IPBlockRejected("IP block admission requires human authorization and management protections")
    rules = owned_ip_block_rules(action_id, block)
    combined = replace(protected, networks=protected.networks + management.networks,
                       devices=protected.devices | management.devices)
    try:
        validated = validate_action(block.device_id, ActionType.BLOCK_IP, block.mode, block.parameters.model_dump(),
                                    duration_seconds=block.duration_seconds, protected=combined)
    except (TypeError, ValueError):
        raise IPBlockRejected("IP block target is invalid or protected") from None
    if validated != block:
        raise IPBlockRejected("IP block fields do not match the canonical target")
    return rules


def verify_ip_block_rules(expected: tuple[IPBlockRule, IPBlockRule], observed: tuple[IPBlockRule, ...]) -> bool:
    """Require both exact owned selectors in a trusted, normalized native inventory."""
    if (type(expected) is not tuple or len(expected) != 2 or type(observed) is not tuple
            or any(type(rule) is not IPBlockRule for rule in (*expected, *observed))):
        return False
    for rule in expected:
        matches = tuple(candidate for candidate in observed if candidate.name == rule.name)
        if matches != (rule,):
            return False
    return True


def select_ip_reversal(original_id: UUID, original: ActionSpec, reversal: ActionSpec,
                       observed: tuple[IPBlockRule, ...]) -> tuple[IPBlockRule, IPBlockRule]:
    """Select only exact prior rules. This local check does not issue reversal authorization."""
    if type(reversal) is not ActionSpec or reversal.mode not in {AuthorizationMode.MANUAL, AuthorizationMode.APPROVAL_BASED}:
        raise IPBlockRejected("reversal requires human authorization")
    expected = owned_ip_block_rules(original_id, original)
    try:
        validate_rollback(original, reversal)
    except ValueError:
        raise IPBlockRejected("reversal does not match the original action") from None
    if not verify_ip_block_rules(expected, observed):
        raise IPBlockRejected("the independently observed rules do not match the original action")
    return expected
