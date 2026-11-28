"""Opt-in lifecycle driver for synthetic endpoint tests, with no runtime wiring."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from threading import Lock
from typing import Protocol
from uuid import UUID

from app.response.domain import PRIMARY_ACTIONS, ActionSpec, ActionType

from .journal import (
    ExecutionJournal, JournalAuthorizationError, JournalConflict, JournalError, JournalState, LocalObservation,
)


class LifecycleResult(StrEnum):
    OBSERVATION_RECORDED = "OBSERVATION_RECORDED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    AUTHORIZATION_REJECTED = "AUTHORIZATION_REJECTED"
    CORRELATION_REJECTED = "CORRELATION_REJECTED"
    UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    BUSY = "BUSY"


@dataclass(frozen=True)
class SyntheticDelivery:
    """Fixture-provided correlation IDs. Only the journal can establish their binding."""

    action_id: UUID
    attempt_id: UUID
    wire: bytes = field(repr=False)


@dataclass(frozen=True)
class SyntheticAcknowledgement:
    action_id: UUID
    attempt_id: UUID


@dataclass(frozen=True)
class SyntheticInstruction:
    action_id: UUID
    attempt_id: UUID
    action: ActionSpec = field(repr=False)


class SyntheticAcknowledger(Protocol):
    def acknowledge(self, action_id: UUID, attempt_id: UUID) -> SyntheticAcknowledgement | None: ...


class SyntheticHandler(Protocol):
    def observe(self, instruction: SyntheticInstruction) -> LocalObservation: ...


def _valid_id(value: object) -> bool:
    return type(value) is UUID and value.int != 0


class SyntheticLifecycle:
    """Drive one signed receipt with trusted, inert test adapters supplied explicitly."""

    def __init__(self, journal: ExecutionJournal, acknowledger: SyntheticAcknowledger,
                 handlers: Mapping[ActionType, SyntheticHandler]) -> None:
        if (not isinstance(journal, ExecutionJournal) or not isinstance(handlers, Mapping)
                or not callable(getattr(acknowledger, "acknowledge", None))):
            raise ValueError("invalid synthetic lifecycle configuration")
        registry = dict(handlers)
        if any(type(action) is not ActionType or action not in PRIMARY_ACTIONS
               or not callable(getattr(handler, "observe", None)) for action, handler in registry.items()):
            raise ValueError("invalid synthetic lifecycle handler registry")
        self._journal = journal
        self._acknowledger = acknowledger
        self._handlers = registry
        self._busy = Lock()

    def process(self, delivery: SyntheticDelivery) -> LifecycleResult:
        if (type(delivery) is not SyntheticDelivery or not _valid_id(delivery.action_id)
                or not _valid_id(delivery.attempt_id) or type(delivery.wire) is not bytes):
            return LifecycleResult.CORRELATION_REJECTED
        if not self._busy.acquire(blocking=False):
            return LifecycleResult.BUSY
        try:
            return self._process(delivery)
        finally:
            self._busy.release()

    def _process(self, delivery: SyntheticDelivery) -> LifecycleResult:
        journal = self._journal
        try:
            if not journal.receive(delivery.wire):
                return LifecycleResult.DUPLICATE
        except JournalAuthorizationError:
            return LifecycleResult.AUTHORIZATION_REJECTED
        except JournalConflict:
            return LifecycleResult.CONFLICT
        except JournalError:
            return LifecycleResult.RECONCILIATION_REQUIRED

        ids = (delivery.action_id, delivery.attempt_id)
        digest = sha256(delivery.wire).hexdigest()
        try:
            received = self._instruction(ids, digest, JournalState.RECEIVED)
            if received is None:
                return LifecycleResult.CORRELATION_REJECTED
            handler = self._handlers.get(received.action.action_type)
            if handler is None:
                return LifecycleResult.UNSUPPORTED_ACTION
            if not journal.begin_acknowledgement(*ids) or self._instruction(ids, digest, JournalState.ACK_PENDING) is None:
                return LifecycleResult.RECONCILIATION_REQUIRED
            if not self._acknowledged(ids):
                return LifecycleResult.RECONCILIATION_REQUIRED
            if not journal.confirm_acknowledgement(*ids):
                return LifecycleResult.RECONCILIATION_REQUIRED

            claim = journal.claim_instruction(*ids, expected_digest=digest)
            if claim is None:
                return LifecycleResult.RECONCILIATION_REQUIRED
            try:
                observation = handler.observe(SyntheticInstruction(claim.action_id, claim.attempt_id, claim.action))
            except Exception:
                return LifecycleResult.RECONCILIATION_REQUIRED
            if type(observation) is not LocalObservation or not journal.record_outcome(*ids, observation):
                return LifecycleResult.RECONCILIATION_REQUIRED
            return LifecycleResult.OBSERVATION_RECORDED
        except JournalError:
            # A rejected operation can already have committed. Leave the record for reconciliation.
            return LifecycleResult.RECONCILIATION_REQUIRED

    def _instruction(self, ids: tuple[UUID, UUID], digest: str, state: JournalState) -> SyntheticInstruction | None:
        entry = self._journal.get(ids[0])
        if (entry is None or entry.digest != digest or entry.state is not state
                or (entry.authorization.action_id, entry.authorization.attempt_id) != ids):
            return None
        return SyntheticInstruction(*ids, entry.authorization.action)

    def _acknowledged(self, ids: tuple[UUID, UUID]) -> bool:
        try:
            ack = self._acknowledger.acknowledge(*ids)
        except Exception:
            return False
        return (type(ack) is SyntheticAcknowledgement and _valid_id(ack.action_id) and _valid_id(ack.attempt_id)
                and (ack.action_id, ack.attempt_id) == ids)
