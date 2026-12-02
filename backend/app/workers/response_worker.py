"""Queue authorized responses and reconcile lifecycle deadlines in PostgreSQL."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import logging
import math
import os
import signal
from threading import Event
from uuid import UUID

from psycopg import Connection, connect as open_postgres
from psycopg.pq import Conninfo

from app.response.execution import ResponseExecutionService
from app.response.persistence import ResponseRepository
from app.response.service import (
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError, response_transaction,
)


log = logging.getLogger(__name__)


@dataclass(frozen=True)
class WorkerSettings:
    batch_size: int = 25
    poll_seconds: float = 2.0
    max_backoff_seconds: float = 30.0

    def __post_init__(self):
        if type(self.batch_size) is not int or not 1 <= self.batch_size <= 100:
            raise ValueError("response worker batch size must be an integer from 1 to 100")
        for interval in (self.poll_seconds, self.max_backoff_seconds):
            if type(interval) not in {int, float} or not 0.1 <= interval <= 300 or not math.isfinite(interval):
                raise ValueError("response worker intervals must be from 0.1 to 300 seconds")
        if self.max_backoff_seconds < self.poll_seconds:
            raise ValueError("response worker maximum backoff must be at least the polling interval")

    @classmethod
    def from_environment(cls):
        try:
            return cls(
                batch_size=int(os.getenv("RESPONSE_WORKER_BATCH_SIZE", "25")),
                poll_seconds=float(os.getenv("RESPONSE_WORKER_POLL_SECONDS", "2")),
                max_backoff_seconds=float(os.getenv("RESPONSE_WORKER_MAX_BACKOFF_SECONDS", "30")),
            )
        except (ValueError, OverflowError):
            raise ValueError("invalid response worker configuration") from None


class WorkLane(StrEnum):
    QUEUE = "queue"
    ACTION_EXPIRY = "action_expiry"
    LEASE_EXPIRY = "lease_expiry"


@dataclass(frozen=True)
class WorkItem:
    boundary: datetime
    action_id: UUID
    attempt_id: UUID | None

    @property
    def position(self) -> tuple[datetime, UUID]:
        return self.boundary, self.attempt_id if self.attempt_id is not None else self.action_id


_QUERIES = {
    WorkLane.QUEUE: ("""
        SELECT a.execution_deadline AS boundary, a.action_id, NULL::uuid AS attempt_id
        FROM public.response_actions AS a
        JOIN public.response_approvals AS p USING (action_id)
        JOIN public.registered_devices AS d ON d.device_id = a.device_id
        WHERE a.execution_state = 'APPROVED' AND a.execution_deadline > %s
          AND a.authorization_mode IN ('manual', 'approval_based') AND a.original_action_id IS NULL
          AND p.decision = 'approved' AND p.actor_user_id IS NOT NULL
          AND p.decided_at >= a.created_at
          AND (p.actor_type = 'administrator' OR (
              p.actor_type = 'analyst' AND EXISTS (
                  SELECT 1 FROM public.response_policies AS policy
                  WHERE policy.singleton AND policy.revision = p.authorization_policy_revision
              )
          ))
          AND d.status = 'active' AND d.platform IN ('windows', 'linux')
    """, "a.execution_deadline", "a.action_id"),
    WorkLane.ACTION_EXPIRY: ("""
        SELECT a.execution_deadline AS boundary, a.action_id, NULL::uuid AS attempt_id
        FROM public.response_actions AS a
        WHERE a.execution_state IN ('PENDING_APPROVAL', 'APPROVED', 'QUEUED') AND a.execution_deadline <= %s
    """, "a.execution_deadline", "a.action_id"),
    WorkLane.LEASE_EXPIRY: ("""
        SELECT a.created_at AS boundary, a.action_id, a.attempt_id
        FROM public.response_execution_attempts AS a
        WHERE a.state IN ('RESERVED', 'DISPATCHED', 'EXECUTING') AND a.lease_expires_at <= %s
    """, "a.created_at", "a.attempt_id"),
}


class WorkerRepository(ResponseRepository):
    def candidates(
        self, lane: WorkLane, cutoff: datetime, after: tuple[datetime, UUID] | None, limit: int,
    ) -> list[WorkItem]:
        query, boundary, identifier = _QUERIES[lane]
        # New records wait for the next sweep. Existing actions have immutable
        # deadlines, while attempts use creation time because leases can renew.
        query += " AND a.created_at < %s"
        parameters = (cutoff, cutoff)
        if after is not None:
            query += f" AND ({boundary}, {identifier}) > (%s, %s)"
            parameters += after
        query += f" ORDER BY {boundary}, {identifier} LIMIT %s"
        return [WorkItem(**row) for row in self.cursor.execute(query, (*parameters, limit)).fetchall()]


@dataclass
class CycleResult:
    queued: int = 0
    expired_actions: int = 0
    reconciled_leases: int = 0
    deferred: int = 0
    invalid_records: int = 0
    storage_failures: int = 0


class ResponseWorker:
    def __init__(self, settings: WorkerSettings = WorkerSettings(), *, connect: Callable[[], Connection]):
        if not callable(connect):
            raise TypeError("a response worker connection factory is required")
        self.settings = settings
        self._connect = connect
        self._service = ResponseExecutionService(connect=connect)
        self._positions: dict[WorkLane, tuple[datetime, UUID]] = {}
        self._cutoffs: dict[WorkLane, datetime] = {}

    def _discover(self, lane: WorkLane) -> list[WorkItem]:
        cutoff = self._cutoffs.get(lane)
        with response_transaction(self._connect, WorkerRepository) as (_, repo):
            repo.cursor.execute("SET LOCAL lock_timeout = '5s'")
            repo.cursor.execute("SET LOCAL statement_timeout = '10s'")
            if cutoff is None:
                cutoff = repo.now()
            items = repo.candidates(lane, cutoff, self._positions.get(lane), self.settings.batch_size)
        self._cutoffs[lane] = cutoff
        return items

    def process_cycle(self, stop: Event | None = None) -> CycleResult:
        """Attempt a bounded page per lane, committing each record independently."""
        result = CycleResult()
        for lane in WorkLane:
            if stop is not None and stop.is_set():
                break
            try:
                items = self._discover(lane)
            except (ResponseStorageError, OSError):
                result.storage_failures += 1
                continue
            except (TypeError, ValueError, OverflowError):
                # A malformed discovery page must not stop the other lifecycle
                # lanes. Keep the previous cursor so no work is silently lost.
                result.invalid_records += 1
                continue
            for item in items:
                if stop is not None and stop.is_set():
                    return result
                self._positions[lane] = item.position
                try:
                    if lane is WorkLane.QUEUE:
                        self._service.queue(item.action_id)
                        result.queued += 1
                    elif lane is WorkLane.ACTION_EXPIRY:
                        self._service.expire_action(item.action_id)
                        result.expired_actions += 1
                    else:
                        self._service.expire_lease(item.action_id, item.attempt_id)
                        result.reconciled_leases += 1
                except (ResponseConflict, ResponseForbidden, ResponseNotFound):
                    result.deferred += 1
                except (ResponseStorageError, OSError):
                    result.storage_failures += 1
                except (TypeError, ValueError, OverflowError):
                    result.invalid_records += 1
            if len(items) < self.settings.batch_size:
                self._positions.pop(lane, None)
                self._cutoffs.pop(lane, None)
        return result

    def run(self, stop: Event) -> None:
        delay = self.settings.poll_seconds
        while not stop.is_set():
            result = self.process_cycle(stop)
            if result.storage_failures:
                log.warning("Response cycle encountered %d storage failures", result.storage_failures)
                delay = min(delay * 2, self.settings.max_backoff_seconds)
            else:
                delay = self.settings.poll_seconds
            if result.invalid_records:
                log.warning("Response cycle skipped %d invalid records", result.invalid_records)
            if result.queued or result.expired_actions or result.reconciled_leases:
                log.info("Response cycle queued=%d expired_actions=%d reconciled_leases=%d",
                         result.queued, result.expired_actions, result.reconciled_leases)
            if stop.wait(delay):
                break


class WorkerConnectionConfigurationError(RuntimeError):
    """The worker cannot safely open its configured PostgreSQL connection."""


def _configured_connection() -> Callable[[], Connection]:
    """Create a worker connection factory from explicit, validated settings."""
    options = {name: os.environ["POSTGRES_" + env] for name, env in (
        ("host", "HOST"), ("port", "PORT"), ("dbname", "DB"), ("user", "USER"), ("password", "PASSWORD"),
    )}
    if not all(value.strip() for value in options.values()):
        raise ValueError
    if not all(host.strip() for host in options["host"].split(",")):
        raise ValueError
    port = int(options["port"])
    if not 1 <= port <= 65535:
        raise ValueError

    explicit = options | {"port": port, "connect_timeout": 5}
    # Parsing an empty string enumerates parameter names without loading defaults
    # or service files. Some file selectors and the legacy TLS setting are separate.
    blocked = {"PGSERVICEFILE", "PGSYSCONFDIR", "PGREQUIRESSL"}
    blocked.update(
        option.envvar.decode("ascii") for option in Conninfo.parse(b"")
        if option.envvar and option.keyword.decode("ascii") not in explicit
    )

    def require_clean_environment() -> None:
        if not blocked.isdisjoint(os.environ):
            raise WorkerConnectionConfigurationError("conflicting PostgreSQL connection environment")

    def connect() -> Connection:
        require_clean_environment()
        return open_postgres(**explicit)

    require_clean_environment()
    return connect


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    try:
        settings = WorkerSettings.from_environment()
        connect = _configured_connection()
    except (KeyError, ValueError, OverflowError, WorkerConnectionConfigurationError):
        log.error("Invalid response worker or PostgreSQL configuration")
        return 2

    stop = Event()

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    log.info("IntelSOC response worker started")
    try:
        ResponseWorker(settings, connect=connect).run(stop)
    except WorkerConnectionConfigurationError:
        log.error("Invalid response worker or PostgreSQL configuration")
        return 2
    except KeyboardInterrupt:
        pass
    log.info("IntelSOC response worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
