"""Heartbeat-only runtime and bounded scheduling for future communications."""

import asyncio
from dataclasses import dataclass, field
import logging

from .client import AgentClient, CredentialRejected, RetryLater
from .config import AgentCredential, AgentError, ConfigurationError
from .timing import TimingTracker


log = logging.getLogger(__name__)


@dataclass
class RetrySchedule:
    interval: float
    maximum: float
    _delay: float = field(init=False)

    def __post_init__(self):
        if not 0 < self.interval <= self.maximum <= 300:
            raise ValueError("invalid response agent retry schedule")
        self._delay = self.interval

    def success(self) -> float:
        self._delay = self.interval
        return self._delay

    def failure(self, retry_after: int | None = None) -> float:
        self._delay = min(self._delay * 2, self.maximum)
        if retry_after is not None and 0 <= retry_after <= self.maximum:
            return max(self._delay, retry_after)
        return self._delay


class AgentRuntime:
    """Run heartbeat scheduling with production polling and execution disabled."""

    def __init__(self, client: AgentClient, credential: AgentCredential):
        if type(credential) is not AgentCredential:
            raise ConfigurationError("validated response agent credential is required")
        self._client = client
        self._credential = credential
        self._timing = TimingTracker() if client.config.timing_health else None

    async def run(self, stop: asyncio.Event) -> None:
        schedule = RetrySchedule(self._client.config.heartbeat_interval, self._client.config.max_backoff)
        log.info("Response agent heartbeat mode. Polling and native execution disabled.")
        while not stop.is_set():
            try:
                if self._timing is None:
                    await self._client.heartbeat(self._credential)
                else:
                    await self._client.heartbeat(self._credential, timing=self._timing)
            except CredentialRejected:
                log.warning("Response agent authentication rejected. Heartbeats stopped.")
                return
            except RetryLater as error:
                delay = schedule.failure(error.retry_after)
                log.warning("Response agent heartbeat deferred")
            except AgentError:
                delay = schedule.failure()
                log.warning("Response agent heartbeat failed")
            else:
                delay = schedule.success()

            if self._timing is not None:
                bounds = self._timing.bounds()
                width_ms = round((bounds.latest - bounds.earliest).total_seconds() * 1000) if bounds else None
                log.info("Response timing health device_id=%s status=%s uncertainty_width_ms=%s",
                         self._client.config.device_id, self._timing.health.value, width_ms)

            try:
                await asyncio.wait_for(stop.wait(), timeout=delay)
            except TimeoutError:
                continue
            return
