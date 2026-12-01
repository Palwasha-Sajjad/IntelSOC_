"""Managed loop for the existing explicitly scoped and independently observed scan pilot."""

import asyncio
import logging
from threading import Event

from .config import AgentCredential, ConfigurationError
from .journal import JournalError
from .lab_scan_runtime import LabScanRuntime, ScanStep
from .runtime import AgentRuntime


log = logging.getLogger(__name__)


class ManagedObserverRuntime:
    """Translate a service shutdown into a bounded observer wait without cancelling a scan."""

    def __init__(self, serve):
        self._serve = serve

    async def run(self, stop: asyncio.Event) -> None:
        shutdown = Event()
        if stop.is_set():
            return
        observer = asyncio.create_task(asyncio.to_thread(self._serve, shutdown))
        requested = asyncio.create_task(stop.wait())
        try:
            await asyncio.wait((observer, requested), return_when=asyncio.FIRST_COMPLETED)
        finally:
            shutdown.set()
            requested.cancel()
            await asyncio.gather(requested, return_exceptions=True)
            await observer


class ManagedScanRuntime:
    """Poll through the existing pilot only while the journal and observer permit it."""

    def __init__(self, pilot: LabScanRuntime, heartbeat: AgentRuntime, credential: AgentCredential, *, enabled=False):
        if (type(enabled) is not bool or type(pilot) is not LabScanRuntime or type(heartbeat) is not AgentRuntime
                or type(credential) is not AgentCredential or pilot._approved_action is None
                or credential.identifier != pilot._pilot_credential):
            raise ConfigurationError("managed execution requires an independently observed pilot scope")
        if (heartbeat._client.config is not pilot._client.config or heartbeat._credential != credential
                or pilot._defender_observer is not None and pilot._timing is None):
            raise ConfigurationError("managed execution identity or timing does not match the pilot")
        self._pilot = pilot
        self._heartbeat = heartbeat
        self._credential = credential
        self._enabled = enabled

    async def run(self, stop: asyncio.Event) -> None:
        """Drain an in-flight attempt on normal shutdown and never retry a delivery of uncertain state."""
        if self._enabled:
            while not stop.is_set():
                try:
                    if self._pilot._journal.has_unresolved_work(scan_successor_id=self._pilot._approved_action):
                        log.warning("Managed scan suspended: unresolved journal work")
                        break
                except JournalError:
                    log.warning("Managed scan suspended: journal unavailable")
                    break
                result = await self._pilot.run_once(self._credential, stop=stop)
                if result is not ScanStep.NO_DELIVERY:
                    log.info("Managed scan polling ended status=%s", result)
                    break
                try:
                    # Each scoped poll samples time, advertises readiness and withdraws it.
                    config = self._pilot._client.config
                    await asyncio.wait_for(stop.wait(), timeout=max(config.poll_interval, config.heartbeat_interval))
                except TimeoutError:
                    continue
        if not stop.is_set():
            await self._heartbeat.run(stop)
