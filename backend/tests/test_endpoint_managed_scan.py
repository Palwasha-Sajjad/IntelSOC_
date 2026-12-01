"""Verify the opt-in polling supervisor using inert transports and a disposable journal."""

from asyncio import Event, create_task, to_thread
from threading import Event as ThreadEvent
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.endpoint_agent.journal import JournalState
from app.endpoint_agent.lab_scan_runtime import LabScanRuntime, ScanStep
from app.endpoint_agent.managed_scan import ManagedObserverRuntime, ManagedScanRuntime
from app.endpoint_agent.runtime import AgentRuntime
from test_endpoint_agent import run
from test_endpoint_journal import persisted, profile, credential, setup, signing


def _compose(saved, *, enabled=False):
    client = SimpleNamespace(config=saved.config)
    credential = saved.credentials.current
    heartbeat = AgentRuntime(client, credential)
    heartbeat.run = AsyncMock()
    pilot = LabScanRuntime.__new__(LabScanRuntime)
    pilot._client = client
    pilot._journal = saved.reopen()
    pilot._approved_action = saved.ids[0]
    pilot._pilot_credential = credential.identifier
    pilot._defender_observer = None
    pilot._timing = None
    pilot.run_once = AsyncMock()
    return ManagedScanRuntime(pilot, heartbeat, credential, enabled=enabled), pilot, heartbeat


def test_disabled_managed_execution_uses_only_heartbeat(persisted):
    managed, pilot, heartbeat = _compose(persisted)
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_not_awaited()
    heartbeat.run.assert_awaited_once_with(stop)


@pytest.mark.parametrize("phase", [JournalState.ACK_PENDING, JournalState.EXECUTING, JournalState.REPORTED])
def test_restart_never_retries_unresolved_work(persisted, phase):
    persisted.establish(phase)
    saved = persisted.path.read_bytes()
    managed, pilot, heartbeat = _compose(persisted, enabled=True)
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_not_awaited()
    heartbeat.run.assert_awaited_once_with(stop)
    assert persisted.path.read_bytes() == saved


@pytest.mark.parametrize("result", [ScanStep.RECONCILIATION_REQUIRED, ScanStep.VERIFIED_REPORTED, ScanStep.UNAVAILABLE])
def test_supervisor_performs_no_further_poll_after_terminal_or_uncertain_result(persisted, result):
    managed, pilot, heartbeat = _compose(persisted, enabled=True)
    pilot.run_once.return_value = result
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_awaited_once_with(persisted.credentials.current, stop=stop)
    heartbeat.run.assert_awaited_once_with(stop)


def test_no_new_poll_after_supervisor_stop(persisted):
    managed, pilot, heartbeat = _compose(persisted, enabled=True)

    async def example():
        stop = Event()

        async def no_delivery(*args, **kwargs):
            stop.set()
            return ScanStep.NO_DELIVERY

        pilot.run_once.side_effect = no_delivery
        await managed.run(stop)

    run(example())
    pilot.run_once.assert_awaited_once()
    heartbeat.run.assert_not_awaited()


def test_managed_observer_stop_drains_the_independent_listener():
    ready = ThreadEvent()
    drained = ThreadEvent()

    def listen(stop):
        ready.set()
        assert stop.wait(timeout=4)
        drained.set()

    async def drive():
        shutdown = Event()
        service = create_task(ManagedObserverRuntime(listen).run(shutdown))
        assert await to_thread(ready.wait, 3)
        shutdown.set()
        await service

    run(drive())
    assert drained.is_set()
