"""Managed Linux lab attachment to the existing separately observed scan path."""

import asyncio
import os
from pathlib import Path
import sys


def main() -> int:
    if sys.platform != "linux" or not sys.flags.isolated or not sys.dont_write_bytecode or len(sys.argv) != 2:
        return 2
    role = sys.argv[1]
    if role not in {"agent", "observer", "observer-pin", "observer-check", "agent-check"}:
        return 2
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pwd

    from app.endpoint_agent.__main__ import _configuration, _load_credential, _run
    from app.endpoint_agent.client import AgentClient
    from app.endpoint_agent.config import AgentError
    from app.endpoint_agent.journal import ExecutionJournal
    from app.endpoint_agent.lab_scan_observer import (
        PILOT_CREDENTIAL, PILOT_DEVICE, _preflight, initialize_observer, inspect_observer, require_observer_ready, serve_once,
    )
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN, LabScanRuntime
    from app.endpoint_agent.managed_scan import ManagedObserverRuntime, ManagedScanRuntime
    from app.endpoint_agent.native_scan import ClamAVScan, ScanUnavailable, _protected_path
    from app.endpoint_agent.preflight import PreflightStatus, execution_preflight
    from app.endpoint_agent.runtime import AgentRuntime
    from app.endpoint_agent.transport import HttpsTransport
    from app.response.action_protocol import _parse_uuid
    from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE
    from app.response.lab_scan_receipt import PILOT_FIXTURE

    stage = "configuration"
    try:
        config = _configuration(os.environ)
        origin = os.environ.get("INTELSOC_RESPONSE_PILOT_ORIGIN")
        credential_id = os.environ.get("INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID")
        explicit_scope = origin is not None or credential_id is not None
        if explicit_scope:
            if origin != config.server_url or credential_id is None or config.device_id in {PILOT_DEVICE, WINDOWS_PILOT_DEVICE}:
                raise ValueError
            pinned_credential = _parse_uuid(credential_id)
            if pinned_credential == PILOT_CREDENTIAL:
                raise ValueError
        elif config.server_url != LAB_ORIGIN or config.device_id != PILOT_DEVICE:
            raise ValueError
        else:
            pinned_credential = PILOT_CREDENTIAL
        enabled = os.environ.get("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT") == "1"
        stage = "service_identity"
        agent_uid = pwd.getpwnam("intelsoc-response").pw_uid
        if role == "agent" and os.geteuid() == agent_uid and agent_uid > 0 and not enabled:
            stage = "heartbeat_credentials"
            _, credential = _load_credential(config)
            asyncio.run(_run(AgentRuntime(AgentClient(config, HttpsTransport(config)), credential)))
            return 0
        observer_uid = pwd.getpwnam("intelsoc-scan-observer").pw_uid
        if min(agent_uid, observer_uid) <= 0 or agent_uid == observer_uid:
            raise ValueError
        if role in {"observer-check", "agent-check"}:
            if not explicit_scope or enabled or any(os.environ.get(name) for name in (
                "INTELSOC_RESPONSE_SCAN_RELEASE_FILE", "INTELSOC_RESPONSE_SCAN_RECONCILIATION_FILE",
            )):
                raise ValueError
            if role == "observer-check":
                stage = "observer_preflight"
                if os.geteuid() != observer_uid:
                    raise ValueError
                pin = inspect_observer(Path("/var/lib/intelsoc-scan-observer"), agent_uid, config.trusted_keys)
                print(f"Observer static preflight passed. Public pin {pin}")
                return 0
            stage = "agent_preflight"
            if os.geteuid() != agent_uid:
                raise ValueError
            _preflight()
            store, credential = _load_credential(config)
            if credential is None or credential.identifier != pinned_credential:
                raise ValueError
            instance = _parse_uuid(os.environ["INTELSOC_RESPONSE_JOURNAL_INSTANCE"])
            journal_path = os.environ["INTELSOC_RESPONSE_JOURNAL_PATH"]
            action = _parse_uuid(os.environ["INTELSOC_RESPONSE_PILOT_ACTION"])
            client = AgentClient(config, HttpsTransport(config))
            result = asyncio.run(execution_preflight(client, store, credential, journal_path, instance))
            if result.status is not PreflightStatus.CHECKS_PASSED:
                print(f"Agent preflight status={result.status} timing={result.timing}", file=sys.stderr)
                return 2
            stage = "observer_readiness"
            require_observer_ready(action, observer_uid)
            print(f"Agent preflight passed. Timing uncertainty {result.uncertainty_ms} ms. Observer UID matched.")
            return 0
        if role == "observer-pin":
            # Explicit disposable provisioning only; never poll or start an observer here.
            stage = "observer_provisioning"
            if not explicit_scope or enabled or os.geteuid() != observer_uid:
                raise ValueError
            pin, public = initialize_observer(Path("/var/lib/intelsoc-scan-observer"), agent_uid)
            if config.trusted_keys.get(pin) is not None:
                raise ValueError
            print(f"Observer UID {observer_uid}\nObserver public pin {pin}\nObserver public key {public}")
            return 0
        if not enabled:
            raise ValueError
        stage = "pilot_scope"
        action = _parse_uuid(os.environ["INTELSOC_RESPONSE_PILOT_ACTION"])
        if role == "observer" and os.geteuid() == observer_uid:
            def observe(stop):
                serve_once(action, agent_uid, config.trusted_keys, Path("/var/lib/intelsoc-scan-observer"), stop=stop,
                           device_id=config.device_id, credential_id=pinned_credential)

            stage = "independent_observer"
            asyncio.run(_run(ManagedObserverRuntime(observe)))
            return 0
        if role != "agent" or os.geteuid() != agent_uid:
            raise ValueError
        stage = "execution_credentials"
        store, credential = _load_credential(config)
        if credential is None or credential.identifier != pinned_credential:
            raise ValueError
        stage = "durable_journal"
        instance = _parse_uuid(os.environ["INTELSOC_RESPONSE_JOURNAL_INSTANCE"])
        journal_path = os.environ.get("INTELSOC_RESPONSE_JOURNAL_PATH", "/var/lib/intelsoc-response/journal/scan.sqlite3")
        release_file = os.environ.get("INTELSOC_RESPONSE_SCAN_RELEASE_FILE")
        reconciliation_file = os.environ.get("INTELSOC_RESPONSE_SCAN_RECONCILIATION_FILE")
        if release_file is not None and reconciliation_file is not None:
            raise ValueError
        release = None
        if release_file is not None or reconciliation_file is not None:
            stage = "signed_scan_recovery"
            if explicit_scope:
                raise ValueError
            path, info = _protected_path(release_file or reconciliation_file, windows=False)
            if info.st_nlink != 1 or not 0 < info.st_size <= 2048:
                raise ValueError
            with Path(path).open("rb") as source:
                release = source.read(2049)
        journal = ExecutionJournal.reopen(journal_path, config, store, expected_instance_id=instance,
            scan_release=release if release_file is not None else None,
            scan_reconciliation=release if reconciliation_file is not None else None)
        stage = "managed_execution"
        adapter = ClamAVScan("/usr/bin/clamscan", PILOT_FIXTURE, "/var/lib/intelsoc-clamav")
        pilot = LabScanRuntime(config, journal, adapter, observer_uid=observer_uid, approved_action=action,
                               linux_credential_id=pinned_credential if explicit_scope else None,
                               lab_origin=origin if explicit_scope else LAB_ORIGIN)
        heartbeat = AgentRuntime(AgentClient(config, HttpsTransport(config)), credential)
        asyncio.run(_run(ManagedScanRuntime(pilot, heartbeat, credential, enabled=True)))
        return 0
    except (AgentError, OSError, ScanUnavailable, ValueError, KeyError) as error:
        reason = "runtime_dependency_unavailable" if isinstance(error, (OSError, ScanUnavailable)) else "precondition_rejected"
        print(f"Linux managed scan pilot stopped stage={stage} reason={reason}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
