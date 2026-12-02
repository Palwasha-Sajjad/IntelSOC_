"""Explicit Windows lab observer and one-shot agent. The SCM heartbeat entry stays separate."""

import argparse
from asyncio import run
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
from uuid import UUID


PILOT_DATA = Path(r"C:\ProgramData\IntelSOC-Response-Pilot")
FIXTURE = PILOT_DATA / "defender-fixture" / "fixture.txt"
FIXTURE_BYTES = b"IntelSOC Windows Defender pilot fixture.\r\n"
FIXTURE_SHA256 = sha256(FIXTURE_BYTES).hexdigest()
CLAIMS = PILOT_DATA / "defender-observer"
JOURNAL = PILOT_DATA / "defender-journal" / "attempts.sqlite3"
HANDOFF_HASH = "f20a1befa90c59528b6bd69b4cf177ab963e4b87435a425c31abde9dbf07c473"


def main() -> int:
    if (sys.platform != "win32" or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode
            or Path(sys.executable).resolve() != Path(sys._base_executable).resolve()):
        return 2
    root = Path(__file__).resolve().parent
    dependencies = root / "dependencies"
    if not dependencies.is_dir() or dependencies.resolve() != dependencies:
        return 2
    sys.path[:0] = [str(root), str(dependencies)]

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.endpoint_agent.__main__ import _configuration, _load_credential
    from app.endpoint_agent.client import AgentClient
    from app.endpoint_agent.config import AgentError
    from app.endpoint_agent.journal import ExecutionJournal
    from app.endpoint_agent.lab_defender_observer import _fixture_digest, _latest_record_id, _process_sid, _system_directory
    from app.endpoint_agent.lab_defender_observer import DefenderObservationError, DefenderObserverTiming, observe_defender_scan
    from app.endpoint_agent.lab_defender_pipe import DefenderObserverPipe, DefenderPipeError, claim_once, serve_defender_observer
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN, LabScanRuntime, ScanStep
    from app.endpoint_agent.native_scan import DefenderScan, _protected_path
    from app.endpoint_agent.protected_storage import verify_windows_private_storage
    from app.endpoint_agent.timing import TimingTracker
    from app.endpoint_agent.transport import HttpsTransport
    from app.response.action_protocol import _encode_base64url, _parse_uuid
    from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE, _SID
    from app.response.lab_scan_receipt import DISPOSABLE_SCAN_DENIED_DEVICES

    def configuration():
        config = _configuration(os.environ)
        if not disposable:
            if config.server_url != LAB_ORIGIN or config.device_id != WINDOWS_PILOT_DEVICE:
                raise ValueError
        elif (config.server_url != origin or origin == LAB_ORIGIN
              or config.device_id in DISPOSABLE_SCAN_DENIED_DEVICES
              or args.credential_id != _parse_uuid(os.environ["INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID"])
              or args.action != _parse_uuid(os.environ["INTELSOC_RESPONSE_PILOT_ACTION"])):
            raise ValueError
        return config

    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("mode", choices=("observer-pin", "observer", "initialize-journal", "timing-check", "scan",
                                        "managed-scan-service", "managed-observer-service", "observer-check", "agent-check"))
    parser.add_argument("--observer-sid")
    parser.add_argument("--agent-sid")
    parser.add_argument("--defender")
    parser.add_argument("--action", type=UUID)
    parser.add_argument("--credential-id", type=UUID)
    parser.add_argument("--journal-instance", type=UUID)
    parser.add_argument("--observer-wait-seconds", type=int)
    parser.add_argument("--authenticated-timing", action="store_true")
    args = parser.parse_args(sys.argv[1:])
    if args.observer_wait_seconds is not None and (
        args.mode not in {"observer", "managed-observer-service"} or not 1 <= args.observer_wait_seconds <= 600
    ):
        parser.error("--observer-wait-seconds is for observer mode and must be between 1 and 600")
    if args.authenticated_timing and args.mode not in {"observer", "scan", "managed-scan-service", "managed-observer-service"}:
        parser.error("--authenticated-timing requires coordinated observer and scan modes")
    stage = "local identity"
    try:
        disposable = os.environ.get("INTELSOC_RESPONSE_DISPOSABLE_WINDOWS_SCAN") == "1"
        origin = os.environ["INTELSOC_RESPONSE_PILOT_ORIGIN"] if disposable else LAB_ORIGIN
        readonly_check = args.mode in {"observer-check", "agent-check"}
        if disposable and args.mode in {"observer", "scan", "managed-scan-service", "managed-observer-service"}:
            if not args.authenticated_timing:
                raise ValueError
        if readonly_check and os.environ.get("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT") == "1":
            raise ValueError
        if args.mode == "managed-scan-service" and os.environ.get("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT") != "1":
            from app.endpoint_agent.runtime import AgentRuntime
            from app.endpoint_agent.windows_service import MANAGED_SCAN_SERVICE_NAME, run_windows_service

            stage = "disabled managed service configuration"
            config = configuration()

            def heartbeat():
                _, credential = _load_credential(config)
                return AgentRuntime(AgentClient(config, HttpsTransport(config)), credential)

            return run_windows_service(heartbeat, service_name=MANAGED_SCAN_SERVICE_NAME)

        system = _system_directory()
        active_sid = _process_sid(system)
        is_observer = args.mode in {"observer", "observer-pin", "managed-observer-service", "observer-check"}
        if args.mode != "timing-check" and (
            not _SID.fullmatch(args.observer_sid or "") or not _SID.fullmatch(args.agent_sid or "")
            or args.observer_sid == args.agent_sid or not args.defender
            or active_sid != (args.observer_sid if is_observer else args.agent_sid)
        ):
            raise ValueError
        if readonly_check or disposable:
            stage = "provisioned lab configuration"
            config = configuration()
        adapter = DefenderScan(args.defender, str(FIXTURE))
        if is_observer:
            stage = "protected observer directory"
            protected_directory, _ = _protected_path(str(CLAIMS), windows=True, directory=True)
            directory = Path(protected_directory)
            if disposable or args.mode == "observer-check":
                verify_windows_private_storage(directory, directory=True)
            stage = "Defender executable and fixture paths"
            adapter.command()
            stage = "protected fixture hash"
            if _fixture_digest(FIXTURE) != FIXTURE_SHA256:
                raise ValueError
            stage = "Defender Operational event log"
            _latest_record_id(system)
            stage = "verified enrollment DPAPI helper"
            handoff = root / "enroll-handoff.py"
            if sha256(handoff.read_bytes()).hexdigest() != HANDOFF_HASH:
                raise ValueError
            dpapi = runpy.run_path(str(handoff))["dpapi"]
            key_file = directory / "observer-key.dpapi"
            stage = "protected observer key path"
            if args.mode == "observer-pin" and not key_file.exists():
                stage = "protected observer key creation"
                key = Ed25519PrivateKey.generate()
                protected_key = dpapi(key.private_bytes_raw(), True)
                with key_file.open("xb") as handle:
                    handle.write(protected_key)
                    handle.flush()
                    os.fsync(handle.fileno())
            stage = "protected observer key read and DPAPI unseal"
            _protected_path(str(key_file), windows=True)
            if disposable or args.mode == "observer-check":
                verify_windows_private_storage(key_file)
            with key_file.open("rb") as handle:
                blob = handle.read(8193)
            if not 0 < len(blob) <= 8192:
                raise ValueError
            key = Ed25519PrivateKey.from_private_bytes(dpapi(blob, False))
            if args.mode in {"observer-pin", "observer-check"}:
                public = key.public_key().public_bytes_raw()
                if args.mode == "observer-check" and config.trusted_keys.get(sha256(public).hexdigest()) is not None:
                    raise ValueError
                print(json.dumps({"observer_key_id": sha256(public).hexdigest(), "observer_public_key": _encode_base64url(public),
                                  "fixture_sha256": FIXTURE_SHA256}))
                return 0

        stage = "provisioned lab configuration"
        if not (readonly_check or disposable):
            config = configuration()
        if args.mode in {"observer", "managed-observer-service"}:
            stage = "observer handoff"
            if not args.action or not args.credential_id:
                raise ValueError
            timing = DefenderObserverTiming(args.credential_id) if args.authenticated_timing else None

            def observe(wire):
                return observe_defender_scan(wire, action_id=args.action, credential_id=args.credential_id,
                                             action_trust=config.trusted_keys, observer_key=key, observer_sid=active_sid,
                                             agent_sid=args.agent_sid, adapter=adapter, fixture_sha256=FIXTURE_SHA256,
                                             claim_once=lambda action: claim_once(directory, action), timing=timing,
                                             device_id=config.device_id)

            def serve(stop=None):
                serve_defender_observer(args.action, args.observer_sid, args.agent_sid, observe,
                                        wait_seconds=args.observer_wait_seconds or 90,
                                        timing_challenge=timing.begin if timing is not None else None, stop=stop)

            if args.mode == "managed-observer-service":
                from app.endpoint_agent.managed_scan import ManagedObserverRuntime
                from app.endpoint_agent.windows_service import DEFENDER_OBSERVER_SERVICE_NAME, run_windows_service

                if timing is None or os.environ.get("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT") != "1":
                    raise ValueError

                def require_observer_identity():
                    if _process_sid(system) != args.observer_sid:
                        raise ValueError

                return run_windows_service(lambda: ManagedObserverRuntime(serve),
                                           service_name=DEFENDER_OBSERVER_SERVICE_NAME,
                                           observer_identity=require_observer_identity)
            serve()
            return 0

        stage = "existing agent credential and journal"
        if args.mode == "agent-check":
            from app.endpoint_agent.windows_service import _validate_identity

            _validate_identity()
            if not args.journal_instance or not args.action:
                raise ValueError
        store, credential = _load_credential(config)
        if credential is None or args.credential_id != credential.identifier:
            raise ValueError
        if args.mode == "timing-check":
            stage = "authenticated heartbeat timing"
            tracker = TimingTracker()
            run(AgentClient(config, HttpsTransport(config)).heartbeat(credential, timing=tracker))
            bounds = tracker.bounds()
            print(json.dumps({"timing": tracker.health.value,
                              "uncertainty_ms": round((bounds.latest - bounds.earliest).total_seconds() * 1000)
                              if bounds else None}))
            return 0 if bounds is not None else 2
        if disposable:
            stage = "protected journal storage"
            _protected_path(str(JOURNAL.parent), windows=True, directory=True)
            verify_windows_private_storage(JOURNAL.parent, directory=True)
            if args.mode != "initialize-journal":
                _protected_path(str(JOURNAL), windows=True)
                verify_windows_private_storage(JOURNAL)
        if args.mode == "initialize-journal":
            print("JournalInstance=" + str(ExecutionJournal.initialize(JOURNAL, config, store).instance_id))
            return 0
        if not args.journal_instance or not args.action:
            raise ValueError
        if args.mode == "agent-check":
            from app.endpoint_agent.preflight import PreflightStatus, execution_preflight

            stage = "agent execution preflight"
            adapter.command()
            client = AgentClient(config, HttpsTransport(config))
            checked = run(execution_preflight(client, store, credential, str(JOURNAL), args.journal_instance))
            if checked.status is not PreflightStatus.CHECKS_PASSED:
                print(f"Agent preflight status={checked.status} timing={checked.timing}", file=sys.stderr)
                return 2
            stage = "SID-restricted observer readiness"
            DefenderObserverPipe(args.action, args.observer_sid).ready(authenticated_timing=True)
            print(json.dumps({"status": checked.status, "timing": checked.timing,
                              "uncertainty_ms": checked.uncertainty_ms, "observer_ready": True}))
            return 0
        timing = TimingTracker() if args.authenticated_timing else None
        journal = ExecutionJournal.reopen(JOURNAL, config, store, expected_instance_id=args.journal_instance,
                                          timing=timing.bounds if timing is not None else None)
        stage = "one-shot runtime"
        runtime = LabScanRuntime(config, journal, adapter, approved_action=args.action,
                                 defender_observer=DefenderObserverPipe(args.action, args.observer_sid),
                                 defender_credential_id=credential.identifier, timing=timing,
                                 lab_origin=origin, disposable_windows=disposable)
        if args.mode == "managed-scan-service":
            stage = "managed pilot service"
            from app.endpoint_agent.managed_scan import ManagedScanRuntime
            from app.endpoint_agent.runtime import AgentRuntime
            from app.endpoint_agent.windows_service import MANAGED_SCAN_SERVICE_NAME, run_windows_service

            if timing is None or config.request_timeout > 10:
                raise ValueError
            heartbeat = AgentRuntime(AgentClient(config, HttpsTransport(config)), credential)
            managed = ManagedScanRuntime(runtime, heartbeat, credential,
                                         enabled=os.environ.get("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT") == "1")
            return run_windows_service(lambda: managed, service_name=MANAGED_SCAN_SERVICE_NAME)
        result = run(runtime.run_once(credential))
        print(result)
        return 0 if result is ScanStep.VERIFIED_REPORTED else 2
    except DefenderObservationError as error:
        print(f"defender_observer stage={error.stage} reason={error.reason} scanner_exit={error.scanner_exit} "
              f"event_count={error.event_count} system_code={error.system_code}", file=sys.stderr)
        return 2
    except DefenderPipeError as error:
        print(f"defender_observer stage=pipe reason={error.code}", file=sys.stderr)
        return 2
    except (AgentError, OSError, KeyError, TypeError, ValueError) as error:
        category = "runtime_dependency_unavailable" if isinstance(error, OSError) else "precondition_rejected"
        print(f"Windows Defender pilot stopped stage={stage} reason={category}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
