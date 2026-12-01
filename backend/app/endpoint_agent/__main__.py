"""Validate endpoint provisioning, explicitly enroll, or send heartbeats."""

import argparse
import asyncio
from dataclasses import asdict
from getpass import GetPassWarning, getpass
import json
import logging
import os
import signal
import sys
import warnings

from .client import AgentClient, EnrollmentUncertain
from .config import AgentConfig, AgentError, ConfigurationError, _local_ca_path, detect_platform
from .runtime import AgentRuntime
from .storage import open_credential_store
from .transport import HttpsTransport
from .trust import load_public_keys


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid response agent arguments. Use --help.\n")


async def _run(runtime: AgentRuntime) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    previous = signal.signal(signal.SIGTERM, lambda *_: loop.call_soon_threadsafe(stop.set))
    try:
        await runtime.run(stop)
    finally:
        signal.signal(signal.SIGTERM, previous)


def _configuration(values) -> AgentConfig:
    prefix = "INTELSOC_RESPONSE_"
    try:
        _local_ca_path(values[prefix + "CA_FILE"])
        keys = load_public_keys(
            values[prefix + "TRUSTED_KEYS_FILE"], values[prefix + "TRUSTED_KEYS_SHA256"],
            values[prefix + "TRUSTED_KEY_FINGERPRINTS"],
        )
        return AgentConfig.from_environment(values, public_keys=keys)
    except (KeyError, TypeError, ValueError):
        raise ConfigurationError("invalid endpoint provisioning") from None


def _load_credential(config: AgentConfig):
    store = open_credential_store(config, os.environ.get("INTELSOC_RESPONSE_CREDENTIAL_DIR"))
    return store, store.load(config.device_id)


def _heartbeat_runtime(client: AgentClient, credential) -> AgentRuntime:
    if credential is None:
        raise ConfigurationError("response credential is missing")
    return AgentRuntime(client, credential)


def _windows_heartbeat_runtime() -> AgentRuntime:
    config = _configuration(os.environ)
    client = AgentClient(config, HttpsTransport(config))
    _, credential = _load_credential(config)
    return _heartbeat_runtime(client, credential)


def _managed_heartbeat_runtime() -> AgentRuntime:
    """Validate the enrolled identity and inspect the existing journal without upgrading it."""
    from app.response.action_protocol import _parse_uuid
    from .journal import ExecutionJournal

    config = _configuration(dict(os.environ) | {"INTELSOC_RESPONSE_TIMING_HEALTH": "1"})
    store, credential = _load_credential(config)
    runtime = _heartbeat_runtime(AgentClient(config, HttpsTransport(config)), credential)
    try:
        path = os.environ["INTELSOC_RESPONSE_JOURNAL_PATH"]
        instance = _parse_uuid(os.environ["INTELSOC_RESPONSE_JOURNAL_INSTANCE"])
    except (KeyError, ValueError):
        raise ConfigurationError("invalid managed journal configuration") from None
    journal = ExecutionJournal.reopen(path, config, store, expected_instance_id=instance, inspect_only=True)
    status = ("reconciliation_required" if journal.has_unresolved_work() else "checks_passed")
    logging.getLogger(__name__).info("Managed response execution disabled journal_status=%s", status)
    return runtime


def _read_enrollment_token() -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            return getpass("One-time response enrollment token: ")
    except (GetPassWarning, EOFError, OSError):
        raise ConfigurationError("non-echoing enrollment input is unavailable") from None


def main(args=None) -> int:
    parser = _ArgumentParser(prog="python -m app.endpoint_agent", description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--heartbeat", action="store_true", help="send provisioned heartbeats")
    modes.add_argument("--enroll", action="store_true", help="perform one enrollment using hidden input")
    modes.add_argument("--windows-service", action="store_true", help="run heartbeat under Windows Service Control Manager")
    modes.add_argument("--managed-windows-service", action="store_true", help="run the managed service with execution disabled")
    modes.add_argument("--managed-heartbeat", action="store_true", help="run the managed Linux service with execution disabled")
    modes.add_argument("--execution-preflight", action="store_true", help="check enrolled identity, journal and authenticated timing")
    selected = parser.parse_args(args)
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    log = logging.getLogger(__name__)
    try:
        if selected.windows_service:
            from .windows_service import run_windows_service

            return run_windows_service(_windows_heartbeat_runtime)
        if selected.managed_windows_service:
            from .windows_service import COMMON_SERVICE_NAME, run_windows_service

            return run_windows_service(_managed_heartbeat_runtime, service_name=COMMON_SERVICE_NAME)
        if selected.managed_heartbeat:
            if detect_platform() != "linux":
                raise ConfigurationError("managed heartbeat requires Linux")
            import pwd

            if os.geteuid() == 0 or pwd.getpwuid(os.geteuid()).pw_name != "intelsoc-response":
                raise ConfigurationError("managed heartbeat requires the dedicated Linux account")
            asyncio.run(_run(_managed_heartbeat_runtime()))
            return 0
        config = _configuration(os.environ)
        client = AgentClient(config, HttpsTransport(config))
        if not (selected.heartbeat or selected.enroll or selected.execution_preflight):
            log.info("Response agent configuration valid. Polling and native execution disabled.")
            return 0
        if selected.execution_preflight:
            from app.response.action_protocol import _parse_uuid
            from .preflight import PreflightStatus, execution_preflight

            if detect_platform() == "windows":
                from .windows_service import _validate_identity

                _validate_identity()
            elif os.geteuid() == 0:
                raise ConfigurationError("execution preflight requires an unprivileged service identity")
            try:
                path = os.environ["INTELSOC_RESPONSE_JOURNAL_PATH"]
                instance = _parse_uuid(os.environ["INTELSOC_RESPONSE_JOURNAL_INSTANCE"])
            except (KeyError, ValueError):
                raise ConfigurationError("invalid execution preflight journal configuration") from None
            store, credential = _load_credential(config)
            result = asyncio.run(execution_preflight(client, store, credential, path, instance))
            print(json.dumps(asdict(result)))
            return 0 if result.status is PreflightStatus.CHECKS_PASSED else 2
        store, credential = _load_credential(config)
        if selected.heartbeat:
            asyncio.run(_run(_heartbeat_runtime(client, credential)))
        else:
            if credential is not None:
                raise ConfigurationError("response credential already exists")
            token = _read_enrollment_token()
            try:
                asyncio.run(client.enroll(token, storage=store))
            except (KeyboardInterrupt, asyncio.CancelledError):
                raise EnrollmentUncertain("enrollment interrupted") from None
            log.info("Response agent enrollment saved")
    except EnrollmentUncertain:
        log.error("Enrollment requires administrator reconciliation before another attempt")
        return 2
    except AgentError:
        log.error("Response agent provisioning or operation failed")
        return 2
    except KeyboardInterrupt:
        log.info("Response agent stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
