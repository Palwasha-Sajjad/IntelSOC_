"""Validate endpoint provisioning, explicitly enroll, or send heartbeats."""

import argparse
import asyncio
from getpass import GetPassWarning, getpass
import logging
import os
import signal
import sys
import warnings

from .client import AgentClient, EnrollmentUncertain
from .config import AgentConfig, AgentError, ConfigurationError, _local_ca_path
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
    selected = parser.parse_args(args)
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    log = logging.getLogger(__name__)
    try:
        config = _configuration(os.environ)
        client = AgentClient(config, HttpsTransport(config))
        if not (selected.heartbeat or selected.enroll):
            log.info("Response agent configuration valid. Polling and native execution disabled.")
            return 0
        store = open_credential_store(config, os.environ.get("INTELSOC_RESPONSE_CREDENTIAL_DIR"))
        credential = store.load(config.device_id)
        if selected.heartbeat:
            if credential is None:
                raise ConfigurationError("response credential is missing")
            asyncio.run(_run(AgentRuntime(client, credential)))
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
