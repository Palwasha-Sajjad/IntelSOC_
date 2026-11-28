"""Validate endpoint configuration or explicitly run heartbeat mode."""

import argparse
import asyncio
import logging
import os
import signal

from .client import AgentClient
from .config import AgentConfig, AgentCredential, ConfigurationError
from .runtime import AgentRuntime
from .transport import HttpsTransport


async def _run(runtime: AgentRuntime) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    previous = signal.signal(signal.SIGTERM, lambda *_: loop.call_soon_threadsafe(stop.set))
    try:
        await runtime.run(stop)
    finally:
        signal.signal(signal.SIGTERM, previous)


def main(args=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--heartbeat", action="store_true", help="send heartbeats. Default validates locally.")
    selected = parser.parse_args(args)
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    log = logging.getLogger(__name__)
    try:
        config = AgentConfig.from_environment(os.environ)
        credential = AgentCredential(os.environ["INTELSOC_RESPONSE_CREDENTIAL"])
        client = AgentClient(config, HttpsTransport(config))
        if selected.heartbeat:
            asyncio.run(_run(AgentRuntime(client, credential)))
        else:
            log.info("Response agent configuration valid. Polling and native execution disabled.")
    except (KeyError, ConfigurationError):
        log.error("Invalid response agent configuration")
        return 2
    except KeyboardInterrupt:
        log.info("Response agent stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
