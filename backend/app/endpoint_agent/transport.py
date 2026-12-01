"""Bounded outbound HTTPS transport for enrollment and heartbeat."""

import asyncio
from dataclasses import dataclass, field
import ssl
from typing import Protocol

import httpx

from app.response.action_protocol import MAX_ENVELOPE_BYTES
from app.response.agent_wire import TIMING_HEALTH_HEADER, TIMING_NONCE_HEADER, TimingHealth, agent_uuid, valid_timing_nonce

from .config import (
    AgentConfig, AgentCredential, AgentError, ConfigurationError, ConnectionProfile, _check_local_ca_file, _local_ca_path,
)


AGENT_ROOT = "/api/v1/response/agent"
ENROLL = AGENT_ROOT + "/enroll"
HEARTBEAT = AGENT_ROOT + "/heartbeat"
POLL = AGENT_ROOT + "/poll"
MAX_REQUEST_BYTES = 2000
MAX_METADATA_BYTES = 2048


class NetworkError(AgentError):
    pass


class ProtocolError(AgentError):
    pass


class PollingDisabled(AgentError):
    pass


@dataclass(frozen=True)
class AgentReply:
    status: int
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body: bytes = field(repr=False)

    def header(self, name: str) -> str | None:
        items = [value for key, value in self.headers if key.lower() == name.lower()]
        if len(items) > 1:
            raise ProtocolError("ambiguous response agent header")
        return items[0] if items else None


class AgentTransport(Protocol):
    async def post(self, path: str, body: bytes, *, bearer: str | None, response_limit: int) -> AgentReply: ...


@dataclass(frozen=True, slots=True, init=False, eq=False)
class HttpsTransport:
    profile: ConnectionProfile
    _verify: ssl.SSLContext = field(repr=False)

    def __init__(self, config: AgentConfig):
        if type(config) is not AgentConfig:
            raise ConfigurationError("validated response agent configuration is required")
        profile = config.connection_profile
        try:
            _check_local_ca_file(_local_ca_path(profile.ca_file))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_verify_locations(cafile=profile.ca_file)
        except (OSError, TypeError, ValueError):
            raise ConfigurationError("response agent TLS trust could not be loaded") from None
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "_verify", context)

    async def post(self, path: str, body: bytes, *, bearer: str | None, response_limit: int) -> AgentReply:
        if path == POLL:
            raise PollingDisabled("production response polling is disabled")
        if path not in {ENROLL, HEARTBEAT}:
            raise ProtocolError("unsupported response agent operation")
        if response_limit != MAX_METADATA_BYTES:
            raise ProtocolError("invalid response agent request limits")
        return await self._send(path, body, bearer=bearer, response_limit=response_limit)

    async def timed_heartbeat(self, body: bytes, *, bearer: str, nonce: str, health: TimingHealth) -> AgentReply:
        if bearer is None or not valid_timing_nonce(nonce) or type(health) is not TimingHealth:
            raise ProtocolError("invalid response timing request")
        return await self._send(HEARTBEAT, body, bearer=bearer, response_limit=MAX_METADATA_BYTES,
                                timing_headers={TIMING_NONCE_HEADER: nonce, TIMING_HEALTH_HEADER: health.value})

    async def _send(self, path: str, body: bytes, *, bearer: str | None, response_limit: int,
                    timing_headers: dict[str, str] | None = None) -> AgentReply:
        if type(body) is not bytes or not 0 < len(body) <= MAX_REQUEST_BYTES:
            raise ProtocolError("invalid response agent request limits")
        if (path == ENROLL) != (bearer is None):
            raise ProtocolError("invalid response agent authentication")
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"}
        if bearer is not None:
            headers["Authorization"] = "Bearer " + AgentCredential(bearer).value
        if timing_headers is not None:
            headers.update(timing_headers)

        profile = self.profile
        timeout = httpx.Timeout(profile.request_timeout, connect=profile.connect_timeout)
        rejection = None
        try:
            async with asyncio.timeout(profile.request_timeout):
                async with httpx.AsyncClient(verify=self._verify, trust_env=False, follow_redirects=False,
                                             timeout=timeout) as client:
                    async with client.stream("POST", profile.origin + path, headers=headers, content=body) as response:
                        if response.status_code in (401, 403):
                            rejection = AgentReply(response.status_code, (), b"")
                            return rejection
                        if 300 <= response.status_code < 400:
                            raise ProtocolError("response agent redirects are rejected")
                        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                            raise ProtocolError("unsupported response agent content encoding")
                        length = response.headers.get("Content-Length")
                        if length is not None and (not length.isascii() or not length.isdigit()
                                                   or len(length) > 8 or int(length) > response_limit):
                            raise ProtocolError("invalid response agent response length")
                        buffer = bytearray()
                        async for chunk in response.aiter_raw():
                            if len(buffer) + len(chunk) > response_limit:
                                raise ProtocolError("response agent response is too large")
                            buffer.extend(chunk)
                        return AgentReply(response.status_code, tuple(response.headers.multi_items()), bytes(buffer))
        except (httpx.HTTPError, OSError, TimeoutError, ValueError):
            if rejection is not None:
                return rejection
            raise NetworkError("response agent HTTPS request failed") from None


class ManagedExecutionTransport(HttpsTransport):
    """Authenticated command routes for explicitly configured managed runtimes."""

    async def post(self, path: str, body: bytes, *, bearer: str | None, response_limit: int) -> AgentReply:
        if path == POLL:
            limit = MAX_ENVELOPE_BYTES
        elif path.startswith(AGENT_ROOT + "/actions/"):
            action, separator, operation = path.removeprefix(AGENT_ROOT + "/actions/").partition("/")
            try:
                if not separator or operation not in {"ack", "result"}:
                    raise ValueError
                agent_uuid(action)
            except ValueError:
                raise ProtocolError("unsupported managed execution operation") from None
            limit = MAX_METADATA_BYTES
        else:
            return await super().post(path, body, bearer=bearer, response_limit=response_limit)
        if bearer is None or response_limit != limit:
            raise ProtocolError("invalid managed execution request")
        return await self._send(path, body, bearer=bearer, response_limit=response_limit)
