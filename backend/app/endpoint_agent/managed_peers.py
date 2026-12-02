"""Authenticated local peers for the managed IP runtime. No OS commands cross IPC."""

from asyncio import FIRST_COMPLETED, create_task, gather, to_thread, wait
from dataclasses import dataclass
from hashlib import sha256
import json
import logging
import os
import socket
import sys
from threading import Event
from uuid import UUID

from app.response.action_protocol import MAX_ENVELOPE_BYTES, _canonical_json, _unique_object
from app.response.agent_wire import valid_timing_nonce
from app.response.defender_timing import MAX_TIMED_ACK_BYTES
from app.response.ip_block_receipt import MAX_IP_BLOCK_RECEIPT

from .config import AgentError
from .ip_block_actuator import NativeIPChangeError, ProtectedIPActuator
from .journal import ClaimedInstruction, _check_file, _journal_path
from .lab_defender_pipe import _valid_sid
from .lab_scan_observer import _peer_uid, _receive
from .native_scan import ScanUnavailable
from .protected_storage import verify_windows_private_storage


_REQUEST_LIMIT = 8192
_READY = b"ready"
_DONE = b"done"
_REJECTED = b"rejected"
log = logging.getLogger(__name__)


class ProtectedPeerError(AgentError):
    """The required local peer could not authenticate or complete the request."""


@dataclass(frozen=True)
class ManagedPeer:
    journal: UUID
    role: str
    identity: int | str

    def __post_init__(self):
        linux_identity = (sys.platform == "linux" and type(self.identity) is int
                          and (self.identity > 0 or self.identity == 0 and self.role == "actuator"))
        if (type(self.journal) is not UUID or not self.journal.int or self.role not in {"actuator", "observer"}
                or not (linux_identity or (sys.platform == "win32" and _valid_sid(self.identity)))):
            raise ValueError("invalid protected peer scope")

    @property
    def name(self) -> str:
        return f"IntelSOC-Response-{self.role}-{self.journal.hex}"

    def call(self, message: bytes, *, timeout: float) -> bytes:
        try:
            if type(message) is not bytes or not 0 < len(message) <= _REQUEST_LIMIT or not 0 < timeout <= 20:
                raise ValueError
            if sys.platform == "linux":
                if self.identity == os.geteuid():
                    raise ValueError
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                    connection.settimeout(2)
                    connection.connect("\0" + self.name)
                    if _peer_uid(connection) != self.identity:
                        raise ProtectedPeerError("unexpected protected Linux peer identity")
                    connection.sendall(message)
                    connection.shutdown(socket.SHUT_WR)
                    reply = _receive(connection, MAX_IP_BLOCK_RECEIPT, timeout)
            else:
                from .lab_defender_pipe import _local_pipe_client

                # Ask for identification only so a pipe server cannot impersonate its client.
                with _local_pipe_client("\\\\.\\pipe\\" + self.name, self.identity, flags=0x110000) as channel:
                    channel.send_bytes(message)
                    if not channel.poll(timeout):
                        raise TimeoutError
                    reply = channel.recv_bytes(MAX_IP_BLOCK_RECEIPT)
                    channel.send_bytes(_DONE)
            if not reply or reply == _REJECTED:
                raise ProtectedPeerError("protected peer rejected the request")
            return reply
        except (EOFError, OSError, ValueError, ScanUnavailable):
            raise ProtectedPeerError("protected peer unavailable or unauthenticated") from None

    def serve(self, agent_identity, handler, stop) -> None:
        """Serve one bounded request per local connection. Only the enrolled identity can call it."""
        if agent_identity == self.identity:
            raise ValueError("protected peer requires a separate agent identity")
        if sys.platform == "linux":
            if os.geteuid() != self.identity or type(agent_identity) is not int or agent_identity <= 0:
                raise ValueError("invalid protected Linux peer identity")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind("\0" + self.name)
                listener.listen(4)
                listener.settimeout(0.25)
                while not stop.is_set():
                    try:
                        channel, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with channel:
                        try:
                            if _peer_uid(channel) == agent_identity:
                                message = _receive(channel, _REQUEST_LIMIT, 2)
                                if not stop.is_set():
                                    channel.settimeout(2)
                                    channel.sendall(_handle(handler, message))
                        except (OSError, ScanUnavailable):
                            continue
        else:
            from .managed_windows_pipe import serve_managed_pipe

            serve_managed_pipe(self.name, self.identity, agent_identity, handler, stop)


def _handle(handler, message):
    try:
        reply = handler(message)
        if type(reply) is bytes and 0 < len(reply) <= MAX_IP_BLOCK_RECEIPT:
            return reply
    except NativeIPChangeError as error:
        log.warning("Protected actuator rejected request stage=%s exit_code=%s", error.stage, error.exit_code)
    except (AgentError, OSError, ValueError):
        log.warning("Protected peer rejected request or dependency validation")
    return _REJECTED


def _action_request(operation, wire, permit):
    if (type(wire) is not bytes or not wire.isascii() or not 0 < len(wire) <= MAX_ENVELOPE_BYTES
            or type(permit) is not str or not permit.isascii() or not 0 < len(permit) <= MAX_TIMED_ACK_BYTES):
        raise ProtectedPeerError("invalid protected peer request")
    request = _canonical_json({"operation": operation, "authorization": wire.decode("ascii"), "permit": permit})
    if len(request) > _REQUEST_LIMIT:
        raise ProtectedPeerError("protected peer request exceeds local message limit")
    return request


class ProtectedPeerAdapter:
    """Connect the enrolled runtime to separately authenticated actuator and observer services."""

    def __init__(self, actuator: ManagedPeer, observer: ManagedPeer):
        if (actuator.role != "actuator" or observer.role != "observer" or actuator.journal != observer.journal
                or actuator.identity == observer.identity):
            raise ValueError("actuator and observer must use separate protected identities")
        self.actuator, self.observer = actuator, observer

    @property
    def journal_id(self) -> UUID:
        return self.actuator.journal

    async def ready(self) -> bool:
        return (await to_thread(self.actuator.call, b"ready?", timeout=3) == _READY
                and await to_thread(self.observer.call, b"ready?", timeout=3) == _READY)

    async def begin(self) -> str:
        nonce = (await to_thread(self.actuator.call, b"begin", timeout=3)).decode("ascii", "replace")
        if not valid_timing_nonce(nonce):
            raise ProtectedPeerError("invalid protected actuator challenge")
        return nonce


class IPPeerAdapter(ProtectedPeerAdapter):
    async def execute(self, claim: ClaimedInstruction, wire: bytes, permit: str) -> None:
        if type(claim) is not ClaimedInstruction or type(wire) is not bytes or claim.digest != sha256(wire).hexdigest():
            raise ProtectedPeerError("protected request differs from the journal claim")
        if await to_thread(self.actuator.call, _action_request("block", wire, permit), timeout=15) != _DONE:
            raise ProtectedPeerError("protected actuator did not confirm invocation")

    async def observe(self, wire: bytes, permit: str) -> bytes:
        return await to_thread(self.observer.call, _action_request("observe", wire, permit), timeout=15)


class IPPeerHandler:
    """Allowlisted operations for one identity. Existing providers recheck signatures and time."""

    def __init__(self, *, readiness, actuator: ProtectedIPActuator | None = None, observer=None, observer_key_path=None):
        if not callable(readiness) or (actuator is None) == (observer is None):
            raise ValueError("configure one independently protected peer role")
        if ((actuator is not None and type(actuator) is not ProtectedIPActuator)
                or (observer is not None and (not callable(observer) or observer_key_path is None))
                or (observer is None and observer_key_path is not None)):
            raise ValueError("invalid protected peer provider")
        self._ready, self._actuator, self._observer = readiness, actuator, observer
        self._observer_key_path = observer_key_path

    @property
    def role(self) -> str:
        return "actuator" if self._actuator is not None else "observer"

    async def supervise_expiry(self, stop):
        await self._actuator.supervise_expiry(stop)

    def __call__(self, raw: bytes) -> bytes:
        if self._actuator is not None:
            ledger = self._actuator._ledger
            if ledger is None or not self._actuator._enabled:
                raise ProtectedPeerError("protected actuator is disabled")
            ledger.check_managed_storage()
        else:
            key = _journal_path(self._observer_key_path)
            _check_file(key)
            if os.name == "nt":
                verify_windows_private_storage(key.parent, directory=True)
                verify_windows_private_storage(key)
        if self._ready() is not True:
            raise ProtectedPeerError("protected peer dependencies are unavailable")
        if raw == b"ready?":
            return _READY
        if raw == b"begin" and self._actuator is not None:
            return self._actuator.begin_block_start().encode("ascii")
        try:
            request = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object)
            if type(request) is not dict or request.keys() != {"operation", "authorization", "permit"}:
                raise ValueError
            operation, wire, permit = request["operation"], request["authorization"].encode("ascii"), request["permit"]
            if _action_request(operation, wire, permit) != raw:
                raise ValueError
        except (AttributeError, RecursionError, TypeError, ValueError):
            raise ProtectedPeerError("invalid protected peer request") from None
        if operation == "observe" and self._observer is not None:
            return self._observer(wire, permit)
        if operation == "block" and self._actuator is not None:
            try:
                ack, authorization = self._actuator._verified_block(wire, permit)
            except ValueError:
                raise NativeIPChangeError("block_authorization") from None
            claim = ClaimedInstruction(authorization.action_id, authorization.attempt_id,
                                       ack.authorization_digest, authorization.action)
            self._actuator.block(claim, wire, permit)
            return _DONE
        raise ProtectedPeerError("invalid protected peer operation")


class ProtectedPeerRuntime:
    """Supervise one authenticated peer and its persistent expiry obligations."""

    def __init__(self, peer: ManagedPeer, agent_identity, handler):
        if (not callable(handler) or peer.role != getattr(handler, "role", None)
                or peer.role == "actuator" and not callable(getattr(handler, "supervise_expiry", None))):
            raise ValueError("protected runtime role does not match its provider")
        self._peer, self._agent_identity, self._handler = peer, agent_identity, handler

    async def run(self, stop):
        if stop.is_set():
            return
        peer_stop = Event()
        listener = create_task(to_thread(self._peer.serve, self._agent_identity, self._handler, peer_stop))
        service_stop = create_task(stop.wait())
        tasks = {listener, service_stop}
        if self._peer.role == "actuator":
            tasks.add(create_task(self._handler.supervise_expiry(stop)))
        try:
            completed, _ = await wait(tasks, return_when=FIRST_COMPLETED)
            for task in completed:
                task.result()
            if not stop.is_set():
                raise ProtectedPeerError("protected service stopped before shutdown")
        finally:
            peer_stop.set()
            stop.set()
            await gather(*tasks, return_exceptions=True)
