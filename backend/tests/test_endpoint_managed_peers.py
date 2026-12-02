"""Exercise managed peer boundaries without opening named pipes or running native commands."""

from asyncio import run
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import managed_peers, managed_windows_pipe
from app.endpoint_agent.protected_storage import _check_private_acl


@pytest.mark.parametrize("actual", [1000, 1001])
def test_linux_authenticates_observer_before_sending(monkeypatch, actual):
    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(managed_peers, "os", SimpleNamespace(geteuid=lambda: 1002))
    connection = Mock()
    connection.__enter__ = Mock(return_value=connection)
    connection.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(managed_peers, "socket", SimpleNamespace(
        socket=lambda *_: connection, AF_UNIX=1, SOCK_STREAM=1, SHUT_WR=1))
    monkeypatch.setattr(managed_peers, "_peer_uid", lambda _: actual)
    monkeypatch.setattr(managed_peers, "_receive", lambda *args: b"ready")
    peer = managed_peers.ManagedPeer(uuid4(), "observer", 1000)
    if actual == 1000:
        assert peer.call(b"ready?", timeout=2) == b"ready"
        connection.sendall.assert_called_once_with(b"ready?")
    else:
        with pytest.raises(managed_peers.ProtectedPeerError, match="identity"):
            peer.call(b"ready?", timeout=2)
        connection.sendall.assert_not_called()


@pytest.mark.parametrize("actual", [1001, 1002])
def test_linux_server_authenticates_agent_before_request(monkeypatch, actual):
    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(managed_peers, "os", SimpleNamespace(geteuid=lambda: 1000))
    stop = Event()
    channel = Mock()
    channel.__enter__ = Mock(return_value=channel)
    channel.__exit__ = Mock(side_effect=lambda *_: stop.set())
    listener = Mock()
    listener.__enter__ = Mock(return_value=listener)
    listener.__exit__ = Mock()
    listener.accept.return_value = (channel, None)
    monkeypatch.setattr(managed_peers, "socket", SimpleNamespace(socket=lambda *_: listener, AF_UNIX=1, SOCK_STREAM=1))
    monkeypatch.setattr(managed_peers, "_peer_uid", lambda _: actual)
    receive = Mock(return_value=b"ready?")
    monkeypatch.setattr(managed_peers, "_receive", receive)
    handler = Mock(return_value=b"ready")
    managed_peers.ManagedPeer(uuid4(), "observer", 1000).serve(1001, handler, stop)
    if actual == 1001:
        handler.assert_called_once_with(b"ready?")
        channel.sendall.assert_called_once_with(b"ready")
    else:
        handler.assert_not_called()
        receive.assert_not_called()


def test_linux_root_can_only_be_the_protected_actuator(monkeypatch):
    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(managed_peers, "os", SimpleNamespace(geteuid=lambda: 0))
    journal = uuid4()
    actuator = managed_peers.ManagedPeer(journal, "actuator", 0)
    with pytest.raises(ValueError, match="scope"):
        managed_peers.ManagedPeer(journal, "observer", 0)
    with pytest.raises(ValueError, match="separate"):
        actuator.serve(0, Mock(), Event())


@pytest.mark.parametrize("wrong_identity", [False, True])
def test_windows_client_uses_identification_and_does_not_send_on_owner_mismatch(monkeypatch, wrong_identity):
    from contextlib import contextmanager

    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="win32"))
    peer = managed_peers.ManagedPeer(uuid4(), "observer", "S-1-5-21-1-2-3-1030")
    channel = Mock()
    channel.poll.return_value = True
    channel.recv_bytes.return_value = b"ready"

    @contextmanager
    def connect(address, identity, *, flags):
        assert address == "\\\\.\\pipe\\" + peer.name and identity == peer.identity and flags == 0x110000
        if wrong_identity:
            raise OSError
        yield channel

    monkeypatch.setattr("app.endpoint_agent.lab_defender_pipe._local_pipe_client", connect)
    if wrong_identity:
        with pytest.raises(managed_peers.ProtectedPeerError):
            peer.call(b"ready?", timeout=2)
        channel.send_bytes.assert_not_called()
    else:
        assert peer.call(b"ready?", timeout=2) == b"ready"
        assert [item.args for item in channel.send_bytes.call_args_list] == [(b"ready?",), (b"done",)]


def test_windows_read_only_peer_identity_restores_service_token(monkeypatch):
    impersonate, revert = Mock(return_value=True), Mock(return_value=True)
    monkeypatch.setattr(managed_windows_pipe, "_windows_api",
        lambda _, name, *_args: {"ImpersonateNamedPipeClient": impersonate, "RevertToSelf": revert}[name])
    monkeypatch.setattr(managed_windows_pipe, "_current_sid", Mock(side_effect=OSError))
    with pytest.raises(OSError):
        managed_windows_pipe._client_sid(4)
    impersonate.assert_called_once_with(4)
    revert.assert_called_once_with()


def test_windows_private_storage_rejects_agent_access_and_wrong_owner():
    observer, agent = "S-1-5-21-1-2-3-1020", "S-1-5-21-1-2-3-1021"
    acl = [(observer, 0), ("S-1-5-18", 0)]
    _check_private_acl(observer, observer, acl)
    with pytest.raises(ValueError, match="grants another"):
        _check_private_acl(observer, observer, [*acl, (agent, 0)])
    with pytest.raises(ValueError, match="owner"):
        _check_private_acl(agent, observer, acl)
    with pytest.raises(ValueError, match="not available"):
        _check_private_acl(observer, observer, [(observer, 8)])


def test_observer_handler_rejects_actuator_operations_and_extra_fields(monkeypatch, tmp_path):
    observer_key = tmp_path / "observer.key"
    observer_key.write_bytes(b"synthetic")
    monkeypatch.setattr(managed_peers, "_journal_path", lambda key: key)
    monkeypatch.setattr(managed_peers, "_check_file", Mock())
    monkeypatch.setattr(managed_peers, "verify_windows_private_storage", Mock())
    observer = Mock(return_value=b"synthetic receipt")
    handler = managed_peers.IPPeerHandler(readiness=lambda: True, observer=observer, observer_key_path=observer_key)
    assert handler(b"ready?") == b"ready"
    for request in (b"begin", b'{"operation":"observe","path":"/unexpected"}',
                    managed_peers._action_request("block", b"envelope", "permit")):
        assert managed_peers._handle(handler, request) == b"rejected"
    observer.assert_not_called()
    assert handler(managed_peers._action_request("observe", b"envelope", "permit")) == b"synthetic receipt"
    observer.assert_called_once_with(b"envelope", "permit")


def test_primary_adapter_requires_distinct_peer_identities(monkeypatch):
    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="linux"))
    journal = uuid4()
    actuator = managed_peers.ManagedPeer(journal, "actuator", 1000)
    observer = managed_peers.ManagedPeer(journal, "observer", 1001)
    call = Mock(side_effect=[b"ready", b"ready", b"1" * 32])
    monkeypatch.setattr(managed_peers.ManagedPeer, "call", call)
    adapter = managed_peers.IPPeerAdapter(actuator, observer)
    assert run(adapter.ready())
    assert run(adapter.begin()) == "1" * 32
    with pytest.raises(ValueError, match="separate"):
        managed_peers.IPPeerAdapter(actuator, managed_peers.ManagedPeer(journal, "observer", 1000))
