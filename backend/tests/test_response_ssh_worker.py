from dataclasses import replace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.ssh_execution import SSHConfiguration, SSHDevice
from app.response.ssh_transport import ProbeResult, ProbeStatus, WindowsIdentity
from app.workers.response_ssh_worker import SSHResponseWorker

from test_response_ssh_transport import _key


def fixture_config():
    key, pin = _key(b"a")
    return SSHConfiguration("win.fixture.invalid", 22, "lab-ssh", "FIXTURE-WIN", "S-1-5-21-1-2-3-1001",
                            key.decode(), pin, "fixture", True)


def fixture_identity(config):
    return WindowsIdentity(config.expected_hostname, f"{config.expected_hostname}\\{config.username}",
                           config.expected_sid, True)


@pytest.mark.parametrize("changes", [
    {"host": "-oProxyCommand=bad"}, {"port": True}, {"username": "x@untrusted"},
    {"expected_hostname": "server.example"}, {"expected_sid": "S-1-5-32-544"},
    {"expected_sid": "S-1-5-21-0-1-4294967296-10"}, {"identity_ref": "../secret"},
    {"host_public_key": "-----BEGIN OPENSSH PRIVATE KEY-----"},
    {"host_fingerprint": "SHA256:" + "Z" * 43}, {"enabled": 1},
])
def test_configuration_rejects_invalid_boundaries(changes):
    with pytest.raises(ValueError):
        replace(fixture_config(), **changes)


def test_dynamic_address_preserves_host_pin(tmp_path):
    config = fixture_config()
    updated = replace(config, host="192.0.2.67", port=2222)
    target = updated.target(tmp_path / "fixture.pub")
    assert (target.host, target.port, target.host_public_key, target.host_fingerprint) == (
        "192.0.2.67", 2222, config.host_public_key.encode(), config.host_fingerprint,
    )


@pytest.mark.parametrize("changes", [
    {}, {"hostname": "DIFFERENT"}, {"account": "FIXTURE-WIN\\other"}, {"sid": "S-1-5-21-1-2-3-99"},
    {"administrator": False},
])
def test_worker_probes_selected_identity_and_requires_full_windows_identity(tmp_path, changes):
    config = fixture_config()
    public_key = tmp_path / "fixture.pub"
    public_key.write_bytes(_key(b"c")[0])
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, replace(fixture_identity(config), **changes))
    worker = SSHResponseWorker(Mock(), tmp_path, transport=transport)
    result = worker.probe(SSHDevice(uuid4(), config, 1), budget_seconds=4.5)
    assert result.status is (ProbeStatus.IDENTITY_MISMATCH if changes else ProbeStatus.VERIFIED)
    transport.probe_windows.assert_called_once_with(config.target(public_key), budget_seconds=4.5)
    if changes:
        assert result.identity is None


def test_missing_worker_identity_never_connects(tmp_path):
    transport = Mock()
    worker = SSHResponseWorker(Mock(), tmp_path, transport=transport)
    assert worker.probe(SSHDevice(uuid4(), fixture_config(), 1)).status is ProbeStatus.INVALID_CONFIGURATION
    transport.probe_windows.assert_not_called()
