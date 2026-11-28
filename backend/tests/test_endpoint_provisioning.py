"""Endpoint provisioning tests using synthetic secrets, local fixtures and intercepted HTTP."""

from dataclasses import replace
from getpass import GetPassWarning
from hashlib import sha256
import json
from pathlib import Path
import ssl
import stat
import sys
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4
import warnings

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import pytest

from app.endpoint_agent import __main__ as cli, storage
from app.endpoint_agent.client import AgentClient
from app.endpoint_agent.config import AgentConfig, AgentCredential, ConfigurationError
from app.endpoint_agent.storage import BoundCredentialStore, CredentialStorageError, LinuxRecords
from app.endpoint_agent.transport import ENROLL, HEARTBEAT, POLL, PollingDisabled, HttpsTransport
from app.endpoint_agent.trust import load_public_keys
from app.response.action_protocol import ActionAuthorizationError, TrustedActionKeys, _encode_base64url
from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret
from test_endpoint_agent import Stream, SyntheticTransport, credential, intercept_http, profile, run, signing, tls, wire_reply
from test_response_service import NOW, setup


class Records:
    def __init__(self):
        self.value = None

    def read(self):
        return self.value

    def create(self, data):
        if self.value is not None:
            return False
        self.value = data
        return True


def test_bound_credentials_load_and_refuse_replacement(profile, credential):
    config = AgentConfig(**profile)
    records = Records()
    store = BoundCredentialStore(config, records)
    assert store.load(config.device_id) is None
    assert store.store_initial(config.device_id, credential)
    assert store.load(config.device_id) == credential
    other = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    assert not store.store_initial(config.device_id, other)
    assert store.load(config.device_id) == credential
    with pytest.raises(CredentialStorageError):
        store.load(uuid4())
    wrong_origin = replace(config, public_keys=profile["public_keys"], server_url="https://other.invalid")
    with pytest.raises(CredentialStorageError):
        BoundCredentialStore(wrong_origin, records).load(config.device_id)


@pytest.mark.parametrize("case", ["truncated", "duplicate", "invalid", "device", "oversized", "missing"])
def test_corrupt_credential_records_fail_closed(profile, credential, case):
    config = AgentConfig(**profile)
    data = {"device": str(config.device_id), "origin": config.server_url, "credential": credential.value}
    records = Records()
    if case == "truncated":
        records.value = json.dumps(data).encode()[:-1]
    elif case == "duplicate":
        records.value = json.dumps(data).encode()[:-1] + b',"credential":""}'
    elif case == "oversized":
        records.value = b" " * 1025
    else:
        if case == "missing":
            del data["credential"]
        elif case == "device":
            data["device"] = str(uuid4())
        else:
            data["credential"] += "bad"
        records.value = json.dumps(data).encode()
    with pytest.raises(CredentialStorageError) as error:
        BoundCredentialStore(config, records).load(config.device_id)
    assert credential.value not in str(error.value)


def linux_fixture(monkeypatch, uid=10):
    fake = SimpleNamespace(
        O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_CLOEXEC=4, O_NONBLOCK=8,
        O_WRONLY=16, O_CREAT=32, O_EXCL=64, geteuid=lambda:uid,
        open=Mock(side_effect=[50, 51, 52, 53]), close=Mock(), fstat=Mock(),
        link=Mock(), unlink=Mock(), fsync=Mock(), fchmod=Mock(),
    )
    stream = Mock()
    stream.fileno.return_value = 53
    stream.read.return_value = b"synthetic record"
    from contextlib import nullcontext
    fake.fdopen = Mock(side_effect=lambda *_: nullcontext(stream))
    attrs = [(0, stat.S_IFDIR | 0o755), (0, stat.S_IFDIR | 0o755),
             (uid, stat.S_IFDIR | 0o700), (uid, stat.S_IFREG | 0o600)]
    fake.fstat.side_effect = [SimpleNamespace(st_uid=u, st_mode=m) for u, m in attrs]
    monkeypatch.setattr(storage, "os", fake)
    return fake, stream


def test_linux_read_checks_traversal_flags_permissions_and_ownership(monkeypatch, profile):
    fake, stream = linux_fixture(monkeypatch)
    repo = LinuxRecords("/trusted/agent", AgentConfig(**profile))
    assert repo.read() == b"synthetic record"
    assert [call.args[0] for call in fake.open.call_args_list] == ["/", "trusted", "agent", repo._name]
    assert all(call.args[1] & fake.O_NOFOLLOW for call in fake.open.call_args_list)
    assert [call.kwargs.get("dir_fd") for call in fake.open.call_args_list] == [None, 50, 51, 52]
    stream.read.assert_called_once_with(1025)


@pytest.mark.parametrize("stage, mode, uid", [
    (0, stat.S_IFDIR | 0o777, 0), (1, stat.S_IFDIR | 0o755, 44),
    (2, stat.S_IFDIR | 0o755, 10), (2, stat.S_IFDIR | 0o700, 0),
    (3, stat.S_IFREG | 0o644, 10), (3, stat.S_IFREG | 0o600, 0),
    (3, stat.S_IFIFO | 0o600, 10),
])
def test_linux_rejects_unsafe_files_or_directories(monkeypatch, profile, stage, mode, uid):
    fake, stream = linux_fixture(monkeypatch)
    info = list(fake.fstat.side_effect)
    info[stage] = SimpleNamespace(st_uid=uid, st_mode=mode)
    fake.fstat.side_effect = info
    config = AgentConfig(**profile)
    with pytest.raises(CredentialStorageError):
        BoundCredentialStore(config, LinuxRecords("/trusted/agent", config)).load(config.device_id)
    stream.read.assert_not_called()


def test_linux_redirected_component_is_never_followed(monkeypatch, profile):
    fake, stream = linux_fixture(monkeypatch)
    fake.open.side_effect = [50, 51, OSError("synthetic symlink")]
    config = AgentConfig(**profile)
    with pytest.raises(CredentialStorageError):
        BoundCredentialStore(config, LinuxRecords("/trusted/agent", config)).load(config.device_id)
    assert fake.open.call_args.args[1] & fake.O_NOFOLLOW
    stream.read.assert_not_called()


@pytest.mark.parametrize("case", ["initial", "collision", "flush_failure"])
def test_linux_atomic_publication_and_cleanup(monkeypatch, profile, case):
    fake, stream = linux_fixture(monkeypatch)
    repo = LinuxRecords("/trusted/agent", AgentConfig(**profile))
    if case == "collision":
        fake.link.side_effect = FileExistsError
    if case == "flush_failure":
        fake.fsync.side_effect = OSError("synthetic failure")
        with pytest.raises(OSError):
            repo.create(b"record")
        fake.link.assert_not_called()
    else:
        assert repo.create(b"record") is (case == "initial")
        assert fake.link.call_args.args[1] == repo._name
        assert fake.link.call_args.kwargs["follow_symlinks"] is False
    stream.write.assert_called_once_with(b"record")
    fake.unlink.assert_called_once()
    assert fake.unlink.call_args.args[0] == fake.open.call_args.args[0]
    assert fake.open.call_args.args[2] == 0o600


@pytest.mark.skipif(sys.platform != "win32", reason="Windows account vault")
def test_windows_vault_round_trip_and_no_replacement(profile, credential):
    import ctypes
    from ctypes import wintypes
    from app.endpoint_agent.windows_vault import WindowsRecords, _api

    config = AgentConfig(**(profile | {"device_id": uuid4()}))
    records = WindowsRecords(config)
    store = BoundCredentialStore(config, records)
    assert records.read() is None
    try:
        assert store.store_initial(config.device_id, credential)
        assert store.load(config.device_id) == credential
        assert not store.store_initial(config.device_id, AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1]))
        assert store.load(config.device_id) == credential
    finally:
        vault = ctypes.WinDLL("advapi32", use_last_error=True)
        delete = _api(vault, "CredDeleteW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
        deleted = delete(records._target, 1, 0)
        assert deleted or ctypes.get_last_error() == 1168
    assert records.read() is None


@pytest.mark.parametrize("case", ["host", "port", "equivalent", "device"])
def test_record_identifier_partitions_windows_and_linux(profile, case):
    from app.endpoint_agent.windows_vault import WindowsRecords

    first = AgentConfig(**(profile | {"server_url": "https://fixture.invalid"}))
    change = {
        "host": {"server_url": "https://other.invalid"},
        "port": {"server_url": "https://fixture.invalid:8445"},
        "equivalent": {"server_url": "HTTPS://FIXTURE.INVALID:443/"},
        "device": {"device_id": uuid4()},
    }[case]
    second = replace(first, public_keys=profile["public_keys"], **change)
    a, b = WindowsRecords(first), WindowsRecords(second)
    assert (a._target == b._target) is (case == "equivalent")
    assert (a._mutex == b._mutex) is (case == "equivalent")
    assert a._target.rsplit("/", 1)[-1] == a._mutex.rsplit(".", 1)[-1]
    one = LinuxRecords("/trusted/agent", first)
    two = LinuxRecords("/trusted/agent", second)
    assert (one._name == two._name) is (case == "equivalent")
    assert one._name == "v2-" + a._target.rsplit("/", 1)[-1] + ".json"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows account vault")
def test_windows_same_device_on_distinct_origins_stores_independent_records(profile, credential):
    import ctypes
    from ctypes import wintypes
    from app.endpoint_agent.windows_vault import WindowsRecords, _api

    first = AgentConfig(**(profile | {"device_id": uuid4()}))
    second = replace(first, server_url="https://other.invalid", public_keys=profile["public_keys"])
    one, two = WindowsRecords(first), WindowsRecords(second)
    a, b = BoundCredentialStore(first, one), BoundCredentialStore(second, two)
    other = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    assert one.read() is None and two.read() is None
    assert one._target != two._target
    created = []
    try:
        assert a.store_initial(first.device_id, credential)
        created.append(one)
        assert b.load(second.device_id) is None
        assert b.store_initial(second.device_id, other)
        created.append(two)
        assert a.load(first.device_id) == credential and b.load(second.device_id) == other
    finally:
        vault = ctypes.WinDLL("advapi32", use_last_error=True)
        delete = _api(vault, "CredDeleteW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
        for records in created:
            assert delete(records._target, 1, 0)
    assert one.read() is None and two.read() is None


def fingerprints(identifiers):
    return json.dumps(list(identifiers))


def manifest(path, document):
    raw = document if type(document) is bytes else json.dumps(document).encode()
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


def new_key():
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return sha256(raw).hexdigest(), _encode_base64url(raw)


def test_admin_manifest_rotation_retires_explicit_key_and_keeps_prior_snapshot(tls, profile):
    config, _, _ = tls
    path = Path(config.ca_file).with_name("trust.json")
    candidate = path.with_name("candidate.json")
    first = profile["public_keys"]
    old_pin = manifest(path, first)
    expected = fingerprints(first)
    active = load_public_keys(str(path), old_pin, expected)
    key_id, encoded = new_key()
    with pytest.raises(ConfigurationError):
        load_public_keys(str(candidate), manifest(candidate, {next(iter(first)): encoded}), expected)
    assert dict(load_public_keys(str(path), old_pin, expected)) == dict(active)
    candidate_pin = manifest(candidate, {key_id: encoded})
    candidate_expected = fingerprints([key_id])
    with pytest.raises(ConfigurationError):
        load_public_keys(str(candidate), old_pin, candidate_expected)
    with pytest.raises(ConfigurationError):
        load_public_keys(str(candidate), candidate_pin, expected)
    replacement = TrustedActionKeys(load_public_keys(str(candidate), candidate_pin, candidate_expected))
    assert replacement.get(key_id) is not None
    assert replacement.get(next(iter(active))) is None


@pytest.mark.parametrize("case", ["duplicate", "syntax", "point", "private", "empty", "excess"])
def test_manifest_rejects_unsafe_data_even_with_matching_digest(tls, case):
    config, _, _ = tls
    path = Path(config.ca_file).with_name("trust.json")
    point = bytes(32)
    identifier, encoded = new_key()
    cases = {
        "duplicate": ('{"%s":"%s","%s":"%s"}' % (identifier,encoded,identifier,encoded)).encode(),
        "syntax": b"{",
        "point": {sha256(point).hexdigest():_encode_base64url(point)},
        "private": {"private_key":encoded},
        "empty": {},
        "excess": b" " * 4097,
    }
    with pytest.raises(ConfigurationError):
        expected = fingerprints([sha256(point).hexdigest() if case == "point" else identifier])
        load_public_keys(str(path), manifest(path, cases[case]), expected)


@pytest.mark.parametrize("case", ["unexpected", "missing", "extra", "duplicates", "uppercase", "nonhex", "wrong_type", "empty"])
def test_manifest_requires_exact_canonical_independent_expected_set(tls, case):
    config, _, _ = tls
    path = Path(config.ca_file).with_name("trust.json")
    a, first = new_key()
    b, second = new_key()
    document, expected = {
        "unexpected": ({a:first}, [b]),
        "missing": ({a:first}, [a, b]),
        "extra": ({a:first, b:second}, [a]),
        "duplicates": ({a:first}, [a, a]),
        "uppercase": ({a:first}, ["A" + a[1:]]),
        "nonhex": ({a:first}, ["g" + a[1:]]),
        "wrong_type": ({a:first}, {"fingerprint":a}),
        "empty": ({a:first}, []),
    }[case]
    with pytest.raises(ConfigurationError):
        load_public_keys(str(path), manifest(path, document), json.dumps(expected))


def test_manifest_rejects_mislabeled_seed_even_when_it_encodes_a_valid_point(tls):
    from nacl.bindings import crypto_core_ed25519_is_valid_point

    config, _, _ = tls
    path = Path(config.ca_file).with_name("seed-candidate.json")
    for _ in range(128):
        key = Ed25519PrivateKey.generate()
        seed = key.private_bytes_raw()
        if crypto_core_ed25519_is_valid_point(seed):
            break
    else:
        pytest.fail("could not generate a synthetic overlapping raw encoding")
    public_id = sha256(key.public_key().public_bytes_raw()).hexdigest()
    mislabeled_id = sha256(seed).hexdigest()
    assert mislabeled_id != public_id
    pin = manifest(path, {mislabeled_id:_encode_base64url(seed)})
    with pytest.raises(ConfigurationError):
        load_public_keys(str(path), pin, fingerprints([public_id]))


def test_provisioned_keys_cannot_be_augmented_by_network_poll(tls, profile, credential, signing):
    config, _, _ = tls
    path = Path(config.ca_file).with_name("trust.json")
    other, key = new_key()
    pinned = load_public_keys(str(path), manifest(path, {other:key}), fingerprints([other]))
    provisioned = replace(config, public_keys=pinned)
    wire = signing.sign(credential_id=credential.identifier)
    transport = SyntheticTransport(wire_reply(wire))
    with pytest.raises(ActionAuthorizationError):
        run(AgentClient(provisioned, transport).poll(credential, now=NOW))
    assert len(transport.posts) == 1 and provisioned.trusted_keys.get(signing.key_id) is None


@pytest.mark.parametrize("case", ["positional", "attached", "unknown", "help_value"])
def test_cli_rejects_invalid_arguments_without_echo_or_side_effects(monkeypatch, capsys, caplog, case):
    value = generate_agent_secret(ENROLLMENT_PREFIX)[1]
    args = {
        "positional": ["--enroll", value],
        "attached": ["--enroll=" + value],
        "unknown": ["--unexpected=" + value],
        "help_value": ["--help=" + value],
    }[case]
    checks = ("_configuration", "open_credential_store", "_read_enrollment_token", "HttpsTransport")
    for name in checks:
        monkeypatch.setattr(cli, name, Mock(side_effect=AssertionError("invalid CLI reached provisioning")))
    with pytest.raises(SystemExit) as error:
        cli.main(args)
    assert error.value.code == 2 and value not in str(error.value)
    captured = capsys.readouterr()
    assert "Invalid response agent arguments" in captured.err and "usage:" in captured.err
    assert all(value not in channel for channel in (captured.out, captured.err, caplog.text))


def test_cli_help_remains_available_without_provisioning(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_configuration", Mock(side_effect=AssertionError("help reached provisioning")))
    with pytest.raises(SystemExit) as error:
        cli.main(["--help"])
    assert error.value.code == 0
    captured = capsys.readouterr()
    assert all(option in captured.out for option in ("usage:", "--enroll", "--heartbeat"))
    assert captured.err == ""


def cli_setup(monkeypatch, config, profile, store):
    path = Path(config.ca_file).with_name("trust.json")
    pin = manifest(path, profile["public_keys"])
    for name, value in {"URL":config.server_url, "DEVICE_ID":str(config.device_id), "CA_FILE":str(config.ca_file),
                        "TRUSTED_KEYS_FILE":str(path), "TRUSTED_KEYS_SHA256":pin,
                        "TRUSTED_KEY_FINGERPRINTS":fingerprints(profile["public_keys"])}.items():
        monkeypatch.setenv(f"INTELSOC_RESPONSE_{name}", value)
    factory = Mock(return_value=store)
    monkeypatch.setattr(cli, "open_credential_store", factory)
    return factory


@pytest.mark.parametrize("case", ["success", "wrong_device", "ambiguous", "save_failure", "existing", "input_unavailable"])
def test_cli_enrollment_is_one_shot_and_secret_free(tls, profile, credential, monkeypatch, caplog, case):
    config, _, _ = tls
    records = Records()
    store = BoundCredentialStore(config, records)
    cli_setup(monkeypatch, config, profile, store)
    if case == "save_failure":
        records.create = Mock(side_effect=OSError(credential.value))
    if case == "existing":
        store.store_initial(config.device_id, credential)
    token = generate_agent_secret(ENROLLMENT_PREFIX)[1]

    def prompt(_):
        if case == "input_unavailable":
            warnings.warn(token, GetPassWarning)
        return token

    prompt_mock = Mock(side_effect=prompt)
    monkeypatch.setattr(cli, "getpass", prompt_mock)
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.path == ENROLL and "authorization" not in request.headers
        assert json.loads(request.content) == {"device_id":str(config.device_id), "enrollment_token":token}
        if case == "ambiguous":
            raise httpx.ReadTimeout(token)
        device = uuid4() if case == "wrong_device" else config.device_id
        raw = json.dumps({"device_id":str(device), "credential_id":str(credential.identifier),
                          "issued_at":NOW.isoformat(), "credential":credential.value}).encode()
        return httpx.Response(201, headers={"Content-Type":"application/json"}, stream=Stream(raw))

    intercept_http(monkeypatch, handler)
    assert cli.main(["--enroll"]) == (0 if case == "success" else 2)
    assert len(requests) == (0 if case in {"existing", "input_unavailable"} else 1)
    assert prompt_mock.call_count == (0 if case == "existing" else 1)
    assert (credential.value not in caplog.text) and (token not in caplog.text)
    assert ("reconciliation" in caplog.text) is (case in {"wrong_device","ambiguous","save_failure"})
    assert (store.load(config.device_id) == credential) is (case in {"success", "existing"})


@pytest.mark.parametrize("case", ["local", "heartbeat", "no_credential", "bad_record", "bad_manifest", "missing_fingerprints"])
def test_cli_startup_loads_credential_only_for_active_mode(tls, profile, credential, monkeypatch, case):
    config, _, _ = tls
    records = Records()
    store = BoundCredentialStore(config, records)
    factory = cli_setup(monkeypatch, config, profile, store)
    if case == "heartbeat":
        store.store_initial(config.device_id, credential)
    if case == "bad_record":
        records.value = b"{}"
    if case == "bad_manifest":
        monkeypatch.setenv("INTELSOC_RESPONSE_TRUSTED_KEYS_SHA256", "0"*64)
    if case == "missing_fingerprints":
        monkeypatch.delenv("INTELSOC_RESPONSE_TRUSTED_KEY_FINGERPRINTS")
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.path == HEARTBEAT
        assert json.loads(request.content)["reported_capabilities"] == []
        assert request.headers["Authorization"] == "Bearer " + credential.value
        return httpx.Response(401, stream=Stream())

    intercept_http(monkeypatch, handler)
    assert cli.main([] if case == "local" else ["--heartbeat"]) == (0 if case in {"local","heartbeat"} else 2)
    assert len(requests) == (1 if case == "heartbeat" else 0)
    assert factory.call_count == (0 if case in {"local", "bad_manifest", "missing_fingerprints"} else 1)
    with pytest.raises(PollingDisabled):
        run(HttpsTransport(config).post(POLL, b"{}", bearer=credential.value, response_limit=2048))
