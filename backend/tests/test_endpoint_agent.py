"""Endpoint foundation tests with intercepted HTTP and in-memory TLS."""

import asyncio
from dataclasses import FrozenInstanceError, replace
from datetime import timedelta, timezone
from email.utils import format_datetime
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import ssl
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import httpx
import pytest

from app.endpoint_agent import __main__ as agent_cli, config as settings, runtime, transport
from app.endpoint_agent.client import (
    AgentClient, CredentialRejected, EnrollmentUncertain, RateLimited, ReconciliationRequired, RetryLater,
)
from app.endpoint_agent.config import AgentConfig, AgentCredential, ConfigurationError
from app.endpoint_agent.transport import (
    ENROLL, HEARTBEAT, POLL, MAX_METADATA_BYTES, AgentReply, HttpsTransport, NetworkError, PollingDisabled, ProtocolError,
)
from app.response.action_protocol import _encode_base64url
from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret
from app.response.agent_wire import POLL_CURSOR_HEADER, PollCursor, format_poll_cursor
from app.response.domain import ProtectedTargets
from app.response.signed_actions import ActionAuthorizationError
from test_response_service import NOW, setup
from test_response_signed_actions import PROTOCOL, encoded, signing


def run(awaitable):
    return asyncio.run(awaitable)


def reply(status, body=None, *, headers=()):
    return AgentReply(
        status, tuple(headers) + ((("Content-Type", "application/json"),) if body is not None else ()),
        json.dumps(body).encode() if body is not None else b"",
    )


class SyntheticTransport:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.posts = []

    async def post(self, path, body, *, bearer, response_limit):
        self.posts.append((path, json.loads(body), bearer, response_limit))
        response = next(self.responses)
        if isinstance(response, BaseException):
            raise response
        return response


class SyntheticStorage:
    def __init__(self, credential=None):
        self.credential = credential

    def load(self, device_id):
        return self.credential

    def store_initial(self, device_id, credential):
        if self.credential is not None:
            return False
        self.credential = credential
        return True


@pytest.fixture
def profile(signing):
    key = signing.material.public_key().public_bytes_raw()
    return dict(server_url="https://fixture.invalid:8445", device_id=signing.action.device_id,
                ca_file=Path.cwd() / "synthetic-ca.pem", public_keys={sha256(key).hexdigest(): _encode_base64url(key)})


@pytest.fixture
def credential():
    return AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])


@pytest.mark.parametrize("url", [
    "http://fixture.invalid", "https://", "https://user:password@fixture.invalid",
    "https://fixture.invalid/path", "https://fixture.invalid?", "https://fixture.invalid#",
    "https://fixture.invalid:0", "https://fixture.invalid:", "https://fixture.invalid:65536",
    "https://[::1]suffix", "https://fixture.invalid%2f", "https://fixture.invalid\\extra",
    " https://fixture.invalid", "https://fixture.invalid\n",
])
def test_bad_server_origins_are_rejected(profile, url):
    with pytest.raises(ConfigurationError) as error:
        AgentConfig(**(profile | {"server_url": url}))
    assert "password" not in str(error.value) and "fixture.invalid" not in str(error.value)


@pytest.mark.parametrize("overrides", [
    {"ca_file": None}, {"ca_file": Path("relative")}, {"agent_version": "1.2"},
    {"protocol_version": True}, {"protocol_version": 2}, {"poll_interval": 1}, {"heartbeat_interval": 3},
    {"connect_timeout": 11}, {"request_timeout": float("nan")}, {"max_backoff": float("inf")},
    {"public_keys": {}}, {"public_keys": {"0" * 64: "A" * 43}}, {"device_id": "0" * 36},
])
def test_config_rejects_missing_or_invalid_security_and_timing_settings(profile, overrides):
    with pytest.raises(ConfigurationError):
        AgentConfig(**(profile | overrides))


def test_valid_origins_and_request_defaults(profile):
    config = AgentConfig(**(profile | {"server_url": "https://[2001:db8::1]:8445/"}))
    assert config.server_url == "https://[2001:db8::1]:8445"
    assert (config.poll_interval, config.heartbeat_interval, config.request_timeout) == (5, 30, 10)


@pytest.mark.parametrize("raw", [None, "", "synthetic-ingestion-key", "isra1." + "0" * 32 + "." + "A" * 43])
def test_missing_and_malformed_response_credentials_are_rejected(raw):
    with pytest.raises(ConfigurationError):
        AgentCredential(raw)


def test_credential_is_excluded_from_repr(credential):
    assert credential.value not in repr(credential)


def test_platform_detection_matches_running_windows_or_linux():
    import platform

    assert settings.detect_platform() == platform.system().lower()


@pytest.mark.parametrize(("name", "expected"), [("Windows", "windows"), ("Linux", "linux"), ("Darwin", None)])
def test_platform_mapping(name, expected, monkeypatch):
    monkeypatch.setattr(settings.platform, "system", lambda: name)
    if expected is None:
        with pytest.raises(ConfigurationError):
            settings.detect_platform()
    else:
        assert settings.detect_platform() == expected


def certificate(common_name, issuer_key=None, issuer=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])
    import datetime
    now = datetime.datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True))
    if issuer:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
    return key, builder.sign(issuer_key if issuer else key, hashes.SHA256())


@pytest.fixture
def tls(profile, tmp_path):
    with TemporaryDirectory(dir=tmp_path) as scratch:
        root = Path(scratch)
        ca_key, ca = certificate("synthetic root")
        key, leaf = certificate("fixture.invalid", ca_key, ca)
        stranger_key, stranger = certificate("untrusted synthetic root")
        alien_key, alien = certificate("fixture.invalid", stranger_key, stranger)
        ca_file = root / "ca.pem"
        ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))

        def server(key, leaf, suffix):
            cert_path, key_path = root / f"{suffix}.crt", root / f"{suffix}.key"
            cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
            ))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_path, key_path)
            return context
        config = AgentConfig(**(profile | {"ca_file": ca_file}))
        yield config, server(key, leaf, "allowed"), server(alien_key, alien, "alien")


def handshake(client, server, hostname):
    client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
    ends = (client.wrap_bio(client_in, client_out, server_hostname=hostname),
            server.wrap_bio(server_in, server_out, server_side=True))
    complete = [False, False]
    for _ in range(20):
        for i, (endpoint, outgoing, incoming) in enumerate(zip(ends, (client_out, server_out), (server_in, client_in))):
            try:
                endpoint.do_handshake()
                complete[i] = True
            except ssl.SSLWantReadError:
                pass
            data = outgoing.read()
            if data:
                incoming.write(data)
        if all(complete):
            return
    pytest.fail("TLS handshake did not complete")


def test_tls_rejects_untrusted_certificates_and_wrong_hostnames(tls):
    config, expected, alien = tls
    client = HttpsTransport(config)
    assert client._verify.check_hostname and client._verify.verify_mode == ssl.CERT_REQUIRED
    handshake(client._verify, expected, "fixture.invalid")
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(client._verify, expected, "other.invalid")
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(client._verify, alien, "fixture.invalid")


def test_missing_ca_file_blocks_transport_initialization(profile):
    with pytest.raises(ConfigurationError, match="TLS trust"):
        HttpsTransport(AgentConfig(**profile))


def test_transport_requires_validated_https_configuration(profile):
    raw = SimpleNamespace(**(profile | {"server_url": "http://fixture.invalid"}))
    with pytest.raises(ConfigurationError, match="validated"):
        HttpsTransport(raw)


@pytest.mark.parametrize("unsafe_path", [
    r"\\fixture.invalid\share\ca.pem", "//fixture.invalid/share/ca.pem",
    r"\\?\UNC\fixture.invalid\share\ca.pem", "//?/UNC/fixture.invalid/share/ca.pem",
    r"\\.\UNC\fixture.invalid\share\ca.pem", r"\\?\C:\trusted\ca.pem",
    r"\\.\C:\trusted\ca.pem", r"C:\trusted\NUL.pem", r"C:\trusted\ca.pem:stream",
])
def test_windows_network_device_and_special_ca_paths_rejected_lexically(unsafe_path):
    with pytest.raises(ValueError):
        settings._local_ca_path(unsafe_path, windows=True)


@pytest.mark.parametrize("drive_type", [0, 4])
def test_unrecognized_or_mapped_drive_rejected_before_file_access(monkeypatch, drive_type):
    path = settings._local_ca_path(r"Z:\trusted\ca.pem", windows=True)
    with monkeypatch.context() as patches:
        def drive(root):
            assert root == path.anchor
            return drive_type

        patches.setattr(settings, "_windows_drive_type", drive)
        patches.setattr(settings.os, "lstat", lambda *_: pytest.fail("unexpected CA filesystem access"))
        with pytest.raises(ValueError):
            settings._check_local_ca_file(path)


@pytest.mark.parametrize("windows", [True, False])
def test_local_ca_check_accepts_plain_files_and_rejects_redirected_parents(monkeypatch, windows):
    raw = r"C:\trusted\ca.pem" if windows else "/trusted/ca.pem"
    path = settings._local_ca_path(raw, windows=windows)
    assert windows or type(path) is PurePosixPath
    seen = []

    def inspect(candidate):
        seen.append(candidate)
        is_dir = candidate != path
        if is_dir and candidate == path.parent and redirected:
            return SimpleNamespace(st_mode=stat.S_IFDIR if windows else stat.S_IFLNK,
                                   st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if windows else 0)
        return SimpleNamespace(st_mode=stat.S_IFDIR if is_dir else stat.S_IFREG)

    with monkeypatch.context() as patches:
        patches.setattr(settings, "_windows_drive_type", lambda _: 3)
        patches.setattr(settings.os, "lstat", inspect)
        redirected = False
        settings._check_local_ca_file(path)
        assert seen == [*reversed(path.parents), path]
        seen.clear()
        redirected = True
        with pytest.raises(ValueError):
            settings._check_local_ca_file(path)
        assert seen[-1] == path.parent and path not in seen


@pytest.mark.parametrize("prefix", ["COM", "LPT", "cOm", "lPt"])
@pytest.mark.parametrize("digit", ["\u00B9", "\u00B2", "\u00B3"])
@pytest.mark.parametrize("suffix", [".pem", r"\ca.pem"])
def test_windows_superscript_device_aliases_rejected_before_io(monkeypatch, prefix, digit, suffix):
    raw = "C:\\trusted\\" + prefix + digit + suffix
    with monkeypatch.context() as patches:
        patches.setattr(settings.os, "lstat", lambda *_: pytest.fail("unexpected filesystem inspection"))
        patches.setattr("builtins.open", lambda *_: pytest.fail("unexpected file open"))
        patches.setattr(ssl.SSLContext, "load_verify_locations", lambda *_, **__: pytest.fail("unexpected TLS load"))
        with pytest.raises(ValueError):
            settings._local_ca_path(raw, windows=True)


@pytest.mark.parametrize("filename", ["COM\u2074.pem", "LPT\u00B9-ca.pem", "CA-COM\u00B2.pem"])
def test_windows_similar_nonreserved_ca_names_are_accepted(filename):
    path = settings._local_ca_path("C:\\trusted\\" + filename, windows=True)
    assert path.name == filename


def cli_environment(monkeypatch, config, credential):
    values = {
        "URL": config["server_url"], "DEVICE_ID": str(config["device_id"]), "CA_FILE": str(config["ca_file"]),
        "TRUSTED_KEYS": json.dumps(config["public_keys"]), "CREDENTIAL": credential.value,
    }
    for name, value in values.items():
        monkeypatch.setenv("INTELSOC_RESPONSE_" + name, value)


@pytest.mark.parametrize("unsafe_path", [
    r"\\fixture.invalid\share\ca.pem", "//fixture.invalid/share/ca.pem",
    r"\\?\UNC\fixture.invalid\share\ca.pem", "//?/UNC/fixture.invalid/share/ca.pem",
])
def test_default_cli_rejects_network_ca_before_drive_filesystem_or_tls(monkeypatch, profile, credential, unsafe_path):
    cli_environment(monkeypatch, profile | {"ca_file": unsafe_path}, credential)
    with monkeypatch.context() as patches:
        patches.setattr(settings, "_windows_drive_type", lambda *_: pytest.fail("unexpected drive lookup"))
        patches.setattr(settings.os, "lstat", lambda *_: pytest.fail("unexpected CA filesystem access"))
        patches.setattr(ssl.SSLContext, "load_verify_locations", lambda *_, **__: pytest.fail("unexpected TLS load"))
        assert agent_cli.main([]) == 2


def test_default_cli_loads_local_ca_without_http(tls, profile, credential, monkeypatch):
    config, _, _ = tls
    cli_environment(monkeypatch, profile | {"ca_file": config.ca_file}, credential)
    manifest = Path(config.ca_file).with_name("trusted-keys.json")
    raw = json.dumps(profile["public_keys"]).encode()
    manifest.write_bytes(raw)
    monkeypatch.setenv("INTELSOC_RESPONSE_TRUSTED_KEYS_FILE", str(manifest))
    monkeypatch.setenv("INTELSOC_RESPONSE_TRUSTED_KEYS_SHA256", sha256(raw).hexdigest())
    monkeypatch.setenv("INTELSOC_RESPONSE_TRUSTED_KEY_FINGERPRINTS", json.dumps(list(profile["public_keys"])))
    observed = intercept_http(monkeypatch, lambda _: pytest.fail("unexpected endpoint request"))
    assert agent_cli.main([]) == 0
    assert observed == []


def intercept_http(monkeypatch, handler):
    original = httpx.AsyncClient
    observed = []

    def intercept(**options):
        observed.append(options)
        return original(transport=httpx.MockTransport(handler), **options)

    monkeypatch.setattr(transport.httpx, "AsyncClient", intercept)
    return observed


def test_https_does_not_follow_redirect_or_forward_credentials(tls, credential, monkeypatch):
    config, _, _ = tls
    requests = []

    async def handler(request):
        requests.append(request)
        return httpx.Response(307, headers={"Location": "https://other.invalid/elsewhere"})

    observed = intercept_http(monkeypatch, handler)
    with pytest.raises(ProtocolError, match="redirect"):
        run(AgentClient(config, HttpsTransport(config)).heartbeat(credential))
    request, = requests
    assert str(request.url) == config.server_url + HEARTBEAT
    assert request.headers["Authorization"] == "Bearer " + credential.value
    assert not observed[0]["follow_redirects"] and not observed[0]["trust_env"]


@pytest.mark.parametrize("operation", ["heartbeat", "enroll"])
def test_https_profile_refuses_mismatched_origin_before_secrets_are_sent(tls, profile, credential, monkeypatch, operation):
    config, _, _ = tls
    other = replace(config, public_keys=profile["public_keys"], server_url="https://other.invalid:8445")
    token = generate_agent_secret(ENROLLMENT_PREFIX)[1]
    observed = intercept_http(monkeypatch, lambda _: pytest.fail("mismatched endpoint received a request"))
    with pytest.raises(ConfigurationError, match="profile mismatch") as error:
        client = AgentClient(config, HttpsTransport(other))
        if operation == "heartbeat":
            run(client.heartbeat(credential))
        else:
            run(client.enroll(token, storage=SyntheticStorage()))
    assert observed == []
    assert all(value not in str(error.value) for value in (credential.value, token, "other.invalid"))


@pytest.mark.parametrize("difference", ["port", "trust"])
def test_https_profile_includes_tls_trust_and_effective_port(tls, profile, monkeypatch, difference):
    config, _, _ = tls
    if difference == "port":
        changes = {"server_url": "https://fixture.invalid:9443"}
    else:
        alternate_ca = Path(config.ca_file).with_name("other-ca.pem")
        alternate_ca.write_bytes(Path(config.ca_file).read_bytes())
        changes = {"ca_file": alternate_ca}
    other = replace(config, public_keys=profile["public_keys"], **changes)
    observed = intercept_http(monkeypatch, lambda _: pytest.fail("unexpected endpoint request"))
    with pytest.raises(ConfigurationError, match="profile mismatch"):
        AgentClient(config, HttpsTransport(other))
    assert observed == []


def test_normalized_equivalent_https_profiles_send_to_bound_origin(tls, profile, credential, monkeypatch):
    config, _, _ = tls
    first = replace(config, public_keys=profile["public_keys"], server_url="https://FIXTURE.INVALID:443/")
    second = replace(config, public_keys=profile["public_keys"], server_url="https://fixture.invalid")
    requests = []

    async def handler(request):
        requests.append(request)
        return httpx.Response(401, stream=Stream())

    intercept_http(monkeypatch, handler)
    assert first.connection_profile == second.connection_profile
    with pytest.raises(CredentialRejected):
        run(AgentClient(first, HttpsTransport(second)).heartbeat(credential))
    request, = requests
    assert str(request.url) == "https://fixture.invalid" + HEARTBEAT
    assert request.headers["Authorization"] == "Bearer " + credential.value


@pytest.mark.parametrize("change", ["config", "transport"])
def test_https_binding_rejects_post_construction_profile_changes(tls, profile, credential, monkeypatch, change):
    config, _, _ = tls
    other = replace(config, public_keys=profile["public_keys"], server_url="https://other.invalid")
    network = HttpsTransport(config)
    client = AgentClient(config, network)
    observed = intercept_http(monkeypatch, lambda _: pytest.fail("mutated endpoint received a request"))
    with pytest.raises(AttributeError):
        client.config = other
    with pytest.raises(FrozenInstanceError):
        network.profile = other.connection_profile
    with pytest.raises(AttributeError):
        client._transport = HttpsTransport(other)
    if change == "config":
        object.__setattr__(config, "server_url", other.server_url)
        assert network.profile.origin != other.server_url
    else:
        object.__setattr__(client, "_AgentClient__transport", HttpsTransport(other))
    with pytest.raises(ConfigurationError, match="profile mismatch"):
        run(client.heartbeat(credential))
    with pytest.raises(ConfigurationError, match="profile mismatch"):
        run(client.enroll(generate_agent_secret(ENROLLMENT_PREFIX)[1], storage=SyntheticStorage()))
    assert observed == []


class Stream(httpx.AsyncByteStream):
    def __init__(self, *chunks):
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk


@pytest.mark.parametrize("status, headers, close_error", [
    (401, {"Content-Encoding": "gzip"}, False),
    (403, {"Content-Length": "2049"}, False),
    (403, {"Content-Length": "malformed"}, False),
    (401, {"Content-Type": "application/json"}, True),
])
def test_runtime_stops_on_authentication_status_without_reading_body(
    tls, credential, monkeypatch, status, headers, close_error,
):
    config, _, _ = tls
    requests = []
    closed = []

    class RejectedBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            pytest.fail("authentication rejection body was read")
            yield b""

        async def aclose(self):
            closed.append(True)
            if close_error:
                raise httpx.ReadError("synthetic close failure")

    async def handler(request):
        requests.append(request)
        return httpx.Response(status, headers=headers, stream=RejectedBody())

    async def no_retry(awaitable, **_):
        awaitable.close()
        pytest.fail("authentication rejection was retried")

    intercept_http(monkeypatch, handler)
    monkeypatch.setattr(runtime.asyncio, "wait_for", no_retry)
    run(runtime.AgentRuntime(AgentClient(config, HttpsTransport(config)), credential).run(asyncio.Event()))
    request, = requests
    assert request.url.path == HEARTBEAT and closed == [True]


def test_https_enforces_response_limit_with_or_without_declared_length(tls, credential, monkeypatch):
    config, _, _ = tls
    over = [True, False]

    async def handler(_):
        declared = over.pop(0)
        return httpx.Response(200, headers={"Content-Length": "1"} if declared else {},
                              stream=Stream(b"x" * 1500, b"x" * 549))

    intercept_http(monkeypatch, handler)
    client = AgentClient(config, HttpsTransport(config))
    for _ in range(2):
        with pytest.raises(ProtocolError, match="too large"):
            run(client.heartbeat(credential))


def test_https_rejects_oversized_requests_and_disabled_operations_before_io(tls, credential, monkeypatch):
    config, _, _ = tls
    observed = intercept_http(monkeypatch, lambda _: pytest.fail("unexpected endpoint transport request"))
    client = HttpsTransport(config)
    with pytest.raises(ProtocolError, match="request limits"):
        run(client.post(HEARTBEAT, b"x" * 2001, bearer=credential.value, response_limit=MAX_METADATA_BYTES))
    with pytest.raises(PollingDisabled):
        run(AgentClient(config, client).poll(credential))
    with pytest.raises(ProtocolError):
        run(client.post(POLL + "/ack", b"{}", bearer=credential.value, response_limit=MAX_METADATA_BYTES))
    with pytest.raises(ConfigurationError):
        run(client.post(HEARTBEAT, b"{}", bearer="synthetic-ingestion-credential",
                        response_limit=MAX_METADATA_BYTES))
    assert observed == []


@pytest.mark.parametrize("error_type", [httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout])
def test_transport_sanitizes_network_errors(tls, credential, monkeypatch, error_type):
    config, _, _ = tls
    async def handler(request):
        assert request.extensions["timeout"]["connect"] == config.connect_timeout
        raise error_type("synthetic sensitive detail")
    intercept_http(monkeypatch, handler)
    with pytest.raises(NetworkError) as error:
        run(AgentClient(config, HttpsTransport(config)).heartbeat(credential))
    assert "sensitive" not in str(error.value) and credential.value not in str(error.value)


def test_total_request_deadline_wraps_streaming_response(tls, profile, credential, monkeypatch):
    config, _, _ = tls
    config = replace(config, public_keys=profile["public_keys"], connect_timeout=0.1, request_timeout=0.1)

    class StalledStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{"
            await asyncio.Event().wait()

    async def handler(_):
        return httpx.Response(200, stream=StalledStream())
    intercept_http(monkeypatch, handler)
    with pytest.raises(NetworkError):
        run(AgentClient(config, HttpsTransport(config)).heartbeat(credential))


@pytest.mark.parametrize("platform", ["Windows", "Linux"])
def test_heartbeat_never_advertises_native_capabilities(profile, credential, monkeypatch, platform):
    monkeypatch.setattr(settings.platform, "system", lambda: platform)
    fake = SyntheticTransport(reply(200, {"last_heartbeat_at": NOW.isoformat(), "heartbeat_interval_seconds": 30}))
    client = AgentClient(AgentConfig(**profile), fake)
    assert run(client.heartbeat(credential)) == NOW
    assert fake.posts == [(HEARTBEAT, {
        "agent_version": "0.1.0", "protocol_version": 1, "platform": platform.lower(), "reported_capabilities": [],
    }, credential.value, MAX_METADATA_BYTES)]


def enrollment(config, issued, **changes):
    return reply(201, {"device_id": str(config.device_id), "credential_id": str(issued.identifier),
                       "issued_at": NOW.isoformat(), "credential": issued.value} | changes)


def test_enrollment_requires_storage_and_writes_only_an_initial_credential(profile, credential):
    config = AgentConfig(**profile)
    token = generate_agent_secret(ENROLLMENT_PREFIX)[1]
    fake = SyntheticTransport(enrollment(config, credential))
    client = AgentClient(config, fake)
    with pytest.raises(ConfigurationError):
        run(client.enroll(token))
    with pytest.raises(ConfigurationError):
        run(client.enroll(token, storage=SyntheticStorage(credential)))
    assert fake.posts == []
    storage = SyntheticStorage()
    run(client.enroll(token, storage=storage))
    assert storage.load(config.device_id) == credential
    assert fake.posts == [(ENROLL, {"enrollment_token": token, "device_id": str(config.device_id)}, None, MAX_METADATA_BYTES)]


@pytest.mark.parametrize("kind", ["device", "credential_id", "malformed", "transport", "server", "write"])
def test_enrollment_ambiguity_never_retries_or_replaces(profile, credential, kind):
    config = AgentConfig(**profile)
    token = generate_agent_secret(ENROLLMENT_PREFIX)[1]
    change = {"device": {"device_id": str(uuid4())}, "credential_id": {"credential_id": str(uuid4())},
              "malformed": {"credential": "synthetic-secret"}}.get(kind, {})
    responses = {"transport": NetworkError("synthetic hidden"), "server": reply(503)}
    fake = SyntheticTransport(responses.get(kind, enrollment(config, credential, **change)))
    storage = SyntheticStorage()
    if kind == "write":
        storage.store_initial = lambda *_: False
    with pytest.raises(EnrollmentUncertain) as error:
        run(AgentClient(config, fake).enroll(token, storage=storage))
    assert len(fake.posts) == 1 and storage.credential is None
    assert token not in str(error.value) and credential.value not in str(error.value)


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_authenticated_status_handling(profile, credential, status):
    fake = SyntheticTransport(reply(status, headers=(("Retry-After", "79"),)))
    expected = CredentialRejected if status in (401, 403) else RetryLater
    with pytest.raises(expected) as error:
        run(AgentClient(AgentConfig(**profile), fake).heartbeat(credential))
    if isinstance(error.value, RetryLater):
        assert error.value.retry_after == 79
    assert len(fake.posts) == 1


def test_rate_limited_enrollment_has_no_automatic_retry(profile):
    fake = SyntheticTransport(reply(429, headers=(("Retry-After", "43"),)))
    with pytest.raises(RateLimited) as error:
        run(AgentClient(AgentConfig(**profile), fake).enroll(
            generate_agent_secret(ENROLLMENT_PREFIX)[1], storage=SyntheticStorage(),
        ))
    assert error.value.retry_after == 43 and len(fake.posts) == 1


def continuation(cutoff=NOW, created_at=None, *, identifier=None):
    if created_at is None:
        created_at = cutoff - timedelta(seconds=1)
    return format_poll_cursor(PollCursor(cutoff, created_at, identifier or uuid4()))


def test_poll_continuation_lifecycle_and_credential_rotation(profile, credential):
    first = continuation(created_at=NOW-timedelta(seconds=2))
    second = continuation(created_at=NOW-timedelta(seconds=1))
    fake = SyntheticTransport(reply(204, headers=((POLL_CURSOR_HEADER, first),)),
                              reply(204, headers=((POLL_CURSOR_HEADER, second),)),
                              reply(204), reply(204, headers=((POLL_CURSOR_HEADER, first),)), reply(204))
    client = AgentClient(AgentConfig(**profile), fake)
    for _ in range(4):
        assert run(client.poll(credential, now=NOW)) is None
    replacement = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    assert run(client.poll(replacement, now=NOW)) is None
    assert [call[1] for call in fake.posts] == [{}, {"cursor": first}, {"cursor": second}, {}, {}]
    assert fake.posts[-1][2] == replacement.value


@pytest.mark.parametrize("kind", ["oversized", "malformed", "future", "backward", "altered_cutoff", "duplicate", "nonempty204"])
def test_poll_rejects_malformed_or_unexpected_continuations(profile, credential, kind):
    first = continuation()
    candidates = {"oversized": "x" * 103, "malformed": "synthetic", "future": continuation(NOW+timedelta(seconds=6)),
                  "backward": first, "altered_cutoff": continuation(NOW+timedelta(seconds=1))}
    headers = ((POLL_CURSOR_HEADER, candidates.get(kind, first)),)
    if kind == "duplicate":
        headers *= 2
    body = b"synthetic" if kind == "nonempty204" else b""
    fake = SyntheticTransport(reply(204, headers=((POLL_CURSOR_HEADER, first),)), AgentReply(204, headers, body), reply(204))
    client = AgentClient(AgentConfig(**profile), fake)
    assert run(client.poll(credential, now=NOW)) is None
    with pytest.raises(ProtocolError):
        run(client.poll(credential, now=NOW))
    run(client.poll(credential, now=NOW))
    assert fake.posts[-1][1] == {}


@pytest.mark.parametrize(
    ("status", "operation", "code", "expected"),
    [
        (503, "poll", "unavailable", RetryLater),
        (503, "poll", "signing_unavailable", RetryLater),
        (503, "poll", "authorization_committed_unavailable", ReconciliationRequired),
        (503, "heartbeat", "authorization_committed_unavailable", RetryLater),
        (500, "poll", "authorization_committed_unavailable", RetryLater),
    ],
)
def test_unavailability_classification_is_scoped_to_poll_503(profile, credential, status, operation, code, expected):
    fake = SyntheticTransport(reply(
        status, {"detail": {"code": code, "message": credential.value}}, headers=(("Retry-After", "37"),),
    ))
    client = AgentClient(AgentConfig(**profile), fake)
    with pytest.raises(expected) as error:
        run(getattr(client, operation)(credential))

    assert type(error.value) is expected
    if expected is RetryLater:
        assert error.value.retry_after == 37
    else:
        assert not hasattr(error.value, "retry_after")
    assert credential.value not in str(error.value)
    assert len(fake.posts) == 1


@pytest.mark.parametrize("variant", ["empty", "html", "malformed", "duplicate", "wrong_shape", "unknown_code"])
def test_ambiguous_poll_503_fails_with_sanitized_protocol_error(profile, credential, variant):
    secret = credential.value.encode()
    headers = (("Content-Type", "application/json"),)
    if variant == "empty":
        response = reply(503)
    elif variant == "html":
        response = AgentReply(503, (("Content-Type", "text/html"),), b"<html>" + secret + b"</html>")
    elif variant == "malformed":
        response = AgentReply(503, headers, b'{"detail":"' + secret)
    elif variant == "duplicate":
        body = b'{"detail":{"code":"unavailable","code":"authorization_committed_unavailable","message":"'
        response = AgentReply(503, headers, body + secret + b'"}}')
    elif variant == "wrong_shape":
        response = reply(503, {"detail": {"code": "authorization_committed_unavailable"}, "secret": credential.value})
    else:
        response = reply(503, {"detail": {"code": credential.value, "message": "synthetic unknown error"}})

    fake = SyntheticTransport(response)
    with pytest.raises(ProtocolError) as error:
        run(AgentClient(AgentConfig(**profile), fake).poll_delivery(credential, now=NOW))

    assert credential.value not in str(error.value)
    assert len(fake.posts) == 1


def synthetic_wire(signing, credential):
    return signing.sign(credential_id=credential.identifier)


def wire_reply(wire):
    return AgentReply(200, (("Content-Type", "application/json"),), wire)


def test_valid_signed_wire_is_verified_without_acknowledgement_or_execution(profile, credential, signing):
    fake = SyntheticTransport(wire_reply(synthetic_wire(signing, credential)))
    client = AgentClient(AgentConfig(**profile), fake)
    verified = run(client.poll(credential, now=NOW))
    assert verified.credential_id == credential.identifier and verified.action_id == signing.action.action_id
    assert [call[0] for call in fake.posts] == [POLL]
    assert not hasattr(client, "acknowledge") and not hasattr(client, "report_outcome")


@pytest.mark.parametrize("kind", ["tampered", "malformed", "expired", "other_device", "other_credential",
                                  "unknown_key", "version", "parameters", "protected"])
def test_poll_verifies_binding_trust_format_expiry_and_local_protection(profile, credential, signing, kind):
    config = AgentConfig(**profile)
    wire = synthetic_wire(signing, credential)
    checked = NOW
    if kind == "tampered":
        envelope = json.loads(wire)
        c = envelope["signature"][0]
        envelope["signature"] = ("A" if c != "A" else "B") + envelope["signature"][1:]
        wire = encoded(envelope)
    elif kind == "malformed":
        wire = b"{" + wire
    elif kind == "expired":
        checked = NOW + timedelta(minutes=3)
    elif kind == "other_device":
        config = AgentConfig(**(profile | {"device_id": uuid4()}))
    elif kind == "other_credential":
        credential = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
    elif kind == "unknown_key":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        config = AgentConfig(**(profile | {"public_keys": {sha256(other).hexdigest(): _encode_base64url(other)}}))
    elif kind in {"version", "parameters"}:
        envelope = json.loads(wire)
        if kind == "version":
            envelope["payload"]["version"] = 2
        else:
            envelope["payload"]["parameters"]["unexpected"] = "synthetic"
        envelope["signature"] = _encode_base64url(signing.material.sign(PROTOCOL + encoded(envelope["payload"])))
        wire = encoded(envelope)
    else:
        config = AgentConfig(**(profile | {"protected_targets": ProtectedTargets(devices={config.device_id})}))
    client = AgentClient(config, SyntheticTransport(wire_reply(wire)))
    with pytest.raises(ActionAuthorizationError):
        run(client.poll(credential, now=checked))


def test_runtime_uses_bounded_backoff_and_never_polls(profile, credential, monkeypatch):
    fake = SyntheticTransport(reply(429, headers=(("Retry-After", "79"),)), NetworkError("synthetic"),
                              reply(200, {"last_heartbeat_at": NOW.isoformat(), "heartbeat_interval_seconds": 30}))
    client = AgentClient(AgentConfig(**profile), fake)
    delays = []

    async def pause(awaitable, timeout):
        awaitable.close()
        delays.append(timeout)
        if len(delays) < 3:
            raise TimeoutError

    monkeypatch.setattr(runtime.asyncio, "wait_for", pause)
    run(runtime.AgentRuntime(client, credential).run(asyncio.Event()))
    assert delays == [79, 120, 30]
    assert [post[0] for post in fake.posts] == [HEARTBEAT] * 3


def test_poll_retry_primitive_respects_minimum_cap_and_recovery():
    schedule = runtime.RetrySchedule(5, 30)
    assert [schedule.failure(20), schedule.failure(), schedule.failure(), schedule.failure(), schedule.success()] == [
        20, 20, 30, 30, 5,
    ]


def test_valid_http_date_retry_after_is_bounded():
    from app.endpoint_agent.client import _retry_after

    assert _retry_after(format_datetime(NOW + timedelta(seconds=23), usegmt=True), 120, NOW) == 23
    assert _retry_after("121", 120, NOW) is None
    assert _retry_after("invalid", 120, NOW) is None

def test_poll_delivery_and_legacy_poll_share_cursor_and_verify_same_bytes(profile, credential, signing):
    first = continuation(created_at=NOW - timedelta(seconds=2))
    second = continuation(created_at=NOW - timedelta(seconds=1))
    wire = synthetic_wire(signing, credential)
    fake = SyntheticTransport(
        reply(204, headers=((POLL_CURSOR_HEADER, first),)),
        reply(204, headers=((POLL_CURSOR_HEADER, second),)),
        wire_reply(wire), wire_reply(wire),
    )
    client = AgentClient(AgentConfig(**profile), fake)
    assert run(client.poll_delivery(credential, now=NOW)) is None
    assert run(client.poll(credential, now=NOW)) is None
    delivery = run(client.poll_delivery(credential, now=NOW))
    assert delivery.wire is wire
    assert delivery.authorization == run(client.poll(credential, now=NOW))
    assert wire.decode() not in repr(delivery)
    with pytest.raises(FrozenInstanceError):
        delivery.wire = b"changed"
    assert [call[1] for call in fake.posts] == [{}, {"cursor": first}, {"cursor": second}, {}]


def test_poll_delivery_rejects_bad_signature_without_exposing_delivery(profile, credential, signing):
    wire = json.loads(synthetic_wire(signing, credential))
    signature = wire["signature"]
    wire["signature"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    client = AgentClient(AgentConfig(**profile), SyntheticTransport(wire_reply(encoded(wire))))
    with pytest.raises(ActionAuthorizationError):
        run(client.poll_delivery(credential, now=NOW))
