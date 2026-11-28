"""Local credential persistence, separate from enrollment and transport."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import PurePosixPath
import stat
from uuid import UUID, uuid4

from app.response.action_protocol import _unique_object

from .config import AgentConfig, AgentCredential, AgentError, detect_platform


MAX_RECORD_BYTES = 1024


class CredentialStorageError(AgentError):
    pass


def credential_record_id(config: AgentConfig) -> str:
    if type(config) is not AgentConfig:
        raise CredentialStorageError("validated provisioning configuration is required")
    # The UUID uses exactly 16 bytes, followed by the normalized ASCII origin.
    identity = config.device_id.bytes + config.connection_profile.origin.encode("ascii")
    return sha256(b"IntelSOC:response-credential-record:v2\x00" + identity).hexdigest()


class BoundCredentialStore:
    """Store one record for a specific device and normalized HTTPS origin."""

    def __init__(self, config: AgentConfig, records):
        self._device = config.device_id
        self._origin = config.server_url
        self._records = records

    def load(self, device_id: UUID) -> AgentCredential | None:
        try:
            if type(device_id) is not UUID or device_id != self._device:
                raise ValueError
            raw = self._records.read()
            if raw is None:
                return None
            if type(raw) is not bytes or not 0 < len(raw) <= MAX_RECORD_BYTES:
                raise ValueError
            data = json.loads(raw, object_pairs_hook=_unique_object)
            if (type(data) is not dict or data.keys() != {"device", "origin", "credential"}
                    or data["device"] != str(self._device) or data["origin"] != self._origin):
                raise ValueError
            return AgentCredential(data["credential"])
        except (OSError, ValueError, TypeError, RecursionError, AgentError):
            raise CredentialStorageError("response credential could not be loaded") from None

    def store_initial(self, device_id: UUID, credential: AgentCredential) -> bool:
        try:
            if type(device_id) is not UUID or device_id != self._device or type(credential) is not AgentCredential:
                raise ValueError
            record = json.dumps({"device": str(self._device), "origin": self._origin,
                                 "credential": credential.value}, separators=(",", ":")).encode()
            if len(record) > MAX_RECORD_BYTES:
                raise ValueError
            return self._records.create(record)
        except (OSError, ValueError, TypeError, AgentError):
            raise CredentialStorageError("response credential could not be saved") from None


class LinuxRecords:
    def __init__(self, directory: str, config: AgentConfig):
        path = PurePosixPath(directory)
        if not path.is_absolute() or directory.startswith("//") or not path.name or ".." in path.parts:
            raise CredentialStorageError("invalid response credential directory")
        self._path = path
        self._name = f"v2-{credential_record_id(config)}.json"

    @contextmanager
    def _directory(self):
        uid = os.geteuid()
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        current = os.open("/", flags)
        try:
            for part in self._path.parts[1:]:
                parent = os.fstat(current)
                if parent.st_uid not in {0, uid} or parent.st_mode & 0o022:
                    raise ValueError
                child = os.open(part, flags, dir_fd=current)
                os.close(current)
                current = child
            info = os.fstat(current)
            if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError
            yield current
        finally:
            os.close(current)

    def read(self) -> bytes | None:
        with self._directory() as directory:
            try:
                fd = os.open(self._name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=directory)
            except FileNotFoundError:
                return None
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError
                return stream.read(MAX_RECORD_BYTES + 1)

    def create(self, record: bytes) -> bool:
        with self._directory() as directory:
            temporary = f".pending-{uuid4().hex}"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(record)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temporary, self._name, src_dir_fd=directory, dst_dir_fd=directory,
                            follow_symlinks=False)
                except FileExistsError:
                    return False
            finally:
                os.unlink(temporary, dir_fd=directory)
            os.fsync(directory)
            return True


def open_credential_store(config: AgentConfig, directory: str | None = None) -> BoundCredentialStore:
    if detect_platform() == "windows":
        if directory is not None:
            raise CredentialStorageError("Windows response credentials require the account vault")
        from .windows_vault import WindowsRecords

        records = WindowsRecords(config)
    else:
        if not directory:
            raise CredentialStorageError("response credential directory is required")
        records = LinuxRecords(directory, config)
    return BoundCredentialStore(config, records)
