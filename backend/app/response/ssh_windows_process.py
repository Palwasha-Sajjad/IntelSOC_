"""Fixed Windows SSH process operation for the administrator-pinned disposable fixture."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import json
import os
from pathlib import Path, PureWindowsPath
import re
from time import monotonic
from uuid import UUID

from app.response.domain import ActionSpec, ActionType, ProcessParameters, executable_identity, normalize_device_id


_SCRIPT = Path(__file__).with_suffix(".ps1")
_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
_SID = re.compile(r"S-1-5-21(?:-[0-9]{1,10}){4}")


def fixed_script() -> bytes:
    script = _SCRIPT.read_bytes()
    if not script.isascii() or len(script) > 16_384:
        raise ValueError("invalid packaged Windows process operation")
    return script


class ProcessPhase(StrEnum):
    PREPARE = "prepare"
    EXECUTE = "execute"
    OBSERVE = "observe"


@dataclass(frozen=True)
class WindowsProcessFixture:
    device_id: UUID
    executable: str
    digest: str

    def __post_init__(self):
        if (type(self.device_id) is not UUID or not self.device_id.int
                or type(self.executable) is not str or len(self.executable) > 260
                or executable_identity(self.executable)[0] != "windows"
                or tuple(part.casefold() for part in PureWindowsPath(self.executable).parts[-2:])
                   != ("intelsoc-ssh-acceptance", "fixture.exe")
                or type(self.digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.digest)):
            raise ValueError("invalid protected Windows process fixture")

    @classmethod
    def from_environment(cls):
        return cls(normalize_device_id(os.environ["INTELSOC_SSH_DISPOSABLE_DEVICE"]),
                   os.environ["INTELSOC_SSH_PROCESS_FIXTURE"],
                   os.environ["INTELSOC_SSH_PROCESS_FIXTURE_SHA256"])

    def require_action(self, spec: ActionSpec) -> ProcessParameters:
        parameters = spec.parameters
        if (spec.device_id != self.device_id or spec.action_type is not ActionType.KILL_PROCESS
                or type(parameters) is not ProcessParameters or not 4 < parameters.pid < 2**31
                or executable_identity(parameters.executable) != executable_identity(self.executable)):
            raise ValueError("action is outside the disposable Windows process scope")
        return parameters


@dataclass(frozen=True)
class ProcessTiming:
    boot: int
    counter: int
    frequency: int
    utc: int

    def __post_init__(self):
        if (any(type(value) is not int or not 0 < value < 2**63
                for value in (self.boot, self.counter, self.frequency, self.utc))
                or not 1_000_000 <= self.frequency <= 1_000_000_000 or self.boot > self.utc):
            raise ValueError("invalid Windows process timing observation")

    def cutoff(self, deadline: float) -> int:
        # The sample was taken before we received its reply. Start the remaining
        # clock budget at reply receipt and subtract a propagation/drift reserve.
        remaining = deadline - monotonic() - 2.0
        if not 0 < remaining <= 120:
            raise TimeoutError("the Windows execution window is unavailable")
        return self.counter + int(remaining * self.frequency)


@dataclass(frozen=True)
class ProcessOperation:
    phase: ProcessPhase
    job_id: UUID
    fixture: WindowsProcessFixture
    spec: ActionSpec
    expected_sid: str
    timing: ProcessTiming | None = None
    cutoff: int | None = None

    def __post_init__(self):
        if (type(self.phase) is not ProcessPhase or type(self.job_id) is not UUID or not self.job_id.int
                or type(self.fixture) is not WindowsProcessFixture or type(self.spec) is not ActionSpec
                or type(self.expected_sid) is not str or not _SID.fullmatch(self.expected_sid)):
            raise ValueError("invalid Windows process request")
        self.fixture.require_action(self.spec)
        if self.phase is ProcessPhase.EXECUTE:
            if (type(self.timing) is not ProcessTiming or type(self.cutoff) is not int
                    or not self.timing.counter < self.cutoff < 2**63
                    or self.cutoff - self.timing.counter > 120 * self.timing.frequency):
                raise ValueError("invalid Windows execution cutoff")
        elif self.timing is not None or self.cutoff is not None:
            raise ValueError("read-only Windows operations do not carry an execution window")

    def payload(self, target) -> bytes:
        parameters = self.fixture.require_action(self.spec)
        since_epoch = datetime.fromisoformat(parameters.started_at) - _EPOCH
        data = {
            "phase": self.phase.value, "job": self.job_id.hex, "pid": parameters.pid,
            "started": (since_epoch.days * 86400 + since_epoch.seconds) * 1_000_000 + since_epoch.microseconds,
            "machine": target.expected_hostname, "account": f"{target.expected_hostname}\\{target.username}",
            "sid": self.expected_sid, "executable": self.fixture.executable, "digest": self.fixture.digest,
        }
        if self.timing is not None:
            data.update(boot=self.timing.boot, counter=self.timing.counter, frequency=self.timing.frequency,
                        utc=self.timing.utc, cutoff=self.cutoff)
        encoded = base64.b64encode(json.dumps(data, ensure_ascii=True).encode("ascii"))
        return encoded + b"\n" + fixed_script()


def decode_reply(raw: bytes, phase: ProcessPhase) -> dict:
    result = json.loads(raw.decode("utf-8"))
    if type(result) is not dict:
        raise ValueError("invalid Windows process reply")
    if phase is ProcessPhase.PREPARE and result.keys() == {"boot", "counter", "frequency", "utc"}:
        ProcessTiming(**result)
    elif (result.keys() != {"status"} or type(result["status"]) is not str or result["status"] not in
          ({"invoked"} if phase is ProcessPhase.EXECUTE else {"present", "absent"} if phase is ProcessPhase.OBSERVE else set())):
        raise ValueError("invalid Windows process reply")
    return result
