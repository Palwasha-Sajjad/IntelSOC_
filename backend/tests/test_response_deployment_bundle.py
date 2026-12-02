"""Validate the execution-disabled release inventory without starting a service."""

from hashlib import sha256
from pathlib import Path
from runpy import run_path
from zipfile import ZipFile

import pytest


@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("managed", [False, True])
def test_response_bundle_is_bounded_and_execution_disabled(tmp_path, platform, managed):
    root = Path(__file__).resolve().parents[2]
    builder = run_path(str(root / "deployment/response/build-heartbeat-bundles.py"))
    bundle = builder["build"](tmp_path, platform, managed=managed)
    with ZipFile(bundle) as archive:
        names = set(archive.namelist())
        assert len(names) == len(archive.namelist()) and archive.testzip() is None
        assert ("app/endpoint_agent/journal.py" in names) is managed
        assert ("docs/COMMON_RESPONSE_AGENT_ACCEPTANCE.md" in names) is managed
        if platform == "windows":
            assert "launch-windows.py" in names and "dependencies/" in names
        else:
            unit = "intelsoc-response-agent.service" if managed else "intelsoc-response-heartbeat.service"
            assert unit in names and "launch.py" in names
            command = archive.read(unit)
            assert b"--managed-heartbeat" in command if managed else b"--heartbeat" in command
        files = {name for name in names if not name.endswith("/")}
        if managed:
            sums = dict(line.split("  ", 1)[::-1] for line in archive.read("SHA256SUMS").decode("ascii").splitlines())
            assert set(sums) == files - {"SHA256SUMS"}
            assert all(sha256(archive.read(name)).hexdigest() == sums[name] for name in sums)
        else:
            assert "SHA256SUMS" not in files
        assert not any(name.endswith((".env", ".key", ".pem", ".sqlite3")) or Path(name).name.startswith(
            ("native_", "lab_", "ip_block_runtime", "managed_peers", "dispatch", "execution")) for name in files)
        for name in sorted(files):
            if name.endswith(".py"):
                compile(archive.read(name), name, "exec")
