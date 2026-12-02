from hashlib import sha256
from pathlib import Path
import runpy
from zipfile import ZipFile

import pytest


ASSETS = Path(__file__).resolve().parents[2] / "deployment/response"
build = runpy.run_path(str(ASSETS / "build-final-acceptance.py"))["build"]
verify = runpy.run_path(str(ASSETS / "verify-final-acceptance.py"))["verify"]


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_acceptance_archive_integrity_and_disabled_entrypoint(tmp_path, platform):
    path = build(tmp_path, platform)
    assert verify(path, sha256(path.read_bytes()).hexdigest()) > 50
    with ZipFile(path) as archive:
        names = set(archive.namelist())
        assert "app/endpoint_agent/isolation_witness.py" in names
        assert "app/endpoint_agent/restriction_collectors.py" in names
        assert "app/endpoint_agent/managed_peers.py" in names
        assert "app/response/execution.py" not in names
        for name in names:
            if name.endswith(".py"):
                compile(archive.read(name), name, "exec")
        scan_assets = {"launch-managed-linux.py", "intelsoc-linux-scan-pilot.service",
                       "intelsoc-linux-scan-observer.service"}
        if platform == "linux":
            assert b"--managed-heartbeat" in archive.read("intelsoc-response-agent.service")
            assert scan_assets <= names
            for asset in scan_assets:
                assert archive.read(asset) == (ASSETS / asset).read_bytes()
            assert b"User=intelsoc-response\n" in archive.read("intelsoc-linux-scan-pilot.service")
            assert b"User=intelsoc-scan-observer\n" in archive.read("intelsoc-linux-scan-observer.service")
        else:
            assert "launch-windows.py" in names
            assert not scan_assets & names
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify(path, "0" * 64)


@pytest.mark.parametrize("name", ["../outside", "/absolute", "app/NUL.txt", r"app\escaped"])
def test_verifier_rejects_unsafe_inventory(tmp_path, name):
    path = tmp_path / "unsafe.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr(name.replace(chr(92), "~"), "payload")
        archive.writestr("SHA256SUMS", sha256(b"payload").hexdigest() + f"  {name}\n")
    if chr(92) in name:
        path.write_bytes(path.read_bytes().replace(b"app~escaped", b"app\x5cescaped"))
    with pytest.raises(ValueError, match="unsafe archive inventory"):
        verify(path, sha256(path.read_bytes()).hexdigest())
