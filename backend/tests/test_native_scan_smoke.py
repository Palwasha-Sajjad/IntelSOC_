"""Opt-in local native scanner acceptance; no response delivery or journal changes.

Run on an authorized test endpoint with the existing protected harmless fixture.
This checks the installed scanner, not remote execution or signed evidence.
"""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from app.endpoint_agent.native_scan import ClamAVScan, DefenderScan, detect_platform
from app.response.lab_scan_receipt import PILOT_FIXTURE, PILOT_FIXTURE_DIGEST, observed_clean_file


@pytest.mark.skipif(os.environ.get("INTELSOC_NATIVE_SCAN_SMOKE") != "1",
                    reason="native scanner smoke test requires explicit local opt-in")
def test_installed_native_scanner_on_protected_clean_fixture():
    platform = detect_platform()
    if platform == "linux":
        adapter = ClamAVScan("/usr/bin/clamscan", PILOT_FIXTURE, "/var/lib/intelsoc-clamav")
        digest = PILOT_FIXTURE_DIGEST
    elif platform == "windows":
        executable = os.environ.get("INTELSOC_SMOKE_DEFENDER_EXECUTABLE")
        if not executable:
            pytest.fail("Set the independently verified Defender executable path")
        target = r"C:\ProgramData\IntelSOC-Response-Pilot\defender-fixture\fixture.txt"
        adapter = DefenderScan(executable, target)
        digest = sha256(b"IntelSOC Windows Defender pilot fixture.\r\n").hexdigest()
    else:
        pytest.skip("unsupported platform")

    command = adapter.command()
    fixture = Path(adapter.target)
    assert sha256(fixture.read_bytes()).hexdigest() == digest, "unexpected fixture; do not scan"
    env = {"SystemRoot": os.environ["SystemRoot"]} if platform == "windows" else {}
    result = subprocess.run(command, cwd=os.path.dirname(command[0]), env=env,
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=45, check=False, shell=False)
    assert sha256(fixture.read_bytes()).hexdigest() == digest, "fixture changed"
    assert result.returncode == 0, "scanner did not return clean completion"
    if platform == "linux":
        assert observed_clean_file(result.stdout, result.stderr, result.returncode)
    # Defender exit status alone is only a local smoke result, not independent
    # completion evidence. Neither branch creates an action or signs a receipt.
