"""Native adapter contract tests. Scanners and network are never invoked."""

import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import PurePosixPath, PureWindowsPath
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import native_scan
from app.endpoint_agent.journal import JournalAuthorizationError, JournalConflict, JournalState, LocalObservation
from app.response.domain import ScanParameters
from test_endpoint_journal import credential, persisted, profile, setup, signing


@pytest.fixture
def scanner(monkeypatch, persisted):
    monkeypatch.setattr(native_scan, "_now", persisted.clock)
    invoke = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(native_scan.subprocess, "run", invoke)
    return invoke


def acknowledge(persisted, profile_name=native_scan.PILOT_PROFILE):
    action = replace(persisted.signing.action, parameters=ScanParameters(profile=profile_name),
                     target_key=f"scan:{profile_name}")
    wire = persisted.wire(candidate=action)
    assert persisted.journal.receive(wire)
    assert persisted.journal.begin_acknowledgement(*persisted.ids)
    assert persisted.journal.confirm_acknowledgement(*persisted.ids)
    return persisted.journal.get(persisted.ids[0]).digest


@pytest.fixture(params=["windows", "linux"])
def adapter(request, monkeypatch):
    monkeypatch.setattr(native_scan, "detect_platform", lambda: request.param)
    if request.param == "windows":
        binary = PureWindowsPath(r"C:\Program Files\Defender\MpCmdRun.exe")
        target = PureWindowsPath(r"C:\Program Files\IntelSOC\fixture.txt")
        scanner = native_scan.DefenderScan(str(binary), str(target))
    else:
        monkeypatch.setattr(native_scan.os, "geteuid", lambda: 995, raising=False)
        binary = PurePosixPath("/usr/bin/clamscan")
        target = PurePosixPath("/opt/intelsoc/fixture.txt")
        scanner = native_scan.ClamAVScan(str(binary), str(target), "/var/lib/intelsoc-clamav")
        monkeypatch.setattr(native_scan, "_protected_path", lambda value, **kw: (PurePosixPath(value), None))
        monkeypatch.setattr(native_scan.os, "access", lambda path, mode: True)
    monkeypatch.setattr(native_scan, "_scan_paths", lambda *args, **kw: (binary, target))
    return scanner


def test_exact_configuration_and_single_durable_claim(persisted, adapter, scanner):
    digest = acknowledge(persisted)

    def intercept(command, **options):
        assert persisted.journal.get(persisted.ids[0]).state is JournalState.EXECUTING
        assert options["shell"] is False and options["timeout"] == 45
        assert options["stdout"] == options["stderr"] == options["stdin"] == subprocess.DEVNULL
        if isinstance(adapter, native_scan.DefenderScan):
            assert command == (adapter.executable, "-Scan", "-ScanType", "3", "-File", adapter.target,
                               "-DisableRemediation")
        else:
            assert command == (adapter.executable, f"--database={adapter.database}", "--official-db-only=yes",
                               "--fail-if-cvd-older-than=7", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
                               adapter.target)
        return SimpleNamespace(returncode=0)

    scanner.side_effect = intercept
    result = native_scan.run_journal_scan(persisted.journal, adapter, *persisted.ids, expected_digest=digest)
    assert result is LocalObservation.EFFECT_UNVERIFIED
    journal = persisted.reopen()
    assert journal.get(persisted.ids[0]).state is JournalState.OUTCOME_RECORDED
    assert native_scan.run_journal_scan(journal, adapter, *persisted.ids, expected_digest=digest) is None
    scanner.assert_called_once()


@pytest.mark.parametrize("case", ["profile", "identity", "digest", "margin", "credential"])
def test_no_process_without_matching_fresh_authorization(persisted, adapter, scanner, case):
    digest = acknowledge(persisted, "quick" if case == "profile" else native_scan.PILOT_PROFILE)
    action_id, attempt_id = persisted.ids
    if case == "identity":
        attempt_id = uuid4()
    if case == "digest":
        digest = "0" * 64
    if case == "margin":
        persisted.at += timedelta(seconds=50)
    if case == "credential":
        persisted.credentials.current = None
        with pytest.raises(JournalAuthorizationError):
            native_scan.run_journal_scan(persisted.journal, adapter, action_id, attempt_id, expected_digest=digest)
    else:
        assert native_scan.run_journal_scan(persisted.journal, adapter, action_id, attempt_id,
                                            expected_digest=digest) is None
    assert persisted.journal.get(action_id).state is JournalState.ACKNOWLEDGED
    scanner.assert_not_called()


@pytest.mark.parametrize("failure", ["timeout", "launch", "returncode", "late"])
def test_incomplete_scan_stays_unverified_and_does_not_retry(persisted, adapter, scanner, failure):
    digest = acknowledge(persisted)
    persisted.at += timedelta(seconds=30)

    def do_scan(*args, **options):
        assert options["timeout"] == 20
        if failure == "timeout":
            raise subprocess.TimeoutExpired("sensitive command", options["timeout"])
        if failure == "launch":
            raise OSError("sensitive path")
        if failure == "late":
            persisted.at += timedelta(seconds=30)
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=2)

    scanner.side_effect = do_scan
    assert native_scan.run_journal_scan(persisted.journal, adapter, *persisted.ids,
                                        expected_digest=digest) is LocalObservation.HANDLER_ERROR
    assert persisted.journal.get(persisted.ids[0]).history[-1].code == "HANDLER_ERROR"
    assert native_scan.run_journal_scan(persisted.journal, adapter, *persisted.ids, expected_digest=digest) is None
    scanner.assert_called_once()


def test_only_one_concurrent_process(persisted, adapter, scanner, monkeypatch):
    digest = acknowledge(persisted)
    ready = Barrier(2, timeout=10)
    adapter_type = type(adapter)
    command = adapter_type.command

    def race(self):
        ready.wait()
        return command(self)

    monkeypatch.setattr(adapter_type, "command", race)

    def attempt():
        try:
            return native_scan.run_journal_scan(persisted.journal, adapter, *persisted.ids, expected_digest=digest)
        except JournalConflict:
            return None  # The losing caller may observe the already-recorded state.

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert results.count(LocalObservation.EFFECT_UNVERIFIED) == 1 and results.count(None) == 1
    scanner.assert_called_once()


def test_scanner_exit_codes_do_not_claim_verified_outcomes():
    defender = native_scan.DefenderScan("", "")
    clamav = native_scan.ClamAVScan("", "", "")
    assert [rc for rc in (-1, 0, 1, 2, 3) if defender.completed(rc)] == [0]
    assert [rc for rc in (-1, 0, 1, 2, 3) if clamav.completed(rc)] == [0, 1]


def test_wrong_platform_rejects_before_path_access(monkeypatch):
    inspect_path = Mock(side_effect=AssertionError("filesystem inspected"))
    monkeypatch.setattr(native_scan, "_scan_paths", inspect_path)
    monkeypatch.setattr(native_scan, "detect_platform", lambda: "windows")
    with pytest.raises(native_scan.ScanUnavailable):
        native_scan.ClamAVScan("", "", "").command()
    monkeypatch.setattr(native_scan, "detect_platform", lambda: "linux")
    with pytest.raises(native_scan.ScanUnavailable):
        native_scan.DefenderScan("", "").command()
    inspect_path.assert_not_called()


@pytest.mark.parametrize("case", ["operator_owned", "writable_parent", "linked_target", "oversized", "unreadable"])
def test_linux_rejects_unprotected_scan_configuration(monkeypatch, case):
    binary = PurePosixPath("/usr/bin/clamscan")
    target = PurePosixPath("/opt/intelsoc/fixture.txt")
    database = PurePosixPath("/var/lib/intelsoc-clamav")

    def metadata(path):
        permissions = stat.S_IFREG | 0o755 if path == binary else stat.S_IFDIR | 0o755
        owner, size, links = 0, 32, 1
        if path == target:
            permissions = stat.S_IFREG | 0o644
            owner = 995 if case == "operator_owned" else 0
            size = 2 * 1024**2 if case == "oversized" else size
            links = 2 if case == "linked_target" else 1
        if path == target.parent and case == "writable_parent":
            permissions |= stat.S_IWGRP
        return SimpleNamespace(st_mode=permissions, st_uid=owner, st_size=size, st_nlink=links)

    monkeypatch.setattr(native_scan, "detect_platform", lambda: "linux")
    monkeypatch.setattr(native_scan.os, "geteuid", lambda: 995, raising=False)
    monkeypatch.setattr(native_scan.os, "access", lambda path, mode: (path, case) != (target, "unreadable"))
    monkeypatch.setattr(native_scan, "_ca_path_info", metadata)
    with pytest.raises(native_scan.ScanUnavailable, match="^invalid ClamAV pilot configuration$"):
        native_scan.ClamAVScan(str(binary), str(target), str(database)).command()


@pytest.mark.parametrize("drive_type", [0, 2, 4])
def test_windows_rejects_nonfixed_drives_before_stat(monkeypatch, drive_type):
    inspect_path = Mock(side_effect=AssertionError("filesystem inspected"))
    monkeypatch.setattr(native_scan, "detect_platform", lambda: "windows")
    monkeypatch.setattr(native_scan, "_windows_drive_type", lambda _: drive_type)
    monkeypatch.setattr(native_scan, "_ca_path_info", inspect_path)
    adapter = native_scan.DefenderScan(r"C:\Platform\MpCmdRun.exe", r"C:\Pilot\fixture.txt")
    with pytest.raises(native_scan.ScanUnavailable, match="^invalid Microsoft Defender pilot configuration$"):
        adapter.command()
    inspect_path.assert_not_called()
