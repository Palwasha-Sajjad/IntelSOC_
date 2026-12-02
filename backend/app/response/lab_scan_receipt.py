"""Wire data shared by the isolated Linux scanner observer and backend verifier."""

from uuid import UUID


LINUX_PILOT_DEVICE = UUID("fe9b9333-3c20-4812-9ea7-6dbed4b2bfbd")
WINDOWS_PILOT_DEVICE = UUID("1817f810-748d-4a04-8e8a-0c2a76541e4c")
DISPOSABLE_SCAN_DENIED_DEVICES = frozenset({
    LINUX_PILOT_DEVICE, WINDOWS_PILOT_DEVICE,
    UUID("d4b0f148-9e0a-4e19-8397-07bd7dc298f4"),
    UUID("bd4e32bb-274a-48c4-9379-ae430391cfc7"),
})
LINUX_PILOT_CREDENTIAL = UUID("38bfae5f-bfaf-41e5-9b07-dae5574c6ec5")
LIVE_RECEIPT_DOMAIN = b"IntelSOC:lab-clamav-observation:v2\x00"
PILOT_FIXTURE = "/opt/intelsoc-scan-pilot/fixture.txt"
PILOT_FIXTURE_DIGEST = "e36ca1e76a978296600346c18fedd5812fd6ff2b34b4a6d7130e20abbc716081"
MAX_LIVE_RECEIPT = 1500


def observed_clean_file(stdout: bytes, stderr: bytes, returncode: int) -> bool:
    if (type(stdout) is not bytes or not 0 < len(stdout) <= 16 * 1024
            or type(stderr) is not bytes or stderr or type(returncode) is not int or returncode != 0):
        return False
    lines = stdout.splitlines()
    summary = b"----------- SCAN SUMMARY -----------"
    if lines.count(summary) != 1:
        return False
    boundary = lines.index(summary)
    target = PILOT_FIXTURE.encode("ascii") + b": OK"
    if [line for line in lines[:boundary] if line] != [target]:
        return False
    totals = lines[boundary + 1:]
    for label, value in ((b"Scanned files:", b" 1"), (b"Infected files:", b" 0")):
        if [line for line in totals if line.startswith(label)] != [label + value]:
            return False
    errors = [line for line in totals if line.startswith(b"Total errors:")]
    return errors in ([], [b"Total errors: 0"])
