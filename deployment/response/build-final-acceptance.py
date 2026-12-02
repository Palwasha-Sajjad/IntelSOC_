"""Build supplemental managed acceptance source archives without modifying earlier bundles."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy
from zipfile import ZIP_DEFLATED, ZipFile

BASE = runpy.run_path(str(Path(__file__).with_name("build-heartbeat-bundles.py")))
ROOT = BASE["ROOT"]
NATIVE = (
    "host_isolation", "host_isolation_native", "isolation_witness", "ip_block",
    "ip_block_actuator", "ip_block_effect", "ip_block_ledger", "ip_block_native",
    "ip_block_observation", "ip_block_runtime", "lab_defender_observer", "lab_defender_pipe",
    "lab_scan_observer", "lab_scan_runtime", "managed_peers", "managed_scan",
    "managed_windows_pipe", "native_account", "native_domain", "native_process",
    "native_restrictions", "native_scan", "protected_storage", "restriction_collectors",
    "restriction_peers", "reversal_runtime",
)
WIRE = ("defender_timing", "lab_defender_receipt", "lab_scan_receipt", "restriction_evidence")


def build(output: Path, platform: str) -> Path:
    if platform not in ("windows", "linux"):
        raise ValueError("unsupported platform")
    agent = BASE["AGENT_MODULES"] + BASE["MANAGED_AGENT_MODULES"] + NATIVE
    shared = BASE["SHARED_MODULES"] + BASE["MANAGED_SHARED_MODULES"] + WIRE
    files = {"app/__init__.py": ROOT / "backend/app/__init__.py"}
    for package, modules in (("endpoint_agent", agent), ("response", shared)):
        for module in modules:
            name = f"app/{package}/{module}.py"
            files[name] = ROOT / "backend" / name
    launcher = "launch-windows.py" if platform == "windows" else "launch.py"
    assets = ["verify-final-acceptance.py", "managed-journal.conf.example", launcher]
    if platform == "linux":
        # Ship the existing opt-in scan sources alongside the disabled common service.
        # Packaging does not register, start or enable any service.
        assets.extend(("intelsoc-response-agent.service", "launch-managed-linux.py",
                       "intelsoc-linux-scan-pilot.service", "intelsoc-linux-scan-observer.service"))
    else:
        assets.append("lab-defender-pilot.py")
    files.update({name: ROOT / "deployment/response" / name for name in assets})
    for name in ("ENDPOINT_RESPONSE_AGENT.md", "COMMON_RESPONSE_AGENT_ACCEPTANCE.md", "FINAL_RESPONSE_DEPLOYMENT.md"):
        files["docs/" + name] = ROOT / "docs" / name
    if any(not source.is_file() or source.is_symlink() for source in files.values()):
        raise ValueError("unsafe or missing package source")
    payload = {name: source.read_bytes() for name, source in files.items()}
    payload["requirements.txt"] = BASE["REQUIREMENTS"].encode("ascii")
    payload["BUNDLE-NOTES.txt"] = (
        "Authorized disposable acceptance only. Launch managed heartbeat with execution disabled.\n"
        "Native modules are source for review and separate acceptance. No native peers start by default.\n"
        "Use protected Python 3.12 and independently verified dependencies. See docs/FINAL_RESPONSE_DEPLOYMENT.md.\n"
    ).encode("ascii")
    target = output / f"intelsoc-response-{platform}-final-acceptance.zip"
    with ZipFile(target, "x", compression=ZIP_DEFLATED) as archive:
        for name, data in sorted(payload.items()):
            archive.writestr(name, data)
        archive.writestr("SHA256SUMS", "".join(
            f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payload.items())
        ))
    return target


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, required=True)
    output = cli.parse_args().output
    output.mkdir(parents=True, exist_ok=False)
    result = [build(output, platform) for platform in ("windows", "linux")]
    with (output / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as manifest:
        for path in result:
            manifest.write(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n")


if __name__ == "__main__":
    main()
