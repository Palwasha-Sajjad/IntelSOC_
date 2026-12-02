"""Build source-only, execution-disabled heartbeat or managed acceptance bundles.

Run from any directory. No credentials, trust material, environment files,
native handlers, server dispatch or backend services are copied. Install dependencies
and provision trust separately on an administrator-controlled test host.
"""
import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[2]
AGENT_MODULES = (
    "__init__", "__main__", "client", "config", "runtime", "storage",
    "timing", "transport", "trust", "windows_service", "windows_vault",
)
SHARED_MODULES = ("__init__", "action_protocol", "agent_wire", "agent_state", "domain")
MANAGED_AGENT_MODULES = ("journal", "preflight")
MANAGED_SHARED_MODULES = (
    "action_signing_keys", "ip_block_receipt", "primary_completion", "reversal_protocol", "scan_recovery_protocol",
)
REQUIREMENTS = """httpx==0.28.1
cryptography==50.0.2
PyNaCl==1.6.2
pydantic==2.14.2
"""
NOTICE = """IntelSOC heartbeat-only acceptance bundle
This is a source bundle, not an installer or an execution-capable agent.
Use Python 3.12 and install requirements.txt into a protected environment.
Follow deployment/response/README.md and docs/ENDPOINT_RESPONSE_AGENT.md
included here for dedicated service identity, TLS and signing trust,
hidden one-time enrollment, and service lifecycle requirements.
Supply independently verified public-key fingerprints and a trusted CA.
Do not copy existing lab credentials or change existing Fluent Bit services.
No private keys, tokens, trust files or endpoint credentials are included.
Only ordinary validation, enrollment and heartbeat modes are supported.
Keep this package in an authorized isolated acceptance environment.
"""
MANAGED_NOTICE = """IntelSOC Common Response Agent, execution disabled
Use a protected Python 3.12 installation and separately verified dependencies.
See docs/COMMON_RESPONSE_AGENT_ACCEPTANCE.md for SCM and systemd setup.
Reuse the existing service credentials, TLS and signing trust, protected
journal path and pinned instance for the authorized acceptance device.
The managed service only reads the journal and sends authenticated timing
heartbeats with empty capabilities. Native handlers, observers, actuators,
credentials, trust material and backend services are excluded.
SHA256SUMS covers all payload files. Verify the archive digest separately.
"""


def build(output: Path, platform: str, *, managed: bool = False) -> Path:
    if platform not in {"windows", "linux"}:
        raise ValueError("unsupported bundle platform")
    output.mkdir(parents=True, exist_ok=True)
    name = f"intelsoc-response-{platform}-disabled" if managed else f"intelsoc-heartbeat-{platform}"
    target = output / f"{name}.zip"
    files = {"app/__init__.py": ROOT / "backend/app/__init__.py"}
    for module in AGENT_MODULES + (MANAGED_AGENT_MODULES if managed else ()):
        name = f"app/endpoint_agent/{module}.py"
        files[name] = ROOT / "backend" / name
    for module in SHARED_MODULES + (MANAGED_SHARED_MODULES if managed else ()):
        name = f"app/response/{module}.py"
        files[name] = ROOT / "backend" / name
    launcher = "launch-windows.py" if platform == "windows" else "launch.py"
    files[launcher] = ROOT / "deployment/response" / launcher
    if platform == "linux":
        unit = "intelsoc-response-agent.service" if managed else "intelsoc-response-heartbeat.service"
        files[unit] = ROOT / "deployment/response" / unit
    for name in ("deployment/response/README.md", "docs/ENDPOINT_RESPONSE_AGENT.md"):
        files[name] = ROOT / name
    if managed:
        name = "docs/COMMON_RESPONSE_AGENT_ACCEPTANCE.md"
        files[name] = ROOT / name
    for source in files.values():
        if not source.is_file() or source.is_symlink():
            raise ValueError(f"Missing or unsafe source: {source.name}")
    with ZipFile(target, "x", compression=ZIP_DEFLATED) as archive:
        payload = {name: source.read_bytes() for name, source in files.items()}
        payload["requirements.txt"] = REQUIREMENTS.encode("utf-8")
        payload["BUNDLE-NOTES.txt"] = (MANAGED_NOTICE if managed else NOTICE).encode("utf-8")
        for name, content in sorted(payload.items()):
            archive.writestr(name, content)
        if managed:
            archive.writestr("SHA256SUMS", "".join(
                f"{sha256(content).hexdigest()}  {name}\n" for name, content in sorted(payload.items())))
        if platform == "windows":
            archive.writestr("dependencies/", "")
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--managed", action="store_true", help="build execution-disabled Common Response Agent bundles")
    args = parser.parse_args()
    paths = [build(args.output, platform, managed=args.managed) for platform in ("windows", "linux")]
    for path in paths:
        print(path)
    if args.managed:
        with (args.output / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as manifest:
            for path in paths:
                manifest.write(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n")


if __name__ == "__main__":
    main()
