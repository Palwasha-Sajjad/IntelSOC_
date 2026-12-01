"""Build source-only, execution-disabled heartbeat acceptance bundles.

Run from any directory. No credentials, trust material, environment files,
native handlers or server signing modules are copied. Install dependencies
and provision trust separately on an administrator-controlled test host.
"""
import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[2]
AGENT_MODULES = (
    "__init__", "__main__", "client", "config", "runtime", "storage",
    "timing", "transport", "trust", "windows_service", "windows_vault",
)
SHARED_MODULES = ("__init__", "action_protocol", "agent_wire", "agent_state", "domain")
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


def build(output: Path, platform: str) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    target = output / f"intelsoc-heartbeat-{platform}.zip"
    files = {"app/__init__.py": ROOT / "backend/app/__init__.py"}
    for module in AGENT_MODULES:
        name = f"app/endpoint_agent/{module}.py"
        files[name] = ROOT / "backend" / name
    for module in SHARED_MODULES:
        name = f"app/response/{module}.py"
        files[name] = ROOT / "backend" / name
    launcher = "launch-windows.py" if platform == "windows" else "launch.py"
    files[launcher] = ROOT / "deployment/response" / launcher
    if platform == "linux":
        unit = "intelsoc-response-heartbeat.service"
        files[unit] = ROOT / "deployment/response" / unit
    for name in ("deployment/response/README.md", "docs/ENDPOINT_RESPONSE_AGENT.md"):
        files[name] = ROOT / name
    for source in files.values():
        if not source.is_file() or source.is_symlink():
            raise ValueError(f"Missing or unsafe source: {source.name}")
    with ZipFile(target, "x", compression=ZIP_DEFLATED) as archive:
        for name, source in sorted(files.items()):
            archive.write(source, name)
        archive.writestr("requirements.txt", REQUIREMENTS)
        archive.writestr("BUNDLE-NOTES.txt", NOTICE)
        if platform == "windows":
            archive.writestr("dependencies/", "")
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for platform in ("windows", "linux"):
        print(build(args.output, platform))


if __name__ == "__main__":
    main()
