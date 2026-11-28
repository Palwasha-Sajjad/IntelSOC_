"""Run the Windows pilot in the interpreter launched directly by SCM."""

from pathlib import Path
import sys


def main() -> int:
    if (
        sys.platform != "win32"
        or not sys.flags.isolated
        or not sys.flags.no_site
        or not sys.dont_write_bytecode
        or not sys.executable
        or not getattr(sys, "_base_executable", None)
        or Path(sys.executable).resolve() != Path(sys._base_executable).resolve()
    ):
        print("Use the base Windows CPython interpreter with -I -S -B.", file=sys.stderr)
        return 2

    release = Path(__file__).resolve().parent
    dependencies = release / "dependencies"
    if (
        not dependencies.is_dir() or dependencies.resolve() != dependencies
        or not (release / "app" / "endpoint_agent" / "__main__.py").is_file()
    ):
        print("The Windows heartbeat release is incomplete.", file=sys.stderr)
        return 2

    sys.path[:0] = [str(release), str(dependencies)]
    try:
        from app.endpoint_agent.__main__ import main as agent_main
    except ImportError:
        print("The Windows heartbeat release dependencies could not be loaded.", file=sys.stderr)
        return 2
    return agent_main()


if __name__ == "__main__":
    raise SystemExit(main())
