"""Run the existing queue and lease reconciler from a protected backend release."""

from pathlib import Path
import sys


def main() -> int:
    release = Path(__file__).resolve().parent
    if (not sys.flags.isolated or not sys.dont_write_bytecode
            or not (release / "app" / "workers" / "response_worker.py").is_file()):
        print("Invalid response worker launch configuration", file=sys.stderr)
        return 2
    sys.path.insert(0, str(release))
    from app.workers.response_worker import main as worker_main

    return worker_main()


if __name__ == "__main__":
    raise SystemExit(main())
