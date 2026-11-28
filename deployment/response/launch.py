"""Run the response agent from an administrator-controlled release directory."""

from pathlib import Path
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from app.endpoint_agent.__main__ import main

    raise SystemExit(main())
