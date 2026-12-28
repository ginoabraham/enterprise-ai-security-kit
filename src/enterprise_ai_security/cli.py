"""Command line entry points."""

from __future__ import annotations

import argparse
from pathlib import Path

from enterprise_ai_security.release_gate import check_required_files, default_root, run_security_tests


def main() -> int:
    parser = argparse.ArgumentParser(description="Enterprise AI Security Kit")
    parser.add_argument("command", choices=["gate", "check-files"])
    parser.add_argument("--root", type=Path, default=None, help="Kit repository root")
    args = parser.parse_args()
    root = args.root if args.root is not None else default_root()
    if args.command == "check-files":
        missing = check_required_files(root)
        if missing:
            print("\n".join(missing))
            return 1
        print("required files present; license marked MIT")
        return 0
    missing = check_required_files(root)
    if missing:
        print("release gate failed")
        return 1
    return run_security_tests(root)


if __name__ == "__main__":
    raise SystemExit(main())
