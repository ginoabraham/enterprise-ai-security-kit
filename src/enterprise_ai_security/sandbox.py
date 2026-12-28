"""Allowlisted process execution. No shell, no network tools."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from enterprise_ai_security.exceptions import SandboxError

DEFAULT_ALLOWLIST: frozenset[str] = frozenset()


class ExecutionSandbox:
    def __init__(self, allowlist: frozenset[str] | None = None, *, timeout_seconds: int = 10) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive integer")
        self._allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
        self._timeout_seconds = timeout_seconds

    def _safe_path_env(self) -> str:
        raw_path = os.environ.get("PATH", "")
        safe_dirs: list[str] = []
        for entry in raw_path.split(os.pathsep):
            if not entry or entry == ".":
                continue
            path = Path(entry)
            if not path.is_absolute():
                continue
            safe_dirs.append(entry)
        return os.pathsep.join(safe_dirs)

    def _resolve(self, argv0: str) -> str:
        if argv0 in self._allowlist and Path(argv0).is_absolute():
            canonical = Path(argv0).resolve()
            if not canonical.is_file() or not os.access(canonical, os.X_OK):
                raise SandboxError(f"command {argv0} is not available")
            return str(canonical)
        name = Path(argv0).name
        if name not in self._allowlist:
            raise SandboxError(f"command {name} is not allowlisted")
        located = shutil.which(name, path=self._safe_path_env())
        if located is None:
            raise SandboxError(f"command {name} is not available")
        canonical = Path(located).resolve()
        if Path(argv0).is_absolute() or "/" in argv0 or "\\" in argv0:
            requested = Path(argv0).resolve()
            if requested != canonical:
                raise SandboxError("executable path does not match the allowlisted command")
        return str(canonical)

    def run(self, argv: list[str], *, cwd: Path | None = None) -> str:
        if not argv:
            raise SandboxError("empty command")
        executable = self._resolve(argv[0])
        try:
            completed = subprocess.run(  # noqa: S603
                [executable, *argv[1:]],
                cwd=cwd,
                check=False,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxError("sandboxed command timed out") from exc
        except OSError as exc:
            raise SandboxError("sandboxed command could not start") from exc
        if completed.returncode != 0:
            raise SandboxError(completed.stderr.strip() or "sandboxed command failed")
        return completed.stdout
