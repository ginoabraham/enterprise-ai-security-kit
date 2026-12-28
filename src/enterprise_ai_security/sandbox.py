"""Allowlisted process execution. No shell, no network tools."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from enterprise_ai_security.exceptions import SandboxError

DEFAULT_ALLOWLIST: frozenset[str] = frozenset()


class ExecutionSandbox:
    def __init__(self, allowlist: frozenset[str] | None = None, *, timeout_seconds: int = 10) -> None:
        self._allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
        self._timeout_seconds = timeout_seconds

    def _resolve(self, argv0: str) -> str:
        name = Path(argv0).name
        if name not in self._allowlist:
            raise SandboxError(f"command {name} is not allowlisted")
        located = shutil.which(name)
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
