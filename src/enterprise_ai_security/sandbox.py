"""Allowlisted process execution. No shell, no network tools."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from enterprise_ai_security.exceptions import SandboxError

DEFAULT_ALLOWLIST: frozenset[str] = frozenset()
_SAFE_ENV_KEYS = ("LANG", "LC_ALL")


def validate_argv(argv: Any) -> list[str]:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise SandboxError("argv must be a list or tuple of strings")
    items = list(argv)
    if not items:
        raise SandboxError("empty command")
    validated: list[str] = []
    for index, item in enumerate(items):
        if not isinstance(item, str) or "\x00" in item:
            raise SandboxError("argv entries must be strings without null bytes")
        if index == 0 and not item.strip():
            raise SandboxError("empty command")
        validated.append(item)
    return validated


class ExecutionSandbox:
    def __init__(
        self,
        allowlist: frozenset[str] | None = None,
        *,
        timeout_seconds: int = 10,
        allowed_cwds: frozenset[Path] | None = None,
    ) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive integer")
        self._allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
        self._timeout_seconds = timeout_seconds
        self._allowed_cwds: frozenset[Path] | None = (
            frozenset(path.resolve() for path in allowed_cwds) if allowed_cwds is not None else None
        )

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

    def _safe_env(self) -> dict[str, str]:
        env = {"PATH": self._safe_path_env()}
        for key in _SAFE_ENV_KEYS:
            value = os.environ.get(key)
            if value is not None:
                env[key] = value
        return env

    def validate_cwd(self, cwd: Path | None) -> Path | None:
        if cwd is None:
            return None
        if not isinstance(cwd, Path):
            raise SandboxError("cwd must be a pathlib.Path")
        if self._allowed_cwds is None:
            raise SandboxError("cwd override is not allowed")
        resolved = cwd.resolve()
        if not any(resolved == base or resolved.is_relative_to(base) for base in self._allowed_cwds):
            raise SandboxError("cwd is not allowed")
        if not resolved.is_dir():
            raise SandboxError("cwd does not exist")
        return resolved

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

    def run(self, argv: Sequence[str], *, cwd: Path | None = None) -> str:
        validated = validate_argv(argv)
        executable = self._resolve(validated[0])
        safe_cwd = self.validate_cwd(cwd)
        try:
            completed = subprocess.run(  # noqa: S603
                [executable, *validated[1:]],
                cwd=safe_cwd,
                env=self._safe_env(),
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
