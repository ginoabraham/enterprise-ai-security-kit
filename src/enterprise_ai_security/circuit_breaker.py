"""Failure circuit breaker and process kill switch."""

from __future__ import annotations

import time

from enterprise_ai_security.exceptions import KillSwitchError


class CircuitBreaker:
    def __init__(self, *, failure_threshold: int = 3, reset_seconds: int = 30) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be positive")
        if reset_seconds <= 0:
            raise ValueError("reset_seconds must be positive")
        self._failure_threshold = failure_threshold
        self._reset_seconds = reset_seconds
        self._failures = 0
        self._open = False
        self._opened_at = 0
        self._half_open = False
        self._killed = False

    def kill(self) -> None:
        self._killed = True
        self._open = True
        self._half_open = False

    def before_call(self) -> None:
        if self._killed:
            raise KillSwitchError("kill switch is engaged")
        if self._open and not self._half_open:
            if int(time.time()) - self._opened_at >= self._reset_seconds:
                self._half_open = True
                return
            raise KillSwitchError("circuit breaker is open")

    def record_success(self) -> None:
        self._failures = 0
        if not self._killed:
            self._open = False
            self._half_open = False

    def record_failure(self) -> None:
        self._failures += 1
        if self._half_open or self._failures >= self._failure_threshold:
            self._open = True
            self._half_open = False
            self._opened_at = int(time.time())
