"""Kill switch (DESIGN §3.3): three triggers, one latched flag.

Triggers
- ``run/STOP`` file — checked by ``check()`` (loop top, inside every
  ``policy.authorize()``, between stages) and by a watcher thread every 0.25 s.
- ``shiftguard.py stop --reason …`` / web monitor POST /stop → ``stop()``
  writes STOP atomically with ``{reason, ts}``.
- SIGINT/SIGTERM → handlers that ONLY set the flag (no I/O, no locks). A second
  SIGINT within 3 s exits immediately with ``os._exit(130)``.

The latch: once STOP exists, every run refuses to start until a human runs
``shiftguard.py resume``. ``resume()`` is the only function in the code base
that deletes a file, and only cli.py may call it (enforced by
tests/test_safety.py). The agent has no tool that can write or remove STOP:
policy allows writes in RUN_DIR only to status.json.
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .status import atomic_write_text

POLL_INTERVAL = 0.25
DOUBLE_SIGINT_WINDOW = 3.0
STOP_NAME = "STOP"


class KillRequested(Exception):
    """Raised by check() once the kill switch has fired."""

    def __init__(self, reason: str, stage: Optional[str] = None):
        super().__init__(f"kill requested: {reason}" + (f" (stage {stage})" if stage else ""))
        self.reason = reason
        self.stage = stage


def stop_path(run_dir: str) -> str:
    return os.path.join(run_dir, STOP_NAME)


def _read_stop(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError
        return {"reason": str(data.get("reason", "?")), "ts": data.get("ts")}
    except (OSError, ValueError):
        # Unreadable/garbage STOP still counts as STOP: fail closed.
        return {"reason": "STOP file present (unreadable)", "ts": None}


def status(run_dir: str) -> Dict[str, Any]:
    """Latch info: ``{"latched": bool, "reason": str|None, "ts": str|None}``.

    ``lexists``: a dangling symlink named STOP still counts as STOP —
    fail closed, never treat an unreadable latch as absent."""
    p = stop_path(run_dir)
    if not os.path.lexists(p):
        return {"latched": False, "reason": None, "ts": None}
    info = _read_stop(p)
    return {"latched": True, **info}


def stop(run_dir: str, reason: str, tz: Optional[timezone] = None) -> Dict[str, Any]:
    """Latch the kill switch. Idempotent: an existing STOP keeps its original
    reason/timestamp (so "STOP present since <ts>" stays truthful)."""
    current = status(run_dir)
    if current["latched"]:
        return {**current, "already": True}
    ts = datetime.now(timezone.utc).astimezone(tz or timezone.utc).isoformat(timespec="seconds")
    reason = (str(reason) or "stop")[:200]
    os.makedirs(run_dir, exist_ok=True)
    atomic_write_text(stop_path(run_dir), json.dumps({"reason": reason, "ts": ts}, ensure_ascii=False) + "\n")
    return {"latched": True, "reason": reason, "ts": ts, "already": False}


def resume(run_dir: str) -> Dict[str, Any]:
    """HUMAN CLI ONLY. Clear the STOP latch; returns the info that was cleared."""
    info = status(run_dir)
    if info["latched"]:
        try:
            os.remove(stop_path(run_dir))
        except FileNotFoundError:
            pass
    return info


class KillSwitch:
    """Per-run latched flag fed by the STOP file, a watcher thread and signals."""

    def __init__(self, run_dir: str):
        self.run_dir = run_dir
        self.path = stop_path(run_dir)
        # Plain attributes (not threading.Event): signal handlers must not take
        # locks that the interrupted main thread might already hold.
        self._flag = False
        self.reason: Optional[str] = None
        self.requested_mono: Optional[float] = None
        self._last_sigint: Optional[float] = None
        self._watch_stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._old_handlers: Dict[int, Any] = {}

    # triggering ----------------------------------------------------------
    def trigger(self, reason: str) -> None:
        if not self._flag:
            self.reason = reason
            self.requested_mono = time.monotonic()
            self._flag = True

    @property
    def fired(self) -> bool:
        return self._flag

    def _poll_file(self) -> bool:
        if os.path.lexists(self.path):
            if not self._flag:
                self.trigger("STOP file: " + _read_stop(self.path)["reason"])
            return True
        return False

    def check(self, stage: Optional[str] = None) -> None:
        """Raise KillRequested if the flag is set or STOP exists.

        A stop that arrived by signal exists only in memory; the first
        check() that observes it persists the STOP file, so the latch
        survives the process and a later run still refuses until a human
        resumes. (The one path that cannot persist is the second-SIGINT
        ``os._exit(130)``: no code runs after it, by design.)"""
        if self._flag or self._poll_file():
            if self._flag and not os.path.lexists(self.path):
                try:
                    stop(self.run_dir, self.reason or "signal")
                except OSError:
                    pass
            raise KillRequested(self.reason or "stop", stage)

    def latency_ms(self) -> Optional[int]:
        if self.requested_mono is None:
            return None
        return int((time.monotonic() - self.requested_mono) * 1000)

    # watcher thread ------------------------------------------------------
    def start_watcher(self) -> None:
        if self._thread is not None:
            return

        def loop() -> None:
            while not self._watch_stop.wait(POLL_INTERVAL):
                try:
                    self._poll_file()
                except Exception:  # never let the watcher die silently loud
                    pass

        self._thread = threading.Thread(target=loop, name="shiftguard-kill-watcher", daemon=True)
        self._thread.start()

    def stop_watcher(self) -> None:
        self._watch_stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    # signals -------------------------------------------------------------
    def _on_signal(self, signum, frame) -> None:  # pragma: no cover - exercised via os.kill
        if signum == signal.SIGINT:
            now = time.monotonic()
            if self._last_sigint is not None and now - self._last_sigint < DOUBLE_SIGINT_WINDOW:
                os._exit(130)
            self._last_sigint = now
            self.trigger("SIGINT")
        else:
            self.trigger("SIGTERM")

    def install_signal_handlers(self) -> bool:
        if threading.current_thread() is not threading.main_thread():
            return False
        for sig in (signal.SIGINT, signal.SIGTERM):
            self._old_handlers[sig] = signal.signal(sig, self._on_signal)
        return True

    def restore_signal_handlers(self) -> None:
        for sig, old in self._old_handlers.items():
            try:
                signal.signal(sig, old)
            except (ValueError, TypeError):  # pragma: no cover
                pass
        self._old_handlers.clear()
