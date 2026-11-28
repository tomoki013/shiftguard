"""Atomic file writes and the live ``run/status.json`` writer (DESIGN §3.5).

``atomic_write_text`` is the single crash-safe write primitive used by
trace (HEAD), store (state.json, lock-free exports) and killswitch (STOP):
tmp file in the same directory → flush → fsync → ``os.replace`` → fsync dir.
A reader therefore sees either the old file or the new one, never a torn one.

``StatusTracker`` is monitoring infrastructure, not an agent tool: it writes
status.json directly (not through the dispatcher) so that the monitor's
"last 15 tool calls" shows real work rather than status writes, and so a
status write does not itself generate trace records. It writes ONLY to
``<RUN_DIR>/status.json``. All email-derived strings are sanitised (control
chars stripped, length-bounded); the web page renders them with textContent.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import deque
from typing import Any, Deque, Dict, Optional

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def atomic_write_text(path: str, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


def atomic_write_bytes(path: str, data: bytes) -> None:
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    # PID in the tmp name: two concurrent writers never share a tmp file.
    # A tmp left by a crash is harmless and is overwritten by the same PID only;
    # we deliberately do not delete files (see capability tests).
    tmp = os.path.join(d, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(d, os.O_RDONLY)
    except OSError:  # pragma: no cover - platforms without dir fds
        return
    try:
        os.fsync(dfd)
    except OSError:  # pragma: no cover
        pass
    finally:
        os.close(dfd)


def clean_text(value: Any, limit: int = 160) -> str:
    """Bounded plain text: C0/C1 controls removed, newlines → spaces."""
    s = "" if value is None else str(value)
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = _CTRL_RE.sub("", s)
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


COUNT_KEYS = (
    "seen", "committed", "quarantined", "suspect", "duplicates", "review",
    "approvals", "warnings", "denials", "tool_calls",
)


class StatusTracker:
    """Holds the live status and rewrites status.json atomically on ``write()``."""

    def __init__(self, path: str, run_id: str, pid: Optional[int] = None,
                 as_of: Optional[str] = None, started_at: Optional[str] = None):
        self.path = path
        self.data: Dict[str, Any] = {
            "schema": 1,
            "run_id": run_id,
            "pid": pid if pid is not None else os.getpid(),
            "state": "STARTING",      # STARTING | RUNNING | DONE | KILLED | FAILED
            "as_of": as_of,
            "started_at": started_at,
            "current_task": None,
            "counts": {k: 0 for k in COUNT_KEYS},
            "last_tool_calls": [],
            "last_decisions": [],
            "kill_armed": False,
            "stop": None,
            "heartbeat": time.time(),
            "message": None,
        }
        self._tools: Deque[Dict[str, Any]] = deque(maxlen=15)
        self._decisions: Deque[Dict[str, Any]] = deque(maxlen=10)

    # mutation helpers ----------------------------------------------------
    def set_state(self, state: str, message: Optional[str] = None) -> None:
        self.data["state"] = state
        if message is not None:
            self.data["message"] = clean_text(message, 300)

    def set_task(self, subject: Optional[str], stage: str, item: Optional[str] = None) -> None:
        self.data["current_task"] = {
            "subject": clean_text(subject, 120),
            "stage": clean_text(stage, 40),
            "item": clean_text(item, 80) if item else None,
        }

    def clear_task(self) -> None:
        self.data["current_task"] = None

    def inc(self, key: str, n: int = 1) -> None:
        self.data["counts"][key] = self.data["counts"].get(key, 0) + n

    def record_tool_call(self, tool: str, action_class: str, outcome: str,
                         detail: Optional[str] = None) -> None:
        self._tools.append({
            "ts": time.time(), "tool": clean_text(tool, 40), "class": action_class,
            "outcome": outcome, "detail": clean_text(detail, 120) if detail else None,
        })
        self.data["last_tool_calls"] = list(self._tools)

    def record_decision(self, kind: str, decision: str, reason: str) -> None:
        self._decisions.append({
            "ts": time.time(), "kind": clean_text(kind, 40),
            "decision": clean_text(decision, 20), "reason": clean_text(reason, 160),
        })
        self.data["last_decisions"] = list(self._decisions)

    def set_kill(self, armed: bool, stop: Optional[Dict[str, Any]] = None) -> None:
        self.data["kill_armed"] = bool(armed)
        self.data["stop"] = stop

    def write(self) -> None:
        self.data["heartbeat"] = time.time()
        atomic_write_text(self.path, json.dumps(self.data, ensure_ascii=False, indent=1))


def read_status(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None
