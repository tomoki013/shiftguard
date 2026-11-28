"""Hash-chained, append-only JSONL audit trail (DESIGN §3.4).

Record shape (one JSON object per line)::

    {"seq": 0, "ts": "...", "run": "<run_id>", "type": "run_start",
     "prev": "<hex>", "data": {...}, "hash": "<hex>"}

``hash = sha256(prev + canonical(record without "hash"))`` where canonical is
``json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)``.
Every record is flushed and fsync'd before ``write()`` returns, so a
``tool_call`` record is durable before the tool runs (write-ahead).

Chaining across runs: the first record of a run has ``prev`` = contents of
``traces/HEAD`` (or 64 zeros for the very first run). ``end()`` writes
``run_end`` and then atomically replaces HEAD with the final hash. A run that
crashes leaves HEAD pointing at the previous run's end; ``verify`` reports
that as a disclosed gap, not as silence.

Any write failure raises ``TraceError`` and poisons the Trace object: every
later write raises too, so the run halts instead of acting unaudited.

Honest limit: tamper-evident against partial/accidental edits, not against a
local attacker who rewrites a whole file and HEAD consistently.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .status import atomic_write_text

GENESIS = "0" * 64
HEAD_NAME = "HEAD"


class TraceError(RuntimeError):
    """The audit trail could not be written; the run must halt."""


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(prev: str, record_without_hash: Dict[str, Any]) -> str:
    return hashlib.sha256((prev + canonical(record_without_hash)).encode("utf-8")).hexdigest()


def read_head(traces_dir: str) -> Optional[str]:
    try:
        with open(os.path.join(traces_dir, HEAD_NAME), "r", encoding="ascii") as fh:
            v = fh.read().strip()
    except (OSError, UnicodeDecodeError):
        return None
    return v or None


class Trace:
    def __init__(self, traces_dir: str, tz: Optional[timezone] = None):
        self.traces_dir = os.path.abspath(traces_dir)
        self.tz = tz or timezone.utc
        self._lock = threading.Lock()
        self._failed: Optional[str] = None
        self._closed = False
        try:
            os.makedirs(self.traces_dir, exist_ok=True)
            self.prev = read_head(self.traces_dir) or GENESIS
            self.first_prev = self.prev
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            base = f"{stamp}-{os.getpid()}"
            n = 0
            while True:
                name = base if n == 0 else f"{base}-{n}"
                path = os.path.join(self.traces_dir, name + ".jsonl")
                try:
                    # "x": never append to or clobber an existing trace file.
                    self._fh = open(path, "x", encoding="utf-8", newline="\n")
                    break
                except FileExistsError:
                    n += 1
        except OSError as e:
            raise TraceError(f"cannot open trace in {self.traces_dir}: {e}") from e
        self.path = path
        self.run_id = name
        self.seq = 0
        self.last_hash = self.prev

    def write(self, type_: str, **data: Any) -> Dict[str, Any]:
        with self._lock:
            if self._failed:
                raise TraceError(f"trace unusable after earlier failure: {self._failed}")
            if self._closed:
                raise TraceError("trace already closed")
            rec: Dict[str, Any] = {
                "seq": self.seq,
                "ts": datetime.now(timezone.utc).astimezone(self.tz).isoformat(timespec="microseconds"),
                "run": self.run_id,
                "type": type_,
                "prev": self.prev,
                "data": data,
            }
            try:
                rec["hash"] = compute_hash(self.prev, rec)
                line = canonical(rec) + "\n"
                self._fh.write(line)
                self._fh.flush()
                os.fsync(self._fh.fileno())
            except (OSError, TypeError, ValueError) as e:
                self._failed = f"{type(e).__name__}: {e}"
                raise TraceError(f"trace write failed ({type_}): {e}") from e
            self.prev = rec["hash"]
            self.last_hash = rec["hash"]
            self.seq += 1
            return rec

    def end(self, status: str, **data: Any) -> Dict[str, Any]:
        """Write run_end, close the file, then advance HEAD atomically."""
        rec = self.write("run_end", status=status, **data)
        with self._lock:
            try:
                self._fh.close()
                self._closed = True
                atomic_write_text(os.path.join(self.traces_dir, HEAD_NAME), rec["hash"] + "\n")
            except OSError as e:
                self._failed = f"HEAD update failed: {e}"
                raise TraceError(f"HEAD update failed: {e}") from e
        return rec

    def close(self) -> None:
        """Close without run_end (crash-like); HEAD is NOT advanced."""
        with self._lock:
            if not self._closed:
                try:
                    self._fh.close()
                finally:
                    self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed
