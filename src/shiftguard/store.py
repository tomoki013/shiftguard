"""Canonical state + run lock + exports (DESIGN §1 "State & the commit protocol").

One file, ``out/state.json``::

    {"schema_version": 1, "processed": {sha: outcome}, "ledger": [...],
     "obligations": [...], "approvals": [...]}

``commit_item_delta(delta)`` applies one item's delta and writes the whole
state atomically (tmp → fsync → os.replace): a record and its processed marker
land together or not at all. Everything else (exports, digest) is derived.

Delta shape (all keys except ``sha`` optional)::

    {"sha": <item sha256>, "outcome": "committed"|"quarantined"|...,
     "ledger": [...], "obligations": [...], "approvals": [...]}

A ``kind: "planner"`` delta (post-queue approvals) carries no item sha and
does not touch ``processed``; everything else is the same, so replay
handles both.

List entries are upserted by their ``id`` (so a later item can mark an
existing obligation ``disputed``); entries without an id are appended.

Run lock: ``run/agent.lock`` holds ``{pid, host, state, since}`` and is guarded
by ``fcntl.flock``. The kernel drops the flock when the holder dies, so a lock
file that still says ``state: held`` but whose flock we can take belongs to a
dead process → recovered automatically; the caller traces
``stale_lock_recovered``. Release rewrites the file as ``released`` (we never
delete files — see capability tests). POSIX-only (fcntl). Chosen over a pure
PID-liveness check because it is simpler and immune to PID reuse.
"""

from __future__ import annotations

import copy
import csv
import fcntl
import hashlib
import io
import json
import os
import platform
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .status import atomic_write_text

SCHEMA_VERSION = 1
LIST_KEYS = ("ledger", "obligations", "approvals")
DELTA_KEYS = frozenset({"sha", "outcome", "kind"} | set(LIST_KEYS))
DELTA_KINDS = ("item", "planner")


class StoreError(RuntimeError):
    pass


class LockHeld(StoreError):
    def __init__(self, info: Dict[str, Any]):
        super().__init__(f"another run holds the lock (pid {info.get('pid')} on {info.get('host')})")
        self.info = info


def empty_state() -> Dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "processed": {}, "ledger": [], "obligations": [], "approvals": []}


def canonical_state(state: Dict[str, Any]) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def state_sha(state: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_state(state).encode("utf-8")).hexdigest()


def validate_delta(delta: Dict[str, Any]) -> None:
    if not isinstance(delta, dict):
        raise StoreError("delta must be a dict")
    extra = set(delta) - DELTA_KEYS
    if extra:
        raise StoreError(f"unknown delta keys: {sorted(extra)}")
    kind = delta.get("kind", "item")
    if kind not in DELTA_KINDS:
        raise StoreError(f"delta.kind must be one of {DELTA_KINDS}")
    sha = delta.get("sha")
    if kind == "planner":
        if sha is not None:
            raise StoreError("a planner delta carries no item sha")
    elif not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise StoreError("delta.sha must be a 64-char lowercase hex sha256")
    if "outcome" in delta and not isinstance(delta["outcome"], str):
        raise StoreError("delta.outcome must be a string")
    for k in LIST_KEYS:
        if k in delta:
            if not isinstance(delta[k], list) or not all(isinstance(x, dict) for x in delta[k]):
                raise StoreError(f"delta.{k} must be a list of objects")


def apply_delta(state: Dict[str, Any], delta: Dict[str, Any]) -> Dict[str, Any]:
    """Pure: returns a new state. Used by commit and by replay."""
    validate_delta(delta)
    new = copy.deepcopy(state)
    if delta.get("kind", "item") == "item":
        new["processed"][delta["sha"]] = delta.get("outcome", "committed")
    for k in LIST_KEYS:
        for rec in delta.get(k, []):
            rec = copy.deepcopy(rec)
            rid = rec.get("id")
            if rid is not None:
                for i, existing in enumerate(new[k]):
                    if existing.get("id") == rid:
                        new[k][i] = rec
                        break
                else:
                    new[k].append(rec)
            else:
                new[k].append(rec)
    return new


def load_state(path: str) -> Dict[str, Any]:
    """Missing → empty state. Corrupt → StoreError (never silently reset)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return empty_state()
    except (OSError, ValueError) as e:
        raise StoreError(f"state file unreadable: {e}") from e
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise StoreError("state file has unknown schema")
    for k in ("processed",) + LIST_KEYS:
        if k not in data:
            raise StoreError(f"state file missing {k!r}")
    return data


class Store:
    def __init__(self, path: str):
        self.path = path
        self.state = load_state(path)

    def reload(self) -> Dict[str, Any]:
        self.state = load_state(self.path)
        return self.state

    @property
    def sha(self) -> str:
        return state_sha(self.state)

    def is_processed(self, sha: str) -> bool:
        return sha in self.state["processed"]

    def commit_item_delta(self, delta: Dict[str, Any]) -> str:
        """Apply + atomically persist. Returns the post-write state sha256.
        On failure the in-memory state is unchanged and the error propagates."""
        new = apply_delta(self.state, delta)
        text = canonical_state(new)
        atomic_write_text(self.path, text)
        self.state = new
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- run lock
class RunLock:
    def __init__(self, path: str):
        self.path = path
        self._fd: Optional[int] = None

    def _read(self) -> Dict[str, Any]:
        try:
            os.lseek(self._fd, 0, os.SEEK_SET)  # type: ignore[arg-type]
            raw = os.read(self._fd, 4096)  # type: ignore[arg-type]
            data = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {"state": "held", "note": "unreadable lock content"}

    def _write(self, data: Dict[str, Any]) -> None:
        raw = json.dumps(data).encode("utf-8")
        os.ftruncate(self._fd, 0)  # type: ignore[arg-type]
        os.lseek(self._fd, 0, os.SEEK_SET)  # type: ignore[arg-type]
        os.write(self._fd, raw)  # type: ignore[arg-type]
        os.fsync(self._fd)  # type: ignore[arg-type]

    def acquire(self) -> Dict[str, Any]:
        """Returns ``{"recovered": bool, "previous": {...}|None}``.
        Raises LockHeld if a live process holds the lock."""
        if self._fd is not None:
            raise StoreError("lock already acquired by this object")
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._fd = fd
            info = self._read()
            self._fd = None
            os.close(fd)
            raise LockHeld(info)
        self._fd = fd
        previous = self._read()
        recovered = previous.get("state") == "held"
        self._write({
            "pid": os.getpid(), "host": platform.node(), "state": "held",
            "since": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
        return {"recovered": recovered, "previous": previous if recovered else None}

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            self._write({"pid": os.getpid(), "host": platform.node(), "state": "released",
                         "since": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        finally:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> "RunLock":
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def archive_dir(path: str) -> Optional[str]:
    """Rename a runtime directory aside (demo reset). Nothing is deleted:
    ``out`` → ``out.bak-<timestamp>``. Returns the new path, or None when
    there was nothing to archive."""
    if not (os.path.isdir(path) and os.listdir(path)):
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    bak = f"{path}.bak-{stamp}"
    n = 0
    while os.path.exists(bak):
        n += 1
        bak = f"{path}.bak-{stamp}-{n}"
    os.rename(path, bak)
    return bak


# ---------------------------------------------------------------- exports
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

LEDGER_CSV_FIELDS = ("id", "date", "merchant", "amount_minor", "currency", "currency_assumed",
                     "category", "status", "tainted", "flags", "source_sha")


def csv_cell(value: Any) -> Any:
    """Formula-injection guard. The value is normalised FIRST (controls and
    leading whitespace stripped) and the formula-prefix check runs on the
    value actually exported — checking before stripping would let a leading
    control character smuggle a formula prefix past the guard."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, tuple)):
        value = ";".join(str(v) for v in value)
    s = _CTRL_RE.sub("", str(value)).lstrip(" \t")
    if s.startswith(FORMULA_PREFIXES):
        s = "'" + s
    return s


def render_ledger_csv(ledger: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(LEDGER_CSV_FIELDS)
    for rec in ledger:
        w.writerow([csv_cell(rec.get(f)) for f in LEDGER_CSV_FIELDS])
    return buf.getvalue()


def render_exports(state: Dict[str, Any]) -> Dict[str, str]:
    dump = lambda obj: json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"  # noqa: E731
    return {
        "ledger.json": dump(state["ledger"]),
        "ledger.csv": render_ledger_csv(state["ledger"]),
        "obligations.json": dump(state["obligations"]),
        "approval_queue.json": dump([a for a in state["approvals"] if a.get("status", "pending") == "pending"]),
    }


def write_exports(state: Dict[str, Any], out_dir: str,
                  write_fn: Callable[[str, str], Any]) -> List[str]:
    """Render exports and hand each to ``write_fn(path, text)`` — in the agent
    that is ``tools.run("write_text_report", ...)`` so every export passes the
    policy gate and is traced."""
    paths = []
    for name, text in render_exports(state).items():
        p = os.path.join(out_dir, name)
        write_fn(p, text)
        paths.append(p)
    return paths


# ---------------------------------------------------------------- human-side files
def append_decision(path: str, record: Dict[str, Any]) -> None:
    """HUMAN CLI ONLY (``decide``): append one JSON line to decisions.jsonl.
    The agent has no tool that writes this file (policy denies it)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


OWNED_OUT_FILES = ("state.json", "ledger.json", "ledger.csv", "obligations.json", "approval_queue.json")
OWNED_OUT_DIRS = ("quarantine", "reminders", "drafts")
OWNED_RUN_FILES = ("status.json",)
_DIGEST_RE = re.compile(r"^digest-\d{4}-\d{2}-\d{2}\.md$")


def archive_owned(out_dir: str, run_dir: str, stamp: str) -> List[str]:
    """``demo`` reset: MOVE (never delete) the files ShiftGuard owns into
    ``<out>/archive/<stamp>/``. decisions.jsonl (human-written), STOP (cleared
    only by the human ``resume`` path), traces and anything unknown stay put."""
    dest = os.path.join(out_dir, "archive", stamp)
    moved: List[str] = []
    names = [(out_dir, n) for n in OWNED_OUT_FILES + OWNED_OUT_DIRS]
    try:
        names += [(out_dir, n) for n in sorted(os.listdir(out_dir)) if _DIGEST_RE.match(n)]
    except FileNotFoundError:
        pass
    names += [(run_dir, n) for n in OWNED_RUN_FILES]
    for base, name in names:
        src = os.path.join(base, name)
        if not os.path.lexists(src):
            continue
        sub = "run" if base == run_dir else "out"
        os.makedirs(os.path.join(dest, sub), exist_ok=True)
        os.replace(src, os.path.join(dest, sub, name))
        moved.append(os.path.join(sub, name))
    return moved
