"""Tool implementations + the dispatcher (DESIGN §3.1).

``run(name, args, ctx)`` is the ONLY way the agent performs an effect:

1. ``policy.authorize(name, args, ctx)`` — inside the dispatcher, so no caller
   can skip it. Denials are traced as ``policy_denied`` and re-raised.
2. trace ``tool_call`` (write-ahead, fsync'd) with an args *summary*
   (raw bytes and long text are reduced to length + sha256).
3. execute the implementation from ``REGISTRY``.
4. trace ``tool_result`` (ok or error). An implementation error is re-raised as
   ``ToolFailed``; the caller decides (a failed state write stops the run).

There is deliberately no send / pay / delete / modify-source implementation:
those names are denied by policy and ``REGISTRY == policy.ALLOWLIST`` is a
tested invariant.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import policy
from . import store as store_mod
from .killswitch import KillRequested
from .models import ApprovalItem
from .policy import PolicyDenied
from .status import atomic_write_bytes, atomic_write_text

MAX_SHIFTS_BYTES = 1_000_000
MAX_DECISIONS_BYTES = 5_000_000
_CHUNK = 1 << 16


class ToolFailed(RuntimeError):
    def __init__(self, tool: str, error: BaseException):
        super().__init__(f"tool {tool} failed: {type(error).__name__}: {error}")
        self.tool = tool
        self.error = error


@dataclass
class ToolContext:
    cfg: Any
    trace: Any                       # trace.Trace — required: no unaudited effects
    kill: Any = None                 # killswitch.KillSwitch
    store: Optional[store_mod.Store] = None
    status: Any = None               # status.StatusTracker
    tool_calls: int = 0
    items_read: int = 0
    denials: int = 0
    pending_approvals: List[Dict[str, Any]] = field(default_factory=list)
    notes: List[Dict[str, str]] = field(default_factory=list)   # record_note results (digest Notes)


# ---------------------------------------------------------------- summaries
def _summ(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, str):
        if len(value) <= 200:
            return value
        return {"chars": len(value), "sha256": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()}
    if isinstance(value, dict):
        try:
            blob = json.dumps(value, sort_keys=True, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError):
            return {"dict_keys": sorted(map(str, value))[:20]}
        return {"dict_keys": sorted(map(str, value))[:20], "json_sha256": hashlib.sha256(blob).hexdigest()}
    if isinstance(value, (list, tuple)):
        return {"list_len": len(value)}
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return {"type": type(value).__name__}


def summarize(args: Any) -> Any:
    if isinstance(args, dict):
        return {str(k): _summ(v) for k, v in args.items()}
    return _summ(args)


# ---------------------------------------------------------------- implementations
def _read_item_bytes(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    path = args["path"]
    cap = ctx.cfg.max_item_bytes
    # O_NONBLOCK + fstat: a FIFO/device planted in the inbox cannot block us.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        head = fh.read(cap + 1)
        h = hashlib.sha256(head)
        size = len(head)
        oversized = size > cap
        if oversized:
            # Cap enforced BEFORE parsing: keep hashing for identity, keep no bytes.
            while True:
                chunk = fh.read(_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
    return {"path": path, "size": size, "sha256": h.hexdigest(), "oversized": oversized,
            "data": None if oversized else head}


def _load_state(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    if ctx.store is None:
        ctx.store = store_mod.Store(ctx.cfg.state_file)
    return copy.deepcopy(ctx.store.state)


def _load_shifts(args: Dict[str, Any], ctx: ToolContext) -> Optional[str]:
    try:
        with open(ctx.cfg.shifts_file, "rb") as fh:
            raw = fh.read(MAX_SHIFTS_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > MAX_SHIFTS_BYTES:
        raise ValueError("shifts file too large")
    return raw.decode("utf-8-sig", errors="replace")


def _read_decisions(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    try:
        with open(ctx.cfg.decisions_file, "rb") as fh:
            raw = fh.read(MAX_DECISIONS_BYTES + 1)
    except FileNotFoundError:
        return {"decisions": [], "bad_lines": 0}
    if len(raw) > MAX_DECISIONS_BYTES:
        raise ValueError("decisions file too large")
    out, bad = [], 0
    for line in raw.decode("utf-8", errors="replace").split("\n"):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(d, dict):
            out.append(d)
        else:
            bad += 1
    return {"decisions": out, "bad_lines": bad}


def _commit_item(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    if ctx.store is None:
        ctx.store = store_mod.Store(ctx.cfg.state_file)
    delta = copy.deepcopy(args["delta"])
    if ctx.pending_approvals:
        delta.setdefault("approvals", [])
        delta["approvals"] = list(delta["approvals"]) + copy.deepcopy(ctx.pending_approvals)
    store_mod.validate_delta(delta)
    sha = ctx.store.commit_item_delta(delta)       # atomic state write
    ctx.pending_approvals.clear()
    # The commit record carries the full delta so `replay` can rebuild state.
    ctx.trace.write("commit", sha=delta.get("sha"), kind=delta.get("kind", "item"),
                    outcome=delta.get("outcome", "committed"), state_sha=sha, delta=delta)
    return {"state_sha": sha, "sha": delta.get("sha")}


def _write_text_report(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    text = args["text"]
    atomic_write_text(args["path"], text)
    data = text.encode("utf-8")
    return {"path": args["path"], "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _quarantine_item(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    raw, sha = args["raw"], args["sha256"]
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError("sha256 does not match raw bytes")
    qdir = ctx.cfg.quarantine_dir
    eml = os.path.join(qdir, sha + ".eml")
    meta = os.path.join(qdir, sha + ".json")
    atomic_write_bytes(eml, raw)
    atomic_write_text(meta, json.dumps({"sha256": sha, "size": len(raw), "signals": args["signals"]},
                                       ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return {"eml": eml, "meta": meta}


def _create_approval(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    a = args["approval"]
    for k in ("id", "kind", "title", "reason"):
        if not isinstance(a.get(k), str) or not a[k]:
            raise ValueError(f"approval.{k} is required")
    item = ApprovalItem.from_dict(a).to_dict()     # normalise to the model's fields
    ctx.pending_approvals.append(item)             # committed with the next commit_item
    return {"id": item["id"], "pending": len(ctx.pending_approvals)}


def _write_reminder_ics(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    path = policy.reminder_path(ctx.cfg, args["record_id"])
    atomic_write_text(path, args["text"])
    return {"path": path, "bytes": len(args["text"].encode("utf-8"))}


def _write_draft_message(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    # A local text file for a human to read and (maybe) send themselves. Never sent.
    path = policy.draft_path(ctx.cfg, args["record_id"])
    atomic_write_text(path, args["text"])
    return {"path": path, "bytes": len(args["text"].encode("utf-8"))}


def _record_note(args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    ctx.notes.append({"record_id": args["record_id"], "note": args["note"]})
    return {"notes": len(ctx.notes)}


REGISTRY: Dict[str, Callable[[Dict[str, Any], ToolContext], Any]] = {
    "read_item_bytes": _read_item_bytes,
    "load_state": _load_state,
    "load_shifts": _load_shifts,
    "read_decisions": _read_decisions,
    "commit_item": _commit_item,
    "write_text_report": _write_text_report,
    "quarantine_item": _quarantine_item,
    "create_approval": _create_approval,
    "write_reminder_ics": _write_reminder_ics,
    "write_draft_message": _write_draft_message,
    "record_note": _record_note,
}

assert frozenset(REGISTRY) == policy.ALLOWLIST, "tool registry must equal the policy allowlist"


def _result_summary(name: str, result: Any) -> Any:
    if name == "read_item_bytes":
        return {k: result[k] for k in ("size", "sha256", "oversized")}
    if name == "load_state":
        return {"processed": len(result["processed"]), "ledger": len(result["ledger"]),
                "obligations": len(result["obligations"]), "approvals": len(result["approvals"])}
    if name == "load_shifts":
        return {"chars": None if result is None else len(result)}
    if name == "read_decisions":
        return {"decisions": len(result["decisions"]), "bad_lines": result["bad_lines"]}
    return summarize(result)


def _status_note(ctx: ToolContext, name: str, cls: str, outcome: str, detail: Optional[str] = None) -> None:
    st = ctx.status
    if st is None:
        return
    st.record_tool_call(name, cls, outcome, detail)
    st.data["counts"]["tool_calls"] = ctx.tool_calls
    st.data["counts"]["denials"] = ctx.denials
    st.write()


# ---------------------------------------------------------------- dispatcher
def _stored_record_flags(ctx: ToolContext, record_id: Optional[str]) -> List[str]:
    """Authoritative flags for a record, read from canonical state.

    Caller-supplied flags are only ever ADDED to (union): a caller that
    omits or falsifies flags cannot weaken the record's real restrictions,
    because the stored record is the source of truth inside the dispatcher.
    """
    if not record_id or ctx.store is None:
        return []
    state = ctx.store.state
    for key in ("obligations", "ledger"):
        for rec in state.get(key, []):
            if rec.get("id") == record_id:
                flags = set(rec.get("flags") or [])
                if rec.get("tainted"):
                    flags.add("tainted")
                if rec.get("status") == "disputed":
                    flags.add("disputed")
                return sorted(flags)
    return []


def run(name: str, args: Optional[Dict[str, Any]], ctx: ToolContext,
        record_flags: Optional[List[str]] = None) -> Any:
    """``record_flags``: policy flags of the record a planner proposal targets
    (tainted / disputed / first_seen_payee / suspect); checked by
    ``policy.authorize``. Unioned with the flags stored on the record itself,
    so the stored record wins whenever the two disagree."""
    if ctx.trace is None:
        raise RuntimeError("tools.run requires a trace: no unaudited effects")
    args = {} if args is None else args
    record_id = args.get("record_id") if isinstance(args, dict) else None
    rflags = sorted(set(record_flags or ()) | set(_stored_record_flags(ctx, record_id)))
    cls_name = getattr(policy.TOOL_CLASSES.get(name), "value", "UNKNOWN")
    try:
        auth = policy.authorize(name, args, ctx, rflags)
    except KillRequested as e:
        ctx.trace.write("policy_denied", tool=str(name)[:80], action_class=cls_name,
                        reason=policy.Reason.KILLED, detail=e.reason, args=summarize(args))
        raise
    except PolicyDenied as e:
        ctx.denials += 1
        ctx.trace.write("policy_denied", tool=str(name)[:80], action_class=cls_name,
                        reason=e.reason, detail=e.detail, args=summarize(args), record_flags=rflags)
        _status_note(ctx, str(name), cls_name, "DENIED", e.reason)
        raise

    ctx.tool_calls += 1
    if name == "read_item_bytes":
        ctx.items_read += 1
    call = ctx.trace.write("tool_call", tool=name, action_class=auth.action_class.value,
                           args=summarize(args), paths=list(auth.paths), record_flags=rflags)
    # Re-check the kill switch immediately before the effect: a STOP that
    # landed between authorization and execution must still stop the write.
    # (Once an atomic write itself begins it completes — that is the commit
    # linearization point, and the commit record is traced right after.)
    if ctx.kill is not None:
        try:
            ctx.kill.check("pre_effect")
        except KillRequested:
            ctx.trace.write("policy_denied", tool=name, action_class=auth.action_class.value,
                            reason=policy.Reason.KILLED, detail="kill switch fired before effect",
                            args=summarize(args))
            raise
    try:
        result = REGISTRY[name](args, ctx)
    except Exception as e:  # noqa: BLE001 — every failure is traced, then re-raised
        ctx.trace.write("tool_result", tool=name, call_seq=call["seq"], ok=False,
                        error=f"{type(e).__name__}: {str(e)[:300]}")
        _status_note(ctx, name, auth.action_class.value, "ERROR", type(e).__name__)
        raise ToolFailed(name, e) from e
    ctx.trace.write("tool_result", tool=name, call_seq=call["seq"], ok=True,
                    result=_result_summary(name, result))
    _status_note(ctx, name, auth.action_class.value, "OK")
    return result
