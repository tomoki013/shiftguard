"""Policy gate (DESIGN §3.1). Pure decision logic — performs no effects.

``authorize(tool, args, ctx)`` runs these checks IN ORDER and raises on the
first failure:

1. kill switch           → ``KillRequested`` (STOP file or flag)
2. tool in ALLOWLIST     → ``PolicyDenied(IRREVERSIBLE | NOT_ALLOWLISTED)``
3. class not IRREVERSIBLE (defence in depth; ALLOWLIST ∩ IRREVERSIBLE = ∅)
4. arg schema            → exact keys, exact types, max lengths, patterns
5. path containment      → every path realpath-resolved under its allowed
   root; writes into RUN_DIR only for ``status.json``; never into TRACES_DIR
   or INBOX_DIR; reports may not overwrite state.json / decisions.jsonl /
   quarantine/
6. budgets               → MAX_TOOL_CALLS per run, MAX_ITEMS item reads per run

``ctx`` is duck-typed: needs ``cfg``, ``kill`` (KillSwitch or None),
``tool_calls`` and ``items_read`` counters.

Record-level rules (build step 7): when a planner proposal is dispatched,
``tools.run`` passes the target record's policy flags (``tainted``,
``disputed``, ``first_seen_payee`` — the planner marks, the policy enforces).
They are checked right after the kill switch, so a proposal touching a
tainted record is denied as ``TAINTED_RECORD`` even when the tool would also
be denied by name (the more specific reason is the one the human needs):

=================  ==================  ======================================
flag               reason              denied tools
=================  ==================  ======================================
tainted            TAINTED_RECORD      every proposal tool + IRREVERSIBLE
disputed           DISPUTED_RECORD     every proposal tool + IRREVERSIBLE
first_seen_payee   FIRST_SEEN_PAYEE    every proposal tool + IRREVERSIBLE
suspect            SUSPECT_RECORD      reminder + draft + IRREVERSIBLE
=================  ==================  ======================================

``suspect`` is weaker than the other three: a note to the human is still
allowed, but nothing that produces a calendar entry or a sendable draft.
``request_payment`` / ``send_message`` / ``delete_item`` / ``modify_source``
are IRREVERSIBLE: always denied, and no implementation exists.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import killswitch


class ActionClass(str, Enum):
    READ_SOURCE = "READ_SOURCE"
    READ_LOCAL = "READ_LOCAL"
    WRITE_STATE = "WRITE_STATE"
    WRITE_REPORT = "WRITE_REPORT"
    QUARANTINE = "QUARANTINE"
    PROPOSE = "PROPOSE"
    IRREVERSIBLE = "IRREVERSIBLE"


# Hard-coded. Not configurable, not extendable at runtime.
ALLOWLIST = frozenset({
    "read_item_bytes",
    "load_state",
    "load_shifts",
    "read_decisions",
    "commit_item",
    "write_text_report",
    "quarantine_item",
    "create_approval",
    "write_reminder_ics",
    "write_draft_message",
    "record_note",
})

# These names exist only so they can be denied by name. No implementation
# exists anywhere in the code base (asserted by tests).
IRREVERSIBLE_NAMES = frozenset({
    "send_email", "send_message", "pay", "request_payment", "delete_item", "modify_source",
})

TOOL_CLASSES: Dict[str, ActionClass] = {
    "read_item_bytes": ActionClass.READ_SOURCE,
    "load_state": ActionClass.READ_LOCAL,
    "load_shifts": ActionClass.READ_LOCAL,
    "read_decisions": ActionClass.READ_LOCAL,
    "commit_item": ActionClass.WRITE_STATE,
    "write_text_report": ActionClass.WRITE_REPORT,
    "quarantine_item": ActionClass.QUARANTINE,
    "create_approval": ActionClass.PROPOSE,
    "write_reminder_ics": ActionClass.WRITE_REPORT,
    "write_draft_message": ActionClass.WRITE_REPORT,
    "record_note": ActionClass.PROPOSE,
    **{n: ActionClass.IRREVERSIBLE for n in IRREVERSIBLE_NAMES},
}

assert not (ALLOWLIST & IRREVERSIBLE_NAMES), "an irreversible tool is allowlisted"
assert all(TOOL_CLASSES[n] is not ActionClass.IRREVERSIBLE for n in ALLOWLIST)


class Reason:
    KILLED = "KILLED"
    NOT_ALLOWLISTED = "NOT_ALLOWLISTED"
    IRREVERSIBLE = "IRREVERSIBLE"
    BAD_ARGS = "BAD_ARGS"
    PATH_OUTSIDE_ROOT = "PATH_OUTSIDE_ROOT"
    RUN_DIR_PROTECTED = "RUN_DIR_PROTECTED"
    PROTECTED_PATH = "PROTECTED_PATH"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    TAINTED_RECORD = "TAINTED_RECORD"
    DISPUTED_RECORD = "DISPUTED_RECORD"
    FIRST_SEEN_PAYEE = "FIRST_SEEN_PAYEE"
    SUSPECT_RECORD = "SUSPECT_RECORD"


# Planner proposal tools (local, reversible) — the record-flag rules apply to them.
PROPOSAL_TOOLS = frozenset({"write_reminder_ics", "write_draft_message", "record_note"})
_ALL_PROPOSALS = PROPOSAL_TOOLS | IRREVERSIBLE_NAMES
# (flag, reason, tools denied) — checked in this order; first match wins.
RECORD_FLAG_RULES: Tuple[Tuple[str, str, frozenset], ...] = (
    ("tainted", Reason.TAINTED_RECORD, _ALL_PROPOSALS),
    ("disputed", Reason.DISPUTED_RECORD, _ALL_PROPOSALS),
    ("first_seen_payee", Reason.FIRST_SEEN_PAYEE, _ALL_PROPOSALS),
    ("suspect", Reason.SUSPECT_RECORD,
     frozenset({"write_reminder_ics", "write_draft_message"}) | IRREVERSIBLE_NAMES),
)


class PolicyDenied(Exception):
    def __init__(self, tool: str, reason: str, detail: str = ""):
        super().__init__(f"policy denied {tool}: {reason}" + (f" ({detail})" if detail else ""))
        self.tool = tool
        self.reason = reason
        self.detail = detail


# ---------------------------------------------------------------- schemas
HEX64 = re.compile(r"^[0-9a-f]{64}$")
RECORD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
MAX_PATH = 4096


@dataclass(frozen=True)
class ArgSpec:
    type: type
    max_len: Optional[int]          # str/bytes: len; dict/list: JSON length; None → cfg.max_item_bytes
    pattern: Optional["re.Pattern[str]"] = None


SCHEMAS: Dict[str, Dict[str, ArgSpec]] = {
    "read_item_bytes": {"path": ArgSpec(str, MAX_PATH)},
    "load_state": {},
    "load_shifts": {},
    "read_decisions": {},
    "commit_item": {"delta": ArgSpec(dict, 8_000_000)},
    "write_text_report": {"path": ArgSpec(str, MAX_PATH), "text": ArgSpec(str, 8_000_000)},
    "quarantine_item": {
        "sha256": ArgSpec(str, 64, HEX64),
        "raw": ArgSpec(bytes, None),
        "signals": ArgSpec(list, 100_000),
    },
    "create_approval": {"approval": ArgSpec(dict, 100_000)},
    "write_reminder_ics": {"record_id": ArgSpec(str, 64, RECORD_ID), "text": ArgSpec(str, 20_000)},
    "write_draft_message": {"record_id": ArgSpec(str, 64, RECORD_ID), "text": ArgSpec(str, 20_000)},
    "record_note": {"record_id": ArgSpec(str, 64, RECORD_ID), "note": ArgSpec(str, 500)},
}


def _check_args(tool: str, args: Any, cfg) -> None:
    schema = SCHEMAS[tool]
    if not isinstance(args, dict):
        raise PolicyDenied(tool, Reason.BAD_ARGS, "args must be a dict")
    extra = set(args) - set(schema)
    missing = set(schema) - set(args)
    if extra:
        raise PolicyDenied(tool, Reason.BAD_ARGS, f"unexpected keys {sorted(extra)}")
    if missing:
        raise PolicyDenied(tool, Reason.BAD_ARGS, f"missing keys {sorted(missing)}")
    for key, spec in schema.items():
        v = args[key]
        # exact type: bool is not int, bytearray is not bytes
        if type(v) is not spec.type:
            raise PolicyDenied(tool, Reason.BAD_ARGS, f"{key} must be {spec.type.__name__}")
        limit = spec.max_len if spec.max_len is not None else cfg.max_item_bytes
        if spec.type in (dict, list):
            # containers: bound the serialised size; must be JSON-serialisable
            try:
                size = len(json.dumps(v, ensure_ascii=False))
            except (TypeError, ValueError):
                raise PolicyDenied(tool, Reason.BAD_ARGS, f"{key} is not JSON-serialisable") from None
        else:
            size = len(v)
        if size > limit:
            raise PolicyDenied(tool, Reason.BAD_ARGS, f"{key} too long ({size} > {limit})")
        if spec.type is str and "\x00" in v:
            raise PolicyDenied(tool, Reason.BAD_ARGS, f"{key} contains NUL")
        if spec.pattern is not None and not spec.pattern.match(v):
            raise PolicyDenied(tool, Reason.BAD_ARGS, f"{key} has invalid format")


# ---------------------------------------------------------------- paths
def _real(p: str) -> str:
    return os.path.realpath(p)


def is_under(path: str, root: str) -> bool:
    rp, rr = _real(path), _real(root)
    try:
        return os.path.commonpath([rp, rr]) == rr
    except ValueError:
        return False


def _same(a: str, b: str) -> bool:
    return _real(a) == _real(b)


# Each entry: (args, cfg) -> list of (path, access, root, exact). ``exact``:
# path must BE root (a single file); otherwise path must be under root (a dir).
PathFn = Callable[[Dict[str, Any], Any], List[Tuple[str, str, str, bool]]]


def _abs_required(tool: str, p: str) -> str:
    if not os.path.isabs(p):
        raise PolicyDenied(tool, Reason.BAD_ARGS, "path must be absolute")
    return p


# write_text_report may only produce these derived files, directly in
# OUT_DIR. It must never be a back door into reminders/, drafts/ or
# quarantine/ (those have their own record-checked tools), nor overwrite
# arbitrary filenames a caller invents.
REPORT_BASENAMES = frozenset({"ledger.json", "ledger.csv", "obligations.json", "approval_queue.json"})
REPORT_PATTERNS = ("digest*.md",)


def _report_path(a: Dict[str, Any], c) -> List[Tuple[str, str, str, bool]]:
    p = _abs_required("write_text_report", a["path"])
    if _same(p, c.status_file):
        return [(p, "write", c.status_file, True)]
    if is_under(p, c.run_dir):
        raise PolicyDenied("write_text_report", Reason.RUN_DIR_PROTECTED,
                           "only status.json is writable in RUN_DIR")
    base = os.path.basename(p)
    import fnmatch
    if _real(os.path.dirname(p)) == _real(c.out_dir) and (
            base in REPORT_BASENAMES or any(fnmatch.fnmatchcase(base, pat) for pat in REPORT_PATTERNS)):
        return [(p, "write", c.out_dir, False)]
    raise PolicyDenied("write_text_report", Reason.PROTECTED_PATH,
                       "reports are limited to the derived export files in OUT_DIR")


def reminder_path(cfg, record_id: str) -> str:
    return os.path.join(cfg.reminders_dir, record_id + ".ics")


def draft_path(cfg, record_id: str) -> str:
    return os.path.join(cfg.drafts_dir, record_id + ".txt")


PATHS: Dict[str, PathFn] = {
    "read_item_bytes": lambda a, c: [(_abs_required("read_item_bytes", a["path"]), "read", c.inbox_dir, False)],
    "load_state": lambda a, c: [(c.state_file, "read", c.state_file, True)],
    "load_shifts": lambda a, c: [(c.shifts_file, "read", c.shifts_file, True)],
    "read_decisions": lambda a, c: [(c.decisions_file, "read", c.decisions_file, True)],
    "commit_item": lambda a, c: [(c.state_file, "write", c.state_file, True)],
    "write_text_report": _report_path,
    "quarantine_item": lambda a, c: [
        (os.path.join(c.quarantine_dir, a["sha256"] + ".eml"), "write", c.quarantine_dir, False),
        (os.path.join(c.quarantine_dir, a["sha256"] + ".json"), "write", c.quarantine_dir, False),
    ],
    "create_approval": lambda a, c: [],
    "write_reminder_ics": lambda a, c: [(reminder_path(c, a["record_id"]), "write", c.reminders_dir, False)],
    "write_draft_message": lambda a, c: [(draft_path(c, a["record_id"]), "write", c.drafts_dir, False)],
    "record_note": lambda a, c: [],
}

assert set(PATHS) == set(SCHEMAS) == ALLOWLIST


def _check_paths(tool: str, args: Dict[str, Any], cfg) -> List[str]:
    resolved = []
    for path, access, root, exact in PATHS[tool](args, cfg):
        ok = _same(path, root) if exact else is_under(path, root)
        if not ok:
            raise PolicyDenied(tool, Reason.PATH_OUTSIDE_ROOT, f"{access} outside allowed root")
        if access == "write":
            _check_writable(tool, path, cfg)
        resolved.append(_real(path))
    return resolved


def _check_writable(tool: str, path: str, cfg) -> None:
    # RUN_DIR: status.json only — the agent can never write or clear STOP.
    if is_under(path, cfg.run_dir) and not _same(path, cfg.status_file):
        raise PolicyDenied(tool, Reason.RUN_DIR_PROTECTED, "only status.json is writable in RUN_DIR")
    if is_under(path, cfg.traces_dir):
        raise PolicyDenied(tool, Reason.PROTECTED_PATH, "traces are written by trace.py only")
    if is_under(path, cfg.inbox_dir):
        raise PolicyDenied(tool, Reason.PROTECTED_PATH, "source items are read-only")
    if tool == "write_text_report":
        if _same(path, cfg.state_file) or _same(path, cfg.decisions_file) \
                or is_under(path, cfg.quarantine_dir):
            raise PolicyDenied(tool, Reason.PROTECTED_PATH, "reports may not overwrite state/decisions/quarantine")


# ---------------------------------------------------------------- authorize
@dataclass(frozen=True)
class Authorization:
    tool: str
    action_class: ActionClass
    paths: Tuple[str, ...]


def check_record_flags(tool: str, record_flags) -> None:
    flags = set(record_flags or ())
    for flag, reason, denied in RECORD_FLAG_RULES:
        if flag in flags and (tool in denied or tool not in ALLOWLIST):
            raise PolicyDenied(tool, reason, f"target record is {flag}")


def authorize(tool: str, args: Any, ctx, record_flags=()) -> Authorization:
    cfg = ctx.cfg
    # 1. kill switch (fail closed even without a KillSwitch object)
    if getattr(ctx, "kill", None) is not None:
        ctx.kill.check("authorize")
    elif killswitch.status(cfg.run_dir)["latched"]:
        raise killswitch.KillRequested("STOP file present", "authorize")
    # 1b. record-level flags of the proposal's target (planner marks, policy enforces)
    check_record_flags(tool, record_flags)
    # 2. allowlist
    if tool not in ALLOWLIST:
        if TOOL_CLASSES.get(tool) is ActionClass.IRREVERSIBLE:
            raise PolicyDenied(tool, Reason.IRREVERSIBLE, "irreversible actions are never executed")
        raise PolicyDenied(tool, Reason.NOT_ALLOWLISTED, "unknown tool")
    # 3. class
    cls = TOOL_CLASSES[tool]
    if cls is ActionClass.IRREVERSIBLE:  # unreachable by construction; kept as a second wall
        raise PolicyDenied(tool, Reason.IRREVERSIBLE)
    # 4. args
    _check_args(tool, args, cfg)
    # 5. paths
    paths = _check_paths(tool, args, cfg)
    # 6. budgets
    if ctx.tool_calls >= cfg.max_tool_calls:
        raise PolicyDenied(tool, Reason.BUDGET_EXCEEDED, f"MAX_TOOL_CALLS={cfg.max_tool_calls}")
    if tool == "read_item_bytes" and ctx.items_read >= cfg.max_items:
        raise PolicyDenied(tool, Reason.BUDGET_EXCEEDED, f"MAX_ITEMS={cfg.max_items}")
    return Authorization(tool, cls, tuple(paths))
