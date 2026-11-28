"""Approval items + the human decisions.jsonl merge (DESIGN §1, §3.1).

An approval item is how ShiftGuard hands anything it must not (or cannot)
do to a human::

    {id: "A-0001", kind, title (plain text; includes action_by for HIGH+
     deadline warnings), why: [rule ids / flags / policy reasons],
     evidence: {record_ids, item_sha}, risk, status: "pending", ...}

Identity: every item has a stable ``key`` (``kind:target``). ``assign_ids``
reuses the A-NNNN id (and created_at) of a stored item with the same key, so
a rerun re-derives the same items instead of adding new ones.

Decisions: ``out/decisions.jsonl`` is appended ONLY by the human CLI
(``decide``); the agent reads it and merges on read — state keeps what the
agent derived, views (exports, digest) show the human's status:

- ``{"id": "A-0003", "key": "...", "decision": "handled|dismissed|needs_follow_up"}``
  (when ``key`` is present it must match, so an old decision can never be
  applied to a different item that happens to reuse an id after a reset)
- ``{"release": "<sha256>"}`` — the quarantined/suspect item with that exact
  content hash is reprocessed on the next run with a permanent
  ``released_by_human`` flag; its review item shows as ``released``.
Latest line wins. Malformed lines are counted, never fatal.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .models import ApprovalItem
from .parsing import format_money, safe_excerpt
from .status import clean_text

DECISIONS = ("handled", "dismissed", "needs_follow_up")
RELEASABLE_OUTCOMES = frozenset({"quarantined", "suspect", "review", "error"})
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
_ID_RE = re.compile(r"^A-(\d{4,})$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
TITLE_CHARS = 200


def plain(value: Any, limit: int = 80) -> str:
    """Email-derived text for titles: no URLs / long digit runs / account lines,
    no controls, bounded."""
    if value is None:
        return "(unknown)"
    return clean_text(safe_excerpt(str(value), limit), limit)


def fmt_dt(value: Optional[str]) -> str:
    if not value:
        return "?"
    try:
        return datetime.fromisoformat(value).strftime("%a %Y-%m-%d %H:%M")
    except ValueError:
        return plain(value, 30)


def max_severity(sevs: Iterable[str]) -> Optional[str]:
    sevs = [s for s in sevs if s in SEVERITY_ORDER]
    return min(sevs, key=SEVERITY_ORDER.__getitem__) if sevs else None


def make(kind: str, target: str, title: str, why: List[str], *, risk: str = "INFO",
         record_ids: Optional[List[str]] = None, item_sha: Optional[str] = None,
         action_by: Optional[str] = None, details: Optional[Dict[str, Any]] = None,
         created_at: Optional[str] = None) -> Dict[str, Any]:
    why = list(dict.fromkeys(why))
    return ApprovalItem(
        id="", kind=kind, key=f"{kind}:{target}", title=clean_text(title, TITLE_CHARS),
        reason="; ".join(why)[:300] or kind, ref_id=(record_ids or [None])[0], source_sha=item_sha,
        severity=risk, risk=risk, action_by=action_by, created_at=created_at, why=why,
        evidence={"record_ids": list(record_ids or []), "item_sha": item_sha},
        details=details or {},
    ).to_dict()


def adopt(a: Dict[str, Any]) -> Dict[str, Any]:
    """Bring an approval built elsewhere (dedupe) into this shape: its id
    becomes its key, its reason the first ``why``."""
    a = ApprovalItem.from_dict(a).to_dict()
    if not a.get("key"):
        a["key"] = a["id"]
    if not a.get("why"):
        a["why"] = [a.get("reason") or a["kind"]]
    if not a.get("evidence"):
        recs = [r.get("id") for r in (a.get("details") or {}).get("records", []) if r.get("id")]
        a["evidence"] = {"record_ids": recs or ([a["ref_id"]] if a.get("ref_id") else []),
                         "item_sha": a.get("source_sha")}
    if a.get("risk") in (None, "INFO") and a.get("severity"):
        a["risk"] = a["severity"]
    a["title"] = clean_text(a["title"], TITLE_CHARS)
    return a


def _num(aid: Optional[str]) -> int:
    m = _ID_RE.match(aid or "")
    return int(m.group(1)) if m else 0


def assign_ids(new: List[Dict[str, Any]], existing: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Give each new item an id: reuse the stored item's id/created_at/status
    for the same key, else the next A-NNNN. Returns new dicts."""
    by_key = {a.get("key"): a for a in existing if a.get("key")}
    nxt = max([_num(a.get("id")) for a in existing] + [0]) + 1
    out = []
    seen: Dict[str, Dict[str, Any]] = {}
    for a in new:
        a = copy.deepcopy(a)
        old = by_key.get(a["key"]) or seen.get(a["key"])
        if old is not None:
            a["id"] = old["id"]
            a["created_at"] = old.get("created_at") or a.get("created_at")
            a["status"] = old.get("status", "pending")
        else:
            a["id"] = f"A-{nxt:04d}"
            nxt += 1
        seen[a["key"]] = a
        out.append(a)
    # last one per key wins inside one batch
    final: Dict[str, Dict[str, Any]] = {}
    for a in out:
        final[a["key"]] = a
    return list(final.values())


def changed(new: List[Dict[str, Any]], existing: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id = {a.get("id"): a for a in existing}
    return [a for a in new if by_id.get(a["id"]) != a]


# ---------------------------------------------------------------- decisions
def parse_decisions(decisions: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_id: Dict[str, Dict[str, Any]] = {}
    released: Set[str] = set()
    bad = 0
    for d in decisions:
        if not isinstance(d, dict):
            bad += 1
            continue
        rel = d.get("release")
        if isinstance(rel, str) and _HEX64.match(rel):
            released.add(rel)
            continue
        aid, dec = d.get("id"), d.get("decision")
        if isinstance(aid, str) and dec in DECISIONS:
            by_id[aid] = {"decision": dec, "key": d.get("key"), "ts": d.get("ts"),
                          "note": clean_text(d.get("note"), 200) if d.get("note") else None}
        else:
            bad += 1
    return {"by_id": by_id, "released": released, "bad": bad}


def merge(approvals: List[Dict[str, Any]], parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    """View with human decisions applied. Never mutates the input."""
    out = []
    for a in approvals:
        a = copy.deepcopy(a)
        d = parsed["by_id"].get(a.get("id"))
        if d and (not d.get("key") or d["key"] == a.get("key")):
            a["status"] = d["decision"]
            a["decided_at"] = d.get("ts")
            if d.get("note"):
                a["decision_note"] = d["note"]
        elif a.get("source_sha") in parsed["released"] and a.get("kind") in ("review_quarantine", "review_suspect"):
            a["status"] = "released"
        out.append(a)
    return out


def pending(approvals: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [a for a in approvals if a.get("status", "pending") in ("pending", "needs_follow_up")]


def sort_key(a: Dict[str, Any]) -> Tuple[int, str]:
    return SEVERITY_ORDER.get(a.get("risk") or "INFO", 3), a.get("id") or ""


# ---------------------------------------------------------------- planner items
def for_record(rec: Dict[str, Any], ev: Optional[Dict[str, Any]], denials: List[Tuple[str, str]],
               created_at: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One approval per record for the post-queue phase: policy denials of its
    proposals and/or HIGH+ deadline warnings. None if neither."""
    ev = ev or {}
    warnings = ev.get("warnings") or []
    high = [w for w in warnings if w.get("severity") in ("HIGH", "CRITICAL")]
    if not denials and not high:
        return None
    actions = [a for a, _ in denials]
    # pay_bill is only for the by-design IRREVERSIBLE denial on a record the
    # policy otherwise trusts. If request_payment was denied because the
    # record itself is flagged (disputed / first-seen / tainted / suspect),
    # the honest item is a review, not a "Pay …" prompt — a disputed bill
    # must never be presented as payable.
    pay_denied_clean = any(a == "request_payment" and r == "IRREVERSIBLE" for a, r in denials)
    if pay_denied_clean:
        kind, verb = "pay_bill", "Pay"
    elif denials:
        kind, verb = "review_proposal", "Review"
    else:
        kind, verb = "deadline_warning", "Deadline:"
    who = plain(rec.get("payee") or rec.get("merchant"), 60)
    amt = format_money(rec.get("amount_minor"), rec.get("currency"))
    title = f"{verb} {who} {amt}"
    if any(w.get("rule") == "R6" for w in high):
        title += " — NO free window before the deadline"
    elif high and ev.get("action_by"):
        title += f" — act by {fmt_dt(ev['action_by'])}"
    if ev.get("deadline"):
        title += f" (due {fmt_dt(ev['deadline'])}" + (", planning assumption" if ev.get("assumption") else "") + ")"
    elif rec.get("kind"):
        title += " (due date unknown)"
    why = [f"{w['rule']}:{w['severity']}" for w in warnings]
    why += [f"policy_denied:{a}:{r}" for a, r in denials]
    why += [f for f in rec.get("flags") or [] if f in (
        "tainted", "suspect", "disputed", "first_seen_payee", "sender_domain_mismatch",
        "payment_details_changed", "amount_outlier_vs_history", "released_by_human")]
    if rec.get("tainted"):
        why.append("tainted")
    risk = max_severity([w["severity"] for w in high] + (["MEDIUM"] if denials else [])) or "INFO"
    return make(kind, rec["id"], title, why, risk=risk, record_ids=[rec["id"]],
                item_sha=rec.get("source_sha"), action_by=ev.get("action_by"), created_at=created_at,
                details={"deadline": ev.get("deadline"), "deadline_basis": ev.get("deadline_basis"),
                         "assumption": ev.get("assumption"), "last_window": ev.get("last_window"),
                         "denied": [{"action": a, "reason": r} for a, r in denials]})
