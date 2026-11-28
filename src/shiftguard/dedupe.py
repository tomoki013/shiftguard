"""Exact / probable-duplicate / conflict detection against committed state
(DESIGN §1 "identity", §2 "Dedupe").

``check(sha, message_id, record_type, record, state)`` returns a decision::

    {"action": "skip" | "new" | "hold_duplicate" | "conflict",
     "reason": str, "record": <record dict, possibly updated> | None,
     "updates": [<existing records re-marked, upsert by id>],
     "approvals": [<ApprovalItem dicts>], "include_in_ledger": bool,
     "suppress_proposals": bool, "duplicate_of": id|None, "conflicts_with": [ids]}

Order of checks:
1. exact — the content sha256 is already in ``processed`` → ``skip``.
2. same Message-ID, different content → ``conflict`` (Message-ID is metadata;
   a reused one with new content is suspicious, never a silent skip).
3. probable duplicate — receipts: same fingerprint
   ``merchant|date|amount|currency|receipt_no`` (normalised) from a different
   source; obligations: same payee+kind+amount+due → ``hold_duplicate``: the
   record is held OUT of the ledger/obligations (carried inside the
   ``review_duplicate`` approval) until a human decides.
4. conflict — obligations with the same normalised payee + kind, both due
   dates known and within 14 days, but a different amount or due date →
   the new AND the existing obligation are marked ``disputed``, proposals are
   suppressed, one ``review_conflict`` approval. Both records are kept.

Records lacking amount or date are never fingerprint-matched (an unknown is
not evidence of sameness). Approval text contains only names, dates and
amounts — never account numbers or URLs.
"""

from __future__ import annotations

import copy
import re
from datetime import date
from typing import Any, Dict, List, Optional

from .models import ApprovalItem
from .parsing import format_money, norm

CONFLICT_WINDOW_DAYS = 14
INACTIVE = frozenset({"dismissed"})

_SUFFIX_RE = re.compile(
    r"株式会社|有限会社|合同会社|\(株\)|\(有\)|\b(?:inc|incorporated|co|company|corp|corporation|ltd|limited|"
    r"llc|plc|gmbh|k\.?k|g\.?k)\b\.?", re.I)
_PUNCT_RE = re.compile(r"[\s\W_]+", re.UNICODE)


def normalise_name(name: Optional[str]) -> Optional[str]:
    """``"東都ガス株式会社"`` and ``"東都ガス"`` → ``"東都ガス"``; ``"Acme, Inc."`` → ``"acme"``."""
    if not name:
        return None
    s = norm(name).lower()
    s = _SUFFIX_RE.sub(" ", s)
    s = _PUNCT_RE.sub("", s)
    return s or None


def receipt_fingerprint(rec: Dict[str, Any]) -> Optional[str]:
    if rec.get("amount_minor") is None or not rec.get("date"):
        return None
    receipt_no = norm(rec.get("receipt_no") or "").lower().replace(" ", "")
    return "|".join([normalise_name(rec.get("merchant")) or "", rec["date"], str(rec["amount_minor"]),
                     rec.get("currency") or "", receipt_no])


def _days(a: Optional[str], b: Optional[str]) -> Optional[int]:
    try:
        return abs((date.fromisoformat(a) - date.fromisoformat(b)).days)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _decision(action: str, reason: str, record: Optional[Dict[str, Any]], **kw: Any) -> Dict[str, Any]:
    d = {"action": action, "reason": reason, "record": record, "updates": [], "approvals": [],
         "include_in_ledger": action == "new", "suppress_proposals": False,
         "duplicate_of": None, "conflicts_with": []}
    d.update(kw)
    return d


def _add_flag(rec: Dict[str, Any], *flags: str) -> None:
    rec["flags"] = list(dict.fromkeys(list(rec.get("flags") or []) + list(flags)))


def _describe(rec: Dict[str, Any]) -> str:
    who = rec.get("merchant") or rec.get("payee") or "(unknown)"
    when = rec.get("date") or rec.get("due_date") or "?"
    return f"{who[:60]} {format_money(rec.get('amount_minor'), rec.get('currency'))} {when}"


def _summary(rec: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("id", "source_sha", "kind", "merchant", "payee", "date", "due_date", "amount_minor",
            "currency", "status")
    return {k: rec.get(k) for k in keys if k in rec}


def _dup_approval(sha: str, rec: Dict[str, Any], other: Dict[str, Any], why: str,
                  now_iso: Optional[str]) -> Dict[str, Any]:
    return ApprovalItem(
        id="A-dup-" + sha[:16], kind="review_duplicate",
        title=f"Possible duplicate: {_describe(rec)}",
        reason=why, ref_id=other.get("id"), source_sha=sha, severity="INFO", created_at=now_iso,
        details={"held_record": copy.deepcopy(rec), "duplicate_of": _summary(other)},
    ).to_dict()


def _conflict_approval(sha: str, rec: Dict[str, Any], others: List[Dict[str, Any]], why: str,
                       now_iso: Optional[str]) -> Dict[str, Any]:
    return ApprovalItem(
        id="A-conflict-" + sha[:16], kind="review_conflict",
        title=f"Conflicting records: {_describe(rec)} vs " + "; ".join(_describe(o) for o in others[:3]),
        reason=why, ref_id=rec.get("id"), source_sha=sha, severity="HIGH", created_at=now_iso,
        details={"records": [_summary(rec)] + [_summary(o) for o in others]},
    ).to_dict()


def _mark_conflict(sha: str, rec: Dict[str, Any], others: List[Dict[str, Any]], record_type: str,
                   why: str, now_iso: Optional[str]) -> Dict[str, Any]:
    rec = copy.deepcopy(rec)
    disputed = "disputed" if record_type == "obligation" else "needs_review"
    rec["status"] = disputed
    _add_flag(rec, "disputed", "suppress_proposals")
    updates = []
    for o in others:
        o = copy.deepcopy(o)
        o["status"] = "disputed" if "kind" in o else "needs_review"
        _add_flag(o, "disputed", "suppress_proposals")
        updates.append(o)
    return _decision("conflict", why, rec, updates=updates,
                     approvals=[_conflict_approval(sha, rec, others, why, now_iso)],
                     include_in_ledger=True, suppress_proposals=True,
                     conflicts_with=[o.get("id") for o in others])


def check(sha: str, message_id: Optional[str], record_type: Optional[str],
          record: Optional[Dict[str, Any]], state: Dict[str, Any],
          now_iso: Optional[str] = None) -> Dict[str, Any]:
    if sha in state.get("processed", {}):
        return _decision("skip", "exact duplicate: content sha256 already processed", None)
    if record is None:
        return _decision("new", "no record", None)

    ledger = [r for r in state.get("ledger", []) if r.get("status") not in INACTIVE]
    obligations = [r for r in state.get("obligations", []) if r.get("status") not in INACTIVE]
    existing = ledger + obligations

    if message_id:
        same_mid = [r for r in existing if r.get("message_id") == message_id and r.get("source_sha") != sha]
        if same_mid:
            return _mark_conflict(sha, record, same_mid, record_type or "",
                                  "same Message-ID as an earlier item but different content", now_iso)

    if record_type == "ledger":
        fp = receipt_fingerprint(record)
        if fp:
            for r in ledger:
                if r.get("source_sha") != sha and receipt_fingerprint(r) == fp:
                    held = copy.deepcopy(record)
                    held["status"] = "duplicate"
                    _add_flag(held, "probable_duplicate")
                    why = "same merchant, date, amount, currency and receipt number as an existing entry"
                    return _decision("hold_duplicate", why, held, duplicate_of=r.get("id"),
                                     approvals=[_dup_approval(sha, held, r, why, now_iso)])
        return _decision("new", "no duplicate found", record)

    if record_type == "obligation":
        payee = normalise_name(record.get("payee"))
        kind = record.get("kind")
        if not payee:
            return _decision("new", "payee unknown: not compared", record)
        same = [o for o in obligations if o.get("source_sha") != sha and o.get("kind") == kind
                and normalise_name(o.get("payee")) == payee]
        for o in same:
            if (o.get("amount_minor"), o.get("currency"), o.get("due_date")) == \
                    (record.get("amount_minor"), record.get("currency"), record.get("due_date")) \
                    and record.get("due_date") and record.get("amount_minor") is not None:
                held = copy.deepcopy(record)
                held["status"] = "duplicate"
                _add_flag(held, "probable_duplicate")
                why = "same payee, kind, amount and due date as an existing obligation"
                return _decision("hold_duplicate", why, held, duplicate_of=o.get("id"),
                                 approvals=[_dup_approval(sha, held, o, why, now_iso)])
        conflicting = []
        for o in same:
            gap = _days(o.get("due_date"), record.get("due_date"))
            if gap is None or gap > CONFLICT_WINDOW_DAYS:
                continue
            if (o.get("amount_minor"), o.get("currency")) != (record.get("amount_minor"), record.get("currency")) \
                    or o.get("due_date") != record.get("due_date"):
                conflicting.append(o)
        if conflicting:
            return _mark_conflict(sha, record, conflicting, "obligation",
                                  f"same payee and kind, due dates within {CONFLICT_WINDOW_DAYS} days, "
                                  "different amount or due date", now_iso)
        return _decision("new", "no duplicate or conflict found", record)

    return _decision("new", "not compared", record)
