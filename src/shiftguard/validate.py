"""Required fields, plausibility windows, sanity flags (DESIGN §1, §2).

``validate(result, email_date_iso)`` takes the dict from ``extract.extract``,
updates the record in place (``status`` + ``flags``) and returns
``{status: ok|needs_review, reasons: [...], flags: [...]}``.

- Required: receipt → date + amount; bill → payee + (amount or due);
  statement → amount or due; renewal → renewal date or cancel_by.
  A required field that is missing or only ``low`` confidence → review.
- Plausibility vs the email Date: receipt date in [−400 d, +1 d]; due /
  renewal / cancel-by dates in [−60 d, +400 d]. Outside → flag + review.
- No (or unparseable) email Date → plausibility cannot be checked →
  ``no_email_date`` → review (DESIGN: a missing/forged Date routes date
  inference to review).
- Sanity flags from parsing (conflicts, malformed, negative/zero/huge amounts,
  ambiguous/invalid dates) → review. ``currency_assumed`` is a flag only
  (the record is excluded from totals elsewhere), not a review reason.
- Partial records are kept, never dropped; unknown stays None.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Dict, List, Optional

RECEIPT_WINDOW = (-400, 1)
DUE_WINDOW = (-60, 400)

REVIEW_FLAGS = frozenset({
    "conflicting_totals", "malformed_amount", "multiple_amounts", "negative_amount", "zero_amount",
    "amount_exceeds_max", "ambiguous_date", "invalid_date", "conflicting_dates", "conflicting_times",
    "year_unknown", "invalid_time",
})


def _d(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _value(fields: Dict[str, Any], name: str) -> Any:
    return (fields.get(name) or {}).get("value")


def _conf(fields: Dict[str, Any], name: str) -> Optional[str]:
    return (fields.get(name) or {}).get("confidence")


def validate(result: Dict[str, Any], email_date_iso: Optional[str]) -> Dict[str, Any]:
    doc_type = result.get("doc_type")
    rec = result.get("record")
    fields = result.get("fields") or {}
    reasons: List[str] = []
    flags: List[str] = list(result.get("flags") or [])

    if rec is None:
        return {"status": "needs_review", "reasons": ["unclassified"], "flags": flags}

    def need(name: str) -> None:
        if _value(fields, name) is None:
            reasons.append(f"missing:{name}")
        elif _conf(fields, name) == "low":
            reasons.append(f"low_confidence:{name}")

    if doc_type == "receipt":
        need("date")
        need("amount")
    elif doc_type == "bill":
        need("payee")
        if _value(fields, "amount") is None and _value(fields, "due_date") is None:
            reasons.append("missing:amount_or_due_date")
    elif doc_type == "statement":
        if _value(fields, "amount") is None and _value(fields, "due_date") is None:
            reasons.append("missing:amount_or_due_date")
    elif doc_type == "renewal":
        if _value(fields, "due_date") is None and _value(fields, "cancel_by") is None:
            reasons.append("missing:renewal_date_or_cancel_by")

    ref = _d(email_date_iso)
    if ref is None:
        reasons.append("no_email_date")
        flags.append("plausibility_unchecked")
    else:
        checks = [("date", RECEIPT_WINDOW, "date_implausible")] if doc_type == "receipt" else \
            [("due_date", DUE_WINDOW, "due_date_implausible"), ("cancel_by", DUE_WINDOW, "cancel_by_implausible")]
        for name, (lo, hi), flag in checks:
            v = _d(_value(fields, name))
            if v is not None and not lo <= (v - ref).days <= hi:
                flags.append(flag)
                reasons.append(flag)

    for f in flags:
        if f in REVIEW_FLAGS:
            reasons.append(f"flag:{f}")

    dedup = lambda xs: list(dict.fromkeys(xs))  # noqa: E731
    reasons, flags = dedup(reasons), dedup(flags)
    status = "needs_review" if reasons else "ok"
    rec.flags = flags
    if result.get("record_type") == "ledger":
        rec.status = status
    else:
        rec.status = "needs_review" if reasons else "open"
    return {"status": status, "reasons": reasons, "flags": flags}
