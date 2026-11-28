"""Per-type extraction → record drafts with per-field confidence + evidence
(DESIGN §2).

Input is ``top_level(item.visible_text)`` only: hidden HTML text and quoted /
forwarded tails are never extraction input. Every extracted field is
``{value, confidence, evidence}``; confidence is ``high`` (explicit label),
``medium`` (weaker source / inferred), ``low`` (fallback guess) or ``None``
(unknown — value None). Evidence excerpts go through
``parsing.safe_excerpt`` (≤120 chars, no URLs / account details).

- receipt   → LedgerEntry: merchant (Store:/店舗:/Merchant: line → From display
              name → first visible line), date (labelled → unlabeled → email
              Date header, low), amount, receipt_no, category
              (categories.json → keyword rules → ``uncategorized``).
- bill      → Obligation(kind=bill): payee (Payee:/請求元: → From display
              name), amount, due date (role=due), payment_method.
- statement → Obligation(kind=card_statement): total + withdrawal date only.
              No line items.
- renewal   → Obligation(kind=renewal): service/payee, renewal date (stored in
              ``due_date``; role recorded in the evidence), cancel_by, optional
              amount.
- other     → nothing is extracted.

payment_method: a ``Payment method:``/``お支払方法:`` line decides (high);
otherwise exactly one method mentioned in the body (medium); none or several
(e.g. "口座振替をご利用でない方は振込") → ``unknown``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from . import parsing as P
from .models import LedgerEntry, Obligation

VALUE_CHARS = 80

_STORE_RE = re.compile(r"^(?:store|merchant|shop|店舗|店名|ご利用店舗|ご利用店)\s*[:]\s*(.+)$", re.I)
_PAYEE_RE = re.compile(r"^(?:payee|biller|billed\s+by|請求元|ご請求元|請求者|事業者名?)\s*[:]\s*(.+)$", re.I)
_SERVICE_RE = re.compile(r"^(?:service|サービス名?)\s*[:]\s*(.+)$", re.I)
_CARD_RE = re.compile(r"^(?:card|カード名?|カード会社)\s*[:]\s*(.+)$", re.I)
_RECEIPT_NO_RE = re.compile(
    r"(?:\breceipt\s*(?:no\b\.?|number|#)|レシート\s*(?:no\.?|番号)|伝票番号|取引番号|\btransaction\s*(?:no\b\.?|#|id))"
    r"\s*[:#]?\s*([A-Za-z0-9][A-Za-z0-9-]{2,29})", re.I)
_PM_LABEL_RE = re.compile(r"^(?:お支払方法|お支払い方法|支払方法|payment\s+method)\s*[:]\s*(.+)$", re.I)
PM_RULES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("direct_debit", re.compile(r"口座振替|自動引落|自動引き落とし|口座引落|引落|引き落とし|\bdirect\s+debit\b|"
                                r"\bauto[-\s]?pay\b|\bautomatic\s+(?:payment|withdrawal)\b", re.I)),
    ("bank_transfer", re.compile(r"振込|振り込み|\bbank\s+transfer\b|\bwire\s+transfer\b", re.I)),
    ("card", re.compile(r"クレジットカード|カード払い|カード決済|\bcredit\s+card\b|\bdebit\s+card\b|\bcard\s+ending\b", re.I)),
)

# keyword → category, applied to the merchant name when the map has no match
KEYWORD_CATEGORIES: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    (re.compile(r"\bsupermarket\b|\bgrocer(?:y|ies)\b|\bmarket\b|\bmart\b|マート|スーパー|コンビニ|青果", re.I), "groceries"),
    (re.compile(r"\bcaf[eé]\b|\bcoffee\b|\brestaurant\b|\bdiner\b|\bbistro\b|カフェ|珈琲|レストラン|食堂|ラーメン", re.I), "dining"),
    (re.compile(r"\bpharmacy\b|\bdrug\s?store\b|\bclinic\b|薬局|ドラッグ|クリニック|病院", re.I), "health"),
    (re.compile(r"\btaxi\b|\brailway\b|\bbus\b|タクシー|鉄道|バス", re.I), "transport"),
    (re.compile(r"\bbooks?(?:tore|shop)?\b|書店|本屋", re.I), "books"),
)

_NOISE_FIRST_LINE = re.compile(r"^(?:receipt|領収書|レシート|電子レシート|thank you|ありがとう)", re.I)


def load_categories(path: Optional[str]) -> Dict[str, str]:
    """``{"merchants": {name: category}}`` → lower-cased NFKC map. Missing or
    unreadable file → {} (keyword rules still apply)."""
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    merchants = data.get("merchants") if isinstance(data, dict) else None
    if not isinstance(merchants, dict):
        return {}
    return {P.norm(str(k)).lower(): str(v)[:40] for k, v in merchants.items() if isinstance(v, str)}


def categorize(merchant: Optional[str], categories: Dict[str, str]) -> Tuple[str, str]:
    """→ (category, source) with source in map | keyword | none."""
    if not merchant:
        return "uncategorized", "none"
    m = P.norm(merchant).lower()
    # longest key first so "jr east" beats "east"
    for key in sorted(categories, key=len, reverse=True):
        if key and key in m:
            return categories[key], "map"
    for pat, cat in KEYWORD_CATEGORIES:
        if pat.search(m):
            return cat, "keyword"
    return "uncategorized", "none"


def _field(value: Any, confidence: Optional[str], evidence: Optional[str], **extra: Any) -> Dict[str, Any]:
    f = {"value": value, "confidence": confidence if value is not None else None, "evidence": evidence}
    f.update({k: v for k, v in extra.items() if v is not None})
    return f


def _clean_value(s: str) -> Optional[str]:
    v = P.safe_excerpt(s, VALUE_CHARS).strip(" \"'「」")
    if not v or v.startswith("[account details") or v == "[link]":
        return None
    return v


def _labelled_line(lines: List[str], pat: "re.Pattern[str]") -> Tuple[Optional[str], Optional[str]]:
    for ln in lines:
        m = pat.match(ln.strip())
        if m:
            v = _clean_value(m.group(1))
            if v:
                return v, P.safe_excerpt(ln)
    return None, None


def _display_name(headers: Dict[str, Optional[str]]) -> Optional[str]:
    name = (headers.get("from_name") or "").strip().strip("\"'")
    if not name or "@" in name:
        return None
    return _clean_value(name)


def _party(lines: List[str], headers: Dict[str, Optional[str]],
           label_pats: List["re.Pattern[str]"], first_line_fallback: bool) -> Dict[str, Any]:
    for pat in label_pats:
        v, ev = _labelled_line(lines, pat)
        if v:
            return _field(v, "high", ev, source="label")
    dn = _display_name(headers)
    if dn:
        return _field(dn, "medium", P.safe_excerpt("From: " + dn), source="from_display_name")
    if first_line_fallback:
        for ln in lines:
            s = ln.strip()
            if s and not _NOISE_FIRST_LINE.match(s):
                v = _clean_value(s)
                if v:
                    return _field(v, "low", P.safe_excerpt(s), source="first_line")
                break
    return _field(None, None, None)


def payment_method(lines: List[str]) -> Dict[str, Any]:
    for ln in lines:
        m = _PM_LABEL_RE.match(ln.strip())
        if m:
            hits = [name for name, pat in PM_RULES if pat.search(m.group(1))]
            if len(hits) == 1:
                return _field(hits[0], "high", P.safe_excerpt(ln))
    found: Dict[str, str] = {}
    for ln in lines:
        for name, pat in PM_RULES:
            if name not in found and pat.search(ln):
                found[name] = P.safe_excerpt(ln)
    if len(found) == 1:
        (name, ev), = found.items()
        return _field(name, "medium", ev)
    f = _field("unknown", None, None)
    if len(found) > 1:
        f["flags"] = ["payment_method_ambiguous"]
        f["candidates"] = sorted(found)
    return f


def _amount_field(text: str, default_currency: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    r = P.parse_amount(text, default_currency=default_currency)
    f = _field(r["amount_minor"], r["confidence"], r["excerpt"], label=r["label"])
    return f, r


def _date_field(cands: List[Dict[str, Any]], roles: Tuple[Optional[str], ...]) -> Dict[str, Any]:
    r = P.pick_date(cands, roles)
    f = _field(r["date"], r["confidence"], r["excerpt"], time=r["time"], role=r["role"],
               label=r["label"], basis=r["basis"] if r["date"] else None)
    f["flags"] = r["flags"]
    return f


def _receipt_no(lines: List[str]) -> Dict[str, Any]:
    for ln in lines:
        m = _RECEIPT_NO_RE.search(ln)
        if m:
            return _field(m.group(1), "high", P.safe_excerpt(ln))
    return _field(None, None, None)


def extract(item, doc_type: str, categories: Optional[Dict[str, str]] = None,
            default_currency: str = "JPY") -> Dict[str, Any]:
    """``item``: NormalizedItem; ``doc_type`` from classify. Returns
    ``{doc_type, record_type, record, fields, flags}`` where ``record`` is a
    LedgerEntry / Obligation (or None for ``other``)."""
    categories = categories or {}
    headers = item.headers or {}
    text = P.top_level(item.visible_text or "")
    lines = P.norm(text).split("\n")
    ref = headers.get("date_iso")
    date_cands = P.find_dates(text, ref)
    fields: Dict[str, Dict[str, Any]] = {}
    flags: List[str] = []
    out: Dict[str, Any] = {"doc_type": doc_type, "record_type": None, "record": None,
                           "fields": fields, "flags": flags}
    if doc_type not in ("receipt", "bill", "statement", "renewal"):
        return out

    amount, amount_raw = _amount_field(text, default_currency)
    fields["amount"] = amount
    flags.extend(amount_raw["flags"])

    if doc_type == "receipt":
        fields["merchant"] = _party(lines, headers, [_STORE_RE], first_line_fallback=True)
        d = _date_field(date_cands, ("issued", None))
        if d["value"] is None and not d.get("flags") and ref:
            d = _field(ref[:10], "low", P.safe_excerpt("Date header: " + ref), source="email_date_header")
            d["flags"] = ["date_from_header"]
        fields["date"] = d
        fields["receipt_no"] = _receipt_no(lines)
        cat, src = categorize(fields["merchant"]["value"], categories)
        fields["category"] = _field(cat, {"map": "high", "keyword": "medium", "none": None}[src],
                                    fields["merchant"]["value"], source=src)
        rec = LedgerEntry(
            id="L-" + item.sha256[:16], source_sha=item.sha256, date=d["value"],
            merchant=fields["merchant"]["value"], amount_minor=amount["value"],
            currency=amount_raw["currency"] if amount["value"] is not None else None,
            currency_assumed=amount_raw["currency_assumed"], category=cat,
            receipt_no=fields["receipt_no"]["value"], message_id=item.message_id,
        )
        out["record_type"] = "ledger"
    else:
        if doc_type == "bill":
            kind = "bill"
            fields["payee"] = _party(lines, headers, [_PAYEE_RE], first_line_fallback=False)
            fields["due_date"] = _date_field(date_cands, ("due",))
        elif doc_type == "statement":
            kind = "card_statement"
            fields["payee"] = _party(lines, headers, [_CARD_RE, _PAYEE_RE], first_line_fallback=False)
            fields["due_date"] = _date_field(date_cands, ("due",))
        else:
            kind = "renewal"
            fields["payee"] = _party(lines, headers, [_SERVICE_RE, _PAYEE_RE], first_line_fallback=False)
            fields["due_date"] = _date_field(date_cands, ("renewal",))
            fields["cancel_by"] = _date_field(date_cands, ("cancel_by",))
        fields["payment_method"] = payment_method(lines)
        due = fields["due_date"]
        cancel = fields.get("cancel_by") or {}
        rec = Obligation(
            id="O-" + item.sha256[:16], source_sha=item.sha256, kind=kind,
            payee=fields["payee"]["value"], amount_minor=amount["value"],
            currency=amount_raw["currency"] if amount["value"] is not None else None,
            currency_assumed=amount_raw["currency_assumed"],
            due_date=due["value"], due_time=due.get("time"),
            payment_method=fields["payment_method"]["value"],
            cancel_by=cancel.get("value"), sender_domain=headers.get("from_domain"),
            message_id=item.message_id,
        )
        out["record_type"] = "obligation"

    for name, f in fields.items():
        flags.extend(f.get("flags", []))
    if getattr(rec, "currency_assumed", False):
        flags.append("currency_assumed")
    out["flags"] = P._dedup(flags)
    rec.flags = list(out["flags"])
    rec.confidence = {k: f["confidence"] for k, f in fields.items() if f["confidence"]}
    rec.evidence = {k: f["evidence"] for k, f in fields.items() if f.get("evidence")}
    out["record"] = rec
    return out
