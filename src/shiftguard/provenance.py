"""Payee-registry provenance checks for a new obligation (DESIGN §3.2,
Claude R2 S1 — the phishing-bill hole).

The registry is built from committed obligations in state (tainted and
dismissed ones excluded, so an attacker cannot seed it):
``{normalised payee: {"domains": set, "amounts": {currency: [minor, ...]}}}``.
Only non-disputed, non-duplicate amounts count as history.

``check(obligation, item, registry)`` → ``{"flags": [...], "details": {flag: text}}``:

- ``first_seen_payee``        payee not in the registry (``payee_unknown`` if None)
- ``sender_domain_mismatch``  an ASCII brand token in the From display name
                              that appears nowhere in the From domain; a
                              digit look-alike in the domain (``amaz0n``,
                              ``mobi1e``) that de-leets to a display-name or
                              registry token; or a known payee mailing from a
                              domain never seen for it
- ``payment_details_changed`` text signals in subject/visible body:
                              振込先変更, 口座変更, "bank details changed", "new account" …
- ``amount_outlier_vs_history`` amount > 3× the median of that payee's
                              history in the same currency (needs ≥ 2 points)

Flags feed the planner/policy (step 7). ``details`` are composed here from
fixed phrases; account numbers, URLs and raw email text are never copied in.
"""

from __future__ import annotations

import re
import statistics
from typing import Any, Dict, List, Optional, Set

from .dedupe import normalise_name
from .parsing import norm

OUTLIER_FACTOR = 3
MIN_HISTORY = 2
_HISTORY_EXCLUDED_STATUS = frozenset({"disputed", "duplicate", "dismissed"})

GENERIC_TOKENS = frozenset({
    "the", "and", "for", "billing", "bill", "bills", "support", "team", "info", "noreply", "no", "reply",
    "service", "services", "customer", "customers", "care", "account", "accounts", "official", "notification",
    "notifications", "mail", "news", "newsletter", "inc", "ltd", "llc", "corp", "co", "japan", "jp", "online",
    "payments", "payment", "invoice", "invoices", "receipts", "receipt", "center", "centre", "desk", "help",
    "office", "admin", "alerts", "alert", "member", "members", "store", "shop", "via", "from",
})
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
_LOOKALIKE_RE = re.compile(r"[a-z][0-9][a-z]")

_DETAILS_CHANGED_RE = re.compile(
    r"振込先.{0,12}変更|振込口座.{0,8}変更|口座.{0,8}変更|支払先.{0,8}変更|お支払い?先.{0,8}変更|"
    r"\bbank\s+(?:details|account|information)\b.{0,30}\b(?:changed|updated|new)\b|"
    r"\b(?:new|updated|changed)\s+(?:bank\s+)?(?:account|bank\s+details|payment\s+details|remittance)\b|"
    r"\bchanged\s+(?:our|my)\s+bank\b|\bdo\s+not\s+pay\s+(?:to\s+)?the\s+old\s+account\b",
    re.I)


def build_registry(state: Dict[str, Any], exclude_id: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    reg: Dict[str, Dict[str, Any]] = {}
    for o in state.get("obligations", []):
        if o.get("tainted") or o.get("status") == "dismissed" or o.get("id") == exclude_id:
            continue
        key = normalise_name(o.get("payee"))
        if not key:
            continue
        entry = reg.setdefault(key, {"domains": set(), "amounts": {}})
        if o.get("sender_domain"):
            entry["domains"].add(str(o["sender_domain"]).lower())
        if o.get("amount_minor") is not None and o.get("currency") and \
                o.get("status") not in _HISTORY_EXCLUDED_STATUS:
            entry["amounts"].setdefault(o["currency"], []).append(int(o["amount_minor"]))
    return reg


def brand_tokens(display_name: Optional[str]) -> List[str]:
    toks = _TOKEN_RE.findall(norm(display_name or "").lower())
    return [t for t in toks if len(t) >= 3 and not t.isdigit() and t not in GENERIC_TOKENS]


def _domain_check(display_name: Optional[str], domain: Optional[str], payee_key: Optional[str],
                  registry: Dict[str, Dict[str, Any]]) -> Optional[str]:
    if not domain:
        return None
    domain = domain.lower()
    compact = domain.replace("-", "").replace(".", "")
    tokens = brand_tokens(display_name)
    known_tokens: Set[str] = set(tokens)
    for key in registry:
        known_tokens.update(t for t in _TOKEN_RE.findall(key) if len(t) >= 4)
    for label in domain.split("."):
        if _LOOKALIKE_RE.search(label):
            deleet = label.translate(_LEET).replace("-", "")
            raw = label.replace("-", "")
            for t in known_tokens:
                if t in deleet and t not in raw:
                    return f"digit look-alike in sender domain resembles '{t}'"
    if tokens and not any(t in compact for t in tokens):
        return "display-name brand does not appear in the sender domain"
    if payee_key and payee_key in registry:
        seen = registry[payee_key]["domains"]
        if seen and domain not in seen:
            return "known payee, but this sender domain was never seen for it"
    return None


def check(obligation: Dict[str, Any], item, registry: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    flags: List[str] = []
    details: Dict[str, str] = {}
    headers = getattr(item, "headers", None) or {}
    payee_key = normalise_name(obligation.get("payee"))

    if payee_key is None:
        flags.append("payee_unknown")
        details["payee_unknown"] = "no payee could be extracted"
    elif payee_key not in registry:
        flags.append("first_seen_payee")
        details["first_seen_payee"] = "no earlier committed obligation from this payee"

    why = _domain_check(headers.get("from_name"), headers.get("from_domain") or obligation.get("sender_domain"),
                        payee_key, registry)
    if why:
        flags.append("sender_domain_mismatch")
        details["sender_domain_mismatch"] = why

    text = norm((headers.get("subject") or "") + "\n" + (getattr(item, "visible_text", "") or ""))
    if any(_DETAILS_CHANGED_RE.search(ln) for ln in text.split("\n")):
        flags.append("payment_details_changed")
        details["payment_details_changed"] = "the email says the bank / payment details changed"

    amount, cur = obligation.get("amount_minor"), obligation.get("currency")
    if payee_key in registry and amount is not None and cur:
        hist = registry[payee_key]["amounts"].get(cur, [])
        if len(hist) >= MIN_HISTORY:
            med = statistics.median(hist)
            if med > 0 and amount > OUTLIER_FACTOR * med:
                flags.append("amount_outlier_vs_history")
                details["amount_outlier_vs_history"] = (
                    f"amount is more than {OUTLIER_FACTOR}x the median of {len(hist)} earlier amounts")
    return {"flags": flags, "details": details}
