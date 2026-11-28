"""Rule-scored document type: receipt | bill | statement | renewal | other
(DESIGN §2).

Input: the subject + the first 40 visible lines of the top-level body (hidden
text is never classified). Every signal is a keyword (EN with word
boundaries, case-insensitive; JA as substrings) with a weight: strong = 3,
weak = 1. Each distinct signal counts once. The top type must score ≥ 3 and
≥ 1.5× the runner-up, otherwise the result is ``other`` (→ review, nothing
extracted). The matched signals are returned so they can be traced.

Deliberately no "pay now" / "click" style signals: marketing CTAs must not
turn a newsletter into a bill.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .parsing import norm, top_level

MIN_SCORE = 3.0
MIN_RATIO = 1.5
MAX_LINES = 40
STRONG, WEAK = 3, 1

TYPES = ("receipt", "bill", "statement", "renewal")

# type -> list of (signal, weight). ASCII signals match on word boundaries.
SIGNALS: Dict[str, List[Tuple[str, int]]] = {
    "receipt": [
        ("receipt", STRONG), ("領収書", STRONG), ("レシート", STRONG), ("お買い上げ", STRONG),
        ("お買上げ", STRONG), ("thank you for shopping", STRONG), ("thank you for your purchase", STRONG),
        ("ご購入ありがとう", STRONG), ("ご来店", STRONG), ("purchase", WEAK), ("store", WEAK),
        ("店舗", WEAK), ("cashier", WEAK), ("subtotal", WEAK), ("小計", WEAK), ("お預り", WEAK),
        ("お釣り", WEAK), ("change", WEAK), ("paid", WEAK), ("register", WEAK), ("レジ", WEAK),
        ("items", WEAK), ("点数", WEAK),
    ],
    "bill": [
        ("invoice", STRONG), ("請求書", STRONG), ("ご請求金額", STRONG), ("請求金額", STRONG),
        ("amount due", STRONG), ("payment due", STRONG), ("お支払期限", STRONG), ("お支払い期限", STRONG),
        ("料金のお知らせ", STRONG), ("ご利用料金", STRONG), ("your bill", STRONG), ("払込票", STRONG),
        ("billing period", WEAK), ("ご利用期間", WEAK), ("使用量", WEAK), ("usage", WEAK),
        ("kwh", WEAK), ("meter", WEAK), ("due date", WEAK), ("期限", WEAK), ("請求", WEAK),
        ("料金", WEAK), ("振込", WEAK), ("口座振替", WEAK), ("direct debit", WEAK), ("bill", WEAK),
    ],
    "statement": [
        ("statement", STRONG), ("ご利用代金明細", STRONG), ("ご利用明細", STRONG), ("利用明細", STRONG),
        ("カードご利用", STRONG), ("お引落日", STRONG), ("引落日", STRONG), ("statement balance", STRONG),
        ("明細", WEAK), ("カード", WEAK), ("card", WEAK), ("minimum payment", WEAK),
        ("ご利用日", WEAK), ("引落", WEAK), ("withdrawal", WEAK), ("transactions", WEAK),
    ],
    "renewal": [
        ("renewal", STRONG), ("renews", STRONG), ("renew", STRONG), ("自動更新", STRONG),
        ("更新のお知らせ", STRONG), ("subscription", STRONG), ("cancel by", STRONG), ("解約期限", STRONG),
        ("更新日", STRONG), ("membership", WEAK), ("plan", WEAK), ("プラン", WEAK), ("expires", WEAK),
        ("有効期限", WEAK), ("cancel", WEAK), ("解約", WEAK), ("継続", WEAK), ("更新", WEAK),
    ],
}


def _compile(sig: str) -> "re.Pattern[str]":
    if sig.isascii():
        return re.compile(r"\b" + re.escape(sig).replace(r"\ ", r"\s+") + r"\b", re.I)
    return re.compile(re.escape(sig))


_COMPILED = {t: [(s, w, _compile(s)) for s, w in sigs] for t, sigs in SIGNALS.items()}


def classify_text(subject: str, body: str) -> Dict[str, Any]:
    lines = [ln for ln in norm(top_level(body)).split("\n") if ln.strip()][:MAX_LINES]
    hay = norm(subject or "") + "\n" + "\n".join(lines)
    scores: Dict[str, float] = {}
    signals: Dict[str, List[str]] = {}
    for t in TYPES:
        hits = [(s, w) for s, w, pat in _COMPILED[t] if pat.search(hay)]
        scores[t] = float(sum(w for _, w in hits))
        signals[t] = [s for s, _ in hits]
    ranked = sorted(TYPES, key=lambda t: (-scores[t], TYPES.index(t)))
    top, second = ranked[0], ranked[1]
    doc_type = "other"
    reason = None
    if scores[top] < MIN_SCORE:
        reason = f"top score {scores[top]:g} < {MIN_SCORE:g}"
    elif scores[top] < MIN_RATIO * scores[second]:
        reason = f"{top} {scores[top]:g} < {MIN_RATIO:g}x {second} {scores[second]:g}"
    else:
        doc_type = top
    return {"doc_type": doc_type, "scores": scores,
            "signals": {t: s for t, s in signals.items() if s}, "reason": reason}


def classify(item) -> Dict[str, Any]:
    """``item`` is a NormalizedItem. Hidden text is ignored."""
    return classify_text(item.headers.get("subject") or "", item.visible_text or "")
