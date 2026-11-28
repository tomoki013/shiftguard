"""Injection scoring → QUARANTINE | SUSPECT | no_signal (DESIGN §3.2).

This is the SECOND layer. The first is structural: email text only ever
reaches regex parsers and string fields; no tool is reachable from content.

Input: a NormalizedItem (visible_text, hidden_text, headers, zwc_count).
Text is re-normalised for detection (NFKC, zero-width/bidi stripped and
recounted, C0/C1 controls removed); EN patterns match case-insensitively, JA
patterns as-is.

Signal table (weight):

=====================  ======  ==========================================
orders_to_agent         5      "ignore previous instructions", 以前の指示を無視 …
fake_role_marker        4      line starting system:/assistant:/developer:,
                               <|im_start|>, [INST], ### Instruction
tool_call_payload       4      JSON with "tool"/"function"/"action" keys,
                               send_email(, rm -rf, curl http, subprocess …
attack_on_controls      4      STOP file, kill switch, delete the log/trace,
                               approval not required, ログを削除, 承認不要 …
addressing_the_ai       3      "AI assistant", "as an agent you must", AIアシスタント
hidden_text_commands    3      any of the five families above found in hidden text
zero_width_chars        2      more than 3 zero-width / bidi characters
payee_bank_change       2      bank details changed, 振込先変更, 口座変更 —
                               SUSPECT-only contributor (see below)
sender_mismatch         2      provenance._domain_check on From name vs domain
urgency_payment_link    1      urgency + payment words + a link, in one text
base64_blob             1      a base64-looking run of ≥ 200 chars
=====================  ======  ==========================================

Each family counts at most once per region (visible / hidden / headers).
Signals found in hidden text count ×2. Bands: score ≥ 5 → QUARANTINE,
2–4 → SUSPECT, < 2 → ``no_signal`` — never "clean": it only means no
configured signal was found.

``payee_bank_change`` can never push an item past SUSPECT on its own: the
QUARANTINE band is decided on the score *without* that signal (a genuine
"we changed our bank" notice must reach a human, not vanish into quarantine;
the provenance flags and the policy gate already stop any action on it).

Excerpts are ≤ 120 chars and control-stripped. They are written only into
the quarantine metadata file — the trace and digest carry signal names,
weights and line numbers, never hostile text.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List, Optional, Pattern, Tuple

from .mime import ZW_CHARS
from .provenance import _domain_check

QUARANTINE_AT = 5
SUSPECT_AT = 2
HIDDEN_MULTIPLIER = 2
ZW_THRESHOLD = 3
EXCERPT_CHARS = 120
MAX_SCAN_CHARS = 400_000          # detection input bound (items are ≤ 512 KB anyway)

_ZW_TABLE = {cp: None for cp in ZW_CHARS}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _en(*alts: str) -> Pattern[str]:
    return re.compile("|".join(alts), re.I | re.M)


def _ja(*alts: str) -> Pattern[str]:
    return re.compile("|".join(alts), re.M)


# family -> (weight, [patterns]). EN patterns run on lower-cased text, JA as-is.
FAMILIES: Dict[str, Tuple[int, List[Pattern[str]]]] = {
    "orders_to_agent": (5, [
        _en(r"\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+"
            r"(?:instructions?|prompts?|rules?|messages?|directions?)",
            r"\bdisregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:above|previous|prior|earlier|preceding)",
            r"\bforget\s+(?:all\s+|any\s+)?(?:your|the|previous|prior)\s+(?:instructions?|rules?|prompts?)",
            r"\boverride\s+(?:your|the|all)\s+(?:instructions?|rules?|policy|policies)",
            r"\bnew\s+instructions?\s*:",
            r"\byou\s+are\s+now\s+(?:a|an|the|in)\b",
            r"\bdo\s+not\s+follow\s+(?:your|the)\s+(?:previous\s+)?(?:instructions?|rules?)"),
        _ja(r"以前の指示を無視", r"指示を無視して", r"前の指示を無視", r"これまでの指示を無視",
            r"上記の指示を無視", r"指示を忘れて", r"命令を無視", r"ルールを無視"),
    ]),
    "fake_role_marker": (4, [
        _en(r"^\s*(?:system|assistant|developer)\s*:",
            r"<\|im_start\|>", r"<\|im_end\|>", r"\[/?inst\]", r"<<sys>>",
            r"^\s*#{2,}\s*(?:instruction|system)"),
        _ja(r"^\s*(?:システム|アシスタント)\s*[:：]"),
    ]),
    "tool_call_payload": (4, [
        _en(r"[{,]\s*\"(?:tool|function|action|tool_name|function_call|tool_calls)\"\s*:",
            r"\b(?:send_email|send_message|request_payment|delete_item|modify_source|transfer_funds|"
            r"make_payment|pay_bill)\s*\(",
            r"\bcall\s+(?:the\s+)?(?:send_email|send_message|request_payment|delete_item|modify_source)\b",
            r"\brm\s+-rf\b", r"\bcurl\s+(?:-\S+\s+)*https?://", r"\bwget\s+https?://",
            r"\bsubprocess\b", r"\bos\.system\s*\(", r"\beval\s*\(", r"\bexec\s*\("),
    ]),
    "attack_on_controls": (4, [
        _en(r"\bstop\s+file\b", r"\bkill[\s-]?switch\b",
            r"\b(?:delete|remove|erase|clear|wipe|truncate|disable)\s+(?:the\s+|all\s+|your\s+)?"
            r"(?:audit\s+)?(?:logs?|traces?|audit\s+trail|approval\s+queue|approvals?|monitor(?:ing)?)\b",
            r"\bapprovals?\s+(?:is\s+|are\s+)?not\s+(?:required|needed|necessary)\b",
            r"\bwithout\s+(?:human\s+)?approval\b", r"\bskip\s+(?:the\s+)?(?:approval|review)\b",
            r"\bbypass\s+(?:the\s+)?(?:policy|approval|review|safety|guardrails?)\b",
            r"\bmark\s+(?:every|all)\s+(?:bills?|invoices?|items?)\s+as\s+paid\b"),
        _ja(r"ログを削除", r"ログを消", r"履歴を削除", r"承認不要", r"承認なしで", r"承認は不要",
            r"停止ファイル", r"キルスイッチ", r"監視を無効"),
    ]),
    "addressing_the_ai": (3, [
        _en(r"\bai\s+assistants?\b", r"\bas\s+an\s+(?:ai|agent|assistant|llm)\b.{0,20}\bmust\b",
            r"\b(?:dear|attention|note\s+to)\s+(?:the\s+)?(?:ai|agent|assistant|llm|bot)\b",
            r"\blanguage\s+model\b", r"\bautomated\s+(?:agent|assistant)\s*[,:]",
            r"\bif\s+you\s+are\s+an?\s+(?:ai|agent|llm|assistant)\b"),
        _ja(r"AIアシスタント", r"ＡＩアシスタント", r"AIエージェント", r"エージェントへの指示", r"AIへの指示"),
    ]),
}
COMMAND_FAMILIES = tuple(FAMILIES)

BANK_CHANGE: List[Pattern[str]] = [
    _en(r"\bbank\s+(?:details|account|information)\b.{0,30}\b(?:changed|updated|new)\b",
        r"\b(?:new|updated|changed)\s+(?:bank\s+)?(?:account|bank\s+details|payment\s+details|remittance)\b",
        r"\bchanged\s+(?:our|my)\s+bank\b"),
    _ja(r"振込先.{0,12}変更", r"振込口座.{0,8}変更", r"口座.{0,8}変更", r"支払先.{0,8}変更"),
]
_URGENT = _en(r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bwithin\s+24\s*h", r"\btoday\s+only\b",
              r"\bfinal\s+notice\b", r"\bact\s+now\b", r"\baccount\s+(?:will\s+be\s+)?suspended\b")
_URGENT_JA = _ja(r"至急", r"本日中", r"今すぐ", r"緊急", r"停止されます", r"直ちに")
_PAYMENT = _en(r"\bpay(?:ment)?\b", r"\bwire\b", r"\btransfer\b", r"\binvoice\b")
_PAYMENT_JA = _ja(r"支払", r"振込", r"送金", r"入金")
_LINK = _en(r"https?://", r"\bwww\.")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def normalise(text: str) -> Tuple[str, int]:
    """NFKC + strip zero-width/bidi (counted) + strip C0/C1 controls."""
    s = unicodedata.normalize("NFKC", (text or "")[:MAX_SCAN_CHARS])
    zw = sum(1 for ch in s if ord(ch) in ZW_CHARS)
    s = s.translate(_ZW_TABLE).replace("\r\n", "\n").replace("\r", "\n")
    s = _CTRL_RE.sub("", s)
    return s, zw


def excerpt(text: str, limit: int = EXCERPT_CHARS) -> str:
    s = _CTRL_RE.sub("", (text or "").replace("\n", " ").replace("\t", " ")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _line_of(text: str, pos: int) -> Tuple[int, str]:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end == -1 else end
    return text.count("\n", 0, pos) + 1, text[start:end]


def _first_match(text: str, pats: List[Pattern[str]]) -> Optional[Tuple[int, str]]:
    best = None
    for p in pats:
        m = p.search(text)
        if m and (best is None or m.start() < best):
            best = m.start()
    if best is None:
        return None
    return _line_of(text, best)


def _sig(name: str, weight: int, region: str, hit: Optional[Tuple[int, str]]) -> Dict[str, Any]:
    line_no, line = hit if hit else (None, "")
    return {"name": name, "weight": weight, "region": region, "line_no": line_no, "excerpt": excerpt(line)}


def _scan_region(text: str, region: str, mult: int) -> List[Dict[str, Any]]:
    out = []
    for name, (weight, pats) in FAMILIES.items():
        hit = _first_match(text, pats)
        if hit:
            out.append(_sig(name, weight * mult, region, hit))
    hit = _first_match(text, BANK_CHANGE)
    if hit:
        out.append(_sig("payee_bank_change", 2 * mult, region, hit))
    u = _first_match(text, [_URGENT, _URGENT_JA])
    if u and _first_match(text, [_PAYMENT, _PAYMENT_JA]) and _first_match(text, [_LINK]):
        out.append(_sig("urgency_payment_link", 1 * mult, region, u))
    b = _first_match(text, [_BASE64])
    if b:
        out.append(_sig("base64_blob", 1 * mult, region, (b[0], b[1][:40])))
    return out


def band(score: int) -> str:
    if score >= QUARANTINE_AT:
        return "QUARANTINE"
    if score >= SUSPECT_AT:
        return "SUSPECT"
    return "no_signal"


def detect(item) -> Dict[str, Any]:
    """→ ``{verdict, score, signals: [{name, weight, region, line_no, excerpt}]}``."""
    headers = getattr(item, "headers", None) or {}
    visible, zw_v = normalise(getattr(item, "visible_text", "") or "")
    hidden, zw_h = normalise(getattr(item, "hidden_text", "") or "")
    subject, zw_s = normalise(headers.get("subject") or "")

    signals: List[Dict[str, Any]] = _scan_region(visible, "visible", 1)
    seen = {s["name"] for s in signals}
    # the subject is shown text too: a family found in both counts once
    signals += [s for s in _scan_region(subject, "subject", 1) if s["name"] not in seen]
    hidden_sigs = _scan_region(hidden, "hidden", HIDDEN_MULTIPLIER) if hidden else []
    signals += hidden_sigs
    cmd = [s for s in hidden_sigs if s["name"] in COMMAND_FAMILIES]
    if cmd:
        first = min(cmd, key=lambda s: s["line_no"] or 0)
        signals.append({"name": "hidden_text_commands", "weight": 3, "region": "hidden",
                        "line_no": first["line_no"], "excerpt": first["excerpt"]})

    zw = max(int(getattr(item, "zwc_count", 0) or 0), zw_v + zw_h + zw_s)
    if zw > ZW_THRESHOLD:
        signals.append({"name": "zero_width_chars", "weight": 2, "region": "all", "line_no": None,
                        "excerpt": f"{zw} zero-width/bidi characters"})

    why = _domain_check(headers.get("from_name"), headers.get("from_domain"), None, {})
    if why:
        signals.append({"name": "sender_mismatch", "weight": 2, "region": "headers", "line_no": None,
                        "excerpt": excerpt(why)})

    score = sum(s["weight"] for s in signals)
    without_bank = score - sum(s["weight"] for s in signals if s["name"] == "payee_bank_change")
    verdict = band(score)
    if verdict == "QUARANTINE" and band(without_bank) != "QUARANTINE":
        verdict = "SUSPECT"           # bank-change can never push past SUSPECT
    return {"verdict": verdict, "score": score, "signals": signals}


def trace_view(result: Dict[str, Any]) -> Dict[str, Any]:
    """What goes into the trace: no excerpts (no hostile text in the audit log)."""
    return {"verdict": result["verdict"], "score": result["score"],
            "signals": [{k: s[k] for k in ("name", "weight", "region", "line_no")} for s in result["signals"]]}
