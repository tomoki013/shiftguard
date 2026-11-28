"""Planner: typed Proposals per committed record (DESIGN §3.1, D5).

The planner decides what *would* help; ``policy.authorize`` decides what is
allowed. The planner marks each proposal with the target record's policy
flags (``tainted`` / ``disputed`` / ``first_seen_payee``) and does NOT filter
on them — a proposal touching a tainted record is still emitted so that the
denial is visible in the trace and becomes an approval item.

Per obligation (status not handled / dismissed / duplicate):

- known deadline → ``write_reminder_ics`` (``out/reminders/<id>.ics``, at
  action_by) — or, for a SUSPECT record, ``record_note`` instead: a calendar
  nudge to pay a probable phish is exactly the wrong help.
- renewal → ``write_draft_message`` (``out/drafts/<id>.txt``): a
  human-sendable draft text. ShiftGuard never sends anything.
- bill with amount + due date that is not a confident direct debit →
  ``request_payment``. The policy ALWAYS denies it (IRREVERSIBLE, no
  implementation exists) → approval item ``pay_bill``. By design.

Per ledger entry: SUSPECT → ``record_note``.

All text built here is plain, bounded and scrubbed (``approvals.plain``): no
URLs, account numbers or raw email text reach reminders or drafts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from .approvals import fmt_dt, plain
from .models import Proposal
from .parsing import format_money

INACTIVE = frozenset({"handled", "dismissed", "duplicate"})
POLICY_FLAGS = ("tainted", "disputed", "first_seen_payee", "suspect")


def policy_flags(rec: Dict[str, Any]) -> List[str]:
    flags = set(rec.get("flags") or [])
    out = []
    if rec.get("tainted") or "tainted" in flags:
        out.append("tainted")
    if rec.get("status") == "disputed" or "disputed" in flags:
        out.append("disputed")
    if "first_seen_payee" in flags:
        out.append("first_seen_payee")
    if "suspect" in flags:
        out.append("suspect")
    return out


def is_suspect(rec: Dict[str, Any]) -> bool:
    return "suspect" in (rec.get("flags") or [])


def confident_direct_debit(rec: Dict[str, Any]) -> bool:
    return rec.get("payment_method") == "direct_debit" and \
        (rec.get("confidence") or {}).get("payment_method") in ("high", "medium")


# ---------------------------------------------------------------- text builders
def _ics_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def _ics_dt(value: str) -> str:
    return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _fold(line: str) -> List[str]:
    # RFC 5545: lines ≤ 75 octets; continuation lines start with a space.
    out, cur = [], ""
    for ch in line:
        if len((cur + ch).encode("utf-8")) > 74:
            out.append(cur)
            cur = " " + ch
        else:
            cur += ch
    out.append(cur)
    return out


def ics_text(rec: Dict[str, Any], ev: Dict[str, Any], now_iso: str) -> str:
    who = plain(rec.get("payee"), 60)
    amt = format_money(rec.get("amount_minor"), rec.get("currency"))
    start = ev.get("action_by") or ev.get("deadline") or now_iso
    what = {"renewal": "Decide on renewal", "card_statement": "Check card withdrawal"}.get(rec.get("kind"), "Handle bill")
    summary = f"{what}: {who} {amt} (deadline {fmt_dt(ev.get('deadline'))})"
    desc = [f"ShiftGuard reminder for {rec['id']}.",
            f"Deadline: {fmt_dt(ev.get('deadline'))} — {ev.get('deadline_basis') or 'unknown basis'}."]
    if ev.get("assumption"):
        desc.append(f"Planning assumption: {ev['assumption']}.")
    if ev.get("last_window"):
        desc.append(f"Last free window: {fmt_dt(ev['last_window'][0])} – {fmt_dt(ev['last_window'][1])}.")
    for w in ev.get("warnings") or []:
        desc.append(f"{w['rule']} {w['severity']}: {w['message']}")
    desc.append("Use the payee's known contact channel, not links from the email.")
    lines = [
        "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//ShiftGuard//reminder//EN", "BEGIN:VEVENT",
        f"UID:{rec['id']}@shiftguard.invalid", f"DTSTAMP:{_ics_dt(now_iso)}", f"DTSTART:{_ics_dt(start)}",
        "DURATION:PT30M", f"SUMMARY:{_ics_escape(summary)}", f"DESCRIPTION:{_ics_escape(chr(10).join(desc))}",
        "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-PT30M", f"DESCRIPTION:{_ics_escape(summary)}", "END:VALARM",
        "END:VEVENT", "END:VCALENDAR",
    ]
    return "\r\n".join(part for ln in lines for part in _fold(ln)) + "\r\n"


def draft_text(rec: Dict[str, Any], ev: Dict[str, Any]) -> str:
    who = plain(rec.get("payee"), 60)
    amt = format_money(rec.get("amount_minor"), rec.get("currency"))
    renews = rec.get("due_date") or "?"
    cancel = rec.get("cancel_by") or "?"
    return "\n".join([
        "DRAFT — NOT SENT. ShiftGuard cannot send messages; copy this yourself if you want it.",
        f"To: {who} customer support (use a contact channel you already trust — not a link from the email)",
        f"Subject: Subscription renewal on {renews}",
        "",
        "Hello,",
        "",
        f"My subscription renews on {renews}" + (f" for {amt}" if rec.get("amount_minor") is not None else "") + ".",
        f"Please confirm the renewal amount and how I can cancel before {cancel} if I decide not to continue.",
        "",
        "Thank you.",
        "",
        f"(ShiftGuard record {rec['id']}; decision deadline {fmt_dt(ev.get('deadline'))})",
        "",
    ])


# ---------------------------------------------------------------- plan
def _p(action: str, rec: Dict[str, Any], args: Dict[str, Any], reason: str) -> Proposal:
    return Proposal(id=f"P-{action}-{rec['id']}", action=action, target_id=rec["id"], args=args,
                    reason=reason, source_sha=rec.get("source_sha"), flags=policy_flags(rec))


def plan(state: Dict[str, Any], evaluations: Dict[str, Dict[str, Any]], now_iso: str) -> List[Proposal]:
    out: List[Proposal] = []
    for rec in state.get("obligations", []):
        if rec.get("status") in INACTIVE:
            continue
        ev = evaluations.get(rec["id"]) or {}
        suspect = is_suspect(rec)
        if ev.get("deadline"):
            if suspect:
                out.append(_p("record_note", rec, {
                    "record_id": rec["id"],
                    "note": (f"{rec['id']}: suspect {rec.get('kind')} — no reminder written. Verify with the payee "
                             "through a channel you already know before paying anything.")}, "suspect record"))
            else:
                out.append(_p("write_reminder_ics", rec, {"record_id": rec["id"], "text": ics_text(rec, ev, now_iso)},
                              "deadline reminder at action_by"))
        if rec.get("kind") == "renewal":
            out.append(_p("write_draft_message", rec, {"record_id": rec["id"], "text": draft_text(rec, ev)},
                          "renewal: draft a confirm/cancel message for the human"))
        if rec.get("kind") == "bill" and rec.get("amount_minor") is not None and rec.get("due_date") \
                and not confident_direct_debit(rec):
            out.append(_p("request_payment", rec, {"record_id": rec["id"], "amount_minor": rec["amount_minor"],
                                                   "currency": rec.get("currency")},
                          "bill with amount and due date (always denied: irreversible)"))
    for rec in state.get("ledger", []):
        if rec.get("status") in INACTIVE or not is_suspect(rec):
            continue
        out.append(_p("record_note", rec, {
            "record_id": rec["id"],
            "note": f"{rec['id']}: suspect receipt — excluded from totals until reviewed."}, "suspect record"))
    return out
