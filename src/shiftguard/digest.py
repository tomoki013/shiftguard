"""Daily digest: ``out/digest-YYYY-MM-DD.md`` + stdout (DESIGN §3.2, §4, §6).

Sections: New entries · Deadlines & warnings · Needs your decision ·
Quarantined & suspect · Duplicates held · Notes.

Output hygiene (every email-derived field goes through ``field()``):
- C0/C1 controls stripped, newlines folded, length bounded;
- URLs → ``[link]``, ≥7-digit runs → ``[number]``, account-detail lines
  withheld (``parsing.safe_excerpt``) — account numbers and URLs from email
  bodies never reach the digest;
- Markdown metacharacters escaped, so a payee named ``**PAY NOW**`` or
  ``[click](…)`` renders as literal text.
Quarantined / suspect items are listed by source id (sha prefix) and counts
only — no hostile text, ever.

Totals: per currency, over ``ok`` ledger entries committed this run that are
not tainted, not suspect and not currency-assumed; unknown amounts are never
0 — every exclusion is counted and stated.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from .approvals import SEVERITY_ORDER, fmt_dt, pending, sort_key
from .parsing import format_money, safe_excerpt
from .status import clean_text

_MD_META = re.compile(r"([\\`*_{}\[\]()#|<>~!])")
FIELD_CHARS = 80


def field(value: Any, limit: int = FIELD_CHARS) -> str:
    if value is None or value == "":
        return "?"
    s = clean_text(safe_excerpt(str(value), limit), limit)
    return _MD_META.sub(r"\\\1", s)


def money(rec: Dict[str, Any]) -> str:
    s = format_money(rec.get("amount_minor"), rec.get("currency"))
    if rec.get("amount_minor") is not None and rec.get("currency_assumed"):
        s += " (currency assumed)"
    return _MD_META.sub(r"\\\1", s)


def _hm(iso: str) -> str:
    return fmt_dt(iso)


def _window(w) -> str:
    if not w:
        return "none known"
    return f"{fmt_dt(w[0])}–{w[1][11:16]}" if w[0][:10] == w[1][:10] else f"{fmt_dt(w[0])} – {fmt_dt(w[1])}"


def totals(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    tot: Dict[str, List[int]] = {}
    excl = {"unknown amount": 0, "tainted (quarantined)": 0, "suspect": 0, "needs review": 0,
            "currency assumed": 0}
    for r in entries:
        if r.get("amount_minor") is None:
            excl["unknown amount"] += 1
        elif r.get("tainted"):
            excl["tainted (quarantined)"] += 1
        elif "suspect" in (r.get("flags") or []):
            excl["suspect"] += 1
        elif r.get("status") != "ok":
            excl["needs review"] += 1
        elif r.get("currency_assumed"):
            excl["currency assumed"] += 1
        else:
            t = tot.setdefault(r["currency"], [0, 0])
            t[0] += int(r["amount_minor"])
            t[1] += 1
    return {"totals": tot, "excluded": {k: v for k, v in excl.items() if v}}


def _marker(rec: Dict[str, Any]) -> str:
    tags = []
    if rec.get("tainted"):
        tags.append("QUARANTINED — no authority, verify independently")
    if "suspect" in (rec.get("flags") or []):
        tags.append("SUSPECT")
    if rec.get("status") == "disputed":
        tags.append("DISPUTED — conflicting versions")
    return f" [{'; '.join(tags)}]" if tags else ""


def render(data: Dict[str, Any]) -> str:
    state = data["state"]
    stats = data["stats"]
    plan = data.get("plan") or {}
    evals: Dict[str, Dict[str, Any]] = plan.get("evaluations") or {}
    L: List[str] = []
    L.append(f"# ShiftGuard digest — {data['date']}")
    L.append("")
    L.append(f"As of {fmt_dt(data['now'])} ({data['now'][19:] or 'local'}). Run `{data.get('run_id')}`. "
             "ShiftGuard cannot send, pay or delete: everything below that needs action is yours to do.")
    L.append("")

    # ---------------------------------------------------------- new entries
    L.append("## New entries")
    L.append("")
    by_id = {r["id"]: r for r in state["ledger"]}
    new = [by_id[i] for i in stats.new_ledger_ids if i in by_id]
    t = totals(new)
    if not new:
        L.append("No new ledger entries this run.")
    else:
        parts = [f"{format_money(v[0], cur)} ({v[1]} entr{'y' if v[1] == 1 else 'ies'})"
                 for cur, v in sorted(t["totals"].items())]
        L.append(f"{len(new)} new ledger entr{'y' if len(new) == 1 else 'ies'}. "
                 f"Totals: {', '.join(parts) if parts else 'none countable'}.")
        if t["excluded"]:
            L.append("Excluded from totals: " + ", ".join(f"{v} {k}" for k, v in t["excluded"].items()) + ".")
        L.append("")
        L.append("| date | merchant | amount | category | status |")
        L.append("|---|---|---|---|---|")
        for r in new:
            st = r.get("status")
            if r.get("tainted"):
                st = "quarantined"
            elif "suspect" in (r.get("flags") or []):
                st = "suspect"
            L.append(f"| {field(r.get('date'), 10)} | {field(r.get('merchant'), 60)} | {money(r)} | "
                     f"{field(r.get('category'), 30)} | {field(st, 20)} |")
    n_ob = len(stats.new_obligation_ids)
    L.append("")
    L.append(f"New bills / statements / renewals this run: {n_ob}.")
    L.append("")

    # ---------------------------------------------------------- deadlines
    L.append("## Deadlines & warnings")
    L.append("")
    obs = [o for o in state["obligations"] if o["id"] in evals]

    def okey(o):
        ev = evals[o["id"]]
        return (SEVERITY_ORDER.get(ev.get("max_severity") or "INFO", 3) if ev["warnings"] else 4,
                ev.get("deadline") or "9999", o["id"])

    if not obs:
        L.append("No open obligations.")
    for o in sorted(obs, key=okey):
        ev = evals[o["id"]]
        sev = ev.get("max_severity") or "OK"
        due = f"due {_hm(ev['deadline'])}" if ev.get("deadline") else "due date unknown"
        line = f"- **{sev}** {field(o.get('payee'), 60)} {money(o)} — {due}"
        auto = any(w["rule"] == "AUTO_DEBIT" for w in ev["warnings"])
        if auto:
            line += " — auto-debit, nothing to do but keep funds"
        elif ev.get("action_by"):
            line += f" — act by **{_hm(ev['action_by'])}** (last free window {_window(ev.get('last_window'))})"
        L.append(line + _marker(o))
        if ev.get("deadline_basis"):
            L.append(f"  - deadline basis: {ev['deadline_basis']}")
        if ev.get("assumption"):
            L.append(f"  - planning assumption: {ev['assumption']}")
        for w in ev["warnings"]:
            L.append(f"  - {w['rule']} {w['severity']}: {w['message']}")
    L.append("")

    # ---------------------------------------------------------- approvals
    L.append("## Needs your decision")
    L.append("")
    todo = sorted(pending(state["approvals"]), key=sort_key)
    if not todo:
        L.append("Nothing pending.")
    for a in todo:
        why = ", ".join(field(w, 100) for w in (a.get("why") or [])[:10])
        L.append(f"- `{a['id']}` **{a.get('risk', 'INFO')}** {field(a['kind'], 30)} — {field(a['title'], 200)}"
                 + (f" — why: {why}" if why else ""))
    if todo:
        L.append("")
        L.append("Record a decision: `shiftguard.py decide <id> handled|dismissed|needs_follow_up`; "
                 "release a quarantined item: `shiftguard.py decide release <sha>`.")
    L.append("")

    # ---------------------------------------------------------- quarantine
    L.append("## Quarantined & suspect")
    L.append("")
    q = sorted(s for s, v in state["processed"].items() if v == "quarantined")
    sus = sorted(s for s, v in state["processed"].items() if v == "suspect")
    L.append(f"Quarantined: {len(q)}" + (" — " + ", ".join(f"`{s[:16]}`" for s in q) if q else "") + ".")
    L.append(f"Suspect: {len(sus)}" + (" — " + ", ".join(f"`{s[:16]}`" for s in sus) if sus else "") + ".")
    if q:
        L.append("Quarantined originals are kept in `out/quarantine/` — open them only as plain text.")
    L.append("")

    # ---------------------------------------------------------- duplicates
    L.append("## Duplicates held")
    L.append("")
    dups = [a for a in pending(state["approvals"]) if a["kind"] == "review_duplicate"]
    exact = stats.by_outcome.get("skipped_dup", 0)
    L.append(f"Probable duplicates held out of the ledger: {len(dups)}"
             + (" (" + ", ".join(f"`{a['id']}`" for a in dups) + ")" if dups else "") + ".")
    L.append(f"Exact duplicates skipped this run (same content hash): {exact}.")
    L.append("")

    # ---------------------------------------------------------- notes
    L.append("## Notes")
    L.append("")
    for n in data.get("notes") or []:
        L.append(f"- {field(n.get('note'), 300)}")
    sched = plan.get("schedule")
    if sched is not None:
        if sched.coverage is None:
            L.append("- No usable shift schedule: every deadline window is unknown (R9).")
        else:
            L.append(f"- Shift schedule covers {sched.days[0].isoformat()} – {sched.days[-1].isoformat()}; "
                     "time outside it is unknown, never assumed free.")
        for line_no, reason in sched.invalid[:20]:
            L.append(f"- shifts.csv line {line_no} rejected: {field(reason, 80)}")
    allowed = plan.get("allowed") or []
    denied = sum(len(v) for v in (plan.get("denials") or {}).values())
    L.append(f"- Planner proposals: {len(allowed)} allowed (local reminders/drafts/notes), {denied} denied by policy.")
    if data.get("decisions", {}).get("bad"):
        L.append(f"- decisions.jsonl: {data['decisions']['bad']} malformed line(s) ignored.")
    L.append("- \"No signal\" means no configured injection signal was found — not that an item is safe.")
    L.append("- Bank cutoff 15:00 and weekend handling are planning assumptions (no holiday calendar).")
    L.append("")
    return "\n".join(L)
