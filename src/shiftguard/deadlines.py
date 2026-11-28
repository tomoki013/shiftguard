"""Warning rules R1–R10 and action_by (DESIGN §4). Pure functions.

Effective deadline D:
- explicit due date + time → that datetime
- date-only → 23:59, except bank transfer → 15:00 (a PLANNING ASSUMPTION —
  the usual same-day transfer cutoff — always labelled as such)
- renewal → ``cancel_by`` 23:59, else renewal date − 1 day 23:59 (labelled)

``action_by`` = start of the last free window before D (shifts.free_windows,
clipped to [now, D]). When [now, D] is only partly covered by the schedule
the windows come from the covered part (R9 says so).

| id  | rule                                                         | severity |
|-----|--------------------------------------------------------------|----------|
| R1  | D < now → overdue                                            | CRITICAL |
| R2  | now ≤ D < now + 48 h                                         | HIGH     |
| R3  | D inside a shift                                             | HIGH     |
| R4  | D inside a recovery / commute buffer                         | HIGH     |
| R5  | D on a night-shift end date, or the day after ≥2 consecutive nights | MEDIUM |
| R6  | no free window before D ([now, D] fully covered)             | CRITICAL |
| R7  | action_by < now + 24 h (and not R6)                          | HIGH     |
| R8  | bank transfer, D on a weekend or past 15:00 (assumption)     | MEDIUM   |
| R9  | [now, D] not fully covered by the schedule                   | INFO     |
| R10 | due date unknown                                             | MEDIUM   |

R1 is terminal (an overdue item gets no window search). R6 needs full
coverage: with unknown time in [now, D] "no window" cannot be asserted, so
R9 fires instead. Confident ``direct_debit`` obligations get only
R1/R9/R10 plus an INFO ``AUTO_DEBIT`` note ("keep funds"); an uncertain
payment method is ``unknown`` and all rules apply. Weekends only — there is
no holiday calendar (a deliberate cut, labelled).
"""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any, Dict, List, Optional, Tuple

from .shifts import Schedule

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
BANK_CUTOFF = time(15, 0)
END_OF_DAY = time(23, 59)
H48 = timedelta(hours=48)
H24 = timedelta(hours=24)
ASSUMPTION_BANK = "bank transfer on a date-only due date is planned for the 15:00 same-day transfer cutoff"
ASSUMPTION_RENEWAL = "no cancel-by date given: planned for the day before the renewal date"
ASSUMPTION_WEEKEND = "weekends only — no holiday calendar"


def _d(s: Optional[str]) -> Optional[date]:
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


def _t(s: Optional[str]) -> Optional[time]:
    if not s:
        return None
    try:
        return time.fromisoformat(s)
    except ValueError:
        return None


def confident_direct_debit(ob: Dict[str, Any]) -> bool:
    return ob.get("payment_method") == "direct_debit" and \
        (ob.get("confidence") or {}).get("payment_method") in ("high", "medium")


def effective_deadline(ob: Dict[str, Any], tz) -> Tuple[Optional[datetime], Optional[str], Optional[str]]:
    """→ (D, basis, assumption-or-None)."""
    if ob.get("kind") == "renewal":
        cb = _d(ob.get("cancel_by"))
        if cb:
            return datetime.combine(cb, END_OF_DAY, tz), "cancel-by date, end of day (23:59)", None
        rd = _d(ob.get("due_date"))
        if rd:
            return (datetime.combine(rd - timedelta(days=1), END_OF_DAY, tz),
                    "renewal date − 1 day, end of day (23:59)", ASSUMPTION_RENEWAL)
        return None, None, None
    dd = _d(ob.get("due_date"))
    if dd is None:
        return None, None, None
    tt = _t(ob.get("due_time"))
    if tt is not None:
        return datetime.combine(dd, tt, tz), "due date and time from the email", None
    if ob.get("payment_method") == "bank_transfer":
        return datetime.combine(dd, BANK_CUTOFF, tz), "date-only due date, bank transfer → 15:00", ASSUMPTION_BANK
    return datetime.combine(dd, END_OF_DAY, tz), "date-only due date, end of day (23:59)", None


def _w(rule: str, severity: str, message: str) -> Dict[str, str]:
    return {"rule": rule, "severity": severity, "message": message}


def _hm(dt: datetime) -> str:
    return dt.strftime("%a %Y-%m-%d %H:%M")


def night_rule(D: datetime, schedule: Schedule) -> Optional[str]:
    for s in schedule.shifts:
        if s.night and s.end.date() == D.date():
            return f"deadline falls on the day a night shift ends ({_hm(s.end)})"
    for run in schedule.night_runs():
        if len({s.day for s in run}) >= 2 and run[-1].end.date() + timedelta(days=1) == D.date():
            return f"deadline is the day after {len(run)} consecutive night shifts"
    return None


def evaluate(ob: Dict[str, Any], schedule: Schedule, now: datetime) -> Dict[str, Any]:
    D, basis, assumption = effective_deadline(ob, now.tzinfo)
    res: Dict[str, Any] = {"id": ob.get("id"), "deadline": D.isoformat() if D else None,
                           "deadline_basis": basis, "assumption": assumption, "action_by": None,
                           "last_window": None, "warnings": [], "max_severity": None}
    W: List[Dict[str, str]] = res["warnings"]
    dd = confident_direct_debit(ob)
    if D is None:
        W.append(_w("R10", "MEDIUM", "due date unknown — check the original and set a date"))
        return _finish(res)
    if D < now:
        W.append(_w("R1", "CRITICAL", f"overdue since {_hm(D)}"))
        return _finish(res)

    covered = schedule.covered(now, D)
    windows = schedule.free_windows(now, D)
    if windows:
        last = windows[-1]
        res["last_window"] = [last[0].isoformat(), last[1].isoformat()]
        res["action_by"] = last[0].isoformat()
    if not covered:
        W.append(_w("R9", "INFO", "the shift schedule does not cover the whole time until the deadline"
                                  + (" (action_by is from the known part only)" if windows else "")))
    if dd:
        W.append(_w("AUTO_DEBIT", "INFO", "auto-debit — keep funds in the account"))
        return _finish(res)

    if D < now + H48:
        W.append(_w("R2", "HIGH", f"due within 48 h ({_hm(D)})"))
    for b0, b1, kind, s in schedule.busy_at(D):
        if kind == "shift":
            W.append(_w("R3", "HIGH", f"deadline falls inside a shift ({_hm(s.start)}–{s.end.strftime('%H:%M')})"))
        else:
            W.append(_w("R4", "HIGH", f"deadline falls inside a {kind} buffer ({_hm(b0)}–{b1.strftime('%H:%M')})"))
    nr = night_rule(D, schedule)
    if nr:
        W.append(_w("R5", "MEDIUM", nr))
    if not windows and covered:
        W.append(_w("R6", "CRITICAL", "no free window of ≥30 min before the deadline"))
    elif windows and datetime.fromisoformat(res["action_by"]) < now + H24:
        W.append(_w("R7", "HIGH", f"act by {_hm(windows[-1][0])}: the last free window before the deadline "
                                  f"is {_hm(windows[-1][0])}–{windows[-1][1].strftime('%H:%M')}"))
    if ob.get("payment_method") == "bank_transfer" and (D.weekday() >= 5 or D.time() > BANK_CUTOFF):
        why = "a weekend" if D.weekday() >= 5 else "after the 15:00 cutoff"
        W.append(_w("R8", "MEDIUM", f"bank transfer due on {why} — may only be processed the next business day "
                                    f"(planning assumption; {ASSUMPTION_WEEKEND})"))
    return _finish(res)


def _finish(res: Dict[str, Any]) -> Dict[str, Any]:
    res["warnings"].sort(key=lambda w: (SEVERITY_ORDER[w["severity"]], int(w["rule"][1:]) if w["rule"][1:].isdigit()
                                        else 99))
    res["max_severity"] = res["warnings"][0]["severity"] if res["warnings"] else None
    return res


def evaluate_all(obligations: List[Dict[str, Any]], schedule: Schedule, now: datetime) -> Dict[str, Dict[str, Any]]:
    return {o["id"]: evaluate(o, schedule, now) for o in obligations}
