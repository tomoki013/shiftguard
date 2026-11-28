"""Shift parsing, busy/free windows and deadline rules R1–R10 (table-driven)."""

import os
import unittest
from datetime import datetime, timedelta, timezone

import helpers
from shiftguard import deadlines, shifts

TZ = timezone(timedelta(hours=9))
FIXTURE_SHIFTS = os.path.join(helpers.ROOT, "fixtures", "shifts.csv")


def dt(s):
    return datetime.fromisoformat(s).replace(tzinfo=TZ)


def sched(*rows):
    return shifts.parse("date,start,end,label\n" + "\n".join(rows) + "\n", TZ)


def ob(due=None, time=None, method="unknown", kind="bill", conf=None, **kw):
    o = {"id": "O-1", "kind": kind, "due_date": due, "due_time": time, "payment_method": method,
         "confidence": {"payment_method": conf} if conf else {}}
    o.update(kw)
    return o


def rules(ev):
    return [w["rule"] for w in ev["warnings"]]


# A week fully covered, all days off unless a row says otherwise.
OFF_WEEK = [f"2026-11-{d:02d},,,off" for d in range(23, 31)] + [f"2026-12-{d:02d},,,off" for d in range(1, 7)]


def week(*overrides):
    days = {r.split(",")[0]: r for r in OFF_WEEK}
    for r in overrides:
        days[r.split(",")[0]] = r
    return sched(*days.values())


class TestShifts(unittest.TestCase):
    def test_midnight_crossing_and_night(self):
        s = sched("2026-11-28,22:00,07:00,night", "2026-11-29,09:00,18:00,day", "2026-11-30,04:00,12:00,early",
                  "2026-12-01,05:00,13:00,morning", "2026-12-02,13:00,22:00,late")
        by = {x.day.isoformat(): x for x in s.shifts}
        self.assertEqual(by["2026-11-28"].end, dt("2026-11-29T07:00"))
        self.assertTrue(by["2026-11-28"].night)
        self.assertFalse(by["2026-11-29"].night)
        self.assertTrue(by["2026-11-30"].night)        # covers 04:00–05:00
        self.assertFalse(by["2026-12-01"].night)       # starts exactly at 05:00 (half-open)
        self.assertFalse(by["2026-12-02"].night)
        self.assertEqual(s.invalid, [])

    def test_equal_start_end_is_next_day(self):
        s = sched("2026-11-28,08:00,08:00,24h")
        self.assertEqual(s.shifts[0].end - s.shifts[0].start, timedelta(hours=24))

    def test_invalid_rows_collected(self):
        s = shifts.parse("# c\ndate,start,end,label\n2026-11-28,22:00,07:00,night\n2026-13-01,09:00,10:00,x\n"
                         "2026-11-29,9am,10:00,x\n2026-11-30,09:00,,x\n2026-12-01,25:00,26:00,x\nonly,two\n"
                         "2026-12-02,,,off\n", TZ)
        self.assertEqual([n for n, _ in s.invalid], [4, 5, 6, 7, 8])
        self.assertEqual(len(s.shifts), 1)
        self.assertEqual(s.days[-1].isoformat(), "2026-12-02")

    def test_busy_windows(self):
        s = sched("2026-11-28,22:00,07:00,night", "2026-11-29,09:00,18:00,day")
        kinds = [(b[2], b[0].isoformat()[:16], b[1].isoformat()[:16]) for b in s.busy()]
        self.assertEqual(kinds, [
            ("commute", "2026-11-28T21:00", "2026-11-28T22:00"),
            ("shift", "2026-11-28T22:00", "2026-11-29T07:00"),
            ("recovery", "2026-11-29T07:00", "2026-11-29T15:00"),
            ("commute", "2026-11-29T08:00", "2026-11-29T09:00"),
            ("shift", "2026-11-29T09:00", "2026-11-29T18:00"),
        ])

    def test_coverage(self):
        s = sched("2026-11-28,,,off", "2026-11-29,,,off")
        self.assertTrue(s.covered(dt("2026-11-28T00:00"), dt("2026-11-29T23:59")))
        self.assertFalse(s.covered(dt("2026-11-28T00:00"), dt("2026-11-30T00:01")))
        self.assertFalse(shifts.parse("", TZ).covered(dt("2026-11-28T00:00"), dt("2026-11-28T01:00")))

    def test_free_windows(self):
        s = sched("2026-11-28,22:00,07:00,night", "2026-11-29,,,off")
        w = s.free_windows(dt("2026-11-28T09:00"), dt("2026-11-29T23:59"))
        self.assertEqual([(a.isoformat()[:16], b.isoformat()[:16]) for a, b in w], [
            ("2026-11-28T09:00", "2026-11-28T21:00"),     # clipped at now; commute from 21:00
            ("2026-11-29T15:00", "2026-11-29T23:00"),     # recovery until 15:00; day ends 23:00
        ])

    def test_windows_shorter_than_30_min_ignored(self):
        s = sched("2026-11-28,08:20,22:40,long")         # commute 07:20 → free only 22:40–23:00
        self.assertEqual(s.free_windows(dt("2026-11-28T00:00"), dt("2026-11-28T23:59")), [])

    def test_fixture_schedule(self):
        with open(FIXTURE_SHIFTS, encoding="utf-8") as fh:
            s = shifts.parse(fh.read(), TZ)
        self.assertEqual(s.invalid, [])
        self.assertEqual([x.day.isoformat() for x in s.shifts if x.night], ["2026-11-28", "2026-11-29"])
        self.assertEqual(len(s.night_runs()[0]), 2)


NOW = dt("2026-11-28T09:00")
SAT_NIGHT = "2026-11-28,22:00,07:00,night"
SUN_NIGHT = "2026-11-29,22:00,07:00,night"

# (name, schedule-rows, obligation-kwargs, expected rules (exact, sorted by severity), expected action_by or None)
CASES = [
    ("plain far deadline, no warnings", [], dict(due="2026-12-04"), [], "2026-12-04T08:00"),
    ("R1 overdue is terminal", [], dict(due="2026-11-27"), ["R1"], None),
    # 08:00–08:59 is a 59-min window, so action_by is the same morning
    ("R2 inside 48h (D=now+47h59)", [], dict(due="2026-11-30", time="08:59"), ["R2"], "2026-11-30T08:00"),
    ("exact 48h boundary is NOT R2", [], dict(due="2026-11-30", time="09:00"), [], "2026-11-30T08:00"),
    ("D == now: R2 and no window (R6)", [], dict(due="2026-11-28", time="09:00"), ["R6", "R2"], None),
    ("R3 inside a night shift across midnight", [SAT_NIGHT], dict(due="2026-11-29", time="02:00"),
     ["R2", "R3", "R7", "R5"], "2026-11-28T09:00"),
    ("R4 inside recovery after night", [SAT_NIGHT], dict(due="2026-11-29", time="12:00"),
     ["R2", "R4", "R7", "R5"], "2026-11-28T09:00"),
    ("R4 inside commute buffer", ["2026-11-30,09:00,18:00,day"], dict(due="2026-11-30", time="08:30"),
     ["R2", "R4", "R7"], "2026-11-29T08:00"),
    ("end of recovery buffer is outside it (half-open)", [SAT_NIGHT], dict(due="2026-11-29", time="15:00"),
     ["R2", "R7", "R5"], "2026-11-28T09:00"),
    ("R5 day after two consecutive nights", [SAT_NIGHT, SUN_NIGHT], dict(due="2026-12-01"),
     ["R5"], "2026-12-01T08:00"),
    ("R6 no free window before D", ["2026-11-28,08:00,08:00,24h"], dict(due="2026-11-29", time="06:00"),
     ["R6", "R2", "R3", "R5"], None),            # a 24 h shift over 00–05 is a night shift
    ("R7 action_by within 24h", ["2026-11-28,12:00,23:00,day", "2026-11-29,08:00,23:00,day"],
     dict(due="2026-11-30", time="07:00"), ["R2", "R7"], "2026-11-28T09:00"),
    ("no R7 when the last window is ≥ 24h away", [SAT_NIGHT, SUN_NIGHT], dict(due="2026-11-29"),
     ["R2", "R3", "R5"], "2026-11-29T15:00"),   # Sun 23:59 is inside the Sun 22:00 night shift
    ("R8 bank transfer, date-only weekend → 15:00 assumption", [], dict(due="2026-11-29", method="bank_transfer"),
     ["R2", "R7", "R8"], "2026-11-29T08:00"),
    ("R8 bank transfer weekday after 15:00", [], dict(due="2026-12-02", time="17:00", method="bank_transfer"),
     ["R8"], "2026-12-02T08:00"),
    ("bank transfer weekday at 15:00 is not R8", [], dict(due="2026-12-02", method="bank_transfer"),
     [], "2026-12-02T08:00"),
    ("R9 unknown coverage", [], dict(due="2026-12-20"), ["R9"], "2026-12-06T08:00"),
    ("R10 unknown due date", [], dict(due=None), ["R10"], None),
    ("direct debit confident: only R1/R9/R10 + note", [SAT_NIGHT], dict(due="2026-11-29", method="direct_debit",
                                                                       conf="high"), ["AUTO_DEBIT"],
     "2026-11-29T15:00"),
    ("direct debit uncertain → all rules", [SAT_NIGHT], dict(due="2026-11-29", time="12:00", method="direct_debit"),
     ["R2", "R4", "R7", "R5"], "2026-11-28T09:00"),
    ("renewal: cancel_by wins", [], dict(kind="renewal", due="2026-12-05", cancel_by="2026-12-03"), [],
     "2026-12-03T08:00"),
    ("renewal: renewal − 1 day", [], dict(kind="renewal", due="2026-12-05"), [], "2026-12-04T08:00"),
]


class TestRules(unittest.TestCase):
    def test_table(self):
        for name, rows, kw, want, action_by in CASES:
            with self.subTest(name):
                ev = deadlines.evaluate(ob(**kw), week(*rows), NOW)
                self.assertEqual(rules(ev), want, ev)
                got = ev["action_by"][:16] if ev["action_by"] else None
                self.assertEqual(got, action_by, ev)

    def test_unknown_schedule_never_claims_no_window(self):
        ev = deadlines.evaluate(ob(due="2026-11-29"), shifts.parse("", TZ), NOW)
        self.assertEqual(rules(ev), ["R2", "R9"])
        self.assertIsNone(ev["action_by"])

    def test_deadline_basis_and_assumptions(self):
        D, basis, ass = deadlines.effective_deadline(ob(due="2026-11-29", method="bank_transfer"), TZ)
        self.assertEqual(D, dt("2026-11-29T15:00"))
        self.assertIn("15:00", basis)
        self.assertEqual(ass, deadlines.ASSUMPTION_BANK)
        D, _, ass = deadlines.effective_deadline(ob(due="2026-11-29"), TZ)
        self.assertEqual((D, ass), (dt("2026-11-29T23:59"), None))
        D, _, ass = deadlines.effective_deadline(ob(kind="renewal", due="2026-12-05"), TZ)
        self.assertEqual((D, ass), (dt("2026-12-04T23:59"), deadlines.ASSUMPTION_RENEWAL))

    def test_severity_order(self):
        ev = deadlines.evaluate(ob(due="2026-11-29", time="06:00"), week("2026-11-28,08:00,08:00,24h"), NOW)
        self.assertEqual([w["severity"] for w in ev["warnings"]], ["CRITICAL", "HIGH", "HIGH", "MEDIUM"])
        self.assertEqual(ev["max_severity"], "CRITICAL")


class TestGasBillFixtureMath(unittest.TestCase):
    """Fixture 03 against fixtures/shifts.csv at AGENT_NOW — the real §4 outcome."""

    def test_gas_bill(self):
        with open(FIXTURE_SHIFTS, encoding="utf-8") as fh:
            s = shifts.parse(fh.read(), TZ)
        ev = deadlines.evaluate(ob(due="2026-11-29", method="bank_transfer", conf="high"), s, NOW)
        self.assertEqual(ev["deadline"], "2026-11-29T15:00:00+09:00")
        self.assertEqual(ev["assumption"], deadlines.ASSUMPTION_BANK)
        self.assertEqual(rules(ev), ["R2", "R7", "R5", "R8"])
        self.assertEqual(ev["action_by"], "2026-11-28T09:00:00+09:00")
        self.assertEqual(ev["last_window"], ["2026-11-28T09:00:00+09:00", "2026-11-28T21:00:00+09:00"])


if __name__ == "__main__":
    unittest.main()
