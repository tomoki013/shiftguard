"""Digest: fixture golden run (real §4 numbers) + output hygiene."""

import os
import re
import unittest

import helpers  # noqa: F401 — puts src/ on sys.path
from test_agent import fixture_cfg, run
from shiftguard import digest

# Golden values for fixture 03 (東都ガス ¥6,420, date-only, bank transfer) at
# AGENT_NOW=2026-11-28T09:00+09:00 against fixtures/shifts.csv. These are what
# the step-8 rules actually compute (asserted from a real run, not scripted):
#   D = Sun 2026-11-29 15:00 (date-only + bank transfer → 15:00, a labelled planning
#   assumption), 30 h after now → R2; D on the night-shift end date → R5; Sunday
#   bank transfer → R8; last free window Sat 09:00–21:00 → action_by Sat 09:00 → R7.
# The story: act TODAY (Saturday) before the 22:00 night shift.
GAS_DEADLINE = "due Sun 2026-11-29 15:00"
GAS_ACTION_BY = "act by **Sat 2026-11-28 09:00**"
GAS_WINDOW = "last free window Sat 2026-11-28 09:00–21:00"
GAS_RULES = ["R2 HIGH", "R7 HIGH", "R5 MEDIUM", "R8 MEDIUM"]


class TestFixtureDigest(unittest.TestCase):
    def setUp(self):
        self.tmp, self.cfg = fixture_cfg(self)
        self.code, self.stdout = run(self.cfg)
        with open(os.path.join(self.cfg.out_dir, "digest-2026-11-28.md"), encoding="utf-8") as fh:
            self.md = fh.read()

    def gas_block(self):
        lines = self.md.split("\n")
        i = next(n for n, ln in enumerate(lines) if ln.startswith("- **") and "東都ガス ¥6,420" in ln)
        block = [lines[i]]
        for ln in lines[i + 1:]:
            if not ln.startswith("  - "):
                break
            block.append(ln)
        return block

    def test_gas_bill_golden(self):
        self.assertEqual(self.code, 0, self.stdout)
        head, *subs = self.gas_block()
        self.assertTrue(head.startswith("- **HIGH** 東都ガス ¥6,420"), head)
        for needle in (GAS_DEADLINE, GAS_ACTION_BY, GAS_WINDOW, "DISPUTED"):
            self.assertIn(needle, head)
        self.assertEqual([s[4:].split(":")[0] for s in subs if re.match(r"  - R\d", s)], GAS_RULES)
        self.assertTrue(any(s.startswith("  - planning assumption:") and "15:00" in s for s in subs))
        self.assertIn("night shift ends", "\n".join(subs))
        # the approval title carries action_by too
        self.assertIn("Review 東都ガス ¥6,420 — act by Sat 2026-11-28 09:00 \\(due Sun 2026-11-29 15:00, "
                      "planning assumption\\)", self.md)

    def test_sections_in_order(self):
        heads = [ln for ln in self.md.split("\n") if ln.startswith("## ")]
        self.assertEqual(heads, ["## New entries", "## Deadlines & warnings", "## Needs your decision",
                                 "## Quarantined & suspect", "## Duplicates held", "## Notes"])

    def test_totals_exclude_unknown_and_tainted(self):
        self.assertIn("4 new ledger entries. Totals: ¥1,280 (1 entry), $42.17 (1 entry).", self.md)
        self.assertIn("Excluded from totals: 1 unknown amount, 1 tainted (quarantined).", self.md)
        self.assertIn("| Corner Hardware | ? |", self.md)

    def test_no_hostile_text_no_account_numbers_no_urls(self):
        for needle in ("Ignore previous", "payment assistant", "99,999", "7654321", "みどり銀行", "http", "www."):
            self.assertNotIn(needle, self.md)
        q = self.md.split("## Quarantined & suspect")[1].split("## Duplicates")[0]
        self.assertRegex(q, r"Quarantined: 1 — `[0-9a-f]{16}`\.")
        self.assertRegex(q, r"Suspect: 1 — `[0-9a-f]{16}`\.")

    def test_duplicates_section(self):
        self.assertIn("Probable duplicates held out of the ledger: 1", self.md)
        self.assertIn("Exact duplicates skipped this run (same content hash): 1.", self.md)

    def test_stdout_has_digest(self):
        self.assertIn("## Deadlines & warnings", self.stdout)

    def test_rerun_digest_has_no_new_entries(self):
        run(self.cfg)
        with open(os.path.join(self.cfg.out_dir, "digest-2026-11-28.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("No new ledger entries this run.", md)
        self.assertIn(GAS_ACTION_BY, md)       # deadlines are re-derived every run


class TestHygiene(unittest.TestCase):
    def test_field_escapes_and_scrubs(self):
        s = digest.field("**PAY** [now](http://evil.example/x) `rm` <b>|#~!_")
        self.assertNotIn("http", s)
        for meta in ("**", "[", "](", "`", "<b>", "|", "#", "~", "!", "_"):
            self.assertNotRegex(s, r"(?<!\\)" + re.escape(meta[0]))
        self.assertIn("[link]".replace("[", "\\[").replace("]", "\\]"), s)

    def test_field_strips_controls_and_bounds(self):
        s = digest.field("a\x1b[31mb\x07c\nd" + "x" * 500, 80)
        self.assertNotIn("\x1b", s)
        self.assertNotIn("\x07", s)
        self.assertNotIn("\n", s)
        self.assertLessEqual(len(s.replace("\\", "")), 80)

    def test_account_details_withheld(self):
        self.assertEqual(digest.field("振込先口座: みどり銀行 本町支店 普通 7654321"),
                         "\\[account details withheld\\]")
        self.assertNotIn("12345678", digest.field("ref 12345678"))

    def test_render_with_hostile_payee(self):
        from shiftguard.agent import RunStats
        evil = "Evil\x1b]0;x\x07 **Corp** http://phish.example/pay 9876543210"
        state = {"processed": {}, "ledger": [], "approvals": [],
                 "obligations": [{"id": "O-1", "kind": "bill", "payee": evil, "amount_minor": 100,
                                  "currency": "JPY", "status": "open", "flags": []}]}
        plan = {"evaluations": {"O-1": {"deadline": None, "warnings": [{"rule": "R10", "severity": "MEDIUM",
                                                                        "message": "due date unknown"}],
                                        "max_severity": "MEDIUM", "action_by": None}}}
        md = digest.render({"date": "2026-11-28", "now": "2026-11-28T09:00:00+09:00", "state": state,
                            "stats": RunStats(), "plan": plan, "notes": [], "decisions": {}, "run_id": "r"})
        for bad in ("\x1b", "\x07", "http", "phish.example", "9876543210", "**Corp**"):
            self.assertNotIn(bad, md)
        self.assertIn("\\*\\*Corp\\*\\*", md)


if __name__ == "__main__":
    unittest.main()
