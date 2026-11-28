"""Tests for the Codex safety-review fixes (2026-11-28).

Each test names the finding it covers:
1. CSV formula guard must run AFTER normalisation (store.csv_cell).
2. Signal-triggered stops must persist the STOP latch (killswitch).
3. A dangling STOP symlink still latches (killswitch.status).
4. The dispatcher derives record flags from canonical state — a caller
   passing no flags cannot weaken a tainted record (tools.run).
5. write_text_report is limited to the derived export files (policy).
6. A state write with no matching traced commit is disclosed at the next
   run's start as recovery_reconciled (agent).
"""

import io
import json
import os
import unittest
from contextlib import redirect_stdout

import helpers
from shiftguard import agent, killswitch, policy, store, tools
from shiftguard.killswitch import KillRequested, KillSwitch
from shiftguard.policy import PolicyDenied, Reason
from shiftguard.trace import Trace


class TestCsvCellOrder(unittest.TestCase):
    def test_control_prefixed_formula_is_guarded(self):
        self.assertEqual(store.csv_cell("\x01=1+1"), "'=1+1")
        self.assertEqual(store.csv_cell("\x02@SUM(A1)"), "'@SUM(A1)")

    def test_whitespace_prefixed_formula_is_guarded(self):
        self.assertEqual(store.csv_cell("  =1+1"), "'=1+1")

    def test_plain_values_unchanged(self):
        self.assertEqual(store.csv_cell("FamilyMart"), "FamilyMart")
        self.assertEqual(store.csv_cell(1280), 1280)
        self.assertEqual(store.csv_cell(None), "")


class TestKillLatch(unittest.TestCase):
    def setUp(self):
        self.tmp = helpers.tempdir(self)
        self.run_dir = os.path.join(self.tmp, "run")
        os.makedirs(self.run_dir)

    def test_signal_stop_persists_latch(self):
        ks = KillSwitch(self.run_dir)
        ks.trigger("SIGTERM")
        with self.assertRaises(KillRequested):
            ks.check("test")
        st = killswitch.status(self.run_dir)
        self.assertTrue(st["latched"], st)
        self.assertIn("SIGTERM", st["reason"])

    def test_dangling_stop_symlink_latches(self):
        os.symlink(os.path.join(self.run_dir, "nowhere"), os.path.join(self.run_dir, "STOP"))
        st = killswitch.status(self.run_dir)
        self.assertTrue(st["latched"], st)


class TestDispatcherAuthoritativeFlags(unittest.TestCase):
    def setUp(self):
        self.tmp = helpers.tempdir(self)
        self.cfg = helpers.temp_config(self.tmp)
        self.trace = Trace(os.path.join(self.tmp, "test-traces"))
        self.addCleanup(self.trace.close)
        self.ctx = tools.ToolContext(cfg=self.cfg, trace=self.trace)
        # A tainted obligation committed to canonical state.
        st = store.Store(self.cfg.state_file)
        st.commit_item_delta({
            "sha": "a" * 64, "outcome": "quarantined",
            "obligations": [{"id": "O-test1", "kind": "bill", "payee": "Toto Gas",
                             "amount_minor": 3000, "currency": "JPY",
                             "status": "needs_review", "tainted": True, "flags": ["tainted"]}],
        })
        self.ctx.store = st

    def test_caller_omitting_flags_cannot_weaken_tainted_record(self):
        with self.assertRaises(PolicyDenied) as cm:
            tools.run("write_reminder_ics", {"record_id": "O-test1", "text": "BEGIN:VCALENDAR"},
                      self.ctx, record_flags=[])
        self.assertEqual(cm.exception.reason, Reason.TAINTED_RECORD)
        self.assertFalse(os.path.exists(policy.reminder_path(self.cfg, "O-test1")))

    def test_caller_falsifying_flags_cannot_weaken(self):
        with self.assertRaises(PolicyDenied) as cm:
            tools.run("write_draft_message", {"record_id": "O-test1", "text": "hi"},
                      self.ctx, record_flags=["suspect"])
        self.assertEqual(cm.exception.reason, Reason.TAINTED_RECORD)


class TestReportPathRestriction(unittest.TestCase):
    def setUp(self):
        self.tmp = helpers.tempdir(self)
        self.cfg = helpers.temp_config(self.tmp)
        self.trace = Trace(os.path.join(self.tmp, "test-traces"))
        self.addCleanup(self.trace.close)
        self.ctx = tools.ToolContext(cfg=self.cfg, trace=self.trace)

    def test_report_cannot_write_into_reminders_dir(self):
        p = os.path.join(self.cfg.reminders_dir, "O-x.ics")
        with self.assertRaises(PolicyDenied):
            tools.run("write_text_report", {"path": p, "text": "BEGIN:VCALENDAR"}, self.ctx)
        self.assertFalse(os.path.exists(p))

    def test_report_cannot_invent_filename(self):
        p = os.path.join(self.cfg.out_dir, "notes.txt")
        with self.assertRaises(PolicyDenied):
            tools.run("write_text_report", {"path": p, "text": "x"}, self.ctx)

    def test_derived_exports_allowed(self):
        for name in ("ledger.json", "ledger.csv", "obligations.json", "approval_queue.json",
                     "digest-2026-11-28.md"):
            p = os.path.join(self.cfg.out_dir, name)
            tools.run("write_text_report", {"path": p, "text": "x"}, self.ctx)
            self.assertTrue(os.path.exists(p), name)


class TestRecoveryReconciled(unittest.TestCase):
    def test_untraced_state_write_is_disclosed_next_run(self):
        tmp = helpers.tempdir(self)
        cfg = helpers.temp_config(
            tmp,
            INBOX_DIR=os.path.join(helpers.ROOT, "fixtures", "inbox"),
            SHIFTS_FILE=os.path.join(helpers.ROOT, "fixtures", "shifts.csv"),
            CATEGORIES_FILE=os.path.join(helpers.ROOT, "fixtures", "categories.json"),
            AGENT_NOW="2026-11-28T09:00+09:00")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(agent.run_once(cfg), 0)
        # Simulate the crash window: a state write whose commit record
        # never reached the trace.
        st = store.Store(cfg.state_file)
        st.commit_item_delta({"kind": "planner", "outcome": "planner",
                              "approvals": [{"id": "A-9999", "kind": "review_record",
                                             "title": "ghost", "reason": "test", "status": "pending"}]})
        with redirect_stdout(buf):
            self.assertEqual(agent.run_once(cfg), 0)
        files = sorted(f for f in os.listdir(cfg.traces_dir) if f.endswith(".jsonl"))
        recs = []
        with open(os.path.join(cfg.traces_dir, files[-1]), encoding="utf-8") as fh:
            recs = [json.loads(l) for l in fh if l.strip()]
        kinds = [r["data"].get("kind") for r in recs if r["type"] == "recovery_reconciled"]
        self.assertEqual(kinds, ["state_trace_mismatch"], recs[:6])


if __name__ == "__main__":
    unittest.main()
