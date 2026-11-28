import csv
import io
import json
import os
import platform
import unittest

import helpers
from shiftguard import store
from shiftguard.store import LockHeld, RunLock, Store, StoreError

SHA = "a" * 64


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = helpers.tempdir(self)
        self.path = os.path.join(self.tmp, "out", "state.json")

    def test_missing_is_empty(self):
        self.assertEqual(Store(self.path).state, store.empty_state())

    def test_commit_then_reload(self):
        s = Store(self.path)
        sha1 = s.commit_item_delta({"sha": SHA, "outcome": "committed",
                                    "ledger": [{"id": "l1", "amount_minor": 6420, "merchant": "東京ガス"}],
                                    "obligations": [{"id": "o1", "status": "open"}]})
        s.commit_item_delta({"sha": "b" * 64, "outcome": "conflict",
                             "obligations": [{"id": "o1", "status": "disputed"}, {"id": "o2"}]})
        again = Store(self.path)
        self.assertEqual(again.state, s.state)
        self.assertEqual(again.sha, s.sha)
        self.assertNotEqual(sha1, s.sha)
        self.assertEqual([o["status"] for o in again.state["obligations"] if o["id"] == "o1"], ["disputed"])
        self.assertEqual(len(again.state["obligations"]), 2)  # upsert, not duplicate
        self.assertTrue(again.is_processed(SHA))
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ["state.json"])  # no tmp left

    def test_returned_sha_matches_file(self):
        s = Store(self.path)
        sha = s.commit_item_delta({"sha": SHA})
        self.assertEqual(sha, store.state_sha(store.load_state(self.path)))

    def test_bad_delta_rejected_and_state_unchanged(self):
        s = Store(self.path)
        for d in ({"sha": "short"}, {"sha": SHA, "evil": 1}, {"sha": SHA, "ledger": "x"},
                  {"sha": SHA, "ledger": [1]}):
            with self.assertRaises(StoreError):
                s.commit_item_delta(d)
        self.assertEqual(s.state, store.empty_state())
        self.assertFalse(os.path.exists(self.path))

    def test_failed_write_leaves_memory_state(self):
        s = Store(self.path)
        s.commit_item_delta({"sha": SHA})
        before = s.state

        def fail(path, text):
            raise OSError("disk full")

        real = store.atomic_write_text
        store.atomic_write_text = fail
        self.addCleanup(setattr, store, "atomic_write_text", real)
        with self.assertRaises(OSError):
            s.commit_item_delta({"sha": "b" * 64})
        self.assertEqual(s.state, before)
        self.assertFalse(Store(self.path).is_processed("b" * 64))

    def test_corrupt_state_raises(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as fh:
            fh.write("{not json")
        with self.assertRaises(StoreError):
            Store(self.path)

    def test_apply_delta_is_pure(self):
        st = store.empty_state()
        new = store.apply_delta(st, {"sha": SHA, "ledger": [{"id": "x"}]})
        self.assertEqual(st, store.empty_state())
        self.assertEqual(len(new["ledger"]), 1)


class TestRunLock(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(helpers.tempdir(self), "run", "agent.lock")

    def test_acquire_release_reacquire(self):
        a = RunLock(self.path)
        info = a.acquire()
        self.assertFalse(info["recovered"])
        b = RunLock(self.path)
        with self.assertRaises(LockHeld) as cm:
            b.acquire()
        self.assertEqual(cm.exception.info["pid"], os.getpid())
        a.release()
        with open(self.path) as fh:
            self.assertEqual(json.load(fh)["state"], "released")
        self.assertFalse(b.acquire()["recovered"])
        b.release()

    def test_stale_lock_recovered(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as fh:  # a holder that died without releasing
            json.dump({"pid": 999999, "host": platform.node(), "state": "held", "since": "x"}, fh)
        lock = RunLock(self.path)
        info = lock.acquire()
        self.assertTrue(info["recovered"])
        self.assertEqual(info["previous"]["pid"], 999999)
        with open(self.path) as fh:
            self.assertEqual(json.load(fh)["pid"], os.getpid())
        lock.release()


class TestExports(unittest.TestCase):
    def test_csv_formula_guard(self):
        ledger = [{"id": "l1", "merchant": "=HYPERLINK(\"http://x\")", "amount_minor": -500,
                   "category": "+cmd", "flags": ["@a", "b"], "status": "-x", "tainted": False},
                  {"id": "l2", "merchant": "safe\x07name", "amount_minor": None}]
        text = store.render_ledger_csv(ledger)
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(rows[0]["merchant"], "'=HYPERLINK(\"http://x\")")
        self.assertEqual(rows[0]["category"], "'+cmd")
        self.assertEqual(rows[0]["flags"], "'@a;b")
        self.assertEqual(rows[0]["status"], "'-x")
        self.assertEqual(rows[0]["amount_minor"], "-500")  # numbers stay numbers
        self.assertEqual(rows[1]["merchant"], "safename")
        self.assertEqual(rows[1]["amount_minor"], "")       # unknown ≠ 0

    def test_write_exports_goes_through_writer(self):
        st = store.empty_state()
        st["approvals"] = [{"id": "a", "status": "pending"}, {"id": "b", "status": "handled"}]
        written = {}
        store.write_exports(st, "/o", lambda p, t: written.__setitem__(p, t))
        self.assertEqual(sorted(written), ["/o/approval_queue.json", "/o/ledger.csv",
                                           "/o/ledger.json", "/o/obligations.json"])
        self.assertEqual([a["id"] for a in json.loads(written["/o/approval_queue.json"])], ["a"])


if __name__ == "__main__":
    unittest.main()
