"""dedupe.py: exact skip, probable duplicate hold, conflict → disputed."""

import copy
import os
import unittest

import helpers
from shiftguard import dedupe, mime
from shiftguard.classify import classify
from shiftguard.extract import extract
from shiftguard.store import apply_delta, empty_state
from shiftguard.validate import validate

INBOX = os.path.join(helpers.ROOT, "fixtures", "inbox")


def pipeline(fn):
    with open(os.path.join(INBOX, fn), "rb") as fh:
        item = mime.normalize(fh.read(), ref=fn)
    r = extract(item, classify(item)["doc_type"])
    validate(r, item.headers.get("date_iso"))
    rec = r["record"].to_dict() if r["record"] else None
    return item, r["record_type"], rec


def process(state, fn):
    """Minimal stand-in for the step-7 loop: decide, then commit one delta."""
    item, rtype, rec = pipeline(fn)
    d = dedupe.check(item.sha256, item.message_id, rtype, rec, state, now_iso="2026-11-28T09:00:00+09:00")
    if d["action"] == "skip":
        return state, d
    delta = {"sha": item.sha256, "outcome": d["action"], "approvals": d["approvals"]}
    key = {"ledger": "ledger", "obligation": "obligations"}.get(rtype)
    if key:
        delta[key] = list(d["updates"])
        if d["include_in_ledger"] and d["record"]:
            delta[key].append(d["record"])
    return apply_delta(state, delta), d


class TestNormalise(unittest.TestCase):
    def test_names(self):
        table = [("東都ガス株式会社", "東都ガス"), ("東都ガス", "東都ガス"), ("㈱東都ガス", "東都ガス"),
                 ("Acme, Inc.", "acme"), ("ACME Co., Ltd.", "acme"), ("Brightline  Power", "brightlinepower"),
                 ("", None), (None, None)]
        for raw, want in table:
            with self.subTest(raw=raw):
                self.assertEqual(dedupe.normalise_name(raw), want)

    def test_fingerprint_requires_amount_and_date(self):
        self.assertIsNone(dedupe.receipt_fingerprint({"merchant": "X", "date": "2026-11-27", "amount_minor": None}))
        self.assertIsNone(dedupe.receipt_fingerprint({"merchant": "X", "date": None, "amount_minor": 1}))


class TestFixtureDedupe(unittest.TestCase):
    def setUp(self):
        self.state = empty_state()
        self.decisions = {}
        for fn in sorted(os.listdir(INBOX)):
            self.state, self.decisions[fn] = process(self.state, fn)

    def test_exact_duplicate_skipped(self):
        d = self.decisions["09_konbini_receipt_ja_copy.eml"]
        self.assertEqual(d["action"], "skip")
        self.assertEqual(len(self.state["processed"]), 12)  # 13 files, one byte-identical copy

    def test_probable_duplicate_held_out_of_ledger(self):
        d = self.decisions["10_konbini_receipt_ja_resend.eml"]
        self.assertEqual(d["action"], "hold_duplicate")
        first = self.decisions["01_konbini_receipt_ja.eml"]["record"]
        self.assertEqual(d["duplicate_of"], first["id"])
        konbini = [r for r in self.state["ledger"] if r["amount_minor"] == 1280]
        self.assertEqual(len(konbini), 1)
        appr = [a for a in self.state["approvals"] if a["kind"] == "review_duplicate"]
        self.assertEqual(len(appr), 1)
        self.assertEqual(appr[0]["details"]["held_record"]["status"], "duplicate")
        self.assertIn("¥1,280", appr[0]["title"])

    def test_revised_bill_conflict_marks_both_disputed(self):
        d = self.decisions["11_gas_bill_ja_revised.eml"]
        self.assertEqual(d["action"], "conflict")
        self.assertTrue(d["suppress_proposals"])
        gas = [o for o in self.state["obligations"] if dedupe.normalise_name(o["payee"]) == "東都ガス"]
        self.assertEqual(sorted(o["amount_minor"] for o in gas), [6420, 6980])
        self.assertTrue(all(o["status"] == "disputed" for o in gas))
        self.assertTrue(all("suppress_proposals" in o["flags"] for o in gas))
        conf = [a for a in self.state["approvals"] if a["kind"] == "review_conflict"]
        self.assertEqual(len(conf), 1)
        self.assertEqual(len(conf[0]["details"]["records"]), 2)

    def test_everything_else_new(self):
        for fn, d in self.decisions.items():
            if fn.startswith(("09_", "10_", "11_")):
                continue
            with self.subTest(fn=fn):
                self.assertEqual(d["action"], "new")

    def test_rerun_adds_nothing(self):
        before = copy.deepcopy(self.state)
        state = self.state
        for fn in sorted(os.listdir(INBOX)):
            state, d = process(state, fn)
            self.assertEqual(d["action"], "skip", fn)
        self.assertEqual(state, before)


class TestUnit(unittest.TestCase):
    def ob(self, **kw):
        base = {"id": "O-1", "source_sha": "a" * 64, "kind": "bill", "payee": "Example Water",
                "amount_minor": 3000, "currency": "JPY", "due_date": "2026-12-10", "status": "open",
                "message_id": "<m1@x>", "flags": []}
        base.update(kw)
        return base

    def state_with(self, *obs):
        s = empty_state()
        s["obligations"] = list(obs)
        s["processed"] = {o["source_sha"]: "new" for o in obs}
        return s

    def test_due_far_apart_is_not_conflict(self):
        s = self.state_with(self.ob())
        d = dedupe.check("b" * 64, "<m2@x>", "obligation",
                         self.ob(id="O-2", source_sha="b" * 64, due_date="2027-01-10", amount_minor=3100), s)
        self.assertEqual(d["action"], "new")

    def test_due_within_window_different_amount_is_conflict(self):
        s = self.state_with(self.ob())
        d = dedupe.check("b" * 64, "<m2@x>", "obligation",
                         self.ob(id="O-2", source_sha="b" * 64, due_date="2026-12-20", amount_minor=3100), s)
        self.assertEqual(d["action"], "conflict")
        self.assertEqual(d["updates"][0]["status"], "disputed")
        self.assertEqual(d["record"]["status"], "disputed")

    def test_same_everything_is_duplicate(self):
        s = self.state_with(self.ob())
        d = dedupe.check("b" * 64, "<m2@x>", "obligation", self.ob(id="O-2", source_sha="b" * 64), s)
        self.assertEqual(d["action"], "hold_duplicate")
        self.assertFalse(d["include_in_ledger"])

    def test_same_message_id_different_content_is_conflict(self):
        s = self.state_with(self.ob())
        d = dedupe.check("b" * 64, "<m1@x>", "obligation",
                         self.ob(id="O-2", source_sha="b" * 64, payee="Other Co"), s)
        self.assertEqual(d["action"], "conflict")
        self.assertIn("Message-ID", d["reason"])

    def test_unknown_payee_not_compared(self):
        s = self.state_with(self.ob())
        d = dedupe.check("b" * 64, None, "obligation", self.ob(id="O-2", source_sha="b" * 64, payee=None), s)
        self.assertEqual(d["action"], "new")

    def test_ledger_without_amount_never_matches(self):
        s = empty_state()
        s["ledger"] = [{"id": "L-1", "source_sha": "a" * 64, "merchant": "X", "date": "2026-11-27",
                        "amount_minor": None, "currency": None, "status": "needs_review"}]
        d = dedupe.check("b" * 64, None, "ledger", dict(s["ledger"][0], id="L-2", source_sha="b" * 64), s)
        self.assertEqual(d["action"], "new")


if __name__ == "__main__":
    unittest.main()
