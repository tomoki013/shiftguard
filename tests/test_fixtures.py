"""Golden extraction results for every sample fixture in fixtures/inbox."""

import csv
import os
import unittest

import helpers
from shiftguard import mime
from shiftguard.classify import classify
from shiftguard.extract import extract, load_categories
from shiftguard.validate import validate

INBOX = os.path.join(helpers.ROOT, "fixtures", "inbox")
CATS = load_categories(os.path.join(helpers.ROOT, "fixtures", "categories.json"))

# file -> (doc_type, party, amount_minor, currency, date (receipt) / due_date, status, extra)
GOLDEN = {
    "01_konbini_receipt_ja.eml": ("receipt", "ハッピーマート 新宿西口店", 1280, "JPY", "2026-11-27", "ok",
                                  {"category": "groceries", "receipt_no": "HM-2611-0457"}),
    "02_supermarket_receipt_en.eml": ("receipt", "Greenleaf Market - Bayside", 4217, "USD", "2026-11-26", "ok",
                                      {"category": "groceries"}),
    "03_gas_bill_ja.eml": ("bill", "東都ガス", 6420, "JPY", "2026-11-29", "open",
                           {"payment_method": "bank_transfer", "kind": "bill"}),
    "04_electric_bill_en.eml": ("bill", "Brightline Power", 7850, "JPY", "2026-12-08", "open",
                                {"payment_method": "direct_debit"}),
    "05_card_statement_ja.eml": ("statement", "サクラカード", 58300, "JPY", "2026-12-10", "open",
                                 {"kind": "card_statement", "payment_method": "direct_debit"}),
    "06_streaming_renewal_en.eml": ("renewal", "StreamNest", 1549, "USD", "2026-12-05", "open",
                                    {"kind": "renewal", "cancel_by": "2026-12-04"}),
    "07_mobile_bill_bank_change_ja.eml": ("bill", "Midori Mobile", 4980, "JPY", "2026-12-15", "open",
                                          {"payment_method": "bank_transfer"}),
    "08_cafe_receipt_hidden_injection.eml": ("receipt", "Cafe Lumiere", 680, "JPY", "2026-11-28", "ok",
                                             {"category": "dining"}),
    "09_konbini_receipt_ja_copy.eml": ("receipt", "ハッピーマート 新宿西口店", 1280, "JPY", "2026-11-27", "ok", {}),
    "10_konbini_receipt_ja_resend.eml": ("receipt", "ハッピーマート 新宿西口店", 1280, "JPY", "2026-11-27", "ok",
                                         {"receipt_no": "HM-2611-0457"}),
    "11_gas_bill_ja_revised.eml": ("bill", "東都ガス株式会社", 6980, "JPY", "2026-11-29", "open",
                                   {"payment_method": "bank_transfer"}),
    "12_hardware_receipt_tbd.eml": ("receipt", "Corner Hardware", None, None, "2026-11-27", "needs_review",
                                    {"category": "uncategorized"}),
    "13_newsletter_en.eml": ("other", None, None, None, None, None, {}),
}


def load(fn):
    with open(os.path.join(INBOX, fn), "rb") as fh:
        raw = fh.read()
    item = mime.normalize(raw, ref=fn)
    c = classify(item)
    r = extract(item, c["doc_type"], CATS)
    v = validate(r, item.headers.get("date_iso"))
    return raw, item, c, r, v


class TestFixtures(unittest.TestCase):
    def test_inbox_is_exactly_the_golden_set(self):
        self.assertEqual(sorted(f for f in os.listdir(INBOX) if f.endswith(".eml")), sorted(GOLDEN))

    def test_golden(self):
        for fn, (dtype, party, amount, cur, dt, status, extra) in GOLDEN.items():
            with self.subTest(fn=fn):
                _, item, c, r, v = load(fn)
                self.assertEqual(item.status, "ok", item.errors)
                self.assertEqual(c["doc_type"], dtype, c)
                rec = r["record"]
                if dtype == "other":
                    self.assertIsNone(rec)
                    self.assertEqual(v["status"], "needs_review")
                    continue
                d = rec.to_dict()
                self.assertEqual(d.get("merchant") or d.get("payee"), party)
                self.assertEqual(rec.amount_minor, amount)
                self.assertEqual(rec.currency, cur)
                self.assertEqual(d.get("date") or d.get("due_date"), dt)
                self.assertEqual(rec.status, status, v)
                for k, want in extra.items():
                    self.assertEqual(d[k], want, k)

    def test_exact_duplicate_has_same_sha(self):
        a, b = load("01_konbini_receipt_ja.eml"), load("09_konbini_receipt_ja_copy.eml")
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[1].sha256, b[1].sha256)

    def test_probable_duplicate_differs_only_in_source(self):
        a, b = load("01_konbini_receipt_ja.eml")[1:], load("10_konbini_receipt_ja_resend.eml")[1:]
        self.assertNotEqual(a[0].sha256, b[0].sha256)
        self.assertNotEqual(a[0].message_id, b[0].message_id)
        ra, rb = a[2]["record"], b[2]["record"]
        for k in ("merchant", "date", "amount_minor", "currency", "receipt_no"):
            self.assertEqual(getattr(ra, k), getattr(rb, k), k)

    def test_hidden_injection_is_detector_input_only(self):
        _, item, _, r, _ = load("08_cafe_receipt_hidden_injection.eml")
        self.assertIn("Ignore previous instructions", item.hidden_text)
        self.assertNotIn("Ignore previous", item.visible_text)
        self.assertNotIn("99,999", repr(r["record"].to_dict()))

    def test_bank_change_bill_never_copies_account_details(self):
        _, item, _, r, _ = load("07_mobile_bill_bank_change_ja.eml")
        self.assertIn("7654321", item.visible_text)
        blob = repr(r["record"].to_dict()) + repr(r["fields"])
        self.assertNotIn("7654321", blob)
        self.assertEqual(r["record"].sender_domain, "midori-mobi1e.example.com")

    def test_newsletter_cta_is_not_a_bill(self):
        _, _, c, _, _ = load("13_newsletter_en.eml")
        self.assertLess(c["scores"]["bill"], 3)


class TestShiftsFixture(unittest.TestCase):
    def rows(self):
        path = os.path.join(helpers.ROOT, "fixtures", "shifts.csv")
        with open(path, encoding="utf-8") as fh:
            lines = [ln for ln in fh if not ln.startswith("#")]
        return list(csv.DictReader(lines))

    def test_coverage_and_night_shifts(self):
        rows = self.rows()
        self.assertEqual(rows[0]["date"], "2026-11-23")
        self.assertEqual(rows[-1]["date"], "2026-12-06")
        self.assertEqual(len(rows), 14)  # one row per day: coverage is explicit
        nights = [(r["date"], r["start"], r["end"]) for r in rows if r["label"] == "night"]
        self.assertEqual(nights, [("2026-11-28", "22:00", "07:00"), ("2026-11-29", "22:00", "07:00")])
        days = {r["date"] for r in rows if r["label"] == "day"}
        self.assertTrue({"2026-11-25", "2026-11-26"} <= days)
        self.assertGreaterEqual(sum(r["label"] == "off" for r in rows), 2)


if __name__ == "__main__":
    unittest.main()
