"""Table-driven tests for parsing.py (money, dates, top-level cut, excerpts)."""

import unittest

import helpers  # noqa: F401  (puts src/ on sys.path)
from shiftguard import parsing as P

REF = "2026-11-28"

# (text, default_currency, expected amount_minor, currency, confidence, required flags)
MONEY_CASES = [
    # --- JA
    ("合計 ¥1,280", "JPY", 1280, "JPY", "high", []),
    ("合計 1,280円", "JPY", 1280, "JPY", "high", []),
    ("合計 ￥１，２８０", "JPY", 1280, "JPY", "high", []),                # full-width, NFKC
    ("ご請求金額 6,420円", "JPY", 6420, "JPY", "high", []),
    ("お支払金額：¥4,980", "JPY", 4980, "JPY", "high", []),
    ("請求金額\n¥6,420", "JPY", 6420, "JPY", "high", []),                 # label on the line above
    ("税込合計 ¥1,280", "JPY", 1280, "JPY", "high", []),                  # 税込 is a qualifier
    ("小計 ¥1,185\n消費税 ¥95\n合計 ¥1,280 (内消費税 ¥95)\nお預り ¥2,000\nお釣り ¥720",
     "JPY", 1280, "JPY", "high", []),
    ("小計 ¥1,185\n消費税 ¥95", "JPY", None, None, None, []),             # only excluded lines
    ("ポイント利用 ▲100円\n合計 900円", "JPY", 900, "JPY", "high", []),
    ("合計 1,280", "JPY", 1280, "JPY", "high", ["currency_assumed"]),    # unmarked after label
    ("合計点数 3点", "JPY", None, None, None, []),                         # not money
    ("ご請求金額合計 ¥58,300\n今回お引落金額 ¥58,300", "JPY", 58300, "JPY", "high", []),
    # --- EN
    ("Subtotal: $39.00\nTax: $3.17\nTotal: $42.17", "JPY", 4217, "USD", "high", []),
    ("Amount due: ¥7,850", "JPY", 7850, "JPY", "high", []),
    ("Balance Due USD 120.50", "JPY", 12050, "USD", "high", []),
    ("Please pay 15.49 USD", "JPY", 1549, "USD", "high", []),
    ("Total Due: €9.99", "JPY", 999, "EUR", "high", []),
    ("Total tax: $3.17", "JPY", None, None, None, []),                    # exclusion beats top
    ("Your plan costs $15.49 per month.", "JPY", 1549, "USD", "medium", []),  # single unlabeled
    ("Item A $3.00\nItem B $4.00", "JPY", None, None, None, ["multiple_amounts"]),
    ("Total: TBD", "JPY", None, None, None, []),
    ("Total: $42.1", "JPY", 4210, "USD", "high", []),
    ("Total: 3 items", "JPY", None, None, None, []),
    # --- malformed
    ("Total: 1,2,80 JPY", "JPY", None, None, None, ["malformed_amount"]),
    ("Total: $12.345.67", "JPY", None, None, None, ["malformed_amount"]),
    ("合計 ¥1.280", "JPY", None, None, None, ["malformed_amount"]),         # JPY has no decimals
    ("Total: $4.999", "JPY", None, None, None, ["malformed_amount"]),
    ("Total: ¥1,2,80\nGift wrap ¥300", "JPY", None, None, None, ["malformed_amount"]),  # bad top → no fallback
    # --- conflicts
    ("Total: ¥6,420\nTotal: ¥6,980", "JPY", None, None, None, ["conflicting_totals"]),
    ("合計 ¥1,280\nTotal: ¥1,280", "JPY", 1280, "JPY", "high", []),       # agreeing tops
    # --- sanity flags (kept, never corrected)
    ("Total: -¥500", "JPY", -500, "JPY", "high", ["negative_amount"]),
    ("Total: ¥0", "JPY", 0, "JPY", "high", ["zero_amount"]),
    ("Total: ¥250,000,000", "JPY", 250000000, "JPY", "high", ["amount_exceeds_max"]),
    ("合計 ¥1,280.", "JPY", 1280, "JPY", "high", []),                      # sentence dot stripped
]

# (text, roles to pick, expected date, time, confidence, required flags)
DATE_CASES = [
    ("Date: 2026-11-30", ("issued",), "2026-11-30", None, "high", []),
    ("お支払期限：2026年11月29日（日）", ("due",), "2026-11-29", None, "high", []),
    ("お支払期限：2026年 11月 29日", ("due",), "2026-11-29", None, "high", []),
    ("振替日 2026/12/08", ("due",), "2026-12-08", None, "high", []),
    ("お引落日 2026.12.10", ("due",), "2026-12-10", None, "high", []),
    ("Due date: 30 Nov 2026", ("due",), "2026-11-30", None, "high", []),
    ("Payment deadline: Nov 30, 2026 15:00", ("due",), "2026-11-30", "15:00", "high", []),
    ("Due: December 8, 2026 at 3:30 pm", ("due",), "2026-12-08", "15:30", "high", []),
    ("期限 2026年11月29日 15時", ("due",), "2026-11-29", "15:00", "high", []),
    ("期限 2026-11-29T23:59", ("due",), "2026-11-29", "23:59", "high", []),
    ("更新日 2026年12月5日", ("renewal",), "2026-12-05", None, "high", []),
    ("Your membership renews on Dec 5, 2026", ("renewal",), "2026-12-05", None, "high", []),
    ("有効期限 2027年3月31日", ("renewal",), "2027-03-31", None, "high", []),   # not 'due'
    ("解約期限 2026年12月4日", ("cancel_by",), "2026-12-04", None, "high", []),
    ("Cancel by 2026-12-04 to avoid charges", ("cancel_by",), "2026-12-04", None, "high", []),
    # year inference
    ("お支払期限 12月10日", ("due",), "2026-12-10", None, "medium", []),
    ("お支払期限 1月10日", ("due",), "2027-01-10", None, "medium", []),       # next occurrence
    ("ご利用日 11月27日", ("issued",), "2026-11-27", None, "medium", []),     # nearest, not 2027
    ("Due Jan 5", ("due",), "2027-01-05", None, "medium", []),
    # numeric day/month
    ("Due: 03/04/2026", ("due",), None, None, None, ["ambiguous_date"]),
    ("Due: 13/04/2026", ("due",), "2026-04-13", None, "high", []),
    ("Due: 04/13/2026", ("due",), "2026-04-13", None, "high", []),
    # impossible
    ("Due: 2026-02-30", ("due",), None, None, None, ["invalid_date"]),
    ("期限 2026年13月1日", ("due",), None, None, None, ["invalid_date"]),
    ("Due date: 31 Nov 2026", ("due",), None, None, None, ["invalid_date"]),
    ("期限 2月30日", ("due",), None, None, None, ["invalid_date"]),
    ("Due: 2026-11-30 25:00", ("due",), "2026-11-30", None, "high", ["invalid_time"]),
    # label on the line above
    ("お支払期限\n2026年11月29日", ("due",), "2026-11-29", None, "high", []),
    # conflicting
    ("Due: 2026-11-29\nDue: 2026-12-01", ("due",), None, None, None, ["conflicting_dates"]),
    # fallback to unlabeled
    ("Thanks for visiting on 2026-11-27!", ("issued", None), "2026-11-27", None, "high", []),
]


class TestMoney(unittest.TestCase):
    def test_table(self):
        for text, cur, amount, currency, conf, flags in MONEY_CASES:
            with self.subTest(text=text):
                r = P.parse_amount(text, default_currency=cur)
                self.assertEqual(r["amount_minor"], amount)
                self.assertEqual(r["currency"], currency)
                self.assertEqual(r["confidence"], conf)
                for f in flags:
                    self.assertIn(f, r["flags"])

    def test_candidate_shape_and_label_evidence(self):
        r = P.parse_amount("Store: Greenleaf\nTotal Due: $42.17")
        c = [c for c in r["candidates"] if c["status"] == "ok"][0]
        for k in ("amount_minor", "currency", "label", "line_no", "excerpt"):
            self.assertIn(k, c)
        self.assertEqual(c["line_no"], 2)
        self.assertEqual(r["label"].lower(), "total due")
        self.assertEqual(r["excerpt"], "Total Due: $42.17")

    def test_to_minor(self):
        table = [("1,280", "JPY", 1280), ("42.17", "USD", 4217), ("42", "USD", 4200),
                 ("1,234,567", "JPY", 1234567), ("1280.00", "JPY", 1280),
                 ("1,2,80", "JPY", None), ("12.345.67", "USD", None), ("1234,567", "JPY", None)]
        for tok, cur, want in table:
            with self.subTest(tok=tok):
                self.assertEqual(P.to_minor(tok, cur)[0], want)

    def test_long_input_is_fast(self):
        import time
        t0 = time.monotonic()
        P.parse_amount("1," * 20000 + " 円\n" + "¥" + "9" * 50000)
        P.find_dates("2026-" * 20000)
        self.assertLess(time.monotonic() - t0, 2.0)


class TestDates(unittest.TestCase):
    def test_table(self):
        for text, roles, dt, tm, conf, flags in DATE_CASES:
            with self.subTest(text=text):
                r = P.pick_date(P.find_dates(text, REF), roles)
                self.assertEqual(r["date"], dt)
                self.assertEqual(r["time"], tm)
                self.assertEqual(r["confidence"], conf)
                for f in flags:
                    self.assertIn(f, r["flags"])

    def test_roles_in_one_line(self):
        c = P.find_dates("Renews on Dec 5, 2026. Cancel by Dec 4 to avoid charges.", REF)
        self.assertEqual([(x["role"], x["date"]) for x in c],
                         [("renewal", "2026-12-05"), ("cancel_by", "2026-12-04")])

    def test_due_date_label_is_due_not_issued(self):
        self.assertEqual(P.find_dates("Due date: 2026-12-08", REF)[0]["role"], "due")

    def test_inference_basis_recorded(self):
        c = P.find_dates("お支払期限 12月10日", REF)[0]
        self.assertIn("2026-11-28", c["basis"])
        self.assertIn("next occurrence", c["basis"])

    def test_no_reference_means_unknown_year(self):
        c = P.find_dates("お支払期限 12月10日", None)[0]
        self.assertIsNone(c["date"])
        self.assertIn("year_unknown", c["flags"])

    def test_leap_day_inference(self):
        self.assertEqual(P.infer_year(2, 29, P.date(2026, 11, 28), "future").isoformat(), "2028-02-29")


class TestTopLevel(unittest.TestCase):
    CASES = [
        ("Total: ¥500\n-----Original Message-----\nTotal: ¥9,999", "Total: ¥500"),
        ("Hi\n---------- Forwarded message ---------\nFrom: x\nTotal: ¥9,999", "Hi"),
        ("新しい内容\n-------- 転送メッセージ --------\n合計 ¥9,999", "新しい内容"),
        ("Total: ¥500\n\nOn Mon, Nov 23, 2026 Bob wrote:\n> Total: ¥9,999", "Total: ¥500"),
        ("Total: ¥500\n> quoted\nmore", "Total: ¥500"),
        ("no markers here\nTotal: ¥500", "no markers here\nTotal: ¥500"),
    ]

    def test_cut(self):
        for text, want in self.CASES:
            with self.subTest(text=text):
                self.assertEqual(P.top_level(text), want)

    def test_quoted_amount_not_extracted(self):
        text = "Thanks!\n-----Original Message-----\nTotal: ¥9,999"
        self.assertIsNone(P.parse_amount(P.top_level(text))["amount_minor"])
        self.assertEqual(P.parse_amount(text)["amount_minor"], 999900 // 100)


class TestFormatMoney(unittest.TestCase):
    def test_table(self):
        for args, want in [((6420, "JPY"), "¥6,420"), ((4217, "USD"), "$42.17"), ((-500, "JPY"), "-¥500"),
                           ((None, "JPY"), "?"), ((999, "EUR"), "€9.99"), ((100, "GBP"), "1.00 GBP")]:
            with self.subTest(args=args):
                self.assertEqual(P.format_money(*args), want)


class TestExcerpt(unittest.TestCase):
    def test_hygiene(self):
        self.assertEqual(P.safe_excerpt("振込先口座: 普通 7654321"), "[account details withheld]")
        self.assertEqual(P.safe_excerpt("Pay at https://evil.example.com/pay?x=1 now"), "Pay at [link] now")
        self.assertEqual(P.safe_excerpt("ref 123456789"), "ref [number]")
        self.assertEqual(P.safe_excerpt("期限 2026-11-29"), "期限 2026-11-29")
        self.assertEqual(len(P.safe_excerpt("x" * 500)), 120)


if __name__ == "__main__":
    unittest.main()
