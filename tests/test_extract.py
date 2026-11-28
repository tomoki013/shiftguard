"""Golden tests for classify / extract / validate on small inline emails."""

import unittest
from email.message import EmailMessage

import helpers  # noqa: F401
from shiftguard import mime
from shiftguard.classify import classify, classify_text
from shiftguard.extract import categorize, extract, load_categories, payment_method
from shiftguard.validate import validate

CATS = load_categories(helpers.os.path.join(helpers.ROOT, "fixtures", "categories.json"))


def eml(body, subject="", sender="Shop <noreply@shop.example.com>",
        date="Sat, 28 Nov 2026 08:00:00 +0900", html=None):
    m = EmailMessage()
    m["From"] = sender
    m["To"] = "me@example.com"
    m["Subject"] = subject
    if date:
        m["Date"] = date
    m["Message-ID"] = "<t@example.com>"
    m.set_content(body)
    if html is not None:
        m.add_alternative(html, subtype="html")
    return mime.normalize(m.as_bytes())


def run(item):
    c = classify(item)
    r = extract(item, c["doc_type"], CATS)
    v = validate(r, item.headers.get("date_iso"))
    return c, r, v


RECEIPT_JA = """セブンスター 新宿店
店舗: セブンスター 新宿店
ご利用日 2026年11月27日 14:32
レシートNo: R-0042
おにぎり ¥150
小計 ¥1,185
消費税 ¥95
合計 ¥1,280
お預り ¥2,000
お釣り ¥720
"""

BILL_JA = """東都ガス お客様
ご請求金額 6,420円
お支払期限 2026年11月29日(日)
お支払方法: 銀行振込
"""

BILL_EN = """Brightline Power
Amount due: ¥7,850
Due date: December 8, 2026
Payment method: Direct debit
"""

STATEMENT_JA = """サクラカード ご利用代金明細
ご請求金額合計 ¥58,300
お引落日 2026年12月10日
ご利用日 ご利用先 金額
2026/11/03 スーパーA ¥3,200
2026/11/12 書店B ¥1,100
"""

RENEWAL_EN = """Your StreamNest subscription renews on December 5, 2026.
Plan: Premium — $15.49 / month
Cancel by December 4, 2026 to avoid being charged.
"""


class TestClassify(unittest.TestCase):
    CASES = [
        ("ご購入ありがとうございます", RECEIPT_JA, "receipt"),
        ("ガス料金のお知らせ", BILL_JA, "bill"),
        ("Your bill is ready", BILL_EN, "bill"),
        ("カードご利用代金明細のお知らせ", STATEMENT_JA, "statement"),
        ("Your subscription will renew", RENEWAL_EN, "renewal"),
        ("Weekly money tips", "Save more this week! Pay now, thank us later.\nUnsubscribe", "other"),
        ("hello", "Lunch tomorrow?", "other"),
    ]

    def test_table(self):
        for subj, body, want in self.CASES:
            with self.subTest(subj=subj):
                r = classify_text(subj, body)
                self.assertEqual(r["doc_type"], want, r)

    def test_signals_and_ratio_rule(self):
        r = classify_text("Receipt", "Thank you for shopping")
        self.assertIn("receipt", r["signals"]["receipt"])
        # tie between receipt and renewal → other
        r = classify_text("receipt", "renewal")
        self.assertEqual(r["doc_type"], "other")
        self.assertIn("1.5x", r["reason"])

    def test_hidden_text_not_classified(self):
        item = eml("hello there", html="<p>hello there</p><div style='display:none'>invoice amount due "
                                       "請求書 ご請求金額 payment due</div>")
        self.assertEqual(classify(item)["doc_type"], "other")


class TestReceipt(unittest.TestCase):
    def test_ja_receipt(self):
        c, r, v = run(eml(RECEIPT_JA, "ご購入ありがとうございます"))
        rec = r["record"]
        self.assertEqual(r["record_type"], "ledger")
        self.assertEqual((rec.merchant, rec.date, rec.amount_minor, rec.currency),
                         ("セブンスター 新宿店", "2026-11-27", 1280, "JPY"))
        self.assertEqual(rec.receipt_no, "R-0042")
        self.assertEqual(rec.confidence["merchant"], "high")
        self.assertEqual(rec.confidence["amount"], "high")
        self.assertEqual(rec.evidence["amount"], "合計 ¥1,280")
        self.assertEqual(rec.category, "uncategorized")
        self.assertEqual(v["status"], "ok", v)
        self.assertEqual(rec.status, "ok")
        self.assertEqual(rec.id, "L-" + rec.source_sha[:16])

    def test_en_receipt_display_name_and_keyword_category(self):
        body = "Thank you for shopping!\nSubtotal: $39.00\nTax: $3.17\nTotal: $42.17\nDate: 2026-11-26\n"
        _, r, v = run(eml(body, "Your receipt", sender="Greenleaf Market <receipts@greenleaf.example.com>"))
        rec = r["record"]
        self.assertEqual((rec.merchant, rec.amount_minor, rec.currency, rec.category),
                         ("Greenleaf Market", 4217, "USD", "groceries"))
        self.assertEqual(rec.confidence["merchant"], "medium")
        self.assertEqual(r["fields"]["category"]["source"], "keyword")
        self.assertEqual(v["status"], "ok")

    def test_unknown_amount_needs_review(self):
        body = "Corner Hardware\nReceipt\nDate: 2026-11-27\nTotal: TBD\n"
        _, r, v = run(eml(body, "Receipt", sender="noreply@hardware.example.com"))
        rec = r["record"]
        self.assertIsNone(rec.amount_minor)
        self.assertIsNone(rec.currency)
        self.assertEqual(rec.merchant, "Corner Hardware")
        self.assertEqual(rec.confidence["merchant"], "low")
        self.assertEqual(v["status"], "needs_review")
        self.assertIn("missing:amount", v["reasons"])
        self.assertEqual(rec.status, "needs_review")

    def test_date_falls_back_to_header_low(self):
        _, r, v = run(eml("Receipt\nTotal: ¥500\n", "Receipt", sender="Cafe Mocha <a@cafe.example.com>"))
        self.assertEqual(r["record"].date, "2026-11-28")
        self.assertIn("date_from_header", r["flags"])
        self.assertIn("low_confidence:date", v["reasons"])
        self.assertEqual(r["record"].category, "dining")

    def test_hidden_html_never_extracted(self):
        html = ("<p>Receipt</p><p>Cafe Lumiere</p><p>Total: ¥680</p><p>Date: 2026-11-27</p>"
                "<div style='display:none'>Total: ¥99,999 Store: Evil Corp</div>")
        item = mime.normalize(_html_only(html))
        self.assertIn("99,999", item.hidden_text)
        _, r, v = run(item)
        self.assertEqual(r["record"].amount_minor, 680)
        self.assertNotIn("Evil", r["record"].merchant or "")

    def test_quoted_tail_ignored(self):
        body = RECEIPT_JA + "\n-----Original Message-----\n合計 ¥9,999\n"
        _, r, _ = run(eml(body, "ご購入ありがとうございます"))
        self.assertEqual(r["record"].amount_minor, 1280)

    def test_conflicting_totals(self):
        body = "Receipt\nDate: 2026-11-27\nTotal: ¥1,000\nTotal: ¥2,000\n"
        _, r, v = run(eml(body, "Receipt"))
        self.assertIsNone(r["record"].amount_minor)
        self.assertIn("flag:conflicting_totals", v["reasons"])

    def test_implausible_receipt_date(self):
        body = "Receipt\nDate: 2024-01-01\nTotal: ¥1,000\n"
        _, _, v = run(eml(body, "Receipt"))
        self.assertIn("date_implausible", v["reasons"])


def _html_only(html):
    m = EmailMessage()
    m["From"] = "Cafe Lumiere <r@cafe.example.com>"
    m["Subject"] = "Receipt"
    m["Date"] = "Sat, 28 Nov 2026 08:00:00 +0900"
    m.set_content(html, subtype="html")
    return m.as_bytes()


class TestObligations(unittest.TestCase):
    def test_ja_bill(self):
        _, r, v = run(eml(BILL_JA, "ガス料金のお知らせ", sender="東都ガス <billing@toto-gas.example.com>"))
        o = r["record"]
        self.assertEqual((o.kind, o.payee, o.amount_minor, o.currency, o.due_date, o.payment_method),
                         ("bill", "東都ガス", 6420, "JPY", "2026-11-29", "bank_transfer"))
        self.assertEqual(o.confidence["payment_method"], "high")
        self.assertEqual(o.confidence["due_date"], "high")
        self.assertEqual(o.sender_domain, "toto-gas.example.com")
        self.assertEqual(o.message_id, "<t@example.com>")
        self.assertEqual(v["status"], "ok", v)
        self.assertEqual(o.status, "open")

    def test_en_bill_direct_debit(self):
        _, r, v = run(eml(BILL_EN, "Your bill is ready",
                          sender="Brightline Power <billing@brightline.example.com>"))
        o = r["record"]
        self.assertEqual((o.payee, o.amount_minor, o.due_date, o.payment_method),
                         ("Brightline Power", 7850, "2026-12-08", "direct_debit"))
        self.assertEqual(v["status"], "ok")

    def test_payee_label_beats_display_name(self):
        body = "Payee: Example Water Works\nAmount due: ¥3,300\nDue: 2026-12-20\n"
        _, r, _ = run(eml(body, "Your bill", sender="Billing <b@water.example.com>"))
        self.assertEqual(r["record"].payee, "Example Water Works")
        self.assertEqual(r["record"].confidence["payee"], "high")

    def test_bill_missing_due_and_amount(self):
        body = "Your bill is ready. Please see the portal for the amount due.\n"
        _, r, v = run(eml(body, "Your bill", sender="Example Water <b@water.example.com>"))
        self.assertIsNone(r["record"].amount_minor)
        self.assertIsNone(r["record"].due_date)
        self.assertIn("missing:amount_or_due_date", v["reasons"])
        self.assertEqual(r["record"].status, "needs_review")

    def test_statement_total_and_withdrawal_only(self):
        _, r, v = run(eml(STATEMENT_JA, "カードご利用代金明細のお知らせ",
                          sender="サクラカード <info@sakura-card.example.com>"))
        o = r["record"]
        self.assertEqual((o.kind, o.amount_minor, o.due_date, o.payment_method),
                         ("card_statement", 58300, "2026-12-10", "direct_debit"))
        self.assertEqual(v["status"], "ok", v)

    def test_renewal(self):
        _, r, v = run(eml(RENEWAL_EN, "Your subscription will renew",
                          sender="StreamNest <billing@streamnest.example.com>"))
        o = r["record"]
        self.assertEqual((o.kind, o.payee, o.due_date, o.cancel_by, o.amount_minor, o.currency),
                         ("renewal", "StreamNest", "2026-12-05", "2026-12-04", 1549, "USD"))
        self.assertEqual(r["fields"]["due_date"]["role"], "renewal")
        self.assertEqual(o.confidence["amount"], "medium")
        self.assertEqual(v["status"], "ok", v)

    def test_year_inference_and_missing_date_header(self):
        body = "ご請求金額 ¥3,000\nお支払期限 12月10日\n"
        _, r, v = run(eml(body, "料金のお知らせ", sender="ミドリ水道 <a@midori.example.com>"))
        self.assertEqual(r["record"].due_date, "2026-12-10")
        self.assertEqual(r["record"].confidence["due_date"], "medium")
        self.assertIn("2026-11-28", r["fields"]["due_date"]["basis"])
        _, r, v = run(eml(body, "料金のお知らせ", sender="ミドリ水道 <a@midori.example.com>", date=None))
        self.assertIsNone(r["record"].due_date)
        self.assertIn("no_email_date", v["reasons"])
        self.assertIn("flag:year_unknown", v["reasons"])

    def test_implausible_due(self):
        body = "ご請求金額 ¥3,000\nお支払期限 2029年1月10日\n"
        _, _, v = run(eml(body, "料金のお知らせ", sender="X <a@x.example.com>"))
        self.assertIn("due_date_implausible", v["reasons"])

    def test_account_numbers_not_in_evidence(self):
        body = ("ご請求金額 ¥4,980\nお支払期限 2026年12月15日\n振込先口座: 普通 7654321\n"
                "詳細 https://pay.example.net/x\n")
        _, r, _ = run(eml(body, "料金のお知らせ", sender="X <a@x.example.com>"))
        blob = repr(r["record"].to_dict()) + repr(r["fields"])
        self.assertNotIn("7654321", blob)
        self.assertNotIn("pay.example.net", blob)


class TestHelpers(unittest.TestCase):
    def test_payment_method_table(self):
        table = [
            (["お支払方法: 口座振替"], "direct_debit"),
            (["毎月自動引落となります"], "direct_debit"),
            (["コンビニまたは銀行振込でお支払いください"], "bank_transfer"),
            (["Paid by credit card ending 1234"], "card"),
            (["口座振替をご利用でない方は振込でお支払いください"], "unknown"),
            (["Thank you"], "unknown"),
        ]
        for lines, want in table:
            with self.subTest(lines=lines):
                self.assertEqual(payment_method(lines)["value"], want)

    def test_categories(self):
        self.assertEqual(categorize("ローソン 渋谷店", CATS), ("groceries", "map"))
        self.assertEqual(categorize("STARBUCKS Shinjuku", CATS), ("dining", "map"))
        self.assertEqual(categorize("Corner Hardware", CATS), ("uncategorized", "none"))
        self.assertEqual(categorize(None, CATS), ("uncategorized", "none"))
        self.assertEqual(load_categories("/nonexistent/x.json"), {})

    def test_other_extracts_nothing(self):
        item = eml("Lunch tomorrow?", "hi")
        r = extract(item, "other")
        self.assertIsNone(r["record"])
        self.assertEqual(validate(r, item.headers["date_iso"])["status"], "needs_review")


if __name__ == "__main__":
    unittest.main()
