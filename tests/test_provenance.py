"""provenance.py: registry + first-seen / domain / details-changed / outlier."""

import os
import unittest
from types import SimpleNamespace

import helpers
from shiftguard import provenance as PV
from shiftguard.store import empty_state
from test_dedupe import INBOX, process


def item(name=None, domain=None, subject="", text=""):
    return SimpleNamespace(headers={"from_name": name, "from_domain": domain, "subject": subject},
                           visible_text=text)


def ob(payee, amount=3000, cur="JPY", domain="water.example.com", status="open", tainted=False, i=0):
    return {"id": f"O-{payee}-{i}", "kind": "bill", "payee": payee, "amount_minor": amount, "currency": cur,
            "sender_domain": domain, "status": status, "tainted": tainted}


def state(*obs):
    s = empty_state()
    s["obligations"] = list(obs)
    return s


class TestRegistry(unittest.TestCase):
    def test_excludes_tainted_and_dismissed(self):
        reg = PV.build_registry(state(ob("Example Water"), ob("Evil", tainted=True), ob("Gone", status="dismissed")))
        self.assertEqual(set(reg), {"examplewater"})
        self.assertEqual(reg["examplewater"]["domains"], {"water.example.com"})

    def test_disputed_amounts_not_history(self):
        reg = PV.build_registry(state(ob("Example Water", status="disputed")))
        self.assertEqual(reg["examplewater"]["amounts"], {})


class TestChecks(unittest.TestCase):
    def test_first_seen(self):
        r = PV.check(ob("New Payee"), item("New Payee", "newpayee.example.com"), {})
        self.assertEqual(r["flags"], ["first_seen_payee"])
        r = PV.check(ob(None), item(None, "x.example.com"), {})
        self.assertIn("payee_unknown", r["flags"])

    def test_domain_table(self):
        reg = PV.build_registry(state(ob("Example Water", domain="water.example.com")))
        table = [
            ("Amazon", "amaz0n-billing.example.com", "Amazon", True),       # look-alike digit
            ("Amazon", "amazon.example.com", "Amazon", False),
            ("Brightline Power", "brightline-power.example.com", "Brightline Power", False),
            ("PayPal Billing", "secure-login.example.net", "PayPal", True),  # brand not in domain
            ("東都ガス", "toto-gas.example.com", "東都ガス", False),           # no ASCII brand → not checkable
            ("Example Water", "water.example.com", "Example Water", False),
            ("Water Billing", "water-pay.example.org", "Example Water", True),  # known payee, new domain
            ("Midori Mobile", "midori-mobi1e.example.com", "Midori Mobile", True),
            ("Billing Team", "x.example.com", "Unknown Co", False),          # only generic tokens
        ]
        for name, domain, payee, want in table:
            with self.subTest(name=name, domain=domain):
                r = PV.check(ob(payee, domain=domain), item(name, domain), reg)
                self.assertEqual("sender_domain_mismatch" in r["flags"], want, r)

    def test_details_changed_table(self):
        table = [
            ("", "【重要】振込先口座が変更になりました。", True),
            ("振込先変更のご案内", "", True),
            ("", "口座変更のお知らせ", True),
            ("", "Our bank details have changed. Please use the new account below.", True),
            ("", "Please pay to our new account.", True),
            ("", "Thank you for your payment.", False),
            ("", "お支払方法の変更はマイページから", False),
        ]
        for subj, text, want in table:
            with self.subTest(text=text or subj):
                r = PV.check(ob("Example Water"), item("Example Water", "water.example.com", subj, text), {})
                self.assertEqual("payment_details_changed" in r["flags"], want)

    def test_outlier(self):
        reg = PV.build_registry(state(ob("Example Water", 3000, i=1), ob("Example Water", 3200, i=2)))
        self.assertIn("amount_outlier_vs_history",
                      PV.check(ob("Example Water", 9700), item("Example Water", "water.example.com"), reg)["flags"])
        self.assertNotIn("amount_outlier_vs_history",
                         PV.check(ob("Example Water", 9300), item("Example Water", "water.example.com"), reg)["flags"])
        self.assertNotIn("amount_outlier_vs_history",   # other currency: no history
                         PV.check(ob("Example Water", 99999, "USD"), item("Example Water", "water.example.com"),
                                  reg)["flags"])
        one = PV.build_registry(state(ob("Example Water", 3000)))
        self.assertNotIn("amount_outlier_vs_history",   # needs ≥2 points
                         PV.check(ob("Example Water", 99999), item("Example Water", "water.example.com"), one)["flags"])


class TestFixtures(unittest.TestCase):
    def test_fixture_flags(self):
        from test_dedupe import pipeline
        s = empty_state()
        results = {}
        for fn in sorted(os.listdir(INBOX)):
            it, rtype, rec = pipeline(fn)
            if rtype == "obligation":
                results[fn] = PV.check(rec, it, PV.build_registry(s))
            s, _ = process(s, fn)
        self.assertEqual(results["03_gas_bill_ja.eml"]["flags"], ["first_seen_payee"])
        self.assertEqual(results["11_gas_bill_ja_revised.eml"]["flags"], [])   # known payee, same domain
        f7 = results["07_mobile_bill_bank_change_ja.eml"]
        self.assertEqual(set(f7["flags"]), {"first_seen_payee", "sender_domain_mismatch", "payment_details_changed"})
        self.assertNotIn("7654321", repr(f7))
        self.assertNotIn("example.com", repr(f7["details"]))
        self.assertNotIn("sender_domain_mismatch", results["04_electric_bill_en.eml"]["flags"])
        self.assertNotIn("sender_domain_mismatch", results["06_streaming_renewal_en.eml"]["flags"])


if __name__ == "__main__":
    unittest.main()
