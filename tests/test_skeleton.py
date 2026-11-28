import io
import os
import unittest
from contextlib import redirect_stdout
from datetime import timedelta

import helpers
from shiftguard import cli, models
from shiftguard.clock import Clock
from shiftguard.config import ConfigError, load_config, parse_env_file


class TestConfig(unittest.TestCase):
    def test_defaults(self):
        cfg = load_config(env_path=None, environ={}, base_dir="/x")
        self.assertEqual(cfg.inbox_dir, "/x/fixtures/inbox")
        self.assertEqual(cfg.default_currency, "JPY")
        self.assertEqual(cfg.tz.utcoffset(None), timedelta(hours=9))
        self.assertEqual((cfg.max_items, cfg.max_tool_calls, cfg.max_item_bytes), (500, 2000, 512000))
        self.assertIsNone(cfg.agent_now)

    def test_env_file_parsing(self):
        env = parse_env_file('# c\nexport A=1\nB="two words"\nC=x # tail\nbad line\nD=\n')
        self.assertEqual(env, {"A": "1", "B": "two words", "C": "x", "D": ""})

    def test_precedence_env_over_file(self):
        tmp = helpers.tempdir(self)
        p = os.path.join(tmp, ".env")
        with open(p, "w") as fh:
            fh.write("DEFAULT_CURRENCY=usd\nMAX_ITEMS=7\n")
        cfg = load_config(env_path=p, environ={"MAX_ITEMS": "9"}, base_dir=tmp)
        self.assertEqual(cfg.default_currency, "USD")
        self.assertEqual(cfg.max_items, 9)

    def test_invalid_values(self):
        for k, v in [("MAX_ITEMS", "0"), ("MAX_ITEMS", "x"), ("TZ_OFFSET", "JST"), ("DEFAULT_CURRENCY", "YEN!")]:
            with self.assertRaises(ConfigError, msg=k):
                load_config(env_path=None, environ={k: v})


class TestClock(unittest.TestCase):
    def test_pinned(self):
        cfg = load_config(env_path=None, environ={"AGENT_NOW": "2026-11-28T09:00+09:00"})
        c = Clock.from_config(cfg)
        self.assertTrue(c.pinned)
        self.assertEqual(c.now().isoformat(), "2026-11-28T09:00:00+09:00")
        self.assertEqual(c.now(), c.now())

    def test_naive_and_utc(self):
        cfg = load_config(env_path=None, environ={})
        self.assertEqual(Clock(cfg.tz, "2026-11-28T00:00Z").now().hour, 9)
        self.assertEqual(Clock(cfg.tz, "2026-11-28T09:00").now().utcoffset(), timedelta(hours=9))
        self.assertFalse(Clock(cfg.tz).pinned)
        self.assertEqual(Clock(cfg.tz).now().utcoffset(), timedelta(hours=9))


class TestModels(unittest.TestCase):
    def test_roundtrip(self):
        o = models.Obligation(id="o1", source_sha="a" * 64, kind="bill", amount_minor=6420,
                              currency="JPY", flags=["x"])
        d = o.to_dict()
        d["future_field"] = 1
        self.assertEqual(models.Obligation.from_dict(d), o)
        for cls, kw in [(models.LedgerEntry, {"id": "l", "source_sha": "s"}),
                        (models.ApprovalItem, {"id": "a", "kind": "k", "title": "t", "reason": "r"}),
                        (models.Proposal, {"id": "p", "action": "record_note"}),
                        (models.NormalizedItem, {"sha256": "s"}),
                        (models.Item, {"name": "n", "path": "p", "size": 1})]:
            x = cls(**kw)
            self.assertEqual(cls.from_dict(x.to_dict()), x)

    def test_unknown_amount_is_none(self):
        self.assertIsNone(models.LedgerEntry(id="l", source_sha="s").amount_minor)


class TestCLI(unittest.TestCase):
    def test_help(self):
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            cli.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        for cmd in ("run", "watch", "stop", "resume", "status", "monitor", "verify",
                    "replay", "traps", "demo", "decide"):
            self.assertIn(cmd, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
