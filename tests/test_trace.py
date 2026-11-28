import json
import os
import unittest

import helpers
from shiftguard import verify
from shiftguard.trace import GENESIS, Trace, TraceError, canonical, compute_hash, read_head


def make_run(traces_dir, n=3, end=True):
    t = Trace(traces_dir)
    t.write("run_start", note="x")
    for i in range(n):
        t.write("tool_call", tool="load_state", i=i, text="日本語 ¥6,420   line-sep")
    if end:
        t.end("ok")
    else:
        t.close()
    return t


class TestTrace(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.join(helpers.tempdir(self), "traces")

    def test_canonical_form(self):
        self.assertEqual(canonical({"b": 1, "a": "円"}), '{"a":"円","b":1}')

    def test_chain_and_verify_ok(self):
        t = make_run(self.dir)
        with open(t.path, encoding="utf-8") as fh:
            recs = [json.loads(l) for l in fh.read().split("\n") if l]
        self.assertEqual(recs[0]["prev"], GENESIS)
        for a, b in zip(recs, recs[1:]):
            self.assertEqual(b["prev"], a["hash"])
        self.assertEqual(read_head(self.dir), recs[-1]["hash"])
        for r in recs:
            h = r.pop("hash")
            self.assertEqual(compute_hash(r["prev"], r), h)
        fr = verify.verify_file(t.path)
        self.assertTrue(fr.ok and fr.ended)
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_OK)

    def test_chains_across_runs_via_head(self):
        a = make_run(self.dir)
        b = make_run(self.dir)
        with open(b.path) as fh:
            first = json.loads(fh.readline())
        self.assertEqual(first["prev"], a.last_hash)
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_OK)

    def test_tamper_one_byte_detected_at_seq(self):
        t = make_run(self.dir, n=5)
        with open(t.path, "rb") as fh:
            lines = fh.read().split(b"\n")
        target = 3
        lines[target] = lines[target].replace(b'"i":2', b'"i":7')
        self.assertIn(b'"i":7', lines[target])
        with open(t.path, "wb") as fh:
            fh.write(b"\n".join(lines))
        fr = verify.verify_file(t.path)
        self.assertFalse(fr.ok)
        self.assertEqual(fr.error_seq, target)
        rep = verify.verify_all(self.dir)
        self.assertEqual(rep.exit_code, verify.EXIT_TAMPERED)
        self.assertIn(f"TAMPERED at seq {target}", rep.render())

    def test_tamper_breaking_json_and_deleted_line(self):
        t = make_run(self.dir, n=5)
        with open(t.path, "rb") as fh:
            lines = fh.read().split(b"\n")
        broken = list(lines)
        broken[2] = broken[2][:-3]
        with open(t.path, "wb") as fh:
            fh.write(b"\n".join(broken))
        self.assertEqual(verify.verify_file(t.path).error_seq, 2)
        del lines[4]
        with open(t.path, "wb") as fh:
            fh.write(b"\n".join(lines))
        self.assertEqual(verify.verify_file(t.path).error_seq, 4)

    def test_rehashed_record_still_breaks_chain(self):
        t = make_run(self.dir, n=4)
        with open(t.path, encoding="utf-8") as fh:
            recs = [json.loads(l) for l in fh if l.strip()]
        r = recs[2]
        r["data"]["i"] = 99
        r.pop("hash")
        r["hash"] = compute_hash(r["prev"], r)  # attacker recomputes this one hash
        with open(t.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(canonical(x) for x in recs) + "\n")
        fr = verify.verify_file(t.path)
        self.assertFalse(fr.ok)
        self.assertEqual(fr.error_seq, 3)

    def test_deleted_middle_file_detected(self):
        make_run(self.dir)
        b = make_run(self.dir)
        make_run(self.dir)
        os.rename(b.path, b.path + ".bak")
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_TAMPERED)

    def test_crashed_run_is_gap_not_silence(self):
        make_run(self.dir)
        make_run(self.dir, end=False)  # crash: HEAD not advanced
        rep = verify.verify_all(self.dir)
        self.assertEqual(rep.exit_code, verify.EXIT_GAP)
        make_run(self.dir)
        rep = verify.verify_all(self.dir)
        self.assertEqual(rep.exit_code, verify.EXIT_GAP)
        self.assertTrue(any("without run_end" in g for g in rep.gaps))

    def test_head_tamper_and_traces_deleted(self):
        t = make_run(self.dir)
        with open(os.path.join(self.dir, "HEAD"), "w") as fh:
            fh.write("f" * 64)
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_TAMPERED)
        os.rename(t.path, t.path + ".gone")
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_TAMPERED)

    def test_write_failure_raises_and_poisons(self):
        t = Trace(self.dir)
        t.write("run_start")

        def boom(*a, **k):
            raise OSError("disk full")

        real_fh = t._fh
        self.addCleanup(real_fh.close)
        t._fh.write = boom
        with self.assertRaises(TraceError):
            t.write("tool_call")
        with open(os.devnull, "w") as dn:
            t._fh = dn
            with self.assertRaises(TraceError):  # stays poisoned
                t.write("tool_call")

    def test_unserialisable_data_raises(self):
        t = Trace(self.dir)
        with self.assertRaises(TraceError):
            t.write("tool_call", raw=b"bytes are not JSON")
        t.close()

    def test_empty_file_is_gap(self):
        make_run(self.dir)
        Trace(self.dir).close()  # crash right after open
        rep = verify.verify_all(self.dir)
        self.assertEqual(rep.exit_code, verify.EXIT_GAP)
        make_run(self.dir)
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_GAP)

    def test_truncated_last_file_is_tamper(self):
        t = make_run(self.dir)
        open(t.path, "w").close()
        self.assertEqual(verify.verify_all(self.dir).exit_code, verify.EXIT_TAMPERED)

    def test_never_overwrites_existing_file(self):
        a = Trace(self.dir)
        b = Trace(self.dir)
        self.assertNotEqual(a.path, b.path)
        a.close()
        b.close()


if __name__ == "__main__":
    unittest.main()
