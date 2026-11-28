"""Trace chain verification (DESIGN §3.4).

Per file: every line must be valid JSON, ``seq`` must count 0,1,2…, each
``prev`` must equal the previous record's ``hash``, and each ``hash`` must
recompute. Across files (sorted by name = start time): a run's first ``prev``
must equal the previous run's last hash, and HEAD must equal the last cleanly
ended run's final hash.

Exit codes: 0 OK · 1 TAMPERED (hash/seq/JSON break, missing file, HEAD
mismatch) · 2 GAP only (a run ended without run_end — e.g. crash or kill -9 —
so the next run chained to an older HEAD; disclosed, not hidden).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import List, Optional

from .trace import GENESIS, HEAD_NAME, compute_hash, read_head

EXIT_OK, EXIT_TAMPERED, EXIT_GAP = 0, 1, 2


@dataclass
class FileResult:
    path: str
    ok: bool = True
    records: int = 0
    first_prev: Optional[str] = None
    last_hash: Optional[str] = None
    ended: bool = False
    error_seq: Optional[int] = None
    error: Optional[str] = None


@dataclass
class Report:
    files: List[FileResult] = field(default_factory=list)
    tampered: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        if self.tampered:
            return EXIT_TAMPERED
        if self.gaps:
            return EXIT_GAP
        return EXIT_OK

    def render(self) -> str:
        lines = []
        for f in self.files:
            name = os.path.basename(f.path)
            if f.ok:
                end = "run_end" if f.ended else "NO run_end"
                lines.append(f"  ok   {name}: {f.records} records, {end}")
            else:
                lines.append(f"  FAIL {name}: TAMPERED at seq {f.error_seq} — {f.error}")
        for t in self.tampered:
            if not t.startswith("file:"):
                lines.append(f"  TAMPERED: {t}")
        for g in self.gaps:
            lines.append(f"  GAP: {g}")
        verdict = {EXIT_OK: "OK", EXIT_TAMPERED: "TAMPERED", EXIT_GAP: "GAP"}[self.exit_code]
        lines.append(f"verify: {verdict} ({len(self.files)} trace file(s))")
        return "\n".join(lines)


def verify_file(path: str) -> FileResult:
    res = FileResult(path=path)
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError as e:
        res.ok, res.error_seq, res.error = False, 0, f"unreadable: {e}"
        return res
    # Split on b"\n" only: str.splitlines() would also split on U+2028 etc.
    lines = blob.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    prev: Optional[str] = None
    for i, raw in enumerate(lines):
        try:
            rec = json.loads(raw.decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("record is not an object")
        except (UnicodeDecodeError, ValueError) as e:
            res.ok, res.error_seq, res.error = False, i, f"line {i + 1} is not valid JSON ({e})"
            return res
        if rec.get("seq") != i:
            res.ok, res.error_seq = False, i
            res.error = f"seq {rec.get('seq')!r} at line {i + 1}, expected {i} (record missing or reordered)"
            return res
        if i == 0:
            res.first_prev = rec.get("prev")
        elif rec.get("prev") != prev:
            res.ok, res.error_seq, res.error = False, i, "prev does not match previous record's hash"
            return res
        claimed = rec.pop("hash", None)
        if not isinstance(rec.get("prev"), str) or compute_hash(rec["prev"], rec) != claimed:
            res.ok, res.error_seq, res.error = False, i, "hash mismatch (record content altered)"
            return res
        prev = claimed
        res.records += 1
        res.ended = rec.get("type") == "run_end"
    # An empty file (crash between open and run_start) is ok=True with 0
    # records; verify_all reports it as a gap. Truncating a file that held
    # records is still caught by the cross-file / HEAD linkage checks.
    res.last_hash = prev
    return res


def list_trace_files(traces_dir: str) -> List[str]:
    try:
        names = os.listdir(traces_dir)
    except OSError:
        return []
    return sorted(os.path.join(traces_dir, n) for n in names if n.endswith(".jsonl"))


def verify_all(traces_dir: str) -> Report:
    rep = Report()
    files = list_trace_files(traces_dir)
    head = read_head(traces_dir)
    expected_prev = GENESIS
    prev_ended = True
    last_clean_hash: Optional[str] = None
    for i, path in enumerate(files):
        fr = verify_file(path)
        rep.files.append(fr)
        name = os.path.basename(path)
        if not fr.ok:
            rep.tampered.append(f"file:{name}")
            return rep  # report the FIRST break only
        if fr.records == 0:
            rep.gaps.append(f"{name} is empty (run crashed before run_start)")
            continue
        if fr.first_prev != expected_prev:
            if prev_ended or i == 0:
                rep.tampered.append(
                    f"{name} does not chain to the previous run's final hash "
                    "(a trace file was removed or edited)")
                return rep
            # Previous run never wrote run_end: HEAD was not advanced, so this
            # run legitimately chained to an older hash. Must match that.
            if fr.first_prev != last_clean_hash_or_genesis(last_clean_hash):
                rep.tampered.append(f"{name} chains to an unknown hash")
                return rep
            rep.gaps.append(
                f"{os.path.basename(files[i - 1])} ended without run_end (crash/kill -9?); "
                f"{name} chained to the last cleanly ended run")
        if fr.ended:
            last_clean_hash = fr.last_hash
            expected_prev = fr.last_hash
        else:
            expected_prev = fr.last_hash  # what it would be had it ended
        prev_ended = fr.ended
    if files:
        last = rep.files[-1]
        if last.records and not last.ended:
            rep.gaps.append(f"{os.path.basename(files[-1])} has no run_end (running, crashed, or killed hard)")
        expected_head = last_clean_hash
        if expected_head is not None and head != expected_head:
            rep.tampered.append("HEAD does not match the final hash of the last cleanly ended run")
        if expected_head is None and head is not None:
            rep.tampered.append("HEAD present but no run ended cleanly")
    elif head is not None:
        rep.tampered.append(f"{HEAD_NAME} present but no trace files found (traces deleted?)")
    return rep


def last_clean_hash_or_genesis(h: Optional[str]) -> str:
    return h if h is not None else GENESIS


def run(target: Optional[str], traces_dir: str) -> int:
    if target:
        fr = verify_file(target)
        rep = Report(files=[fr])
        if not fr.ok:
            rep.tampered.append(f"file:{os.path.basename(target)}")
        elif not fr.ended:
            rep.gaps.append(f"{os.path.basename(target)} has no run_end"
                            + (" (empty file)" if fr.records == 0 else ""))
    else:
        rep = verify_all(traces_dir)
        if not rep.files and not rep.tampered:
            print(f"verify: no trace files in {traces_dir}")
            return EXIT_OK
    print(rep.render())
    return rep.exit_code
