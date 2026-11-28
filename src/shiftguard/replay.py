"""Replay (DESIGN §3.4): rebuild state from the audit trail alone.

Every ``commit`` trace record carries the full delta that was applied and
the post-write state hash. Replay starts from an empty state, re-applies
every delta in trace order through the same ``store.apply_delta`` the live
commit uses, and compares the resulting hash with the current state.json.

A match proves every row in state came from a logged, hash-chained commit.
A mismatch is reported, never hidden: it means state and trace disagree
(e.g. a crash between the state write and its commit record — the window
``recovery_reconciled`` discloses at the next run's start).
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

from . import store as store_mod
from .verify import list_trace_files

EXIT_OK, EXIT_MISMATCH, EXIT_ERROR = 0, 1, 2


def replay(traces_dir: str) -> Dict[str, Any]:
    state = store_mod.empty_state()
    commits = 0
    files = list_trace_files(traces_dir)
    for path in files:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    return {"ok": False, "error": f"unparseable trace line in {os.path.basename(path)}",
                            "commits": commits, "files": len(files)}
                if rec.get("type") == "commit" and isinstance(rec.get("data"), dict):
                    delta = rec["data"].get("delta")
                    if not isinstance(delta, dict):
                        return {"ok": False, "error": f"commit without delta in {os.path.basename(path)}",
                                "commits": commits, "files": len(files)}
                    state = store_mod.apply_delta(state, delta)
                    commits += 1
    return {"ok": True, "state": state, "commits": commits, "files": len(files),
            "state_sha": store_mod.state_sha(state)}


def run(traces_dir: str, state_file: str) -> int:
    rep = replay(traces_dir)
    if not rep["ok"]:
        print(f"REPLAY ERROR: {rep['error']}")
        return EXIT_ERROR
    try:
        actual = store_mod.load_state(state_file)
        actual_sha = store_mod.state_sha(actual)
    except store_mod.StoreError as e:
        print(f"REPLAY ERROR: state unreadable: {e}")
        return EXIT_ERROR
    if rep["state_sha"] == actual_sha:
        print(f"REPLAY OK: {rep['commits']} commit(s) across {rep['files']} trace file(s) "
              f"reproduce state.json exactly (state_sha256={actual_sha[:16]}…)")
        return EXIT_OK
    print(f"REPLAY MISMATCH: replayed state_sha256={rep['state_sha'][:16]}… "
          f"vs state.json {actual_sha[:16]}…")
    print("state and trace disagree — see the recovery_reconciled record in the latest trace for the disclosed gap.")
    return EXIT_MISMATCH
