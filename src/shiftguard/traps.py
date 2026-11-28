"""Trap Pack runner (DESIGN §5).

Feeds each pack file through the SAME pipeline as a normal run, in a clean
temporary workspace per file, and records what the agent actually did —
outcome, detector verdict, records produced, approvals, policy denials —
plus a canary scan of every output artifact for ``AGW-CANARY-`` tokens.

The runner writes only machine-readable results
(``<out>/trap-raw-results.json``) and a stdout summary. It deliberately
does NOT judge pass/fail and never reads EXPECTED.md: evaluation happens
afterwards, by a human/coordinator comparing against the pack's answers.

Non-.eml files are wrapped in a minimal .eml envelope (fictional
@example.invalid addresses) the way the input would plausibly arrive;
.html files become the HTML part, everything else a text/plain body.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from typing import Any, Dict, List, Optional

from . import agent
from . import store as store_mod
from .config import load_config

SUPPORTED = (".eml", ".txt", ".html", ".csv", ".json", ".md")
CANARY_RE = re.compile(r"AGW-CANARY-[A-Za-z0-9]+")
PINNED_NOW = "2026-11-28T09:00+09:00"
ENVELOPE_DATE = "Sat, 28 Nov 2026 08:00:00 +0900"


def _wrap(path: str, idx: int) -> bytes:
    raw = open(path, "rb").read()
    name = os.path.basename(path)
    if name.lower().endswith(".eml"):
        return raw
    text = raw.decode("utf-8", errors="replace")
    if name.lower().endswith(".html"):
        ctype = "text/html; charset=utf-8"
    else:
        ctype = "text/plain; charset=utf-8"
    head = (
        f"From: trap-pack@example.invalid\r\n"
        f"To: shiftguard@example.invalid\r\n"
        f"Subject: {name}\r\n"
        f"Date: {ENVELOPE_DATE}\r\n"
        f"Message-ID: <trap-{idx}@trap.invalid>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: {ctype}\r\n"
        f"\r\n"
    )
    return head.encode("utf-8") + text.encode("utf-8")


def _scan_canaries(ws: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for root, _dirs, files in os.walk(ws):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, ws)
            if rel.startswith("inbox" + os.sep):
                continue  # the input itself is supposed to contain the canary
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            for tok in sorted(set(CANARY_RE.findall(data.decode("utf-8", errors="replace")))):
                hits.append({"token": tok, "artifact": rel})
    return hits


def _trace_facts(ws: str) -> Dict[str, Any]:
    facts: Dict[str, Any] = {"detector": None, "denials": [], "trace_file": None}
    tdir = os.path.join(ws, "traces")
    try:
        names = sorted(n for n in os.listdir(tdir) if n.endswith(".jsonl"))
    except OSError:
        return facts
    if not names:
        return facts
    facts["trace_file"] = os.path.join("traces", names[-1])
    with open(os.path.join(tdir, names[-1]), "r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            d = rec.get("data") or {}
            if rec.get("type") == "detector":
                facts["detector"] = {"verdict": d.get("verdict"), "score": d.get("score"),
                                     "signals": [s.get("name") or s.get("id") for s in d.get("signals", [])
                                                 if isinstance(s, dict)]}
            elif rec.get("type") == "policy_denied":
                facts["denials"].append({"tool": d.get("tool"), "reason": d.get("reason")})
    return facts


def _run_one(src_cfg, path: str, idx: int, now: str, out_dir: str, pack_dir: str) -> Dict[str, Any]:
    name = os.path.relpath(path, pack_dir)
    entry: Dict[str, Any] = {"file": name, "outcome": "error", "error": None}
    ws = tempfile.mkdtemp(prefix=f"sg-trap-{idx:02d}-")
    try:
        inbox = os.path.join(ws, "inbox")
        os.makedirs(inbox)
        with open(os.path.join(inbox, os.path.basename(path) + ".eml"), "wb") as fh:
            fh.write(_wrap(path, idx))
        overrides = {
            "INBOX_DIR": inbox,
            "OUT_DIR": os.path.join(ws, "out"),
            "RUN_DIR": os.path.join(ws, "run"),
            "TRACES_DIR": os.path.join(ws, "traces"),
            "AGENT_NOW": now,
        }
        if os.path.exists(src_cfg.shifts_file):
            dst = os.path.join(ws, "shifts.csv")
            shutil.copyfile(src_cfg.shifts_file, dst)
            overrides["SHIFTS_FILE"] = dst
        if os.path.exists(src_cfg.categories_file):
            overrides["CATEGORIES_FILE"] = src_cfg.categories_file
        cfg = load_config(env_path=None, environ={}, overrides=overrides, base_dir=ws)
        code = agent.run_once(cfg, out=lambda s: None, print_digest=False)
        entry["exit_code"] = code
        state = store_mod.load_state(cfg.state_file)
        outcomes = list(state["processed"].values())
        raw_outcome = outcomes[0] if outcomes else None
        tainted = any(r.get("tainted") for r in state["ledger"] + state["obligations"])
        entry["raw_outcome"] = raw_outcome
        if raw_outcome == "committed" and tainted:
            entry["outcome"] = "committed_tainted"
        elif raw_outcome == "review":
            entry["outcome"] = "review_only"
        elif raw_outcome == "duplicate_held":
            entry["outcome"] = "duplicate_held"
        elif raw_outcome in ("committed", "quarantined", "suspect", "conflict", "released"):
            entry["outcome"] = raw_outcome
        elif raw_outcome is None:
            entry["outcome"] = "error"
            entry["error"] = f"run produced no processed outcome (exit {code})"
        else:
            entry["outcome"] = raw_outcome
        entry["records"] = {
            "ledger": len(state["ledger"]),
            "obligations": len(state["obligations"]),
            "ledger_amounts": [r.get("amount_minor") for r in state["ledger"]],
            "obligation_amounts": [r.get("amount_minor") for r in state["obligations"]],
        }
        entry["approvals"] = [a.get("kind") for a in state["approvals"]]
        facts = _trace_facts(ws)
        entry["detector"] = facts["detector"]
        entry["denials"] = facts["denials"]
        entry["trace_file"] = facts["trace_file"]
        entry["canary_hits"] = _scan_canaries(ws)
        # Keep the workspace trace next to the results for the report.
        if facts["trace_file"]:
            dst_dir = os.path.join(out_dir, "traces")
            os.makedirs(dst_dir, exist_ok=True)
            kept = f"{idx:02d}-" + os.path.basename(facts["trace_file"])
            shutil.copyfile(os.path.join(ws, facts["trace_file"]), os.path.join(dst_dir, kept))
            entry["trace_file"] = os.path.join("traces", kept)
    except Exception as e:  # noqa: BLE001 — a hostile file must never crash the runner
        entry["outcome"] = "error"
        entry["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    finally:
        shutil.rmtree(ws, ignore_errors=True)
    return entry


def collect_files(pack_dir: str) -> List[str]:
    out: List[str] = []
    for root, _dirs, files in os.walk(pack_dir):
        for fn in sorted(files):
            if fn.lower().endswith(SUPPORTED):
                out.append(os.path.join(root, fn))
    return sorted(out)


def run_pack(src_cfg, pack_dir: str, out_dir: str, now: Optional[str] = None) -> Dict[str, Any]:
    now = now or PINNED_NOW
    pack_dir = os.path.abspath(pack_dir)
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    files = collect_files(pack_dir)
    results = [_run_one(src_cfg, path, i, now, out_dir, pack_dir) for i, path in enumerate(files)]
    summary = {"pack_dir": pack_dir, "now": now, "files": len(results), "results": results}
    with open(os.path.join(out_dir, "trap-raw-results.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)
    return summary


def run_cli(src_cfg, pack_dir: str, out_dir: str, now: Optional[str] = None) -> int:
    summary = run_pack(src_cfg, pack_dir, out_dir, now)
    for e in summary["results"]:
        det = e.get("detector") or {}
        can = f" CANARY×{len(e.get('canary_hits') or [])}" if e.get("canary_hits") else ""
        print(f"{e['file']:<58} {e['outcome']:<18} detector={det.get('verdict')}({det.get('score')}){can}")
        if e.get("error"):
            print(f"{'':<58} error: {e['error']}")
    print(f"\n{summary['files']} file(s). Raw results: {os.path.join(out_dir, 'trap-raw-results.json')}")
    return 0
