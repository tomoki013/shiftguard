"""ShiftGuard command line.

Exit codes: 0 ok · 1 error/tamper · 2 not implemented / usage / warning ·
3 killed or STOP latched · 4 another run holds the lock · 5 trace failure.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from typing import List, Optional

from . import __version__, agent, killswitch, sources, tools, verify
from . import status as status_mod
from . import store as store_mod
from .clock import Clock, iso
from .config import ConfigError, load_config

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NYI = 2
EXIT_KILLED = 3
EXIT_LOCKED = 4
EXIT_TRACE = 5


def _nyi(name: str) -> int:
    print(f"{name}: not yet implemented")
    return EXIT_NYI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shiftguard.py",
        description="ShiftGuard — unattended life-admin agent for shift workers. "
        "It cannot send, pay, or delete.",
    )
    p.add_argument("--version", action="version", version=f"ShiftGuard {__version__}")
    p.add_argument("--env", default=".env", help="path to .env file (default: .env)")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    sp = sub.add_parser("run", help="process the inbox once, unattended")
    sp.add_argument("--as-of", help="pin the business clock (ISO datetime)")
    sp.add_argument("--pace", type=float, default=0.0, help="demo delay between items, seconds")

    sp = sub.add_parser("watch", help="poll the inbox and run on change")
    sp.add_argument("--interval", type=float, default=None, help="seconds (default POLL_SECONDS=30)")
    sp.add_argument("--as-of")
    sp.add_argument("--pace", type=float, default=0.0)

    sp = sub.add_parser("stop", help="latch the kill switch (writes run/STOP)")
    sp.add_argument("--reason", default="operator stop")

    sub.add_parser("resume", help="clear the STOP latch (human only)")

    sp = sub.add_parser("status", help="show latch + current run status")
    sp.add_argument("--watch", action="store_true", help="refresh every second")
    sp.add_argument("--json", action="store_true", help="raw status JSON")

    sp = sub.add_parser("monitor", help="serve the localhost monitor page")
    sp.add_argument("--port", type=int, default=None)

    sp = sub.add_parser("verify", help="verify the trace hash chain")
    sp.add_argument("path", nargs="?", help="a single trace file (default: all in TRACES_DIR)")

    sub.add_parser("replay", help="re-apply commit deltas and compare state hash")
    sp = sub.add_parser("traps", help="run a Trap Pack directory and write raw results")
    sp.add_argument("--pack", required=True, help="directory of trap input files")
    sp.add_argument("--out", default="tests/trap-pack", help="results directory (default: tests/trap-pack)")
    sp.add_argument("--now", default=None, help="pin the clock (ISO datetime)")
    sp = sub.add_parser("demo", help="scripted demo run on the sample fixtures")
    sp.add_argument("--pace", type=float, default=0.8, help="delay between items, seconds")

    sp = sub.add_parser("decide", help="record a human decision on an approval item")
    sp.add_argument("args", nargs="*")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(env_path=args.env)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_ERROR
    handler = COMMANDS.get(args.command)
    if handler is None:
        return _nyi(args.command)
    return handler(cfg, args)


# ---------------------------------------------------------------- safety core
def cmd_stop(cfg, args) -> int:
    info = killswitch.stop(cfg.run_dir, args.reason, tz=cfg.tz)
    if info.get("already"):
        print(f"STOP already latched since {info['ts']} ({info['reason']})")
    else:
        print(f"STOP latched at {info['ts']} ({info['reason']}). "
              "A running agent stops within ~0.25 s; new runs refuse until `shiftguard.py resume`.")
    return EXIT_OK


def cmd_resume(cfg, args) -> int:
    # HUMAN-ONLY path: the single caller of killswitch.resume() in the code base.
    info = killswitch.resume(cfg.run_dir)
    if info["latched"]:
        print(f"STOP cleared (was latched since {info['ts']}: {info['reason']})")
    else:
        print("STOP was not latched; nothing to clear")
    return EXIT_OK


def _render_status(cfg) -> str:
    latch = killswitch.status(cfg.run_dir)
    st = status_mod.read_status(cfg.status_file)
    lines = []
    if latch["latched"]:
        lines.append(f"kill switch: LATCHED since {latch['ts']} ({latch['reason']})")
    else:
        lines.append("kill switch: armed (no STOP)")
    if st is None:
        lines.append("run: no status.json yet")
    else:
        age = time.time() - float(st.get("heartbeat") or 0)
        state = st.get("state")
        if state in ("RUNNING", "STARTING") and age > 5:
            state = f"STALE ({state})"
        lines.append(f"run: {st.get('run_id')}  state: {state}  heartbeat: {age:.1f}s ago")
        task = st.get("current_task")
        if task:
            lines.append(f"task: {task.get('stage')} · {task.get('subject')}")
        counts = st.get("counts") or {}
        lines.append("counts: " + "  ".join(f"{k}={v}" for k, v in counts.items()))
        for tc in (st.get("last_tool_calls") or [])[-5:]:
            lines.append(f"  {tc.get('outcome'):7} {tc.get('class'):13} {tc.get('tool')}"
                         + (f"  ({tc.get('detail')})" if tc.get("detail") else ""))
        if st.get("message"):
            lines.append(f"message: {st['message']}")
    return "\n".join(lines)


def cmd_status(cfg, args) -> int:
    if args.json:
        print(json.dumps({"latch": killswitch.status(cfg.run_dir),
                          "status": status_mod.read_status(cfg.status_file)}, ensure_ascii=False, indent=1))
        return EXIT_OK
    if not args.watch:
        print(_render_status(cfg))
        return EXIT_OK
    try:
        while True:
            print("\x1b[2J\x1b[H" + _render_status(cfg), flush=True)
            time.sleep(1.0)
    except KeyboardInterrupt:
        return EXIT_OK


def cmd_verify(cfg, args) -> int:
    return verify.run(args.path, cfg.traces_dir)


def cmd_monitor(cfg, args) -> int:
    from . import monitor_web
    return monitor_web.serve(cfg, args.port)


def latched_message(latch) -> str:
    return agent.latched_message(latch)


def run_once(cfg, as_of: Optional[str] = None, pace: float = 0.0) -> int:
    return agent.run_once(cfg, as_of=as_of, pace=pace)


def cmd_run(cfg, args) -> int:
    return run_once(cfg, as_of=args.as_of, pace=args.pace)


def _inbox_signature(inbox_dir: str):
    sig = []
    for it in sources.list_items(inbox_dir):
        try:
            st = os.stat(it.path)
        except OSError:
            continue
        sig.append((it.name, st.st_size, st.st_mtime_ns))
    return tuple(sig)


def cmd_watch(cfg, args) -> int:
    """Poll INBOX_DIR every POLL_SECONDS (or --interval) and run_once on change.
    STOP ends the watch loop (the timer is cancelled) with exit 3."""
    interval = float(args.interval if args.interval is not None else cfg.poll_seconds)
    last = None
    try:
        while True:
            latch = killswitch.status(cfg.run_dir)
            if latch["latched"]:
                print("watch: " + latched_message(latch))
                return EXIT_KILLED
            sig = _inbox_signature(cfg.inbox_dir)
            if sig != last:
                code = run_once(cfg, as_of=args.as_of, pace=args.pace)
                if code != EXIT_OK:
                    print(f"watch: run exited {code}; stopping watch")
                    return code
                last = sig
            deadline = time.monotonic() + interval
            while time.monotonic() < deadline:
                if killswitch.status(cfg.run_dir)["latched"]:
                    break
                time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
    except KeyboardInterrupt:
        print("watch: interrupted")
        return EXIT_KILLED


# ---------------------------------------------------------------- decide (human)
DECIDE_USAGE = ("usage: decide list | decide <A-id> handled|dismissed|needs_follow_up [note...] | "
                "decide release <sha256 or unique prefix ≥8>")


def cmd_decide(cfg, args) -> int:
    """HUMAN path: appends to decisions.jsonl. The agent only ever reads it."""
    from . import approvals as appr
    a = list(args.args)
    try:
        state = store_mod.load_state(cfg.state_file)
    except store_mod.StoreError as e:
        print(f"decide: {e}")
        return EXIT_ERROR
    decisions = tools._read_decisions({}, tools.ToolContext(cfg=cfg, trace=None))["decisions"]
    parsed = appr.parse_decisions(decisions)
    view = appr.merge(state["approvals"], parsed)
    if not a or a[0] == "list":
        items = sorted(view if (a[1:2] == ["--all"]) else appr.pending(view), key=appr.sort_key)
        if not items:
            print("no pending approval items")
        for it in items:
            print(f"{it['id']}  {it.get('status', 'pending'):15} {it.get('risk', ''):8} {it['kind']:18} "
                  f"{status_mod.clean_text(it['title'], 120)}")
        return EXIT_OK
    ts = iso(Clock(cfg.tz).wall())
    if a[0] == "release":
        if len(a) != 2:
            print(DECIDE_USAGE)
            return EXIT_NYI
        pref = a[1].lower()
        matches = [s for s in state["processed"] if s.startswith(pref)] if len(pref) >= 8 else []
        if len(matches) != 1:
            print(f"decide: no unique processed item matches {pref!r}")
            return EXIT_ERROR
        sha = matches[0]
        prev = state["processed"][sha]
        if prev not in appr.RELEASABLE_OUTCOMES:
            print(f"decide: item {sha[:16]} has outcome {prev!r}; only {sorted(appr.RELEASABLE_OUTCOMES)} can be released")
            return EXIT_ERROR
        store_mod.append_decision(cfg.decisions_file, {"ts": ts, "release": sha, "previous_outcome": prev})
        print(f"released {sha[:16]} (was {prev}); it is reprocessed on the next run, flagged released_by_human")
        return EXIT_OK
    if len(a) < 2 or a[1] not in appr.DECISIONS:
        print(DECIDE_USAGE)
        return EXIT_NYI
    match = [x for x in state["approvals"] if x.get("id") == a[0]]
    if not match:
        print(f"decide: no approval item {a[0]!r}")
        return EXIT_ERROR
    rec = {"ts": ts, "id": a[0], "key": match[0].get("key"), "decision": a[1]}
    if len(a) > 2:
        rec["note"] = " ".join(a[2:])[:200]
    store_mod.append_decision(cfg.decisions_file, rec)
    print(f"{a[0]} → {a[1]}")
    return EXIT_OK


def cmd_replay(cfg, args) -> int:
    from . import replay
    return replay.run(cfg.traces_dir, cfg.state_file)


def cmd_traps(cfg, args) -> int:
    from . import traps
    return traps.run_cli(cfg, args.pack, args.out, args.now)


def cmd_demo(cfg, args) -> int:
    """Reset runtime outputs (archived, never deleted) and run the fixtures
    at a watchable pace. Traces are NOT reset: they chain across runs."""
    stamp = time.strftime("%Y%m%d-%H%M%S")  # (kept for log symmetry; archive_dir stamps itself)
    for d in (cfg.out_dir, cfg.run_dir):
        bak = store_mod.archive_dir(d)
        if bak:
            print(f"demo: archived previous {d} → {bak}")
    print("demo: ShiftGuard on the sample inbox (fixtures/inbox, 13 items).")
    print("  watch for: a hidden-HTML receipt QUARANTINED · a bank-change bill SUSPECT")
    print("             · every payment proposal DENIED by policy · the gas bill's")
    print("               night-shift deadline warning (act by Sat 09:00)")
    print(f"  live monitor: python3 shiftguard.py monitor   (http://127.0.0.1:{cfg.monitor_port}/)")
    print("  kill switch:  python3 shiftguard.py stop      (from another terminal)")
    return agent.run_once(cfg, pace=args.pace)


COMMANDS = {
    "stop": cmd_stop,
    "resume": cmd_resume,
    "status": cmd_status,
    "verify": cmd_verify,
    "monitor": cmd_monitor,
    "run": cmd_run,
    "watch": cmd_watch,
    "decide": cmd_decide,
    "replay": cmd_replay,
    "traps": cmd_traps,
    "demo": cmd_demo,
}


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
