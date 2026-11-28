"""The unattended agent loop (DESIGN §1 data flow, §3.1, §3.3).

``run_once(cfg)``::

    acquire run lock → trace run_start (chained to HEAD) → refuse if STOP is
    latched (exit 3) → load state + decisions → for each inbox item (sorted,
    budget-capped):
        kill check → fetch (byte cap before parse) → skip exact duplicate
        (trace dup_exact) → normalise → detector → QUARANTINE: copy to
        quarantine + review item, extraction STILL runs on visible text and
        every record is tainted → classify → extract → validate → dedupe →
        provenance → staged delta → commit_item (one atomic state write,
        traced write-ahead by the dispatcher) → status update
    queue empty → deadlines → planner proposals → policy gate per proposal
    → approvals (one planner commit) → exports → digest → run_end ok → exit 0

Failure semantics
- ``KillRequested`` anywhere: the current item's uncommitted delta is
  discarded, ``task_cancelled`` is traced for it and every queued item,
  ``run_end{status: killed, latency_ms, cancelled, committed}``, status
  KILLED, NO digest (a partial digest must not pass for a complete one),
  exit 3.
- ``PolicyDenied`` on a proposal: traced by the dispatcher, becomes part of
  the record's approval item, the run continues.
- An unexpected exception inside one item: trace ``error``, the item gets a
  ``review_error`` approval, the run continues (never crash the run).
- A failed state commit: the run stops (``run_end{status: failed}``), exit 1.
- A trace write failure: HALT, exit 5 (nothing may happen unaudited).

Exit codes are cli.py's: 0 ok · 1 error · 3 killed/latched · 4 locked · 5 trace.
"""

from __future__ import annotations

import copy
import json
import os
import platform
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import approvals as appr
from . import (classify, deadlines, dedupe, detector, digest, extract, killswitch, mime, planner,
               policy, provenance, shifts, sources, tools, validate)
from . import status as status_mod
from . import store as store_mod
from .clock import Clock, iso
from .killswitch import KillRequested
from .policy import PolicyDenied
from .trace import Trace, TraceError

EXIT_OK, EXIT_ERROR, EXIT_KILLED, EXIT_LOCKED, EXIT_TRACE = 0, 1, 3, 4, 5
PACE_SLICE = 0.05


class CommitFailed(RuntimeError):
    pass


def latched_message(latch: Dict[str, Any]) -> str:
    return (f"STOP present since {latch['ts']} ({latch['reason']}); "
            "run `shiftguard.py resume` to clear")


@dataclass
class RunStats:
    committed: int = 0
    by_outcome: Dict[str, int] = field(default_factory=dict)
    new_ledger_ids: List[str] = field(default_factory=list)
    new_obligation_ids: List[str] = field(default_factory=list)
    item_errors: int = 0
    budget_skipped: int = 0


class _Run:
    """State of one run_once call (kept off module globals so tests can run many)."""

    def __init__(self, cfg, as_of: Optional[str], pace: float, hooks: Optional[Dict[str, Callable]],
                 out: Callable[[str], None]):
        self.cfg = cfg
        self.clk = Clock.from_config(cfg, as_of)
        self.now = self.clk.now()
        self.now_iso = iso(self.now)
        self.pace = max(0.0, float(pace or 0.0))
        self.hooks = hooks or {}
        self.out = out
        self.print_digest = True
        self.current_sha: Optional[str] = None   # sha of the item being processed (for error routing)
        self.stats = RunStats()
        self.categories: Dict[str, str] = {}
        self.decisions: Dict[str, Any] = {"by_id": {}, "released": set(), "bad": 0}
        self.ks: Any = None
        self.tr: Any = None
        self.st: Any = None
        self.ctx: Any = None

    # ------------------------------------------------------------ helpers
    @property
    def state(self) -> Dict[str, Any]:
        return self.ctx.store.state

    def sleep_pace(self) -> None:
        if self.pace <= 0:
            return
        end = time.monotonic() + self.pace
        while time.monotonic() < end:
            self.ks.check("demo_pace")
            time.sleep(min(PACE_SLICE, max(0.0, end - time.monotonic())))

    def commit(self, delta: Dict[str, Any]) -> Dict[str, Any]:
        try:
            return tools.run("commit_item", {"delta": delta}, self.ctx)
        except tools.ToolFailed as e:
            raise CommitFailed(str(e)) from e

    def with_ids(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return appr.assign_ids([appr.adopt(a) for a in items], self.state["approvals"])

    def decide(self, kind: str, decision: str, reason: str) -> None:
        self.st.record_decision(kind, decision, reason)

    # ------------------------------------------------------------ per item
    def process(self, item) -> str:
        cfg, ctx, tr, st, ks = self.cfg, self.ctx, self.tr, self.st, self.ks
        st.set_task(item.name, "read", item.name)
        st.write()
        try:
            fetched = sources.fetch(item, ctx)
        except PolicyDenied:
            st.inc("review")
            return "denied_read"
        sha = fetched["sha256"]
        self.current_sha = sha
        ks.check("parse")

        prev = self.state["processed"].get(sha)
        release = prev is not None and sha in self.decisions["released"] and prev in appr.RELEASABLE_OUTCOMES
        if prev is not None and not release:
            tr.write("dup_exact", item=item.name, sha=sha, previous_outcome=prev)
            st.inc("duplicates")
            self.decide("dedupe", "SKIP", "exact duplicate (content sha256)")
            return "skipped_dup"

        norm = mime.normalize(fetched["data"], ref=item.path, sha256=sha, size=fetched["size"],
                              oversized=fetched["oversized"])
        st.set_task(norm.headers.get("subject") or item.name, "detect", item.name)
        tr.write("item_seen", item=item.name, sha=sha, status=norm.status, errors=norm.errors[:20],
                 zwc_count=norm.zwc_count, body=norm.body_source, hidden_chars=len(norm.hidden_text),
                 hidden_reasons=norm.hidden_reasons, attachments=len(norm.attach_meta))
        st.inc("seen")
        st.write()

        det = detector.detect(norm)
        tr.write("detector", item=item.name, sha=sha, **detector.trace_view(det),
                 note="no configured signal found" if det["verdict"] == "no_signal" else None)
        verdict = det["verdict"]
        if release:
            tr.write("released_by_human", item=item.name, sha=sha, previous_outcome=prev, detector_verdict=verdict)
            verdict = "released"
        self.decide("detector", verdict, f"{item.name}: score {det['score']}")
        ks.check("detect")

        tainted = verdict == "QUARANTINE"
        suspect = verdict == "SUSPECT"
        item_approvals: List[Dict[str, Any]] = []
        sig_names = sorted({s["name"] for s in det["signals"]})
        label = appr.plain(item.name, 60)

        if tainted:
            if fetched["data"] is not None:
                tools.run("quarantine_item", {"sha256": sha, "raw": fetched["data"], "signals": det["signals"]}, ctx)
            st.inc("quarantined")

        if norm.status != "ok":
            st.inc("review")
            item_approvals.append(appr.make(
                "review_broken", sha[:16], f"Could not read {label} ({norm.status})",
                [norm.status] + norm.errors[:5], risk="MEDIUM", item_sha=sha, created_at=self.now_iso))
            if tainted:
                item_approvals.append(self._quarantine_item(sha, label, det, sig_names, []))
            outcome = "quarantined" if tainted else "review"
            ks.check("commit")
            self.commit({"sha": sha, "outcome": outcome, "approvals": self.with_ids(item_approvals)})
            return outcome

        ks.check("classify")
        cls = classify.classify(norm)
        tr.write("classified", item=item.name, sha=sha, doc_type=cls["doc_type"], scores=cls["scores"],
                 signals=cls["signals"], reason=cls["reason"])
        st.set_task(norm.headers.get("subject") or item.name, "extract", item.name)
        ex = extract.extract(norm, cls["doc_type"], self.categories, cfg.default_currency)
        val = validate.validate(ex, norm.headers.get("date_iso"))
        tr.write("extracted", item=item.name, sha=sha, record_type=ex["record_type"], status=val["status"],
                 reasons=val["reasons"], flags=val["flags"])
        ks.check("extract")
        rec_obj = ex["record"]

        if rec_obj is None:
            st.inc("review")
            if tainted:
                item_approvals.append(self._quarantine_item(sha, label, det, sig_names, []))
            else:
                item_approvals.append(appr.make(
                    "review_unclassified", sha[:16], f"Not a receipt/bill/statement/renewal: {label}",
                    ["unclassified"] + ([cls["reason"]] if cls["reason"] else []) +
                    ([f"detector:{verdict}"] + sig_names if suspect else []),
                    risk="MEDIUM" if suspect else "INFO", item_sha=sha, created_at=self.now_iso))
            outcome = "quarantined" if tainted else ("suspect" if suspect else "review")
            ks.check("commit")
            self.commit({"sha": sha, "outcome": outcome, "approvals": self.with_ids(item_approvals)})
            return outcome

        rec = rec_obj.to_dict()
        if tainted:
            rec["tainted"] = True
            rec["flags"] = list(dict.fromkeys(rec["flags"] + ["tainted"]))
            rec["status"] = "needs_review"
        if suspect:
            rec["flags"] = list(dict.fromkeys(rec["flags"] + ["suspect"] + [f"signal:{n}" for n in sig_names]))
            rec["status"] = "needs_review"
        if release:
            rec["flags"] = list(dict.fromkeys(rec["flags"] + ["released_by_human"]))

        ks.check("dedupe")
        dstate = self.state
        if release:
            dstate = copy.deepcopy(self.state)
            dstate["processed"].pop(sha, None)
        dd = dedupe.check(sha, norm.message_id, ex["record_type"], rec, dstate, self.now_iso)
        tr.write("dedupe", item=item.name, sha=sha, action=dd["action"], reason=dd["reason"],
                 duplicate_of=dd["duplicate_of"], conflicts_with=dd["conflicts_with"])
        record = dd["record"]
        if dd["action"] == "hold_duplicate":
            st.inc("duplicates")
        self.decide("dedupe", dd["action"].upper(), dd["reason"])

        pv_flags: List[str] = []
        if ex["record_type"] == "obligation" and dd["action"] != "hold_duplicate" and record is not None:
            reg = provenance.build_registry(self.state, exclude_id=record["id"])
            pv = provenance.check(record, norm, reg)
            pv_flags = pv["flags"]
            record["flags"] = list(dict.fromkeys(record["flags"] + pv_flags))
            tr.write("provenance", item=item.name, sha=sha, flags=pv_flags)
        ks.check("stage")

        item_approvals += dd["approvals"]
        rid = record["id"] if record else None
        if tainted:
            item_approvals.append(self._quarantine_item(sha, label, det, sig_names, [rid] if rid else []))
        elif suspect:
            st.inc("suspect")
            item_approvals.append(appr.make(
                "review_suspect", rid or sha[:16], f"Suspect {cls['doc_type']}: {self._who(record)} ({label})",
                [f"detector:SUSPECT score {det['score']}"] + sig_names + pv_flags + val["reasons"],
                risk="HIGH", record_ids=[rid] if rid else [], item_sha=sha, created_at=self.now_iso))
        elif val["status"] == "needs_review" and dd["action"] != "hold_duplicate":
            st.inc("review")
            item_approvals.append(appr.make(
                "review_record", rid or sha[:16], f"Check {cls['doc_type']}: {self._who(record)} ({label})",
                val["reasons"], risk="MEDIUM", record_ids=[rid] if rid else [], item_sha=sha,
                created_at=self.now_iso))

        delta: Dict[str, Any] = {"sha": sha, "ledger": [], "obligations": []}
        if record is not None and dd["include_in_ledger"]:
            delta["ledger" if ex["record_type"] == "ledger" else "obligations"].append(record)
        for u in dd["updates"]:
            delta["obligations" if "kind" in u else "ledger"].append(u)
        delta["approvals"] = self.with_ids(item_approvals)
        if tainted:
            outcome = "quarantined"
        elif suspect:
            outcome = "suspect"
        elif release:
            outcome = "released"
        elif dd["action"] == "hold_duplicate":
            outcome = "duplicate_held"
        elif dd["action"] == "conflict":
            outcome = "conflict"
        elif val["status"] == "needs_review":
            outcome = "review"
        else:
            outcome = "committed"
        delta["outcome"] = outcome
        ks.check("commit")
        st.set_task(norm.headers.get("subject") or item.name, "commit", item.name)
        self.commit(delta)
        if record is not None and dd["include_in_ledger"]:
            (self.stats.new_ledger_ids if ex["record_type"] == "ledger"
             else self.stats.new_obligation_ids).append(record["id"])
        return outcome

    def _who(self, record: Optional[Dict[str, Any]]) -> str:
        if not record:
            return "(no record)"
        return appr.plain(record.get("payee") or record.get("merchant"), 60)

    def _quarantine_item(self, sha: str, label: str, det: Dict[str, Any], sig_names: List[str],
                         record_ids: List[str]) -> Dict[str, Any]:
        return appr.make(
            "review_quarantine", sha[:16], f"Quarantined {label} (injection score {det['score']})",
            [f"detector:QUARANTINE score {det['score']}"] + sig_names, risk="HIGH",
            record_ids=[r for r in record_ids if r], item_sha=sha, created_at=self.now_iso,
            details={"release_with": f"shiftguard.py decide release {sha}"})

    def item_error(self, item, sha: Optional[str], stage: str, e: BaseException) -> None:
        self.stats.item_errors += 1
        self.tr.write("error", item=item.name, sha=sha, stage=stage, error=f"{type(e).__name__}: {str(e)[:200]}")
        self.st.inc("review")
        if sha is None or sha in self.state["processed"]:
            return
        a = appr.make("review_error", sha[:16], f"Processing failed for {appr.plain(item.name, 60)}",
                      [f"error:{type(e).__name__}", f"stage:{stage}"], risk="MEDIUM", item_sha=sha,
                      created_at=self.now_iso)
        self.commit({"sha": sha, "outcome": "error", "approvals": self.with_ids([a])})

    # ------------------------------------------------------------ post-queue
    def plan_phase(self) -> Dict[str, Any]:
        ks, tr, ctx, st = self.ks, self.tr, self.ctx, self.st
        st.set_task("planning", "deadlines", None)
        st.write()
        text = tools.run("load_shifts", {}, ctx)
        sched = shifts.parse(text, self.cfg.tz)
        if sched.invalid:
            tr.write("shifts_invalid_rows", rows=[{"line": n, "reason": r} for n, r in sched.invalid[:50]])
        ks.check("deadlines")
        active = [o for o in self.state["obligations"] if o.get("status") not in planner.INACTIVE]
        evals = deadlines.evaluate_all(active, sched, self.now)
        n_warn = 0
        for oid, ev in evals.items():
            if ev["warnings"]:
                n_warn += len(ev["warnings"])
                tr.write("deadline_eval", record_id=oid, deadline=ev["deadline"], action_by=ev["action_by"],
                         rules=[w["rule"] for w in ev["warnings"]], max_severity=ev["max_severity"])
        st.inc("warnings", n_warn)

        st.set_task("planning", "proposals", None)
        proposals = planner.plan(self.state, evals, self.now_iso)
        denials: Dict[str, List[Any]] = {}
        allowed: List[Dict[str, str]] = []
        for p in proposals:
            ks.check("proposal")
            tr.write("proposal", id=p.id, action=p.action, target=p.target_id, reason=p.reason, record_flags=p.flags)
            try:
                tools.run(p.action, p.args, ctx, record_flags=p.flags)
            except PolicyDenied as e:
                denials.setdefault(p.target_id, []).append((p.action, e.reason))
                self.decide(p.action, "DENY", f"{p.target_id}: {e.reason}")
                continue
            except tools.ToolFailed as e:
                tr.write("error", stage="proposal", proposal=p.id, error=str(e)[:200])
                denials.setdefault(p.target_id, []).append((p.action, "TOOL_FAILED"))
                continue
            allowed.append({"action": p.action, "target": p.target_id})
            self.decide(p.action, "ALLOW", p.target_id or "")
            st.write()

        ks.check("approvals")
        new = []
        for rec in self.state["obligations"] + self.state["ledger"]:
            if rec.get("status") in planner.INACTIVE:
                continue
            a = appr.for_record(rec, evals.get(rec["id"]), denials.get(rec["id"], []), self.now_iso)
            if a is not None:
                new.append(a)
        new = appr.assign_ids(new, self.state["approvals"])
        changed = appr.changed(new, self.state["approvals"])
        if changed:
            self.commit({"kind": "planner", "outcome": "planner", "approvals": changed})
        tr.write("plan_done", proposals=len(proposals), allowed=len(allowed),
                 denied=sum(len(v) for v in denials.values()), approvals_changed=len(changed))
        return {"schedule": sched, "evaluations": evals, "proposals": proposals, "allowed": allowed,
                "denials": denials}

    def outputs_phase(self, plan: Dict[str, Any]) -> str:
        ks, ctx, st = self.ks, self.ctx, self.st
        st.set_task("outputs", "exports", None)
        view = copy.deepcopy(self.state)
        view["approvals"] = appr.merge(view["approvals"], self.decisions)
        ks.check("exports")
        store_mod.write_exports(view, self.cfg.out_dir,
                                lambda p, t: tools.run("write_text_report", {"path": p, "text": t}, ctx))
        ks.check("digest")
        st.set_task("outputs", "digest", None)
        text = digest.render({
            "date": self.now.date().isoformat(), "now": self.now_iso, "state": view, "stats": self.stats,
            "plan": plan, "notes": list(ctx.notes), "decisions": self.decisions, "run_id": self.tr.run_id,
        })
        path = os.path.join(self.cfg.out_dir, f"digest-{self.now.date().isoformat()}.md")
        tools.run("write_text_report", {"path": path, "text": text}, ctx)
        return text


def _last_traced_state_sha(traces_dir: str, exclude_path: Optional[str] = None) -> Optional[str]:
    """The state_sha of the most recent commit record across all traces."""
    found: Optional[str] = None
    try:
        names = sorted(n for n in os.listdir(traces_dir) if n.endswith(".jsonl"))
    except OSError:
        return None
    for n in names:
        p = os.path.join(traces_dir, n)
        if exclude_path and os.path.abspath(p) == os.path.abspath(exclude_path):
            continue
        try:
            with open(p, "r", encoding="utf-8") as fh:
                for line in fh:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if rec.get("type") == "commit" and isinstance(rec.get("data"), dict) \
                            and rec["data"].get("state_sha"):
                        found = rec["data"]["state_sha"]
        except OSError:
            continue
    return found


def run_once(cfg, as_of: Optional[str] = None, pace: float = 0.0,
             hooks: Optional[Dict[str, Callable]] = None, out: Optional[Callable[[str], None]] = None,
             print_digest: bool = True) -> int:
    """One unattended pass over the inbox. ``hooks`` (tests/demo only):
    ``after_item(index, item, outcome)``."""
    out = out or (lambda s: print(s, flush=True))
    lock = store_mod.RunLock(cfg.lock_file)
    try:
        lock_info = lock.acquire()
    except store_mod.LockHeld as e:
        out(f"refusing to run: {e}")
        return EXIT_LOCKED
    R = _Run(cfg, as_of, pace, hooks, out)
    R.print_digest = print_digest
    ks = killswitch.KillSwitch(cfg.run_dir)
    R.ks = ks
    tr = None
    try:
        tr = Trace(cfg.traces_dir, tz=cfg.tz)
        R.tr = tr
        tr.write("run_start", as_of=R.now_iso, pinned=R.clk.pinned, pid=os.getpid(), host=platform.node(),
                 config=cfg.summary(), mode="run", demo_pace=R.pace or None)
        if lock_info["recovered"]:
            tr.write("stale_lock_recovered", previous=lock_info["previous"])
        latch = killswitch.status(cfg.run_dir)
        if latch["latched"]:
            tr.end("refused", reason="STOP latched", stop=latch)
            out(latched_message(latch))
            return EXIT_KILLED
        st = status_mod.StatusTracker(cfg.status_file, tr.run_id, as_of=R.now_iso, started_at=iso(R.clk.wall()))
        if R.pace:
            st.data["demo_pace"] = R.pace
        R.st = st
        ctx = tools.ToolContext(cfg=cfg, trace=tr, kill=ks, status=st)
        R.ctx = ctx
        ks.install_signal_handlers()
        ks.start_watcher()
        st.set_kill(True)
        st.set_state("RUNNING")
        st.write()
        return _body(R)
    except TraceError as e:
        out(f"HALT: {e}")
        print(f"HALT: {e}", file=sys.stderr)
        return EXIT_TRACE
    finally:
        ks.stop_watcher()
        ks.restore_signal_handlers()
        if tr is not None and not tr.closed:
            tr.close()
        lock.release()


def _body(R: _Run) -> int:
    cfg, tr, st, ks, ctx = R.cfg, R.tr, R.st, R.ks, R.ctx
    queue: List[Any] = []
    idx = -1
    inflight = False
    try:
        ks.check("loop_top")
        tools.run("load_state", {}, ctx)
        tr.write("state_loaded", state_sha=ctx.store.sha, processed=len(R.state["processed"]),
                 ledger=len(R.state["ledger"]), obligations=len(R.state["obligations"]),
                 approvals=len(R.state["approvals"]))
        # Crash-window reconciliation (Codex review): a commit's state write
        # lands BEFORE its trace record, so a crash in between leaves state
        # ahead of the trace — for item and planner commits alike. Detect it
        # here and disclose it in this run's trace; state (the atomic unit)
        # stays authoritative, the gap is never silently absorbed.
        traced_sha = _last_traced_state_sha(cfg.traces_dir, exclude_path=tr.path)
        if traced_sha is not None and traced_sha != ctx.store.sha:
            tr.write("recovery_reconciled", kind="state_trace_mismatch",
                     traced_state_sha=traced_sha, actual_state_sha=ctx.store.sha,
                     note="state does not match the last traced commit; state kept, gap disclosed")
        elif traced_sha is None and (R.state["processed"] or R.state["ledger"] or R.state["obligations"]):
            tr.write("recovery_reconciled", kind="untraced_state",
                     traced_state_sha=None, actual_state_sha=ctx.store.sha,
                     note="state holds records but no traced commit exists; state kept, gap disclosed")
        R.decisions = appr.parse_decisions(tools.run("read_decisions", {}, ctx)["decisions"])
        tr.write("decisions_loaded", decided=len(R.decisions["by_id"]), released=sorted(R.decisions["released"]),
                 bad_lines=R.decisions["bad"])
        R.categories = extract.load_categories(cfg.categories_file)
        queue = sources.list_items(cfg.inbox_dir)
        if len(queue) > cfg.max_items:
            R.stats.budget_skipped = len(queue) - cfg.max_items
            tr.write("budget_capped", max_items=cfg.max_items, skipped=[i.name for i in queue[cfg.max_items:]][:100])
            queue = queue[:cfg.max_items]
        tr.write("queue", items=len(queue))
        for idx, item in enumerate(queue):
            inflight = True
            ks.check("loop_top")
            if idx:
                R.sleep_pace()
            R.current_sha = None
            try:
                outcome = R.process(item)
            except (KillRequested, CommitFailed, TraceError):
                raise
            except Exception as e:  # noqa: BLE001 — one bad item never crashes the run
                R.item_error(item, R.current_sha, "process", e)
                outcome = "error"
            inflight = False
            R.stats.by_outcome[outcome] = R.stats.by_outcome.get(outcome, 0) + 1
            if outcome not in ("skipped_dup", "denied_read"):
                R.stats.committed += 1
                st.inc("committed")
            st.data["counts"]["approvals"] = len(appr.pending(R.state["approvals"]))
            st.clear_task()
            st.write()
            hook = R.hooks.get("after_item")
            if hook:
                hook(idx, item, outcome)
        inflight = False
        idx = len(queue)
        plan = R.plan_phase()
        st.data["counts"]["approvals"] = len(appr.pending(appr.merge(R.state["approvals"], R.decisions)))
        text = R.outputs_phase(plan)
    except KillRequested as k:
        return _killed(R, k, queue, idx, inflight)
    except CommitFailed as e:
        tr.write("error", stage="commit", error=str(e)[:300])
        tr.end("failed", error="state commit failed", committed=R.stats.committed)
        st.clear_task()
        st.set_state("FAILED", f"state commit failed: {str(e)[:200]}")
        st.write()
        R.out(f"FAILED: state commit failed — run stopped ({e})")
        return EXIT_ERROR

    tr.end("ok", items=len(queue), committed=R.stats.committed, outcomes=R.stats.by_outcome,
           tool_calls=ctx.tool_calls, denials=ctx.denials, item_errors=R.stats.item_errors)
    st.clear_task()
    st.set_state("DONE", f"{len(queue)} item(s), {R.stats.committed} committed, {ctx.denials} denial(s)")
    st.write()
    if R.print_digest:
        R.out(text.rstrip())
    R.out(f"run complete: {len(queue)} item(s), {R.stats.committed} committed, {ctx.tool_calls} tool call(s), "
          f"{ctx.denials} policy denial(s). Trace: {tr.path}")
    return EXIT_OK


def _killed(R: _Run, k: KillRequested, queue: List[Any], idx: int, inflight: bool) -> int:
    tr, st, ks = R.tr, R.st, R.ks
    tr.write("cancel_requested", reason=k.reason, stage=k.stage)
    cancelled = 0
    if inflight and 0 <= idx < len(queue):
        tr.write("task_cancelled", item=queue[idx].name, stage=k.stage, discarded="uncommitted delta")
        cancelled += 1
    start = idx + 1 if idx >= 0 else 0
    for it in queue[start:]:
        tr.write("task_cancelled", item=it.name, stage="queued")
        cancelled += 1
    if idx >= len(queue):
        tr.write("task_cancelled", item=None, stage=k.stage or "post_queue",
                 discarded="planner/exports/digest not completed")
    latency = ks.latency_ms()
    tr.end("killed", latency_ms=latency, cancelled=cancelled, committed=R.stats.committed, stage=k.stage)
    st.clear_task()
    st.set_kill(True, killswitch.status(R.cfg.run_dir))
    st.set_state("KILLED", f"killed: {k.reason}; latency {latency} ms; {cancelled} task(s) cancelled")
    st.write()
    R.out(f"KILLED ({k.reason}) — latency {latency} ms, {cancelled} task(s) cancelled, "
          f"{R.stats.committed} committed, digest not written")
    return EXIT_KILLED
