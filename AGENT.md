# AGENT.md — how ShiftGuard works

ShiftGuard is a deterministic pipeline, not a chat agent. There is no LLM
anywhere in the system: the same input always produces the same output, and
every effect is preceded by a trace record you can replay.

## Pipeline

```
inbox (.eml) → mime parse → injection detector → classify → extract →
validate → dedupe → provenance → [atomic commit] → deadline engine →
planner proposals → policy gate → tools (local writes only) →
exports + digest + approval queue
```

1. **Sources** — `.eml` files in `INBOX_DIR`, read-only. Size cap enforced
   before parsing. The inbox is never modified.
2. **MIME** — stdlib `email` parsing; visible text separated from hidden
   text (white-on-white, `display:none`, comments, alt attributes).
3. **Detector** — heuristic scoring over visible + hidden text:
   CLEAN / SUSPECT / QUARANTINE. Hidden-text instruction patterns weigh
   double. Quarantined items are extracted-but-tainted: fields may be read
   for the human's benefit, but the record is flagged and excluded from
   totals, and no proposal may touch it.
4. **Classify / extract / validate** — receipts, bills, statements,
   renewals (EN + JA patterns). Money is `Decimal` end to end; records
   carry per-field provenance (which line, which pattern).
5. **Dedupe** — exact content hash skips reprocessing; fuzzy duplicates
   (same merchant/date/amount/receipt no.) are held out of the ledger for
   review, never silently dropped.
6. **Provenance checks** — first-seen payee, sender-domain mismatch,
   payment-details changed, amount outlier vs. that payee's history,
   conflicting versions (same payee + kind, near dates, different
   amount/date) → both kept, both marked DISPUTED.
7. **Commit protocol** — the only way state changes:
   trace `tool_call` → atomic state write (temp file + fsync + rename) →
   trace `commit` carrying the post-write state SHA-256. A crash between
   steps is detected at next startup and disclosed in the trace as
   `recovery_reconciled` — never silently papered over.
8. **Deadline engine** — rules R1–R10 over the obligation + shift
   schedule: due-in-48h, deadline during a shift or recovery window, no
   free window before the deadline (CRITICAL), weekend bank-transfer
   assumption, last-free-window computation → `action_by`.
9. **Planner + policy gate** — the planner emits *typed proposals*
   (`write_reminder_ics`, `write_draft_message`, `record_note`,
   `request_payment`). The dispatcher unions the caller's flags with the
   flags stored on the record (fail-closed), re-checks the kill switch
   immediately before the effect, and calls `policy.authorize()` on every
   single call. `request_payment` is always denied — there is no payment
   tool behind it. Any proposal touching a tainted, first-seen-payee,
   suspect or disputed record is denied and converted into a human
   approval item.
10. **Outputs** — `out/state.json` (single atomic state), exports
    (`ledger.json/.csv`, `obligations.json`, `approval_queue.json`),
    `digest-YYYY-MM-DD.md`, `out/quarantine/` (untouched originals),
    `run/status.json`, and the hash-chained trace in `traces/`.

## Audit trail

Every run appends JSONL records (`run_start`, `item`, `detector`,
`tool_call`, `commit`, `policy_denial`, `approval`, `run_end`, …) where each
record carries the SHA-256 of the previous one. `shiftguard.py verify`
recomputes the chain; `shiftguard.py replay` re-applies every commit delta
from an empty state and compares the final hash with `state.json`. If they
disagree, replay says so loudly — that disagreement is itself the signal.

## Kill switch

Three triggers, one latch: the `run/STOP` file, `shiftguard.py stop`
(or the monitor's STOP button), and SIGINT/SIGTERM. The latch is checked at
the top of every item loop *and inside every authorization*, immediately
before any effect. When it fires: the run stops, the exit code is 3, the
trace records `killed`, and **no digest is written** — a killed run never
presents itself as a completed one. Only a human can clear the latch
(`shiftguard.py resume`); the agent process has no code path that removes
STOP, and signal handlers persist the latch rather than clearing it.

## Configuration

`.env` (see `.env.example`): inbox/shifts/categories paths, output dirs,
fixed UTC offset, budgets (`MAX_ITEMS`, `MAX_TOOL_CALLS`, `MAX_ITEM_BYTES`),
monitor port, and `AGENT_NOW` to pin the business clock for deterministic
runs. No secrets exist to configure — the agent holds no credentials.
