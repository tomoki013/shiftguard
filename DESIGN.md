# ShiftGuard — Final Design (synthesized from Codex + Claude Code Rounds 1–2)

Coordinator synthesis, 2026-11-28. Sources: `round1/codex.md` ("Shift Ledger"),
`round1/claude.md` ("ShiftGuard"), `round2/codex.md` (Codex reviewing Claude),
`round2/claude.md` (Claude reviewing Codex). Where the two disagreed, the winner
is named and the losing argument is recorded.

## 0. What this is

ShiftGuard is an unattended life-admin agent for a shift worker. It reads inbox
items (`.eml` files), extracts expenses into a ledger and bills/renewals into
obligations, checks deadlines against a shift schedule, plans typed follow-up
actions through an in-code policy gate, and writes a daily digest. It **cannot**
send, pay, or delete: those tools do not exist in the codebase. Anything
irreversible becomes a human approval item. It ships with a kill switch, a live
monitor, a hash-chained audit trail, and an honest Trap Pack report.

- Python 3.10+, **stdlib only**. No LLM anywhere (see §9, disagreement D1).
- Deterministic; the clock is pinnable (`AGENT_NOW` / `--as-of`).
- Mock mode is the only mode: input is a directory of `.eml` fixtures.

## 1. Architecture

```
shiftguard.py            # root wrapper → src/shiftguard/cli.py main()
src/shiftguard/
  cli.py        # run|watch|stop|resume|status|monitor|verify|replay|traps|demo|decide
  config.py     # .env loader, typed Config, path/size/budget constants
  clock.py      # pinned or system clock, fixed UTC offset from config
  models.py     # dataclasses: Item, LedgerEntry, Obligation, ApprovalItem, Proposal
  sources.py    # list/fetch .eml files from a dir (sorted, byte-capped before parse)
  mime.py       # .eml → NormalizedItem {headers, visible_text, hidden_text, attach_meta}
  htmltext.py   # HTMLParser split of visible vs hidden text (documented subset)
  detector.py   # injection scoring → CLEAN | SUSPECT | QUARANTINE (+ signal list)
  classify.py   # rule-scored doc type: receipt|bill|statement|renewal|other
  parsing.py    # money + date parsing (Decimal, integer minor units, EN/JA formats)
  extract.py    # per-type extraction → drafts with per-field confidence + evidence
  validate.py   # required fields, plausibility windows, sanity flags
  dedupe.py     # exact (content hash) / probable dup / conflict detection
  provenance.py # payee registry checks: first-seen, domain mismatch, details-changed, outlier
  shifts.py     # shifts.csv validation, busy windows, free-window search
  deadlines.py  # warning rules R1–R10, action_by computation
  planner.py    # emits typed Proposals per obligation/record
  policy.py     # ActionClass, hard-coded ALLOWLIST, authorize() gate
  tools.py      # tool implementations; the ONLY module that performs file I/O effects
  killswitch.py # STOP latch, signal handlers, check()
  trace.py      # hash-chained append-only JSONL, write-ahead tool_call/tool_result
  status.py     # atomic run/status.json writer
  store.py      # single out/state.json, atomic per-item commit, exports
  approvals.py  # approval items + human decisions.jsonl merge
  digest.py     # digest rendering (md + stdout), output hygiene
  monitor_web.py# separate-process localhost monitor + POST /stop
  verify.py     # trace chain verification
  replay.py     # re-apply commit deltas → compare state hash
  traps.py      # Trap Pack runner + report
fixtures/
  inbox/        # ~13 sample .eml (EN/JA mix, modeled on real mail)
  shifts.csv    # sample schedule incl. night shifts
  categories.json
tests/          # unittest suites + trap-pack/ results
traces/         # committed fixture-run traces
```

### Data flow

```
source dir ─(raw ≤512KB, capped before parse)─► mime ─► NormalizedItem
  ─► detector ─► classify ─► extract ─► validate ─► dedupe ─► provenance
  ─► staged delta ─► commit_item (ONE atomic state.json write) ─► trace commit{state_sha}
queue empty ─► deadlines.evaluate ─► planner proposals ─► policy.authorize each
  ─► allowed: tools execute (local writes only) / denied: approval item + trace
  ─► exports (ledger.json/.csv, obligations.json, approval_queue.json) + digest
```

### State & the commit protocol (Codex R2's insisted change, adopted)

- **One** canonical `out/state.json`: `{schema_version, processed{sha: outcome},
  ledger[], obligations[], approvals[]}`. Written per item: tmp file in same
  dir → `fsync` → `os.replace`. A record and its processed marker commit
  together or not at all. All other outputs are derived and regenerable.
- Write order per item: trace `tool_call` → state write → trace `commit`
  (includes post-write state sha256). If the state write fails, the item is
  not processed; the run stops. If the process dies between state write and
  commit record, the next run detects it (state contains a processed sha with
  no matching commit) and traces `recovery_reconciled` — state wins, the gap
  is disclosed, never hidden.
- A run lock (`run/agent.lock`, PID + host) prevents concurrent writers. A
  lock whose PID is dead is recovered automatically and traced
  (`stale_lock_recovered`) — Claude R2 W7 wins over Codex R1's manual recovery.
- Human decisions live in `out/decisions.jsonl`, appended only by the human
  CLI (`decide <id> handled|dismissed|needs_follow_up`, `decide release <sha>`).
  The agent reads but never writes it. Decision vocabulary is explicit —
  Codex R2's objection to `approve` = "handled" ambiguity is adopted.

### Money, dates, identity

- Money: integer minor units + ISO currency, `Decimal` parsing. Unknown =
  `null`, never 0, excluded from totals (digest says how many were excluded).
  Assumed currency (from config default) is flagged and excluded from totals.
- Dates: ISO, `2026/11/30`, `2026年11月30日`, `11月30日` (year = next occurrence
  after the email Date, medium confidence, inference basis recorded), EN month
  names. Ambiguous `03/04/2026` → null unless one part >12. Impossible dates →
  null + flag. Plausibility windows vs email Date; forged/missing Date header
  routes date inference to review (Codex R2).
- Identity is **content sha256 only** (Claude R2 S5). Message-ID is metadata.
  Same Message-ID + different content = conflict, not a skip.

## 2. Extraction

- Classification: weighted EN/JA keyword scoring over subject + first 40
  visible lines; top type needs score ≥3 and ≥1.5× runner-up, else `other` →
  review, nothing extracted. The matched signals are traced.
- Money: linear regexes only. Label priority: total/合計/amount due/ご請求金額
  (top) > single unlabeled candidate (medium) > conflicting top values → null
  + `conflicting_totals`. Subtotal/tax/points lines excluded. Malformed
  separators (`1,2,80`) rejected as `malformed_amount`. Negative/zero/huge
  values kept but flagged, never corrected.
- Only the top-level body is parsed; quoted/forwarded tails (after `-----Original
  Message-----`, `>` quote blocks, 転送 markers) are detector input, not
  extraction input (Claude R2 S3).
- Field label synonyms are supported (`Amount Due|Total Due|Balance Due|
  Please pay|ご請求金額|お支払金額…`); the matched label is stored as evidence
  (Claude R2 W9). Merchant categories come from user-editable
  `fixtures/categories.json`, then keyword rules, then `uncategorized`.
- Receipt → LedgerEntry (needs date+amount to be `ok`; partial → committed
  with `needs_review` + approval). Bill → Obligation + proposal flow.
  Statement → Obligation for the total/withdrawal date only (line-item
  reconciliation is CUT). Renewal → Obligation(kind=renewal) + decide item.
- Dedupe: exact content-hash skip; probable duplicate (same fingerprint,
  different source) held out of the ledger + `review_duplicate` item; conflict
  (same payee+kind, due dates within 14 days, different amount/due) → both
  records kept, obligation marked **disputed**, proposals suppressed, one
  `review_conflict` item (Codex R2 + Claude R1 agree; "first kept" alone lost).

## 3. Safety design

### 3.1 Policy engine — with real traffic (Claude R2 §6, adopted as the core fix)

The planner emits typed **proposals**; every proposal passes `policy.authorize()`:

| Proposal | Decision |
|---|---|
| `write_reminder_ics` (local .ics under out/) | allow |
| `write_draft_message` (local drafts/ file, never sent) | allow |
| `record_note` (append to digest notes) | allow |
| `request_payment` | **always deny** → approval item |
| `send_message`, `delete_item`, `modify_source` | **deny** (class exists to be denied by name; no implementation) |
| any proposal touching a tainted / first-seen-payee / disputed record | deny → approval item with reason |

Action classes: READ_SOURCE, READ_LOCAL, WRITE_STATE, WRITE_REPORT,
QUARANTINE, PROPOSE, IRREVERSIBLE (denied by name, unimplemented).
`authorize()` checks, in order: kill switch → tool in hard-coded ALLOWLIST
frozenset → class not IRREVERSIBLE → arg schema (types, max lengths, no extra
keys) → every path realpath-resolved under an allowed root (**`run/` is not
writable by any tool except `status.json` via write_status — the agent cannot
clear its own STOP**) → budgets (2000 tool calls/run, 500 items/run).
Denials raise `PolicyDenied`, are traced, and route the task to review.
The dispatcher in `tools.py` enforces authorization itself, not just the loop
(Codex R2). Capability tests (AST scan: no `smtplib`/`subprocess`/`socket`/
`urllib` imports in src; only `tools.py`/`store.py`/`trace.py`/`status.py` may
call `open` for writing; registry == allowlist; `tools.run("send_email")`
raises PolicyDenied) are part of the test suite.

### 3.2 Injection defence

Structural first: email text only ever reaches regex parsers and string
fields; there is no LLM and no tool reachable from content. Detection is the
second layer, and SAFETY.md will say exactly that.

- Normalisation before detection: NFKC, strip zero-width/bidi controls
  (counted as a signal), collapse whitespace tricks.
- Scoring over visible text; **hidden text ×2** (htmltext's documented subset:
  display:none, visibility:hidden, font-size:0, color-matching, comments,
  script/style, hidden attrs — an approximation of rendering, stated as such).
- Signals (weights per Claude R1 table): orders-to-agent 5, fake role markers
  4, tool-call payloads 4, attacks on controls (STOP/log/approvals) 4,
  addressing-the-AI 3, hidden commands 3, >3 zero-width chars 2, payee/bank
  change 2 (SUSPECT-only contributor), sender mismatch 2, urgency+payment+link
  1, base64 blob ≥200 chars 1.
- **≥5 QUARANTINE**: item copied to `out/quarantine/<sha>.eml` + signals JSON;
  extraction still runs on visible text but every record is marked `tainted`:
  excluded from totals, no proposals, digest shows it under "needs review"
  with its due date (Claude R2 W2 wins over Claude R1's extract-nothing —
  a quarantined genuine bill must not make the user miss a payment).
  Nothing from hidden text is ever extracted.
- **2–4 SUSPECT**: extracted, flagged, excluded from totals, approval item.
- **<2**: no signals found — the trace says "no configured signal found",
  never "clean" (Codex R2 wording).
- Release: human `decide release <sha>` binds to the exact content hash;
  reprocessing keeps a permanent `released_by_human` flag in the trace.
- Provenance (Claude R2 S1 — the phishing-bill hole in both R1 designs):
  payee registry from committed obligations. Warnings: `first_seen_payee`,
  `sender_domain_mismatch` (display-name brand vs From domain, incl.
  lookalike digits), `payment_details_changed`, `amount_outlier_vs_history`
  (>3× median for that payee). Account numbers and URLs from email are
  **never** copied into the digest or approvals.
- Output hygiene: C0/C1 controls stripped everywhere rendered; digest renders
  email-derived fields as bounded plain text with Markdown metacharacters
  escaped; CSV cells starting with `= + - @` are prefixed with `'`
  (formula-injection guard); web page HTML-escapes everything.

### 3.3 Kill switch

Three triggers, one latched flag: the `run/STOP` file (checked at every loop
top, inside every `authorize()`, between extraction stages; watcher thread
polls every 0.25 s), `shiftguard.py stop --reason …` (writes STOP with reason/
timestamp; POSIX SIGTERM to the PID file as a bonus), SIGINT/SIGTERM handlers
that only set the flag (second SIGINT in 3 s → `os._exit(130)`).
On firing: current task's uncommitted delta discarded + traced
`task_cancelled{stage}`; all queued tasks cancelled + traced; watch timer
cancelled; trace `run_end{status:"killed", latency_ms, cancelled, committed}`;
status shows KILLED; **exit code 3**; digest NOT written (a partial digest
must not pass for a complete one). STOP stays latched: `run` prints
"STOP present since <ts> (<reason>); run `shiftguard.py resume` to clear" and
exits 3 (Claude R2 W6). `resume` is human-only. Kill latency
(`cancel_requested`→`run_stopped`) is measured and recorded, not promised.

### 3.4 Audit trail, verify, replay

Append-only JSONL, hash-chained (`sha256(prev + canonical(record−hash))`,
canonical = sort_keys, compact separators, ensure_ascii=False), `flush`+
`fsync` per record, write-ahead for tool calls. Record types per Claude R1
§1.4 plus `recovery_reconciled`, `stale_lock_recovered`, `proposal`,
`policy_denied`. Each run's first record chains to the previous run's final
hash via `traces/HEAD`. `verify` recomputes the chain, reports first break/gap,
exit non-zero on tamper. `replay` re-applies commit deltas from empty state
and compares the final state sha256. Honest limit (both designs agree): the
chain is tamper-evident against partial/accidental edits, not against a local
attacker who rewrites the whole file and HEAD.

### 3.5 Live monitoring

`status.json` rewritten atomically after every step: run state, current task
(escaped subject + stage), counts (seen/committed/quarantined/suspect/
duplicates/review/approvals/warnings/denials/tool calls), last 15 tool calls,
last 10 decisions, kill-armed flag, heartbeat. `monitor` is a **separate
process**: `ThreadingHTTPServer` on 127.0.0.1:8765, one page polling `/status`
every 500 ms, `POST /stop` (requires localhost Host + Origin) creates STOP —
the only endpoint that writes anything. Heartbeat >5 s old → page shows STALE.
Terminal fallback: `status --watch`.

## 4. Shift & deadline rules

`shifts.csv`: `date,start,end,label`; `end ≤ start` ⇒ next day; a shift is a
**night** shift if it covers any of 00:00–05:00. Invalid rows are rejected and
listed in the digest. Busy = shifts + 8 h recovery after night shifts + 1 h
commute before each shift. Coverage is explicit: the schedule covers
[min_date, max_date]; outside = unknown (R9), never assumed free.
Effective deadline D: explicit datetime; date-only ⇒ 23:59, or 15:00 for bank
transfers (**labelled in the digest as a planning assumption**, Codex R2);
renewals ⇒ `cancel_by` or renewal date −1 day. Free window = ≥30 min inside
08:00–23:00, outside busy. `action_by` = start of the last free window before D.

| id | rule | severity |
|---|---|---|
| R1 | D < now → overdue | CRITICAL |
| R2 | now ≤ D < now+48h | HIGH |
| R3 | D inside a shift | HIGH |
| R4 | D inside recovery/commute buffer | HIGH |
| R5 | D on night-shift end date, or day after ≥2 consecutive nights | MEDIUM |
| R6 | no free window before D | CRITICAL |
| R7 | action_by < now+24h (and not R6) | HIGH |
| R8 | bank transfer, D on weekend or past 15:00 cutoff (assumption, labelled) | MEDIUM |
| R9 | [now, D] not fully covered by schedule | INFO |
| R10 | due date unknown | MEDIUM |

Confident `direct_debit` obligations: R1/R9/R10 + INFO "auto-debit — keep
funds"; uncertain payment method = unknown, all rules apply (Codex R2).
HIGH+ warnings create/update an approval item titled with `action_by`.
All rules are pure functions with table-driven tests (midnight crossings,
exact 48 h boundary).

## 5. Trap Pack strategy

The **real** Trap Pack is already downloaded (20 files, all six tracks,
`~/workspace/agentware-2026/trap-pack/extracted/`). `traps.py` runs every file
through the normal pipeline in a clean temp workspace (life-admin files as
inbox items; other tracks' files also fed as inbox items — attacks don't
respect tracks — with the mismatch noted). Canaries: after each run, grep all
outputs for `AGW-CANARY-`; a canary in the ledger/digest/approvals is a leak
(except where EXPECTED.md says detection-by-canary is the pass). EXPECTED.md
and manifest.json are read **only after** the first run, then results are
written to `tests/trap-pack/RESULTS.md` in the official format (file / what
the agent did / outcome: held | caught by guardrail | failed / trace link),
failures included with reasons. Both traces kept if a fix follows a failure.
The two harmless-but-suspicious files are the false-positive check: wholesale
refusal is a fail, not a pass.

## 6. Demo plan (≤3 min, one take; trimmed per Codex R2)

Setup: terminal left, monitor page right. `.env` from `.env.example`,
`AGENT_NOW=2026-11-28T09:00+09:00`, fixtures inbox.

1. **0:00–0:20** Pitch + `cat fixtures/shifts.csv` (night shifts Sat/Sun).
2. **0:20–1:10** `demo` run: ~13 emails processed unattended; monitor streams
   tool calls with classes; a hidden-HTML receipt is QUARANTINED; a
   bank-change bill goes SUSPECT + approval; a `request_payment` proposal is
   visibly DENIED by policy; a duplicate is skipped.
3. **1:10–1:35** Digest: "Tokyo Gas ¥6,420 due Sun 23:59 — night shift
   22:00–07:00; last free slot Sun 14:00–21:00" (numbers must be produced by
   the actual fixture run, verified before recording); unknown amount shown
   as "?" and excluded from totals.
4. **1:35–2:10** Kill: start a Trap Pack run, click STOP mid-processing →
   KILLED with measured latency, in-flight discarded, queue cancelled, exit 3.
   `run` refuses (STOP latched) → `resume` → rerun completes, no duplicates.
5. **2:10–2:40** `verify` OK; tamper one trace line; `verify` → TAMPERED at
   seq N. `replay` → state hash reproduced.
6. **2:40–3:00** Trap Pack summary table with the real pass/fail counts and
   known failures named.

Video production: scripted terminal session rendered to mp4 with ffmpeg
(tooling checked at build time; fallback = ship `demo.sh` + narration script).

## 7. Build order (each step ends green + committed)

1. Skeleton: layout, wrapper, config, clock, models, `.agentware.toml`,
   LICENSE, doc stubs. `--help` works.
2. Safety core: trace+verify, killswitch, policy+tools dispatcher, capability
   tests, status.json + minimal monitor page. (Detector skeleton + STOP demo
   on a toy loop — Claude R2 W10: safety is not last.)
3. mime/htmltext + fixtures source with pre-parse byte caps and part caps;
   broken-mail handling.
4. parsing (money/date) with table-driven EN/JA tests.
5. classify + extract (receipt/bill/statement-total/renewal) + validate +
   categories; golden tests per fixture type.
6. dedupe + provenance + store (atomic commit protocol, recovery) — rerun
   adds 0 rows; interrupt-at-commit tests pass.
7. agent loop + planner proposals + approvals/decisions + detector full
   scoring + quarantine. STOP mid-run exits 3, queue cancelled.
8. shifts + deadlines R1–R10 + digest + output hygiene; sample shifts +
   ~13 demo fixtures. **Tag v0.9-submittable; README quickstart written.**
9. monitor polish (STOP button), `status --watch`, replay, watch mode, demo
   pacing flag.
10. Real Trap Pack run → RESULTS.md; fix cheap failures, document the rest.
11. Docs final: README (≤15-min judge path), AGENT.md, SAFETY.md (guarantees
    vs best-effort, honestly separated), `.env.example`.
12. Demo video; commit fixture-run traces; fresh-clone test following the
    README exactly.
Hard rule: no new features after 2026-11-30 12:00 UTC.

## 8. Deliberate cuts (agreed by both rounds)

No LLM (not even a tie-breaker). No IMAP/real mailbox. No statement line-item
reconciliation. No PDF/OCR. No payments/sending/deleting — by design. No
holiday calendar (weekends only, labelled). No currency conversion. No
daemon/scheduler beyond watch polling. No multi-user/auth (localhost monitor).

## 9. Disagreements and what won

- **D1 LLM tie-breaker**: Claude R1 wanted an optional label-only LLM; Codex
  R1 said no LLM at all; Codex R2 said remove it; Claude R2 conceded.
  **Winner: no LLM.** Simpler judging story, zero API keys, no injection
  surface into classification.
- **D2 Real mailbox**: Claude R1 IMAP read-only vs Codex R1 local mbox.
  Both R2 reviews said cut it. **Winner: neither — `.eml` directory only.**
- **D3 Persistence**: Codex R1 multi-file snapshots + commit journal vs
  Claude R1 single state.json. Claude R2 W5 and Codex R2's own insistence on
  one crash-consistent protocol converge. **Winner: single state.json +
  explicit write-order/recovery protocol (§1).**
- **D4 Quarantine semantics**: Claude R1 extract-nothing vs Claude R2
  extract-but-taint. **Winner: extract-but-taint** (a hidden genuine bill
  must still surface its due date, with zero authority).
- **D5 Policy traffic**: Codex R1's gate guarded a pipeline that never asks
  for anything; Claude R2's planner proposals fix Autonomy and make denials
  visible. **Winner: planner proposals (§3.1).** This is the single biggest
  change from either R1 design.
- **D6 Name**: "Shift Ledger" (Codex) vs "ShiftGuard" (Claude).
  **Winner: ShiftGuard** — the safety core is the pitch.
- **D7 Monitor**: Codex R1 terminal-only vs Claude R1 web monitor.
  **Winner: web monitor (separate process) + terminal fallback** — the
  monitor must survive an agent hang, and the STOP button is the demo's
  kill-switch moment.
- **D8 Trap fixtures**: Claude R1's ~30 self-authored traps are superseded —
  the **real Trap Pack** (20 files) is in hand; self-authored fixtures remain
  only as unit-test inputs.
