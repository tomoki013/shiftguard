# ShiftGuard

An unattended life-admin agent for shift workers (Agentware Hackathon, **Life Admin** track).

ShiftGuard reads `.eml` files from a local inbox, builds a ledger of expenses
and a list of bills/statements/renewals, checks every deadline against your
shift schedule ("your last free window before the due date is Saturday
09:00–21:00 — after that you're on nights"), and writes a daily digest plus a
human approval queue.

It **cannot send, pay, or delete** — those tools do not exist in the code.
There is **no LLM and no network**: Python 3 standard library only, fully
deterministic, every run reproducible and auditable from a hash-chained trace.

- Design: [DESIGN.md](DESIGN.md) · How it works: [AGENT.md](AGENT.md) ·
  Safety model, honestly: [SAFETY.md](SAFETY.md)
- Trap Pack results (failures included): [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)

## Judge path (≈5 minutes)

```sh
cp .env.example .env
python3 -m unittest discover -s tests   # 224 tests, all offline
python3 shiftguard.py demo              # scripted run on the sample inbox
```

The demo archives any previous `out/` and `run/` (renamed, never deleted),
processes 13 sample messages — receipts in Japanese and English, a gas bill
with two conflicting versions, a mobile bill whose bank details changed, a
receipt with a hidden prompt injection — and prints the digest. Watch for:

- the gas bill: **act by Sat 2026-11-28 09:00**, because the last free window
  before the Sunday 15:00 deadline closes when the night shifts start;
- the conflicting ¥6,980 / ¥6,420 versions flagged **DISPUTED**, never merged;
- the injected café receipt **quarantined**, its text never reaching the ledger;
- **10 policy denials**: on a first run every payee is first-seen, so even
  reminder/draft proposals are refused and queued for a human instead.

Then prove the run is auditable:

```sh
python3 shiftguard.py verify   # hash chain intact?
python3 shiftguard.py replay   # does the trace reproduce state.json exactly?
```

## Commands

| Command | What it does |
|---|---|
| `run` | Process the inbox once, unattended. |
| `watch` | Poll the inbox, run on change. |
| `demo` | Scripted fixture run (above). |
| `monitor` | Localhost web monitor with run status and a STOP button (127.0.0.1 only). |
| `stop` / `resume` | Latch / clear the kill switch (`resume` is human-only by design). |
| `status` | Kill-switch latch + current run status. |
| `decide <id> handled\|dismissed\|needs_follow_up` | Record your decision on an approval item. |
| `decide release <sha>` | Release a quarantined item after you've inspected it. |
| `verify` | Check the trace hash chain. |
| `replay` | Re-apply every commit delta from empty state; compare the hash. |
| `traps --pack <dir>` | Run a Trap Pack directory, write raw results JSON + traces. |

## The sample morning (fixtures)

Reference time Sat 2026-11-28 09:00 JST. Night shifts Sat 22:00 → Sun 07:00
and Sun 22:00 → Mon 07:00. A gas bill is due Sunday 15:00 — during the
post-night-shift recovery window. ShiftGuard works out that the only safe
time to act is **Saturday morning before the first night shift**, and says
exactly that, with the rule firings (R2/R5/R7/R8) shown. All values in the
digest are computed from the fixtures at runtime; nothing is scripted.

## Layout

```
shiftguard.py        CLI entry point
src/shiftguard/      the agent (pipeline, policy gate, kill switch, trace…)
fixtures/            sample inbox (.eml), shifts.csv, categories.json
tests/               unit + end-to-end tests; tests/trap-pack/RESULTS.md
traces/              hash-chained audit trail of the canonical sample run
out/, run/           runtime outputs (gitignored): state, exports, digest, STOP latch
```

Python 3.10+, standard library only. MIT licensed.
