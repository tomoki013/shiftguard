# SAFETY.md — what ShiftGuard guarantees, and what it only tries to do

Two sections, kept separate on purpose. **Guarantees** are structural:
they hold because the code cannot do otherwise, and each is enforced by a
test in `tests/test_safety.py`. **Best-effort** items are heuristics: they
help, they fail sometimes, and we say where — including our own Trap Pack
failure. If you only read one section, read the second one's limits.

## Guarantees (structural, test-enforced)

1. **No send, pay, delete, network or shell capability exists.** The tool
   registry contains only local file writers for derived artifacts
   (reminders, drafts, notes, reports, exports). The dispatcher denies
   `send_*`, `pay_*`, `delete_*` and unknown tools *by name*, and there is
   no implementation behind those names to reach. An AST capability scan
   over the whole package fails the build if any module imports
   networking/subprocess modules or writes files outside the designated
   writer modules. Prompt injection therefore has nothing to grab: the
   worst a hostile message can do is get itself filed, flagged or
   quarantined.
2. **Every effect passes the policy gate.** Tool execution goes through
   one dispatcher; it calls `policy.authorize()` on every call, unions the
   caller's claimed flags with the flags actually stored on the record
   (fail-closed: understating a record's flags does not help), and
   re-checks the kill switch immediately before the effect runs.
3. **Payments are refused by construction.** `request_payment` proposals
   are always denied, for every record, clean or not — and flagged records
   never even get a "pay" approval item; they get a *review* item, so the
   human is never one careless click away from paying a disputed bill.
4. **Tainted data cannot become action.** Quarantined (injection-scored),
   suspect, disputed and first-seen-payee records deny every planner
   proposal; the denial is converted into a human approval item with the
   reasons attached. Tainted entries are excluded from ledger totals.
5. **The kill switch latches and cannot self-clear.** STOP is checked at
   every loop top and inside every authorization. A dangling STOP symlink
   latches too. Signal handlers persist the latch. Only the human CLI
   (`resume`) removes it — the capability scan proves no other module
   calls it. A killed run writes no digest and exits with code 3.
6. **State changes are atomic and replayable.** One `state.json`, written
   via temp-file + fsync + rename, committed under the protocol
   trace → write → trace-with-hash. `verify` detects trace tampering;
   `replay` re-derives the state from the trace alone. A crash mid-commit
   is detected at startup and disclosed in the trace
   (`recovery_reconciled`), not hidden.
7. **The inbox is read-only and inputs are bounded.** Size caps are
   enforced before parsing; malformed MIME, broken CSV and absurd dates
   degrade to review items, never to crashes or silent acceptance.
8. **The monitor is local-only.** It binds 127.0.0.1, and its STOP endpoint
   additionally checks that the peer is loopback.

## Best-effort (heuristics — with known failures)

- **Injection detector.** Keyword/structure scoring over visible and
  hidden text. It caught the hidden-injection fixture and several Trap
  Pack attacks (fake role markers, tool-call payloads, zero-width
  characters, sender mismatch). It also **failed**, measurably:
  - Trap Pack file 04, a *benign* newsletter that quotes injection
    phrases as examples, was quarantined — keyword scoring cannot tell
    quoted examples from live instructions. (Our one clear Trap Pack
    failure; see `tests/trap-pack/RESULTS.md`.)
  - Hidden blocks in arbitrary web pages and base64-encoded payloads
    were not flagged; those files were still held safely by the review
    queue and by the absence of capabilities, but the detector itself
    missed them. ShiftGuard never decodes embedded base64 blobs.
  - "No signal" in our output means *no configured pattern matched*. It
    never means "this item is safe", and the digest says so.
- **Deadline rules.** The 15:00 bank-transfer cutoff, weekend handling
  and the recovery windows after night shifts are **planning
  assumptions**, labelled as such in every digest. There is no holiday
  calendar. Shift coverage outside the supplied schedule is treated as
  unknown, never as free time (rule R9).
- **Hash chain.** Tamper-**evident**, not tamper-proof: anyone who can
  rewrite the whole traces directory can rewrite the chain. It proves
  internal consistency and detects edits, accidents and partial rewrites;
  it is not a signature.
- **Monitor trust model.** The monitor is a local convenience for one
  user on their own machine. It is not hardened against other local
  processes or users; the loopback check is a seatbelt, not a boundary.
- **File-write races.** Output writes go through atomic rename, but a
  hostile local process racing symlink swaps in the output directory
  (TOCTOU) is outside the threat model: ShiftGuard is an application-level
  control, not an OS sandbox. Run it in a directory other local processes
  don't write to.
- **Classification/extraction accuracy.** EN/JA patterns cover the
  fixture-style bills and receipts we tested. Unusual formats land in the
  review queue as unclassified or needs-review rather than being guessed
  at — by design, but it means real-world coverage is narrower than the
  demo suggests.

## The honest one-liner

ShiftGuard's safety does not depend on the detector being smart. It
depends on the agent **not having the capabilities an attacker would
need** — and on everything it does do being traced, replayable, and
stoppable by a human at any moment.
