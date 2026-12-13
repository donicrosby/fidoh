# Design

## Phase

Store-repair / CI-pin. This is **not** a capability-authoring phase (A–D): it
authors no new spec behavior (`skip_specs: true`). The repository's owner authorizes
repairing the existing active deltas' *format* and moving the CI validator pin in
this change, the same kind of departure from the "implementation later" rule that
`add-client-pin` records for Phase D.

## Context

Measured state before the repair, taken with the validator at 2.3.0; the repair starts from commit `319969f`:

- 15 delta files across 11 active changes; 86 requirements; **72 bodies over 500
  characters** (10 at 501–600, 17 at 601–800, 23 at 801–1200, 17 at 1201–2000,
  5 over 2000; longest 4186 raw / 4185 validator). Prose preamble above the first `## ` in 11 of the
  15 files; the other four are title-only and draw no preamble warning (see Probe P6).
- At 2.3.0: `validate --all --strict` → 0 passed, 11 failed; exactly two warning
  classes (over-length body; text-above-first-`##`), **no errors**. The `[INFO]`
  "Archive would refuse this delta … target spec does not exist" lines are expected
  (no compiled spec yet) and are allowed by the done condition.
- At 1.13.1: 11 passed, 0 failed.
- `openspec/specs/` is empty. `add-client-pin` carries MODIFIED blocks against five
  capabilities; a MODIFIED block replaces the whole requirement at archive.

The validator source (CLI 2.3.0, `dist/core/`) was read to pin the exact semantics
the repair must satisfy; the load-bearing facts are reproduced in the probes below
so the rulebook rests on observed behavior, not on remembered version notes.

## Goals / Non-Goals

**Goals:**
- Zero WARNING and zero ERROR lines at 2.3.0 (`validate --all --strict` and each
  change on its own); INFO allowed. 1.13.1 still all-passed / 0 failed.
- Every original sentence preserved verbatim, in order, citation attached; every
  requirement and scenario name unchanged; no scenario added or removed.
- A repair that rewords, drops or reorders a sentence is refused: the repaired
  tree is compared with the pre-repair tree sentence by sentence.

**Non-Goals:**
- No rewording, no requirement splits, no name changes, no scenario add/remove; the
  only sentence splits are the three sanctioned clause splits (Rule S), which
  change no word.
- No archiving / compiling `openspec/specs/` here.
- No split of any sentence beyond the three sanctioned bodies (the preservation check fails
  an unsanctioned split).
- No new blocking wait is introduced by this change (format repair only).

## The counting rule (foundational)

A requirement body is the block between its `### Requirement:` header and the first
`#### Scenario:`. The validator's own count (`extractRequirementBody`,
`dist/core/parsers/requirement-text.js`) is:

1. Walk the lines after the header; stop at the first header line (`^#{1,6}\s`)
   outside a code fence. Lines inside a fenced code block are skipped.
2. Trim each line; **skip blank lines** and `**metadata**:` lines (a metadata line is
   kept only when it is the whole body).
3. Join the captured lines with a single `\n`; the length is that string's length.

The limit is `MAX_REQUIREMENT_TEXT_LENGTH = 500` (`validation/constants.js`); a body
warns at `length > 500`, so **≤ 500 passes**. Scenario text is **not** length-checked.
SHALL/MUST detection is the whole-word, case-sensitive `/\b(SHALL|MUST)\b/`
(`containsShallOrMust`); a requirement body must contain at least one. No delta file
in this store contains a code fence (verified), so the fence-aware and fence-naive
counts agree here.

> A raw block-strip differs from the validator count by the number of internal
> blank lines (e.g. "CTAP2 status code space" is 4186 raw / 4185 validator).
> **Repair to the validator's count, not the raw strip.** The validator remains
> the authority.

Two more validator facts the repair relies on (both probe-confirmed):
- **MODIFIED bodies are only length-checked against an existing main spec**
  (`findMainSpecModifiedIssues`: warns only if the replacement is > 500 **and** longer
  than the current main-spec requirement). With no compiled spec, the over-500
  MODIFIED bodies draw no length warning — but they **must still be repaired to
  ≤ 500**, because after the base archives they become the main-spec requirement and
  `validate --specs --strict` enforces 500 there (Probe P7).
- **A prose preamble warns; a title-only preamble does not; a `## Purpose` section is
  exempt** (it is carried by archive into a newly created capability). See Probes
  P6 / P4b / P9 and X1 / X2.

## The rulebook — one rule per overflow class

Every move is **verbatim**: whole sentences, whole table rows, whole list items.
A sentence is never split mid-way (that would reword it and detach its citation) —
**the sole exception is Rule S's three sanctioned clause splits, which
change no word**. Whitespace may re-wrap/re-indent when text changes home; words,
punctuation and citations never change. After any move the body must still contain
SHALL/MUST and keep ≥ 1 scenario (the validator checks both).

**Content stays with its requirement.** Everything moved out of a
requirement body lands in the **same delta file, under the same requirement**, in one
of its existing scenarios. `design.md` is a home **only** for text that is *not
normative* (contains no SHALL and no MUST) **and** that no scenario of that
requirement can host; every such move is listed in the repair's report. **No table
leaves the delta file** (P1 shows a table rides in a scenario, so "cannot ride" does
not arise). **No pointer sentence:** the only new text in any delta file is
a section heading that houses moved text (e.g. `## Purpose`); a body never gains a
sentence naming a `design.md` section.

**A lead-in moves with its block.** A sentence whose only job is to
introduce a block ("… as:", "the following table …") goes with that block into the
same scenario, **unless** the body would then lose its last SHALL/MUST sentence — in
that case the lead-in stays in the body (and the block moves without it).

**Host scope is disclosed.** Every moved unit is listed with its host scenario,
marked:
- `exercised` — the host scenario's WHEN/THEN steps already assert the unit's content
  (the unit restates what the scenario proves); or
- `carried` — the unit is placed in the most relevant existing scenario, but the
  scenario's steps do not already assert it; the unit keeps its scope in its own
  words and rides there as normative text.
A unit moved to `design.md` (non-normative) is listed separately with the
reason no scenario can host it.

### Rule 0 — Preamble relocation (warning class 1)

**New-capability deltas (the eight base changes):** move the preamble **prose**
verbatim under a `## Purpose` heading **in the same delta file, below the H1 title**;
leave the `# … Specification` H1 title line(s) in place (they draw no warning). The
eight files: `core-model`, `ceremony`, `transport-soft`, `transport-pcsc`,
`fidoh-tokio`, `fidoh-cli-ui`, `error-diagnostics`, `testing-strategy`. Archive carries
a delta's `## Purpose` into the compiled spec when the capability is **created**
(probe X1; P4b / P9 below), so the prose stays in the spec rather than
being lost from it. `async-core` and `transport-hid` have title-only preambles and need
no move (but see OQ-1: they need a *new* one-sentence Purpose before first archive).

**The three `add-client-pin` deltas that carry prose preambles** — `ceremony`,
`error-diagnostics`, `transport-soft` — move their prose to `add-client-pin/design.md`
under a section named for the delta file. (Two of these,
`ceremony` and `transport-soft`, are ADDED,MODIFIED rather than strictly MODIFIED-only;
the destination is the same because their capabilities are **created by the base
changes that archive first**, so a `## Purpose` in the later `add-client-pin` delta is
ignored at archive — probe X2. The prose would be lost from the compiled
spec if it sat under a Purpose there; `design.md` keeps the bytes.) The
`add-client-pin` `async-core` and `fidoh-cli-ui` deltas have title-only preambles and
need no move.

**Worked example — `fidoh-tokio` (new home).** The preamble prose "The tokio runtime
adapter for fidoh: … into a first-class spec." (395 chars) moves verbatim under a
`## Purpose` heading inserted below the `# fidoh-tokio Specification` title and above
`## ADDED Requirements`, in `fidoh-tokio/specs/fidoh-tokio/spec.md` itself:

```
# fidoh-tokio Specification

## Purpose

The tokio runtime adapter for fidoh: the `Sleep` factory implementation
… into a first-class spec.

## ADDED Requirements
```

The preamble warning clears and the prose is carried into the compiled spec at
archive (P9). Each of the eight Purpose bodies is ≥ 50 characters
(`MIN_PURPOSE_LENGTH`): core-model 286, ceremony 601, transport-soft 314,
transport-pcsc 758, fidoh-tokio 395, fidoh-cli-ui 463, error-diagnostics 825,
testing-strategy 607 (prose-only, validator-style trimmed-line join).

### Rule A — 501–600 characters (10 requirements): trim in place

"Trim" under the no-rewording rule means **move the smallest trailing sentence(s)
that an existing scenario already exercises into that scenario's THEN bullets**,
until the body is ≤ 500. There is no legal character-level trim (removing backticks
or words would reword). Usually one sentence suffices.

**Worked example — `fidoh-tokio` "Only fidoh-tokio names tokio"** (507, 7 over).
Move the last sentence into the "Dependency audit" scenario, which already asserts it:

Body before (last sentence): `No other workspace crate SHALL carry a tokio or
other-executor (`async-std`, `smol`) dependency edge.`
→ removed from the body (body drops to ~404, still 3 SHALL sentences).
Added to "Dependency audit" as a new THEN bullet (verbatim words):
`- **THEN** No other workspace crate SHALL carry a tokio or other-executor
(`async-std`, `smol`) dependency edge.`

If no scenario exercises any sentence, move the trailing sentence to the **most
relevant existing scenario** marked `carried` — it is normative, so it stays with
the requirement, not in `design.md`.

### Rule B — Enumeration / prose an existing scenario exercises (> 600)

Move the exercised enumeration/example **verbatim into that scenario's THEN
bullets** (scenario text is length-exempt, stays normative, and archive carries it).
Keep the governing sentences in the body.

**Worked example — `async-core` "Transport trait for device discovery and
connection"** (710). The selection-policy sentence is exercised by "Ambiguous device
selection fails loudly":

Body sentence moved: `Discovery of multiple candidates SHALL NOT trigger implicit
selection; selection policy (`First | Select(fn) | Fail`, default `Fail`) is applied
by the caller, and ambiguity SHALL surface as a typed `AmbiguousDevice` error listing
candidates.`
→ appended to that scenario as a THEN bullet (verbatim). Body keeps the
trait-definition sentences (~420, still SHALL).

**Large numbered lists (> 2000, e.g. `add-client-pin` "pinUvAuthToken acquisition
flow", 2912 validator).** The numbered steps are the algorithm; move them verbatim
into the scenario that exercises the whole flow (the end-to-end scenario), and move
any remaining overflow prose into the scenarios that exercise it, until the body
≤ 500. Overflow prose that is normative but unexercised goes to the most relevant
scenario marked `carried`; only non-normative text no scenario can host goes to
`design.md`. The body keeps the governing precondition/summary sentences.
Every step and sentence keeps its citation and lands in exactly one home. A numbered
list rides in a scenario at both releases (Probe P8).

**Embedded-enumeration nuance — `core-model` "authenticatorGetInfo option IDs"**
(924). Here the option-ID enumeration is *inside* the governing sentence ("… SHALL
model … recognizing the option IDs … with their defaults: `plat` … `alwaysUv` …").
It cannot be split out without rewording. Move the **whole sentence** into the
exercising scenario ("Absent option ID yields its specification default"); the body
keeps the remaining sentences ("An option ID absent … SHALL be reported …",
"Unknown option-ID strings SHALL be ignored …"), which still carry SHALL. This is
legal: the modeling clause survives verbatim in a normative scenario.

### Rule C — A table, or text no scenario exercises

**Probe first** (P1/P2/P4 below): a markdown table or prose block **is accepted
inside a scenario block and survives archive into the main spec**. Therefore the
home is the **most relevant existing scenario** (the one that exercises the
structure), appended after its THEN/AND bullets — this keeps protocol field tables in
specs, per `config.yaml`'s specs rule, and **no table leaves the delta file**. Mark
the move `exercised` if the scenario's steps already assert the structure, else
`carried`. A lead-in sentence moves with the table unless the
body would lose its last SHALL/MUST.

`design.md` is a fallback **only** for text that is non-normative (no SHALL/MUST) and
that no scenario of the requirement can host; such a move is listed in that repair task's
report with the reason. **There is no pointer sentence**: the body does not gain a sentence naming the
`design.md` section.

**Worked example — `core-model` "authenticatorGetInfo response structure"** (2356
validator). The 21-row CBOR key table moves verbatim into
"Minimal getInfo response decodes" (which exercises the response structure); the body
keeps the governing prose ("The library SHALL model … `versions` and `aaguid` are
Required …", ~330).

Suggested table → scenario homes (verify against the full file):
- core-model canonical CBOR encoding → "Encoding a getInfo request map with multiple keys"
- core-model getInfo response structure → "Minimal getInfo response decodes"
- core-model getAssertion request structure → "Minimal getAssertion request encodes"
- core-model getAssertion response structure → "Minimal getAssertion response decodes"
- core-model CTAP2 status code space → "Named code maps to its variant"
- core-model COSE ES256 key representation → "Well-formed ES256 public key decodes"
- testing-strategy failure-path matrix → "Every mapped status code produces its typed error in CI"
- transport-hid CTAPHID framing → "Single-packet message"
- transport-pcsc typed error mapping → "Every failure surfaces typed"

### Rule M — MODIFIED blocks get the same repair and keep their own units (`add-client-pin`)

A MODIFIED block replaces the whole requirement at archive, so it gets the **same kind of
repair as its base**: its own bodies to ≤ 500 by moving its own units into its own
scenarios under the same rules (0/A/B/C/S). It **keeps every unit it originally had** — it
does **not** import base text it never carried. Where the base relocates a unit that the
MODIFIED block also carries in its body, the counterpart is moved the same way when the
MODIFIED body needs it moved. The dependent repair never drops a scenario the MODIFIED block
already carries. **This property is enforced mechanically:
every unit the base requirement and the MODIFIED requirement BOTH originally contained must still be present in the repaired MODIFIED requirement — never a superset.**
A shared unit lost from the MODIFIED block is a violation. (The
pre-existing mismatches F1–F3 below are Findings, not mirror failures: F1/F2 are orphan
names with no base requirement, F3 a zero-overlap scenario set; their intersections are
empty or partial and are counted as such, not flagged.)

**Worked example — `add-client-pin`/ceremony "Typed status-code handling"** (MODIFIED,
1096) vs base `ceremony` "Typed status-code handling" (838). The base repair relocates the base's
status→error enumeration into the base scenario that exercises it (e.g. "No matching
credential maps to NoCredentials"). The dependent repair then repairs the MODIFIED block's **own**
over-length body the same way: it moves the MODIFIED enumeration (the units the MODIFIED
block itself carries) into the MODIFIED scenarios that exercise them, and moves the
MODIFIED body's PIN-specific sentences into the PIN scenarios ("Wrong PIN maps to
IncorrectPin…", etc.), trimming the MODIFIED body to ≤ 500. It keeps every unit the MODIFIED
block originally had and every scenario title it already carries (for the non-F1–F3 blocks
these happen to include the base's titles — a pre-existing fact, not something the repair
imports). It does **not** add the base's relocated sentences to the MODIFIED block unless
the MODIFIED block already carried them. The preservation check verifies the units both originals share
survive in the repaired MODIFIED block.

### Rule S — sanctioned splits

For **exactly the three bodies** whose only SHALL/MUST sentence is itself > 500 (the
feasibility escalations, now ruled), the governing sentence may be **split into clauses at
the junction named below**, with **no word changed, added, dropped or reordered**: the
pieces, read in order, are the original sentence once punctuation, whitespace and letter
case are ignored. Every piece stays in the delta **under the same requirement** — its body
or one of its existing scenarios. The body keeps a piece that **contains SHALL
or MUST** and ends at **≤ 500 by the validator's count**. **No other sentence is split.**
This is the sole exception to the rulebook's "a sentence is never split mid-way" rule, and
it is a *clause* split, not a reword: the citation stays attached to the clause that carried
it. **The split is policed mechanically** (the sanctioned list, piece reproduction,
designated homes, order). Lengths below are validator-style counts (`len(norm_ws(piece))`,
equal to the count of the piece standing alone as a body).

**Worked example 1 — `add-client-pin`/transport-soft "authenticatorGetInfo"** (MODIFIED,
body 717, shortest SHALL 548). **Junction: the colon after "under harness configuration".**
- **Piece 1 — body, 244 chars, contains SHALL:**
  `The soft token's authenticatorGetInfo response SHALL report a pinned 16-byte AAGUID, versions `["FIDO_2_0", "FIDO_2_1"]`, options `up: true`, `rk: true`, `uv: <uv-capable>` — and, since v2, the clientPIN feature set under harness configuration:`
- **Piece 2 — 303 chars, no SHALL → scenario "Info advertises the clientPIN feature set when
  configured", marked `carried`** (its THEN already asserts the three configured members
  `clientPin`/`pinUvAuthToken`/`pinUvAuthProtocols`; the `forcePINChange`/`minPINLength`
  optionality clause is not asserted by the steps, so the piece rides in its own words).
  Appended as a THEN bullet:
  `` `clientPin: true` when a clientPIN is modeled, `pinUvAuthToken: true` when the §6.5.5.7.2 subcommand is modeled, `pinUvAuthProtocols: [2, 1]` by default (the authenticator's decreasing preference order, CTAP2.1 §6.4), with `forcePINChange` and `minPINLength` available as optional harness configuration. ``
- The trailing non-SHALL sentence (168 chars) "Defaults keep v1 behavior unchanged: …"
  moves to **"Default configuration unchanged from v1"** (`exercised` — its THEN asserts no
  clientPIN members and the v1 shape), so the body is the single clean clause Piece 1.
- **Body final: 244** (Piece 1 only), SHALL present. Finding F3 (scenario-set replacement)
  is separate from the split (see Findings); the split does not touch scenario titles.

**Worked example 2 — `add-client-pin`/transport-soft "clientPIN error injection"** (ADDED,
body 638, a single 638-char SHALL sentence). **Junctions: the colon after "one-shot/persistent
discipline", then both semicolons** (each knob has its own exercising scenario).
- **Piece 1 — body, 113 chars, contains SHALL:**
  `The soft token SHALL expose clientPIN-directed injection knobs under the existing one-shot/persistent discipline:`
- **Piece 2 — 93 chars, SHALL → "Status knob fires on a clientPIN hop" (`exercised`)**, THEN bullet:
  `the generic status knob SHALL fire on authenticatorClientPIN hops exactly as on getAssertion;`
- **Piece 3 — 219 chars, SHALL → "Deviant protocol peer exercises client verification"
  (`exercised`)**, THEN bullet:
  `` a `wrong-protocol` knob SHALL force the token to accept a client handshake under a protocol it did not advertise (so the CLIENT's protocol verification — KDF choice and MAC length — is exercised against a deviant peer); ``
- **Piece 4 — 210 chars, SHALL → "Shared-secret mismatch knob proves the client derives
  independently" (`exercised`)**, appended as a prose line (the clause-initial "and" reads as
  a continuation, not a step):
  `` and a `pin-echo-decrypt` knob SHALL make the token decrypt pinHashEnc with a DIFFERENT key than the correctly derived shared secret (so the client's own decapsulate/derive path is proven, not just the token's). ``
- **Body final: 113** (Piece 1 only), SHALL present.

**Worked example 3 — `transport-pcsc` "Every APDU exchange and wait is bounded by the
ceremony budget"** (ADDED, body 850, shortest SHALL 521). **Junction: before "and SHALL
return typed `Timeout`".** The sentence has two SHALLs; the junction keeps the first in the
body.
- **Piece 1 — body, 415 chars, contains SHALL:**
  `Every operation of this transport — reader enumeration (`SCardListReaders`), connect (`SCardConnect`, including any bounded shared-mode retry), SELECT, each command APDU exchange (including chaining and GET RESPONSE hops and the 9100/GETRESPONSE loop), each NFC presence poll slice, and each shared-mode connect retry — SHALL consume the REMAINING ceremony budget (async-core D4, single budget, no per-hop timeouts)`
- **Piece 2 — 105 chars, SHALL → "Budget expiry during connect is typed" (`exercised` — its
  THEN asserts connect returns typed `Timeout` naming the connect phase on expiry)**, rides
  as an **`AND` step**:
  `- **AND** and SHALL return typed `Timeout` naming the expired phase when the budget is exhausted at that operation.`
  (The step keyword `AND` is structural; the piece keeps its clause-initial "and" — the
  cosmetic doubling is the price of zero rewording.)
- The two non-SHALL sentences **must** move (body would be 744 > 500):
  - "No transport wait MAY be unbounded … (stack invariant)." (157) → **"Every exchange hop
    inherits the remaining budget"** (`carried` — the THEN asserts the transport never
    substitutes a fixed timeout for the remaining budget; the unbounded-wait/stack-invariant
    clause rides in its own words), THEN bullet.
  - "Blocking PC/SC calls run on the `fidoh-tokio` blocking pool … current slice." (170) →
    **"Blocking call abort path respects the slice"** (`exercised`), THEN bullet.
- **Body final: 415** (Piece 1 only), SHALL present.

### Per-requirement decision procedure

1. Compute the validator-exact body length. If ≤ 500 and no preamble prose, skip.
   **If the body is one of the three sanctioned splits (table below), repair it
   by Rule S at the named junction; no other body is split.**
2. Identify movable units (whole sentences / table rows / list items) and, for each,
   the existing scenario that exercises it (or the most relevant one, `carried`).
3. Apply Rule A/B/C (or Rule S for the three sanctioned bodies) to move units until the
   body ≤ 500 (validator count), keeping SHALL/MUST and all scenarios. Tables ride in a
   scenario (P1); a lead-in moves with its block. Normative text stays with the
   requirement; only non-normative text no scenario can host goes to `design.md`,
   with no pointer sentence.
4. Move preamble prose (Rule 0): to `## Purpose` in the same delta for the eight base
   new-capability files; to `add-client-pin/design.md` for the three `add-client-pin`
   prose deltas. For MODIFIED, apply Rule M (same kind of repair; keep its own units).
5. Verify: `openspec validate <change-id> --strict` (2.3.0) clean for this file.
6. Report every moved unit with its host scenario and `exercised`/`carried` mark,
   plus any `design.md` move with its reason.

**Destination guarantee:** every overflow unit gets exactly one home — an exercising
or most-relevant scenario of the same requirement (preferred) or, for non-normative
text no scenario can host, `design.md`. No sentence is dropped, and none is left in the
body past 500. Because each unit moves whole and verbatim, its citation stays attached; a repair
that rewords, drops or reorders a sentence is refused, because the repaired tree is
compared with the pre-repair tree sentence by sentence.

## Probes (run on a scratch copy, never the repo store)

Scratch stores under a temporary directory (a toy `openspec/` with the repo's
`config.yaml`, or an export of the base commit). CLI invoked as
`npx -y @fission-ai/openspec@<ver>`; `rc` captured before filtering `npm notice`.

### P1 — markdown table inside a scenario block
`npx -y @fission-ai/openspec@2.3.0 validate p1-table-in-scenario --strict` → **rc=0**
```
Change 'p1-table-in-scenario' is valid
```
**Accepted.** A table after the THEN bullets is scenario text.

### P2 — prose lines inside a scenario that already has WHEN/THEN
`npx -y @fission-ai/openspec@2.3.0 validate p2-prose-in-scenario --strict` → **rc=0**
```
Change 'p2-prose-in-scenario' is valid
```
**Accepted.** (Boundary, P2b: a scenario whose body is prose **only**, no WHEN/THEN,
warns: `scenario "Prose without steps" is missing a WHEN/GIVEN step and a THEN step`.
Repair scenarios already carry WHEN/THEN, so appended prose/table is safe.)

### P3 — a THEN bullet longer than 500 characters
`npx -y @fission-ai/openspec@2.3.0 validate p3-long-then --strict` → **rc=0**
```
Change 'p3-long-then' is valid
```
**Accepted.** Scenario text is exempt from the 500 limit.

### P4 — archive a new-capability change WITHOUT a Purpose; the placeholder
`npx -y @fission-ai/openspec@2.3.0 archive p4-nopurpose --yes --json` → **rc=0**,
`"specsUpdated": true`. Then
`npx -y @fission-ai/openspec@2.3.0 validate --specs --strict` → **rc=1**, full warning:
```
✗ spec/probe-cap
  ⚠ [WARNING] overview: Purpose section is still a placeholder rather than a Purpose
  anyone wrote (the sentence `openspec archive` writes for a new capability, or a
  `TBD`/`TODO` marker left in its place). Replace it with what this capability is for,
  editing the main spec directly: a `## Purpose` in a delta is read only when the
  capability is created, so it cannot replace this one.
Totals: 0 passed, 1 failed (1 items)
```
**Confirmed:** the archived requirement body + table-in-scenario
pass everything; the **only** failure is the `TBD - created by archiving …` Purpose
placeholder. The table survives verbatim into the main spec. **Note:** the
warning's own suggestion to "edit the main spec directly" is overridden by the
CLI-written-only rule: a Purpose goes into the delta **before** the capability's first
archive; a placeholder already written is fixed by un-archive → add delta Purpose →
re-archive, never a hand edit of `openspec/specs/`. See OQ-1.

### P4b — a delta WITH a real `## Purpose` archives clean
`archive p4b-archive-purpose --yes --json` → rc=0; `validate --specs --strict` →
`✓ spec/probe-cap2`. **A delta `## Purpose` ≥ 50 chars is carried into the main spec and
passes strict** when the capability is created. (X1 reproduces this at
1.13.1, 2.2.0, 2.3.0 and 2.4.1.)

### P5 — does 1.13.1 still accept the repaired shapes?
On the probe store: `npx -y @fission-ai/openspec@1.13.1 validate --all --strict` →
all active probe changes `✓`. **Authoritative P5 is on the real repaired store (a scratch
copy): `Totals: 11 passed, 0 failed`, rc=0.** Both releases hold.

### P6 — preamble threshold
`validate p6-title-only --strict` → **rc=0** (title-only preamble, no warning).
`validate p6b-prose-preamble --strict` → **rc=1**
```
⚠ [WARNING] probe-cap/spec.md: Text above the first "## " section is not carried into
the main spec by archive. Move it into a requirement, or into proposal.md or design.md.
```
**Confirms** why only 11 of 15 files warn, and that moving prose out of the preamble
clears it.

### P7 — MODIFIED length-growth semantics
Before the base archives: `validate p7-mod --strict` → **rc=0** (only the INFO
target-not-exist; the >500 MODIFIED body is not warned). After `archive p7-base --yes`:
`validate p7-mod --strict` → **rc=1**
```
⚠ [WARNING] probe-cap7/spec.md: MODIFIED "Probe base requirement": Requirement text is
very long (>500 characters). …
```
**Confirms** MODIFIED bodies must be repaired to ≤500 even though the pre-archive `--all` does
not warn them (they become main-spec requirements after the base archives).

### P8 — a numbered list inside a scenario
A new-capability delta whose scenario carries a numbered list after its THEN bullet:
`npx -y @fission-ai/openspec@2.3.0 validate p8-numlist --strict` → **rc=0**
```
Change 'p8-numlist' is valid
```
`npx -y @fission-ai/openspec@1.13.1 validate p8-numlist --strict` → **rc=0**
```
Change 'p8-numlist' is valid
```
**Accepted at both releases.** Rule B's large-numbered-list path rests on recorded
evidence. (The two requirements carrying numbered lists: `pinUvAuthToken acquisition
flow`, `CBOR decode strictness policy`.)

### P9 — the `## Purpose` move on all eight real new-capability deltas
On an export of the base commit, move each of the eight base preambles' prose under a
`## Purpose` heading in its own delta (the Rule 0 move), then validate the whole store:
- 2.3.0 `validate --all --strict`: WARNING lines **74 → 66** (the eight preamble
  warnings clear), ERROR **0**. The only remaining preamble warnings are the three
  `add-client-pin` prose deltas (ceremony, error-diagnostics, transport-soft), which
  Rule 0 sends to `design.md`, not Purpose.
- 1.13.1 `validate --all --strict`: `Totals: 11 passed, 0 failed`, **rc=0**.

**The escape hatch is not triggered:** the `## Purpose` move validates clean at both
1.13.1 and 2.3.0 on every one of the eight real delta files. (X1/X2 give
the archive-time behavior: X1 carries Purpose into a created capability; X2 shows a
later MODIFIED delta's Purpose is ignored with a warning, hence `design.md` for the
three `add-client-pin` prose deltas.)

## What the repair must preserve

Every sentence of every pre-repair requirement body and scenario is still present, in
its original order, in its own requirement, word for word: each base scenario unit is
present verbatim, in original relative order, in that same-titled scenario of the same
requirement.

Text moves only to an allowed home:
- a **requirement-body unit**: the same requirement's body, one of the same
  requirement's scenarios (same delta file), or `design.md` **only if the unit is
  non-normative** (no SHALL/MUST). Anything else (another requirement's body/scenario,
  another delta file, `proposal.md`, the task list, the preamble or a `## Purpose`) is
  refused.
- a **preamble unit**: the delta's `## Purpose`, `design.md`, or the file's own preamble
  region (unmoved). Anything else is refused.

Nothing is added: the repaired store holds no sentence the pre-repair store did not.
Every repaired delta unit matches some base unit of the same change verbatim; headings
are structural, not units, and a housing heading is the only new text.

A MODIFIED block keeps every sentence it shared with its base requirement and imports
nothing else: every unit both originals contained is present in the repaired MODIFIED
requirement, anywhere within that requirement (its body or one of its scenarios), and
the block carries no base text it never carried.

Each of the three sanctioned splits has all its pieces present, in order, in the homes
Rule S names, and no other sentence is split: the pieces reproduce the original sentence
once punctuation, whitespace and letter case are ignored, and each piece sits in its
designated home.

After the repair every requirement body is at most 500 characters by the validator's
count.

This is checked outside the repository: the repaired tree is compared with the
pre-repair tree, sentence by sentence.

## Feasibility table: all 72 over-length bodies

The lengths are the validator's own count on the commit the repair starts from
(`Scen` = scenario count; `Shortest SHALL/MUST` = length of the shortest whole-word
SHALL/MUST sentence, or `—` if none). **A body whose shortest SHALL/MUST sentence is
itself > 500 cannot be repaired by verbatim relocation while keeping a SHALL/MUST
sentence in the body. Exactly three such bodies are repaired by sanctioned clause split
(Rule S), so their verdict is `repairable (split)`. Any other such body would still be
`**ESCALATE**`.** All 72 requirements have ≥ 1 scenario.

| Change/cap | Requirement | Body | Shortest SHALL/MUST | Scen | Verdict |
|---|---|---|---|---|---|
| add-client-pin/async-core | Transport trait for device discovery and connection | 1019 | 103 | 4 | repairable |
| add-client-pin/ceremony | Ceremony inputs and RP-agnostic boundary | 1657 | 186 | 3 | repairable |
| add-client-pin/ceremony | Ceremony sequence per CTAP2.1 §6.2 with single-budget keepalive loop | 1283 | 196 | 3 | repairable |
| add-client-pin/ceremony | PIN-provider callback seam | 884 | 128 | 3 | repairable |
| add-client-pin/ceremony | Typed status-code handling | 1096 | 58 | 7 | repairable |
| add-client-pin/ceremony | pinUvAuth protocols one and two | 1771 | 171 | 4 | repairable |
| add-client-pin/ceremony | pinUvAuthToken acquisition flow | 2912 | 98 | 7 | repairable |
| add-client-pin/error-diagnostics | Errors implement std::error::Error under the std feature | 546 | 177 | 2 | repairable |
| add-client-pin/error-diagnostics | No secrets in error messages or debug output | 557 | 230 | 2 | repairable |
| add-client-pin/error-diagnostics | Single library error surface is the ceremony taxonomy | 1173 | 133 | 3 | repairable |
| add-client-pin/fidoh-cli-ui | The crate stays the terminal leaf with tokio entering only via the adapter | 954 | 70 | 3 | repairable |
| add-client-pin/transport-soft | authenticatorGetInfo | 717 | 548 | 2 | repairable (split) |
| add-client-pin/transport-soft | clientPIN error injection | 638 | 638 | 3 | repairable (split) |
| add-client-pin/transport-soft | clientPIN state machine | 1633 | 119 | 6 | repairable |
| async-core/async-core | Blocking-syscall transport policy with spawn_blocking adapter | 636 | 155 | 2 | repairable |
| async-core/async-core | Ceremony trait for orchestration entry | 569 | 99 | 2 | repairable |
| async-core/async-core | Crate graph with dependencies only toward fidoh-core | 782 | 302 | 2 | repairable |
| async-core/async-core | Device trait for CTAP command exchange and channel lifecycle | 629 | 124 | 3 | repairable |
| async-core/async-core | Single-budget timeout model with safe cancellation | 579 | 82 | 2 | repairable |
| async-core/async-core | Transport trait for device discovery and connection | 710 | 103 | 3 | repairable |
| ceremony/ceremony | Ceremony error taxonomy | 588 | 139 | 1 | repairable |
| ceremony/ceremony | Ceremony inputs and RP-agnostic boundary | 898 | 193 | 2 | repairable |
| ceremony/ceremony | Ceremony sequence per CTAP2.1 §6.2 with single-budget keepalive loop | 1073 | 196 | 2 | repairable |
| ceremony/ceremony | Deterministic device selection | 952 | 80 | 2 | repairable |
| ceremony/ceremony | Multi-assertion drain via authenticatorGetNextAssertion | 541 | 76 | 2 | repairable |
| ceremony/ceremony | Returned assertion fidelity and credential verification | 718 | 122 | 1 | repairable |
| ceremony/ceremony | Transport discovery collects candidates across all transports | 766 | 120 | 2 | repairable |
| ceremony/ceremony | Typed status-code handling | 838 | 58 | 3 | repairable |
| core-model/core-model | CBOR decode strictness policy | 972 | 62 | 3 | repairable |
| core-model/core-model | COSE ES256 key representation | 1023 | 73 | 3 | repairable |
| core-model/core-model | CTAP2 canonical CBOR encoding | 1390 | 135 | 2 | repairable |
| core-model/core-model | CTAP2 status code space | 4185 | 188 | 2 | repairable |
| core-model/core-model | PIN/UV auth parameter shapes | 847 | 94 | 2 | repairable |
| core-model/core-model | authenticatorGetAssertion request structure | 1208 | 82 | 3 | repairable |
| core-model/core-model | authenticatorGetAssertion response structure | 1166 | 144 | 3 | repairable |
| core-model/core-model | authenticatorGetInfo option IDs | 924 | 82 | 2 | repairable |
| core-model/core-model | authenticatorGetInfo response structure | 2356 | 122 | 2 | repairable |
| error-diagnostics/error-diagnostics | Diagnostics for NoDevice, AmbiguousDevice, and channel-open failures | 772 | 191 | 3 | repairable |
| error-diagnostics/error-diagnostics | Error values and messages MUST NOT contain secrets or credential material | 660 | 157 | 2 | repairable |
| error-diagnostics/error-diagnostics | Every typed error carries actionable structured context | 839 | 182 | 3 | repairable |
| error-diagnostics/error-diagnostics | Single library error surface is the ceremony taxonomy | 930 | 133 | 2 | repairable |
| error-diagnostics/error-diagnostics | docs/errors.md is the operator-facing error reference | 803 | 225 | 2 | repairable |
| fidoh-cli-ui/fidoh-cli-ui | Device listing aggregates all transports with visible diagnostics | 679 | 220 | 2 | repairable |
| fidoh-cli-ui/fidoh-cli-ui | The assert subcommand runs the full ceremony with keepalive UX and typed error rendering | 946 | 137 | 3 | repairable |
| fidoh-cli-ui/fidoh-cli-ui | The crate stays the terminal leaf with tokio entering only via the adapter | 511 | 70 | 2 | repairable |
| fidoh-tokio/fidoh-tokio | Blocking transport calls are bridged via spawn_blocking with budget-sliced abort paths | 872 | 156 | 5 | repairable |
| fidoh-tokio/fidoh-tokio | Only fidoh-tokio names tokio | 507 | 101 | 2 | repairable |
| testing-strategy/testing-strategy | CBOR decoder fuzz target | 769 | 155 | 2 | repairable |
| testing-strategy/testing-strategy | Conformance vector provenance | 778 | 80 | 2 | repairable |
| testing-strategy/testing-strategy | Hardware test tiers and gating | 845 | 135 | 2 | repairable |
| testing-strategy/testing-strategy | MSRV and lint CI gates | 937 | 82 | 3 | repairable |
| testing-strategy/testing-strategy | Mandatory soft-token CI failure-path matrix | 2591 | 169 | 3 | repairable |
| testing-strategy/testing-strategy | Three-tier test pyramid | 832 | 151 | 2 | repairable |
| transport-hid/transport-hid | CTAPHID framing over 64-byte HID reports | 1394 | 96 | 4 | repairable |
| transport-hid/transport-hid | CTAPHID_CANCEL on caller cancellation | 1292 | 168 | 2 | repairable |
| transport-hid/transport-hid | CTAPHID_ERROR mapping to typed transport errors | 1286 | 176 | 2 | repairable |
| transport-hid/transport-hid | CTAPHID_KEEPALIVE surfaced as progress signals with budget-bounded waits | 1345 | 208 | 4 | repairable |
| transport-hid/transport-hid | Capability-gated commands and the capabilities byte | 799 | 150 | 2 | repairable |
| transport-hid/transport-hid | Channel allocation via CTAPHID_INIT on the broadcast CID | 1313 | 97 | 3 | repairable |
| transport-hid/transport-hid | Channel lock (CTAPHID_LOCK) is not used in v1 | 513 | 192 | 2 | repairable |
| transport-hid/transport-hid | Linux hidraw enumeration filtered by FIDO usage page and usage | 1294 | 154 | 3 | repairable |
| transport-hid/transport-hid | Message reassembly and packet ordering rules | 1418 | 203 | 5 | repairable |
| transport-pcsc/transport-pcsc | CTAP command APDU framing per CTAP2.1 §11.3.5 | 1367 | 113 | 4 | repairable |
| transport-pcsc/transport-pcsc | Every APDU exchange and wait is bounded by the ceremony budget | 850 | 521 | 3 | repairable (split) |
| transport-pcsc/transport-pcsc | FIDO applet selection and capability gating per CTAP2.1 §11.3.3 | 1629 | 214 | 4 | repairable |
| transport-pcsc/transport-pcsc | NFC field handling and T=CL specifics | 1960 | 226 | 4 | repairable |
| transport-pcsc/transport-pcsc | Reader enumeration and connection via the PC/SC resource manager | 1497 | 89 | 5 | repairable |
| transport-pcsc/transport-pcsc | Typed error mapping from PC/SC codes and ISO 7816 status words | 2811 | 314 | 5 | repairable |
| transport-pcsc/transport-pcsc | Unified APDU layer over CCID and NFC transports | 665 | 278 | 2 | repairable |
| transport-soft/transport-soft | Error injection knobs | 695 | 63 | 4 | repairable |
| transport-soft/transport-soft | Internal authenticatorMakeCredential | 568 | 83 | 2 | repairable |
| transport-soft/transport-soft | UP/UV behavior modes | 674 | 55 | 4 | repairable |

### The three bodies repaired by sanctioned split (Rule S)

Each body's **only** SHALL/MUST sentence was itself > 500, so verbatim relocation alone
could not reach ≤ 500 while keeping a SHALL/MUST sentence in the body. Each is repaired
by a sanctioned clause split of the governing sentence: no word changed, added, dropped
or reordered, with every piece staying under the same requirement. The junctions,
pieces, lengths and host scenarios are worked out in **Rule S** above.

1. **`add-client-pin`/transport-soft "authenticatorGetInfo"** (body 717, shortest SHALL
   548; also Finding F3). Split at the colon after "under harness configuration": the
   body keeps the 244-char SHALL piece; the 303-char enumeration rides in "Info
   advertises the clientPIN feature set when configured" (`carried`); the trailing
   non-SHALL sentence moves to "Default configuration unchanged from v1" (`exercised`).
   F3's scenario-set replacement is separate from the split (see Findings).
2. **`add-client-pin`/transport-soft "clientPIN error injection"** (body 638, shortest
   SHALL 638). Split at the colon after "one-shot/persistent discipline" and both
   semicolons: the body keeps the 113-char SHALL piece; each knob clause (93 / 219 / 210
   chars) rides in its own exercising scenario (`exercised`).
3. **`transport-pcsc` "Every APDU exchange and wait is bounded by the ceremony budget"**
   (body 850, shortest SHALL 521). Split before "and SHALL return typed `Timeout`": the
   body keeps the 415-char SHALL piece; the 105-char "and SHALL return typed `Timeout` …"
   piece rides as an `AND` step in "Budget expiry during connect is typed" (`exercised`);
   the two non-SHALL sentences move to their scenarios. Verified on a scratch copy.

## Findings: three archive defects in `add-client-pin`

These exist before the repair, are **not** caused by the format repair, and surface as
INFO (allowed by the done condition), but would refuse archive once the base changes
compile. This repair leaves the three defects as it found them; a follow-up change
reconciles them (F1 and F2 filed as ADDED requirements with their text untouched, F3
carrying the base's two scenarios verbatim). The repair does repair these blocks' body
lengths (F3's body by sanctioned split).

- **F1 — orphan MODIFIED name.** `add-client-pin/error-diagnostics` MODIFIED
  "No secrets in error messages or debug output" names a requirement the base
  `error-diagnostics` change does not add (base has "Error values and messages MUST NOT
  contain secrets or credential material"). At archive this MODIFIED has no target.
- **F2 — orphan MODIFIED name.** Same file, MODIFIED "Errors implement
  std::error::Error under the std feature" — no such base requirement (base has "Display
  for humans, structured fields for programs"). No test/doc cites either orphan name.
- **F3 — scenario-set replacement.** `add-client-pin/transport-soft` MODIFIED
  "authenticatorGetInfo" carries scenarios {Default configuration unchanged from v1,
  Info advertises the clientPIN feature set when configured} while the base requirement
  has {Default getInfo response, Pinned AAGUID is stable} — zero overlap. A MODIFIED may
  not drop the current spec's scenarios, so archive would refuse. **This requirement is
  also sanctioned-split body #1: the split repairs its length, not this
  scenario-set mismatch.**

## Decisions (chosen defaults) and alternatives rejected

- **D1 — Preamble prose: `## Purpose` in the same delta for the eight new-capability
  files; `design.md` for the three `add-client-pin` prose deltas.** The H1
  title stays. Alternatives rejected: (a) move into a requirement body — preambles are
  descriptive scope, not SHALL behavior, and would inflate bodies; (b) `design.md` for
  the eight — it would keep the bytes but lose them from the compiled spec at archive
  (X1 shows Purpose is carried; design.md is not); (c) `## Purpose` for the three
  `add-client-pin` deltas — their capabilities are created by the bases that archive
  first, so a later delta's Purpose is ignored (X2) and the prose would be lost.
- **D2 — Tables ride in the exercising scenario, not design.md.** P1/P4 prove acceptance
  through archive; this keeps protocol field tables in specs (config rule) and avoids
  losing them from the compiled spec. No table leaves the delta. Alternative
  rejected: moving tables to design.md by default.
- **D3 — Repair MODIFIED bodies to ≤500 even though `--all` doesn't warn them before the base archives.**
  P7 shows they are enforced after the base archives; Rule M requires it.
- **D4 — No scenario-keyword reformatting.** 2.3.0's step check accepts bare uppercase
  WHEN/THEN (verified in source and by the clean 2.3.0 run on bare-keyword files), so the
  older "must bold" note does not apply at this pin; bolding would touch scenario text
  needlessly.
- **D5 — `skip_specs: true`, no delta.** No requirement pins the CLI version (only
  `ci.yml` does), so the pin contradicts no requirement. Alternative rejected: inventing
  a delta to satisfy validation — the proposal instructions forbid it.
- **D7 — Sanctioned splits: clause split, not reword; pieces pinned to
  designated homes.** For the three bodies whose only SHALL/MUST sentence is > 500, the
  governing sentence is split at the named junction with no word changed/added/dropped/
  reordered; the body keeps the SHALL piece (≤ 500) and each moved piece rides in a named
  existing scenario. Rule S lists the pieces of each split, and each reproduces its
  original sentence and sits in its designated home. Alternatives
  rejected: (a) reword to shorten — forbidden (detaches citations, changes meaning); (b) add
  a new scenario to host part — forbidden (no scenario add); (c) accept the warning — fails
  `--strict`, blocks the pin; (d) drop `--strict` — weakens the gate. The body keeps only the
  SHALL piece (the other sentences move to their scenarios) so sentence extraction stays
  unambiguous — a clause-final piece sharing a paragraph with a following sentence would
  otherwise join into one unit. Body 3's named junction keeps the first of the sentence's two
  SHALLs in the body, so it works as named (no alternative junction needed).

## Risks / Trade-offs

- [A reworded or missing sentence] → the repaired tree is compared with the pre-repair
  tree sentence by sentence, and the repair is refused.
- [A move detaches a citation] → sentences are matched whole, citation included; a
  detached citation breaks the contiguous match and is reported.
- [A MODIFIED block loses a unit both originals shared] → Rule M keeps its own units;
  the same sentence-by-sentence comparison refuses it.
- [Body drops SHALL/MUST after a move] → the decision procedure keeps ≥1 SHALL sentence;
  `validate <change> --strict` catches a missing keyword; the three bodies where no legal
  move could keep one are repaired by sanctioned split (Rule S), whose body piece carries
  SHALL/MUST.
- [A sanctioned split rewords or misplaces a piece] → the pieces of each split are held
  against their original sentence and their designated homes, and an unsanctioned split
  is a new sentence and is refused.

## Open Questions

- **OQ-1 — Purpose at archive.** A delta's `## Purpose` is read
  **only when the capability is created**, so it must be written into the delta **before**
  that capability's first archive; it cannot replace a placeholder afterwards, and a hand
  edit of `openspec/specs/` is what the CLI-written-only rule forbids. The eight
  new-capability deltas get their Purpose from the moved preamble prose (Rule 0), so they
  archive clean. **Remaining:** `async-core` and `transport-hid` have title-only preambles,
  so a compiled spec for either would get the `TBD` placeholder (P4). Each needs **one new
  sentence** of Purpose written into its delta **before** its first archive; it is new
  text, a decision for the repository's owner. If a placeholder is ever already written,
  the fix is the CLI route: un-archive → add the delta `## Purpose` → re-archive (P4b),
  never a direct main-spec edit. The full P4 warning is quoted in the P4 probe above.

## Done condition

Done = 2.3.0 `validate --all --strict` zero WARNING / zero ERROR (INFO allowed); each
change passes on its own; 1.13.1 all-passed / 0 failed; no sentence of the pre-repair
store is lost, reworded or reordered, and each sanctioned split is whole. The three
sanctioned-split bodies are repaired by split (Rule S), so their bodies are ≤ 500 and no
longer warn.
At 1.13.1 every change that passed before the repair passes after it, and so does this
change.
