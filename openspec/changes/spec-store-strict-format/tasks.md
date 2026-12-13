# Tasks

Every repair applies the design.md rulebook (Rules 0/A/B/C/M/S) and moves text
**verbatim**. Class key: **A** = 501–600 trim-in-place; **B** = enumeration/prose an
existing scenario exercises; **C** = table / unexercised text (probe-backed, rides in a
scenario); **M** = MODIFIED, same repair + keep its own units; **S** = sanctioned
clause split (the three sanctioned bodies only). Requirement names and scenario names
never change; no scenario is added or removed.

**Rules every repair follows:** content stays with its requirement; no pointer
sentence; a lead-in moves with its block unless the body would lose its last
SHALL/MUST; every moved unit is listed with its host scenario, marked `exercised`
or `carried`. The three bodies whose only SHALL/MUST sentence is itself over 500
are repaired by sanctioned clause split (Rule S) at the named junction: no word
changed, added, dropped or reordered; no other sentence is split. A MODIFIED block
gets the same repair as its base and keeps every unit it originally had; it does
not import base text it never carried.

**Order:** the base changes are repaired before the dependent `add-client-pin`. The
base repairs edit disjoint change directories and run in parallel. The two dependent
repairs both append Rule 0 preamble sections to `add-client-pin/design.md`, so they
run in order.

Common verification for each repair (run on its own change):
`npx -y @fission-ai/openspec@2.3.0 validate <change-id> --strict` shows no WARNING and no
ERROR line naming a requirement or file that task repairs (a piece that shares a change with
other pieces is done at that per-file/per-requirement reading; the change-level result — the
command ends `Change '<id>' is valid`, exits 0, no WARNING, no ERROR — belongs to the last
piece of that change or to integration).
Where one task line is carried by several repair tasks, the line's box is ticked by the piece
that completes it, and at integration when those pieces run in parallel.

## 1. Base-change repairs (parallel; disjoint change directories)

- [x] 1.1a Repair `core-model` — the six table moves (first of two
  sequential repairs sharing the file). Files:
  `openspec/changes/core-model/specs/core-model/spec.md` (preamble prose → `## Purpose`
  in the same file, Rule 0). Requirements (class C, tables ride in scenarios): CTAP2
  canonical CBOR encoding (1391); authenticatorGetInfo response structure (2357);
  authenticatorGetAssertion request structure (1209); authenticatorGetAssertion response
  structure (1167); CTAP2 status code space (4186); COSE ES256 key representation (1025).
  Verify per the common check.
- [x] 1.1b Repair `core-model` — the three enumeration bodies (depends
  on 1.1a, same file). Files: `openspec/changes/core-model/specs/core-model/spec.md`.
  Requirements (class B): CBOR decode strictness policy (1009); authenticatorGetInfo
  option IDs (924 — embedded-enumeration nuance); PIN/UV auth parameter shapes (863).
  Verify per the common check.
- [x] 1.2 Repair `async-core` (6 over-length). Files:
  `openspec/changes/async-core/specs/async-core/spec.md` (title-only preamble, no prose
  move). Requirements: Transport trait for device discovery and connection (710, B);
  Device trait for CTAP command exchange and channel lifecycle (629, B — keepalive
  sentence; C fallback if no scenario exercises it); Ceremony trait for orchestration
  entry (569, A); Crate graph with dependencies only toward fidoh-core (782, B);
  Blocking-syscall transport policy with spawn_blocking adapter (636, B); Single-budget
  timeout model with safe cancellation (579, A). Verify per the common check.
- [x] 1.3 Repair `ceremony` (8 over-length). Files:
  `openspec/changes/ceremony/specs/ceremony/spec.md` (preamble prose → `## Purpose` in
  the same file, Rule 0). Requirements: Transport discovery collects candidates across all transports (766, B);
  Deterministic device selection (952, B); Ceremony inputs and RP-agnostic boundary (898,
  B); Ceremony sequence per CTAP2.1 §6.2 with single-budget keepalive loop (1073, B);
  Typed status-code handling (838, B); Multi-assertion drain via
  authenticatorGetNextAssertion (541, A); Ceremony error taxonomy (588, A); Returned
  assertion fidelity and credential verification (718, B). Verify per the common check.
- [x] 1.4 Repair `transport-soft` (3 over-length). Files:
  `openspec/changes/transport-soft/specs/transport-soft/spec.md` (preamble prose →
  `## Purpose` in the same file, Rule 0). Requirements: Internal
  authenticatorMakeCredential (568, A); UP/UV behavior modes (674, B); Error injection
  knobs (695, B). Verify per the common check.
- [x] 1.5 Repair `transport-hid` (9 over-length, 1 table). Files:
  `openspec/changes/transport-hid/specs/transport-hid/spec.md` (title-only preamble).
  Requirements: CTAPHID framing over 64-byte HID reports (1394, C); Channel allocation
  via CTAPHID_INIT on the broadcast CID (1313, B); Capability-gated commands and the
  capabilities byte (799, B); CTAPHID_CANCEL on caller cancellation (1292, B);
  CTAPHID_ERROR mapping to typed transport errors (1286, B); CTAPHID_KEEPALIVE surfaced
  as progress signals with budget-bounded waits (1345, B); Message reassembly and packet
  ordering rules (1418, B); Channel lock (CTAPHID_LOCK) is not used in v1 (513, A); Linux
  hidraw enumeration filtered by FIDO usage page and usage (1294, B). Verify per common check.
- [x] 1.6 Repair `transport-pcsc` (7 over-length, 1 table). Files:
  `openspec/changes/transport-pcsc/specs/transport-pcsc/spec.md` (preamble prose →
  `## Purpose` in the same file, Rule 0). Requirements: Unified APDU layer over CCID
  and NFC transports (665, B); Reader enumeration and connection via the PC/SC resource
  manager (1498, B); FIDO applet selection and capability gating per CTAP2.1 §11.3.3
  (1668, B); CTAP command APDU framing per CTAP2.1 §11.3.5 (1369, B); NFC field handling
  and T=CL specifics (1962, B); Typed error mapping from PC/SC codes and ISO 7816 status
  words (2813, C). **Sanctioned split (Rule S):** Every APDU exchange and wait
  is bounded by the ceremony budget (850; shortest SHALL 521) — split before "and SHALL
  return typed `Timeout`": the body keeps the 415-char SHALL piece; the 105-char piece
  rides as an AND step in "Budget expiry during connect is typed" (exercised); the two
  non-SHALL sentences move to "Every exchange hop inherits the remaining budget" (carried)
  and "Blocking call abort path respects the slice" (exercised). Body final 415. Verify per
  the common check.
- [x] 1.7 Repair `fidoh-tokio` (2 over-length). Files:
  `openspec/changes/fidoh-tokio/specs/fidoh-tokio/spec.md` (preamble prose → `## Purpose`
  in the same file, Rule 0). Requirements: Blocking transport calls are bridged via spawn_blocking with
  budget-sliced abort paths (872, B); Only fidoh-tokio names tokio (507, A). Verify per the common check.
- [x] 1.8 Repair `fidoh-cli-ui` (3 over-length). Files:
  `openspec/changes/fidoh-cli-ui/specs/fidoh-cli-ui/spec.md` (preamble prose →
  `## Purpose` in the same file, Rule 0). Requirements: Device listing aggregates all transports with visible
  diagnostics (679, B); The assert subcommand runs the full ceremony with keepalive UX
  and typed error rendering (946, B); The crate stays the terminal leaf with tokio
  entering only via the adapter (511, A). Verify per the common check.
- [x] 1.9 Repair `error-diagnostics` (5 over-length). Files:
  `openspec/changes/error-diagnostics/specs/error-diagnostics/spec.md` (preamble prose →
  `## Purpose` in the same file, Rule 0). Requirements: Single library error
  surface is the ceremony taxonomy (930, B); Every typed error carries actionable
  structured context (839, B); Diagnostics for NoDevice, AmbiguousDevice, and channel-open
  failures (772, B); Error values and messages MUST NOT contain secrets or credential
  material (660, B); docs/errors.md is the operator-facing error reference (803, B).
  Verify per the common check.
- [x] 1.10 Repair `testing-strategy` (6 over-length, 1 table). Files:
  `openspec/changes/testing-strategy/specs/testing-strategy/spec.md` (preamble prose →
  `## Purpose` in the same file, Rule 0). Requirements: Three-tier test pyramid
  (832, B); Mandatory soft-token CI failure-path matrix (2593, C); Hardware test tiers
  and gating (845, B); Conformance vector provenance (778, B); MSRV and lint CI gates
  (938, B); CBOR decoder fuzz target (769, B). Verify per the common check.

## 2. Dependent repairs (after their base changes; `add-client-pin`)

**Ordering:** 2.1 and 2.2 both append their Rule 0 preamble
sections to the one file `openspec/changes/add-client-pin/design.md`, so **2.2 depends
on 2.1** and they run in order, never in parallel.

- [x] 2.1 Repair `add-client-pin` ceremony delta (6 over-length). Depends on 1.2
  (async-core), 1.3 (ceremony), 1.1a/1.1b (core-model), 1.9 (error-diagnostics). Files:
  `openspec/changes/add-client-pin/specs/ceremony/spec.md`,
  `.../add-client-pin/design.md` (ceremony preamble — Rule 0, design.md home because the
  ceremony capability is created by the base change that archives first). Requirements
  (Rule M — same repair as the base, keep its own units): Ceremony inputs and RP-agnostic
  boundary (1657, M/B); Ceremony sequence per CTAP2.1 §6.2 with single-budget keepalive
  loop (1283, M/B); Typed status-code handling (1096, M/B); pinUvAuth protocols one and
  two (1801, B); PIN-provider callback seam (884, B); pinUvAuthToken acquisition flow
  (2977, B). Do not drop any scenario the MODIFIED block already carries; do not import
  base text it never carried. Verify per the common check.
- [x] 2.2 Repair `add-client-pin` other four deltas (8 over-length). Depends on 1.2,
  1.4, 1.8, 1.9 **and 2.1** (shared `add-client-pin/design.md`; run after 2.1). Files:
  `openspec/changes/add-client-pin/specs/{async-core,error-diagnostics,fidoh-cli-ui,
  transport-soft}/spec.md` and the matching `add-client-pin/design.md` preamble sections
  (error-diagnostics, transport-soft — Rule 0 design.md home). Requirements (Rule M):
  async-core Transport trait for device discovery and connection (1019, M/B);
  error-diagnostics No secrets in error messages or debug output (557, M/A — Finding F1,
  repair length only), Single library error surface is the ceremony taxonomy (1173, M/B),
  Errors implement std::error::Error under the std feature (546, M/A — Finding F2, repair
  length only); fidoh-cli-ui The crate stays the terminal leaf with tokio entering only
  via the adapter (954, M/B); transport-soft clientPIN state machine (1633, B).
  **Sanctioned splits (Rule S):** transport-soft authenticatorGetInfo (717;
  shortest SHALL 548; also Finding F3) — split at the colon after "under harness
  configuration": body keeps the 244-char SHALL piece; the 303-char enumeration rides in
  "Info advertises the clientPIN feature set when configured" (carried); the trailing
  non-SHALL sentence moves to "Default configuration unchanged from v1" (exercised); body
  final 244. clientPIN error injection (638; single SHALL sentence) — split at the colon
  after "one-shot/persistent discipline" and both semicolons: body keeps the 113-char SHALL
  piece; the knob clauses (93/219/210) ride in "Status knob fires on a clientPIN hop",
  "Deviant protocol peer exercises client verification", "Shared-secret mismatch knob
  proves the client derives independently" (all exercised); body final 113. Do not drop any
  scenario the MODIFIED block already carries; do not import base text it never carried;
  do not attempt to fix F1–F3. Verify per the common check.

## 3. Integration verification (whole repaired store)

- [x] 3.1 Assemble every repaired change on one tree and verify the whole store:
  `npx -y @fission-ai/openspec@2.3.0 validate --all --strict` ends with every change valid
  and prints no WARNING and no ERROR line (INFO allowed); `npx -y
  @fission-ai/openspec@1.13.1 validate --all --strict` passes all 12 items; the assembled
  tree is compared with the pre-repair tree sentence by sentence, and no sentence is
  missing, reworded or reordered and each sanctioned split is whole; no requirement body
  is over 500 characters by the validator's count.

## 4. CI validator pin (the last task)

- [x] 4.1 Move the install line in `.github/workflows/ci.yml` (the `openspec` job) from
  `npm install -g @fission-ai/openspec@1.13.1` to `@fission-ai/openspec@2.3.0`, and
  compare the validator's output at both releases on the repaired tree (2.3.0 zero
  WARNING/ERROR; 1.13.1 all-passed/0-failed). Verify: the updated `ci.yml` names 2.3.0 and
  both release runs on the repaired tree match the done condition.
