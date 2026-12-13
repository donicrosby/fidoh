# Proposal

## Why

Every repository's OpenSpec gate must run the newest CLI release that has cooked
for seven days. This repository's CI still
installs 1.13.1 because, on the base commit, at 2.3.0
`openspec validate --all --strict` reports 0 passed, 11 failed: 72 of 86
requirement bodies exceed the 500-character limit and 11 delta files carry prose
above their first `## ` heading. The store must be
repaired to the strict format before the CI validator pin can move.

## What Changes

- Repair every over-length requirement body and every prose preamble across the
  11 active changes by **verbatim relocation only** — no requirement or scenario
  is renamed, added, or removed, and no normative sentence is dropped or reworded.
  Three bodies whose only SHALL/MUST sentence is itself > 500 are repaired by
  sanctioned clause splits (design.md Rule S) — no word changed, added,
  dropped or reordered.
- Move the CI install line in `.github/workflows/ci.yml` from
  `@fission-ai/openspec@1.13.1` to `@fission-ai/openspec@2.3.0` once the store is
  repaired, comparing validator output at both releases on the repaired tree.

This change makes **no protocol-behavior change** — it is a format repair of the
spec store plus a CI tooling pin, so it cites no standard section and carries no
spec delta (`skip_specs: true`).

## Capabilities

### New Capabilities

None. No new system behavior is introduced.

### Modified Capabilities

None at the spec-behavior level. The repair edits the *format* of existing active
changes' deltas in place; it does not change what any requirement asserts. No
compiled spec exists yet (`openspec/specs/` is empty), and no requirement pins the
CLI version, so the CI pin contradicts no requirement and needs no delta.

## Non-goals

- Do not repair by rewording, splitting requirements, or adding/removing scenarios
  or requirements; names are load-bearing (test files cite them).
- Do not archive the 11 changes or compile `openspec/specs/` here; archiving happens
  later in crate-scoreboard order.

## Impact

- `openspec/changes/*/specs/*/spec.md` (11 changes): over-length bodies repaired; the
  eight new-capability preambles move under `## Purpose` in the same delta;
  `openspec/changes/add-client-pin/design.md` holds the three dependent prose preambles
  and any non-normative fallback text.
- `.github/workflows/ci.yml` (the `openspec` job install line).
- No crate source, no `Cargo.toml`/`Cargo.lock`, no runtime behavior.
