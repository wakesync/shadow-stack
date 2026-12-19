# Primitives Catalog

Shadow Stack is a living catalog of deterministic coding primitives that reduce agent slop and prevent ship/fix doom loops. New primitives enter here once proven with tests and fail-first evidence.

## Shipped in v0

| Primitive | Source Lineage | What It Prevents | CLI Surface |
| --- | --- | --- | --- |
| Fail-closed DAG gate runner | SwarmLab, OpenSwarm | Silent skips, missing targets, dirty-tree side effects, runaway hangs | `shadow-stack gate` |
| Content-addressed SQLite step cache (head + immutable ledger) | Smithers `@smthrs/step-cache`, Vibestack read-sets | Redundant reruns, poisoned caches (never caches `FAILED` / `INFRA_FAIL`) | `shadow-stack gate` |
| Public hygiene scanner | SwarmLab, Steward | Leaked API keys, private keys, local home paths, em dashes, internal identifiers | `shadow-stack hygiene` |
| Anti-vacuity checker | Verified-but-Vacuous, Steward, SwarmLab | `quint run` without `--invariant`, trivial invariants, Dafny bypasses, 0-test suites | `shadow-stack vacuity` |
| Spec-to-code drift detector | Steward, SwarmLab | Formal models silently going stale after implementation edits | `shadow-stack drift` |
| ITF trace replay + `REPLAY_MUTANT=<name>` gate | Vibestack, Steward | Model-to-code divergence and checks that can never fail | `shadow-stack replay` |
| Production log-trace invariant checker | SwarmLab, Steward | Real-world budget/timing/state violations missed by synthetic traces | `shadow-stack replay` |
| Anti-doom-loop circuit breaker | Shadow Stack | Infinite retry loops on same error, identical diffs twice, stagnant failures, same-family self-review | `shadow-stack loop` |
| Patch guard | Shadow Stack | Path traversal, symlink escapes outside the repo, unintended binary blobs, and edits to frozen oracle/verifier paths | `shadow-stack patch-guard` |
| Mode-routed short playbooks | Poteto `pstack` | Context bloat and unfocused agent improvisation | `AGENTS.md`, `playbooks/` |

## Queued Next

- Optional TypeScript Smithers sidecar bridge (`@smthrs/targets` + `@smthrs/step-cache` native execution) for repos already running Node/Effect.
- Per-language replay adapter packs (TypeScript/Bun, Go, Rust, Solidity/Foundry).
- Cross-run regression ledger for benchmarked software factory metrics.

## Wave 2 checks

- `plan --json --explain-cache`: inspect DAG order, executable preflight and context-sensitive reuse. Verify receipt-v2 evidence separately from pass status.
- `drift --pr-range BASE..HEAD` checks PR anchors; `drift remap` proposes replacements. `contracts check` compares formal statements to the reviewed lock.
- `replay`: require transition witnesses and named `ss_verdict` kills. Setup failures are infrastructure errors, not evidence.
- `wave validate` checks path ownership and dependencies. Lane leases bind writers to generations; `sequence check` inspects migration ordering.
- `review record` attests runtime identity. `review verify` replays round transitions and evidence.
