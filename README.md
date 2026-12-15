# Shadow Stack

A language-agnostic deterministic development stack for software factories and coding agents.

Shadow Stack combines formal verification, durable step caching, tamper-evident receipts, model-to-code trace replay, mode-routed playbooks, and anti-doom-loop circuit breakers so agents ship less slop and stop getting stuck in ship/fix loops. It works on any repository (TypeScript, Python, Go, Rust, Solidity, shell-heavy infrastructure) with zero third-party runtime dependencies.

## Core Primitives

1. **Fail-closed DAG gate runner (`shadow-stack gate`)**: Explicit expected-target manifest, typed verdicts (`PASSED | FAILED | INFRA_FAIL`), missing/empty/duplicate target or watched-tree mutation = `INFRA_FAIL`, hard wall-clock caps, and JSON receipts under `.runs/gates/`.
2. **Content-addressed SQLite step cache**: Digests each gate's declared input globs, command argv, and toolchain identity into an append-only ledger + head store (inspired by Smithers `@smthrs/step-cache`). Failing or `INFRA_FAIL` runs are never cached.
3. **Public hygiene gate (`shadow-stack hygiene`)**: Blocks secrets, private key headers, local home paths, em dashes, and configurable denylist patterns without printing secret values.
4. **Anti-vacuity gate (`shadow-stack vacuity`)**: Flags `quint run` without `--invariant`, trivial invariants (`val inv = true`), Dafny bypasses (`{:verify false}`, `{:axiom}`, `assume false`), zero-test suites, and skipped-everything suites.
5. **Spec-to-code drift detector (`shadow-stack drift`)**: Every formal spec declares `covered_files` and `last_checked_sha` (or `last_checked_digest`). When covered implementation files change, the gate flags the stale spec.
6. **Model-to-code ITF trace replay + mutant gate (`shadow-stack replay`)**: Replays Quint ITF traces through per-language adapters and enforces `REPLAY_MUTANT=1` failure ("a check you have never seen fail proves nothing"), plus real production log-trace invariant checking.
7. **Anti-doom-loop circuit breaker (`shadow-stack loop`)**: Enforces retry budgets per normalized failure signature, detects identical diffs submitted twice, escalates on stagnant failing target sets, rotates reviewer model families, and fails closed on missing receipts.
8. **pstack-style playbooks (`playbooks/`)**: Short, mode-routed engineering playbooks plus a living `PRIMITIVES-CATALOG.md` that grows as new anti-slop primitives are proven.

## Quickstart

```bash
# Adopt Shadow Stack in any existing repository (auto-detects language)
shadow-stack init --dir /path/to/repo

# Verify environment, config, and watched tree hygiene
shadow-stack doctor

# Run all configured gates with content-addressed caching and receipts
shadow-stack gate all

# Run standalone checks
shadow-stack hygiene
shadow-stack vacuity
shadow-stack drift
shadow-stack replay
```

## Dogfooding

Shadow Stack runs its own gates on itself from commit 1:

```bash
npm install --global @informalsystems/quint@0.33.1
uv sync
uv run shadow-stack doctor
uv run shadow-stack gate all
```

See `AGENTS.md` for the agent mode router and `playbooks/PRIMITIVES-CATALOG.md` for the full catalog of deterministic primitives.
