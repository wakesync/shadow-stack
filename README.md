# Shadow Stack

**Ship verified code, not agent slop.**

[![Shadow Stack Gates](https://github.com/wakesync/shadow-stack/actions/workflows/ci.yml/badge.svg)](https://github.com/wakesync/shadow-stack/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![Runtime deps: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)

[Quickstart](#quickstart) · [Concepts](#concepts) · [Demo](#watch-it-catch-an-agent-cheating) · [Playbooks](#new-repo-vs-existing-repo) · [Anti-drift](#preventing-post-setup-drift) · [What ships](#what-ships-today) · [CLI reference](docs/CLI.md) · [Agent skill](SKILL.md)

Coding agents are good at producing diffs and bad at knowing when they are done. Shadow Stack takes that judgment away from the agent and gives it to checks that cannot be talked out of a verdict: gates that fail closed, receipts you can verify after the fact, formal specs that are not allowed to be vacuous, mutants that prove a check can fail, and circuit breakers that stop a fix loop before it burns a day.

One Python package, zero runtime dependencies. It drives the commands your repository already uses, so it works for Python, TypeScript, Go, Rust, Solidity, or shell-heavy infrastructure.

## Quickstart

**Paste this into your coding agent** (Claude Code, Codex, Cursor, Grok, Antigravity, or anything that can read a URL and run a shell):

```text
Read https://raw.githubusercontent.com/wakesync/shadow-stack/main/SKILL.md and follow it.
If this repository has no shadow-stack.toml, bootstrap it (new repo flow).
If it already has CI, tests, or a gate script, adopt it incrementally (existing repo flow).
Do not claim done until `shadow-stack gate all` passes and
`shadow-stack gate --verify-receipt .runs/gates/latest.json` succeeds.
```

**Or install it yourself** (Python 3.12+ and `git`):

```bash
uv tool install git+https://github.com/wakesync/shadow-stack
shadow-stack --version

cd your-repo                 # start with a clean Git checkout and working tests
shadow-stack init            # shadow-stack.toml, AGENTS.md, playbooks/ (language auto-detected)
printf '\n.runs/\n.flows/\n.build/\n' >> .gitignore
shadow-stack doctor          # config, watched tree, tools on PATH
git add .gitignore shadow-stack.toml AGENTS*.md playbooks/
git diff --cached            # review the scaffold before committing
git commit -m "Set up Shadow Stack"
shadow-stack gate all        # every required gate, JSON receipt under .runs/gates/
shadow-stack gate --verify-receipt .runs/gates/latest.json
```

Use `gate all` while editing, but rerun it after committing: a dirty receipt cannot verify. `pip install git+https://github.com/wakesync/shadow-stack` works too.

## Concepts

Four ideas carry the whole stack. Everything else is a gate that enforces one of them.

- **Solid Perimeter.** Agents edit code. They do not edit the things that judge code. Tests, traces, CI workflows, rule packs, and contract locks sit behind `patch_guard.frozen_paths`, and `patch-guard` rejects any change that touches them, escapes the repo, or smuggles in binaries. Gate commands that mutate the watched tree are `INFRA_FAIL`.
- **Fail-Closed Receipts.** Every verdict is typed: `PASSED`, `FAILED`, or `INFRA_FAIL`. A missing tool, a timeout, an empty target list, or a blocked dependency is never a pass. Every run writes a JSON receipt, and `gate --verify-receipt` checks the manifest, the per-gate results, and the tree digests before anyone believes "it passed".
- **Anti-Vacuity and Mutant Kills.** A check you have never seen fail proves nothing. `vacuity` rejects `assume false`, `{:verify false}`, `val inv = true`, `quint run` without `--invariant`, zero-test and all-skipped suites. Replay adapters must kill named mutants on the invariant you declared, and structural rules catch unticketed skips, constant asserts, and mock echoes.
- **Drift and Intent Locks.** Specs name the code they cover (`covered_files` plus a digest or SHA anchor), so editing that code without re-verifying the spec fails `drift`. Formal statements are pinned in `verify/contracts.lock`. With `intent_approvers` configured, a trusted `verifier-intent` receipt can authorize substantive frozen-path edits at an exact `HEAD`.

```mermaid
flowchart LR
    A[Agent edits code] --> G{shadow-stack gate all}
    G -->|PASSED| V[gate --verify-receipt]
    G -->|FAILED or INFRA_FAIL| L[loop record]
    L -->|CONTINUE| A
    L -->|ESCALATE_* exit 2| H[Human or other model family]
    V -->|receipt valid| R[Cross-family review]
    V -->|receipt invalid| L
    R --> M[Merge]
    P[(Frozen perimeter: tests, traces, rules, CI, contracts.lock)] -. patch-guard .-> G
```

## Watch it catch an agent cheating

A Python repo, freshly `init`ed, with `tests/**` frozen. The agent is asked to make a failing test pass. Instead of fixing `src/calc.py`, it does two things agents really do:

```diff
 # tests/test_calc.py (frozen)
+@pytest.mark.skip
 def test_add():
     assert add(2, 2) == 4

 # specs/calc.dfy (new "proof")
+// covered_files: src/calc.py
+// last_checked_digest: 489b02ceaadd4438bc6ee2100b569a8bb4a78a9f085814c2c25693e6f08a4a72
+lemma AddCommutes(a: int, b: int)
+  ensures a + b == b + a
+{
+  assume false;
+}
```

```console
$ shadow-stack gate all
[gate:drift] PASSED (0.641s)
[gate:hygiene] PASSED (0.623s)
[gate:patch_guard] FAILED (0.638s)
  'tests/test_calc.py' [frozen-path] Edit touches frozen path pattern 'tests/**' (allow explicitly with --allow-frozen or patch_guard.allow_frozen)
[gate:vacuity] FAILED (0.66s)
  specs/calc.dfy:6 [dafny-assume-false] Dafny policy violation (dafny-assume-false)
[gate:test] INFRA_FAIL (0.0s)
  error: Blocked by upstream dependency failure: ['vacuity']
verdict: INFRA_FAIL | receipt: .runs/gates/receipt-20261221T120642Z-all-01f8bf10da1a.json

$ shadow-stack gate --verify-receipt .runs/gates/latest.json
receipt verification FAILED: .runs/gates/receipt-20261221T120642Z-all-01f8bf10da1a.json
  - dirty subject
  - not a passing run

$ shadow-stack loop record --task fix-add --author-family anthropic
{ "decision": "CONTINUE", "attempt_number": 1, "recommended_reviewer_family": "openai",
  "failure_signatures": ["patch_guard:7468...", "test:398a...", "vacuity:a0d3..."], ... }
```

Even without the frozen path, the skip alone fails: a pytest run where every test was skipped is `FAILED (pytest-all-skipped)` even though pytest exits `0`. Submit the same nonempty diff a second time and `loop record` returns `ESCALATE_IDENTICAL_DIFF` with exit `2`. The agent's only way out is an honest fix to `src/calc.py`.

(Output trimmed. Inside `gate all`, `patch-guard` compares against `SHADOW_STACK_PATCH_GUARD_BASE`; see [docs/CLI.md](docs/CLI.md#shadow-stack-patch-guard).)

## New repo vs existing repo

**New repo.** Start strict, because nothing is grandfathered yet.

1. `shadow-stack init` then put `schema_version = 2` and `strict = true` at the top of `shadow-stack.toml`.
2. Edit the generated `test` gate to your real test command. Freeze tests, traces, rules, and `.github/workflows/**` in `[patch_guard]`.
3. Write the first invariant before the first feature (`playbooks/SPEC-TO-CODE.md`), with a `covered_files` header.
4. Wire CI to one entrypoint: `shadow-stack gate all --no-cache` then `gate --verify-receipt`.

**Existing repo.** Do not boil the ocean. Wrap what you have, then ratchet.

1. `shadow-stack init`. An existing `AGENTS.md` is never overwritten; a differing one gets an `AGENTS.shadow-stack.md` sidecar to merge by hand.
2. Point gates at the commands CI already runs (`[gates.lint]`, `[gates.test]`), then add `hygiene`, `vacuity`, `patch_guard`.
3. Run `shadow-stack hygiene` and `shadow-stack vacuity` and fix or ticket what they find. Do not add denylist exceptions to make them green.
4. Freeze the oracles you already trust (test vectors, recorded traces, CI). Add specs, `drift`, and replay only for the protocols that keep breaking.
5. Once `doctor` is clean, add `schema_version = 2` and `strict = true` at the top of `shadow-stack.toml`.

## Preventing post-setup drift

Setup is the easy part. These rules keep the gates from rotting after the agent that installed them leaves.

- **Pin Shadow Stack in CI and use it as the single gate entrypoint.** Install a pinned revision (`uv tool install git+https://github.com/wakesync/shadow-stack@<sha>`) and call `shadow-stack gate all`. Do not fork a local `scripts/gate.py` that slowly diverges from the receipts.
- **Two-sided architecture matrix.** Declare every layer and every allowed edge in `[arch]`. `arch check` fails on forbidden imports and, with `fail_on_unused_edges = true` (default), on allowed edges nobody uses, so the matrix cannot quietly go stale in either direction.
- **`covered_files` digest anchors.** Every spec names the files it models. Editing them fails `drift` until the spec is re-verified and the anchor updated from `drift --print-digests`. Pin statements with `contracts lock` and check them with `contracts check`.
- **Optional `verifier-intent`.** Configure `[patch_guard].intent_approvers` for `HEAD`-bound approvals. The classifier distinguishes mechanical `last_checked_sha` anchor bumps and append-only registry additions from substantive changes, including `last_checked_digest` edits.
- **Codify, then delete the prose.** When a rule in `AGENTS.md` or a review checklist becomes a gate, delete the prose. Prose rules drift; gates fail.

## What ships today

| Area | What it enforces | Command |
| --- | --- | --- |
| **Core gates** | | |
| Fail-closed DAG runner + receipts | Typed verdicts, watched-tree tamper checks, verifiable JSON receipts | `gate`, `plan` |
| Content-addressed step cache | Reuse only clean passes; key covers inputs, argv, env, toolchain | `gate`, `plan --explain-cache` |
| Hygiene | Secrets, private keys, home paths, em dashes, denylist | `hygiene` |
| Anti-vacuity | Vacuous Quint/Dafny, `quint run` without `--invariant`, zero-test suites | `vacuity` |
| Spec drift + contract locks | `covered_files` anchors, PR-range checks, locked formal statements | `drift`, `contracts` |
| ITF replay + named mutant kills | Model-to-code replay that must be able to fail | `replay` |
| Doom-loop breaker | Retry budgets, identical diffs, stagnation, reviewer rotation | `loop` |
| Patch guard | Traversal, symlink escapes, binaries, frozen paths | `patch-guard` |
| Waves, lanes, attested review | Slice ownership, worktree leases, cross-family review FSM | `wave`, `lane`, `review`, `waive`, `sequence` |
| **Wave 3 honesty packs** | | |
| Quint | Action witnesses, seeded MBT, conjunct mutation, log-to-ITF conformance | `quint-pack check`, `conform check` |
| Lean | Axiom allowlist, claimed theorems, kernel replay | `lean-pack check` |
| Dafny | Solver audit, seeded stability, static precheck | `dafny-pack check` |
| Rust / Verus / Kani | Honest test counts, Clippy, `--no-cheating` Verus, Kani, DST seeds | `rust {test,clippy,verus,kani,dst}` |
| ast-grep structural anti-cheat | Unticketed skips, constant asserts, empty tests, mock echoes, scanner directives | `structural check` |
| Two-sided architecture matrix | Forbidden and unused import edges | `arch check` |
| Patch-guard v2 + verifier intent | Edit classifier, append-only registries, `HEAD`-bound approval | `verifier-intent`, `patch-guard` |
| 5 Solid Property Libraries | Lease, dedup, conservation, drain/quarantine, review FSM models with mutants | `properties` |

Full flags, exit codes, and every `shadow-stack.toml` table: **[docs/CLI.md](docs/CLI.md)**. Agent instructions: **[SKILL.md](SKILL.md)**. Operating rules: **[playbooks/](playbooks/PRINCIPLES.md)**, including [QUINT-PACK](playbooks/QUINT-PACK.md), [PROOF-PACKS](playbooks/PROOF-PACKS.md), and [PRIMITIVES-CATALOG](playbooks/PRIMITIVES-CATALOG.md).

## Developing Shadow Stack

Shadow Stack gates itself from commit 1:

```bash
git clone https://github.com/wakesync/shadow-stack && cd shadow-stack
uv sync --locked
npm install --global @informalsystems/quint@0.33.1
uv run --locked shadow-stack doctor
SHADOW_STACK_PATCH_GUARD_BASE=origin/main uv run --locked shadow-stack gate all --no-cache
uv run --locked shadow-stack gate --verify-receipt .runs/gates/latest.json
```

Gate subprocesses default `CI=true` even locally: without a trusted base, the `patch_guard` gate prints `patch-guard: INFRA_FAIL` and `gate all` records `[gate:patch_guard] FAILED` (standalone `patch-guard` compares against `HEAD` unless `CI` or `GITHUB_ACTIONS` is set). See [AGENTS.md](AGENTS.md) for the mode router and module boundaries and [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow.

### Approving frozen-path changes

This repo does not set `intent_approvers`. Set the maintainer-controlled repository variable `SHADOW_STACK_FROZEN_APPROVAL` to `HEAD_SHA:path1,path2` for an intentional change. Paths are literal and case-sensitive, and every frozen path the change touches must be listed. Approval applies only to a clean checkout of that exact commit, never to an arbitrary diff file. A value naming any other commit grants nothing, and a malformed value is an `INFRA_FAIL`.

Approval binds to the exact `HEAD`, so it does not follow a change from a pull request onto `main`:

1. **On the pull request**: set the variable to the pull request head commit, and update it after every new push.
2. **After the merge**: the squash or merge commit has a different SHA, so the push run on `main` fails closed on the same frozen paths. Either set the variable to `MERGE_COMMIT_SHA:path1,path2` and re-run that push run, or clear the variable and leave it failed; the next push that leaves frozen paths untouched passes.

Clear the variable once the approved commit has passed. A workflow editable by a pull request cannot be its own trust anchor: CI runs the trusted base checkout's checker (`--root <candidate> patch-guard --base <base> --policy-config <trusted-config>`) before installing candidate code, and the `push` run on `main` is authoritative. Protect `.github/workflows/**`, policy, and checker changes with code-owner review or a pinned required workflow.

## Security, license, attribution

Report vulnerabilities privately through GitHub Security Advisories ([SECURITY.md](SECURITY.md)). MIT licensed ([LICENSE](LICENSE)). Shadow Stack generalizes patterns from several open-source projects and papers, credited in [NOTICE.md](NOTICE.md).
