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
8. **Patch guard (`shadow-stack patch-guard`)**: Inspects the git working tree (optionally against `--base <ref>`) or a unified diff (`--diff-file`) and rejects path traversal, absolute paths, writes into `.git/`, symlinks escaping the repository root, binary content outside `allow_binary_globs`, and edits to configurable `frozen_paths` (recorded traces, test vectors, CI workflows) unless explicitly allowed with `--allow-frozen`. Unparseable diffs fail closed.
9. **pstack-style playbooks (`playbooks/`)**: Short, mode-routed engineering playbooks plus a living `PRIMITIVES-CATALOG.md` that grows as new anti-slop primitives are proven.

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
shadow-stack patch-guard                      # working tree vs HEAD
shadow-stack patch-guard --base main          # working tree vs main directly
shadow-stack patch-guard --diff-file fix.diff # a unified diff before applying it
```

### Patch guard configuration

```toml
[patch_guard]
frozen_paths = ["specs/traces/**", "protocol/test_vectors.json", ".github/workflows/**"]
allow_frozen = []            # globs exempted from frozen_paths
allow_binary_globs = []      # e.g. ["docs/assets/**/*.png"]
forbid_binary = true
include_untracked = true
```

Globs are anchored at the repository root: `*` and `?` stay within one path segment, `**` crosses directories, and a trailing `/` covers a whole directory. Matching is case-insensitive. Frozen-path matching is lexical, so freeze the real location of a file rather than an in-repo symlink alias to it. An intentional frozen edit is allowed for one run with `--allow-frozen <glob>`. In CI (`CI` or `GITHUB_ACTIONS` set) a clean checkout has nothing to compare against HEAD, so the guard requires a base: pass `--base` or export `SHADOW_STACK_PATCH_GUARD_BASE` with the trusted base commit, otherwise the run is an `INFRA_FAIL`. Outside CI the default stays working tree vs HEAD. Exit code is `0` only for a clean change set; violations and collection errors (not a git work tree, unknown base ref, unreadable diff) both exit `1`.

## Dogfooding

Shadow Stack runs its own gates on itself from commit 1:

```bash
npm install --global @informalsystems/quint@0.33.1
uv sync
uv run shadow-stack doctor
uv run shadow-stack gate all
```

See `AGENTS.md` for the agent mode router and `playbooks/PRIMITIVES-CATALOG.md` for the full catalog of deterministic primitives.

Push checks compare the before and after trees directly, including force pushes. An unavailable before commit is an error. New branches compare against the merge base with the default branch; initial creation of the default branch has no trusted predecessor and fails closed.

For enforcement, invoke the trusted base checkout's checker with `--root <candidate> patch-guard --base <base> --policy-config <trusted-config>`. CI does this before installing or executing candidate code. Only PR #3, and the single push that moves `main` off the last commit without a patch guard (`3c580c1`), may bootstrap a missing checker; inspect the complete head before authorizing it. Any later base that lacks the checker fails closed.

### Approving frozen-path changes

Set the maintainer-controlled repository variable `SHADOW_STACK_FROZEN_APPROVAL` to `HEAD_SHA:path1,path2` for an intentional change. Paths are literal and case-sensitive, and every frozen path the change touches must be listed. Approval applies only to a clean checkout of that exact commit, never to an arbitrary diff file. A value naming any other commit grants nothing, and a value that is not a full 40-digit commit followed by literal paths is an `INFRA_FAIL`.

Because approval binds to the exact `HEAD`, it does not follow a change from a pull request onto `main`:

1. **On the pull request**: set the variable to the pull request head commit. Every new commit pushed to the pull request needs the variable updated again.
2. **After the merge**: the push run on `main` checks the commit that landed there. A merge or squash commit has a different SHA from the pull request head, so that run fails closed on the same frozen paths. A maintainer then does one of the following:
   - set the variable to `MERGE_COMMIT_SHA:path1,path2` and re-run the failed push run, or
   - clear the variable and leave that run failed. Each push is compared against the commit `main` pointed to before it, so the next push that leaves frozen paths untouched passes with an empty approval.

Clear the variable once the approved commit has passed; a stale value is inert but should not be left behind.

A workflow editable by a pull request cannot be its own trust anchor. Require an independently protected workflow or mandatory code-owner review for workflow, policy, and checker changes via repository rules. The local gates are diagnostics, not a replacement for that external enforcement.
