# Shadow Stack

[![Shadow Stack Gates](https://github.com/wakesync/shadow-stack/actions/workflows/ci.yml/badge.svg)](https://github.com/wakesync/shadow-stack/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)

A deterministic development stack for coding agents and the humans who review them.

Agents are good at producing diffs and bad at knowing when they are done. Shadow Stack moves that judgment out of the agent and into checks that cannot be argued with: gates that fail closed, receipts that can be verified after the fact, formal specs that are not allowed to be vacuous, trace replay that must be able to fail, and circuit breakers that stop a ship/fix loop before it burns a day.

It is a single Python package with zero runtime dependencies. It drives whatever commands your repository already uses, so it works for Python, TypeScript, Go, Rust, Solidity, or shell-heavy infrastructure.

## Contents

- [Install](#install)
- [Quickstart](#quickstart)
- [Architecture](#architecture)
- [Commands](#commands)
- [Wave 2: strict repository policy](#wave-2-strict-repository-policy)
- [Configuration](#configuration)
- [Formal verification workflow](#formal-verification-workflow)
- [Using Shadow Stack with coding agents](#using-shadow-stack-with-coding-agents)
- [Developing Shadow Stack](#developing-shadow-stack)
- [Security](#security)
- [License and attribution](#license-and-attribution)

## Install

Shadow Stack needs Python 3.12 or newer and `git`. Install it from source with [uv](https://docs.astral.sh/uv/) or pip:

```bash
uv tool install git+https://github.com/wakesync/shadow-stack
# or
pip install git+https://github.com/wakesync/shadow-stack
```

```bash
shadow-stack --version
```

Optional tools are only needed for the features that use them: [Quint](https://quint-lang.org/) for model checking and trace generation, Dafny for proofs, and your own language toolchain for the gates you configure. `shadow-stack doctor` reports which ones are on `PATH`.

## Quickstart

```bash
cd /path/to/your/repo

# 1. Scaffold shadow-stack.toml and playbooks/ (language is auto-detected).
shadow-stack init

# 2. Check the config, the watched tree, and the available tools.
shadow-stack doctor

# 3. Run every required gate. A JSON receipt is written under .runs/gates/.
shadow-stack gate all

# 4. Prove the receipt is complete and internally consistent.
shadow-stack gate --verify-receipt .runs/gates/latest.json
```

Add `.runs/`, `.flows/`, and `.build/` to your `.gitignore`. They hold receipts, the step cache, and tool caches.

`init` never overwrites existing files unless you pass `--force`. The generated config has `hygiene`, `vacuity`, and `drift` gates plus a `test` gate for the detected language (`pytest`, `npm test`, `bun test`, `go test ./...`, `cargo test`, or `forge test`). Edit the commands to match your project.

## Core Primitives

1. **Fail-closed DAG gate runner (`shadow-stack gate`)**: Explicit expected-target manifest, typed verdicts (`PASSED | FAILED | INFRA_FAIL`), missing/empty/duplicate target or watched-tree mutation = `INFRA_FAIL`, hard wall-clock caps, and JSON receipts under `.runs/gates/`.
2. **Content-addressed SQLite step cache**: Digests each gate's declared input globs, command argv, and toolchain identity into an append-only ledger + head store (inspired by Smithers `@smthrs/step-cache`). Failing or `INFRA_FAIL` runs are never cached.
3. **Public hygiene gate (`shadow-stack hygiene`)**: Blocks secrets, private key headers, local home paths, em dashes, and configurable denylist patterns without printing secret values.
4. **Anti-vacuity gate (`shadow-stack vacuity`)**: Flags `quint run` without `--invariant`, trivial invariants (`val inv = true`), Dafny bypasses (`{:verify false}`, `{:axiom}`, `assume false`), zero-test suites, and skipped-everything suites.
5. **Spec-to-code drift detector (`shadow-stack drift`)**: Every formal spec declares `covered_files` and `last_checked_sha` (or `last_checked_digest`). When covered implementation files change, the gate flags the stale spec.
6. **Model-to-code ITF trace replay + mutant gate (`shadow-stack replay`)**: Replays Quint ITF traces through per-language adapters and requires mutant failures ("a check you have never seen fail proves nothing"), plus real production log-trace invariant checking.
7. **Anti-doom-loop circuit breaker (`shadow-stack loop`)**: Enforces retry budgets per normalized failure signature, detects identical diffs submitted twice, escalates on stagnant failing target sets, rotates reviewer model families, and fails closed on missing receipts.
8. **Patch guard (`shadow-stack patch-guard`)**: Inspects the git working tree (optionally against `--base <ref>`) or a unified diff (`--diff-file`) and rejects path traversal, absolute paths, writes into `.git/`, symlinks escaping the repository root, binary content outside `allow_binary_globs`, and edits to configurable `frozen_paths` (recorded traces, test vectors, CI workflows) unless explicitly allowed with `--allow-frozen`. Unparseable diffs fail closed.
9. **pstack-style playbooks (`playbooks/`)**: Short, mode-routed engineering playbooks plus a living `PRIMITIVES-CATALOG.md` that grows as new anti-slop primitives are proven.

## Architecture

```
                      shadow-stack.toml
                             |
  Layer 3   cli        thin argparse entrypoint, the only module that prints
                             |
  Layer 2   runner     DAG execution, watched-tree tamper checks, receipts
            scaffold   init templates, doctor diagnostics
                             |
  Layer 1   cache      content-addressed SQLite step cache (head + ledger)
            hygiene    secrets, home paths, em dashes, denylist
            vacuity    vacuous specs, bypassed proofs, zero-test suites
            spec_drift covered_files anchors for formal specs
            replay     ITF trace replay, mutant proof, log-trace checkers
            doom_loop  retry budgets, identical-diff and stagnation breakers
                             |
  Layer 0   config     TOML schema, strict validation, canonical hashing
```

Imports only flow downward. Each Layer 1 module is a pure checker or state machine that can be used on its own.

The ideas that hold it together:

- **Fail closed.** An unknown gate target is a configuration error (exit `1`), not `INFRA_FAIL`. An empty target list, a duplicate result, a missing executable, a timeout, or a command that edits the source tree is an `INFRA_FAIL`, never a pass. Verdicts are typed: `PASSED`, `FAILED`, or `INFRA_FAIL`.
- **Receipts beat self-reports.** Every run writes `.runs/gates/receipt-<timestamp>-<scope>-<id>.json` and an atomically replaced `latest.json`. The receipt lists the expected targets, each gate's commands, exit codes, output, and the watched-tree digest before and after. `gate --verify-receipt` requires a full clean pass and rejects failed runs. The `verify_integrity` API checks tamper evidence without certifying a pass.
- **Honest caching.** A gate is cached only if it declares `inputs`, passed, and left the tree clean. The cache key is a SHA-256 over the gate name, commands, environment, toolchain, and the content of every input file. `FAILED` and `INFRA_FAIL` results are never cached.
- **A check you have never seen fail proves nothing.** With `strict_kills = true`, each `REPLAY_MUTANT=<name>` must fail on an invariant listed for it in `expected_kills`. `REPLAY_MUTANT=1` selects unattributed mode for legacy adapters only. Test output that ran zero tests is treated as a failure.

## Commands

Global options go before the command: `--root <dir>` (default `.`), `--config <path>` (default `<root>/shadow-stack.toml`), and `--version`.

Run `uv run --locked shadow-stack ...` so the pinned virtual environment tools (`ruff`, `pyright`, `pytest`) come first on `PATH` for `required_tools`.

| Command | Purpose | Exit code |
| --- | --- | --- |
| `init` | Scaffold `shadow-stack.toml` and `playbooks/` | `0` |
| `plan` | Show the gate execution order | `0` on success |
| `contract` / `contracts` | Lock or check contract statements | `0` on success |
| `lane` | Manage worktree leases | `0` on success |
| `review` | Manage review state | `0` on success |
| `sequence` | Check or renumber migrations | `0` on success |
| `waive` | Manage gate waivers | `0` on success |
| `wave` | Validate slice ownership and integration | `0` on success |
| `doctor` | Check config, watched tree, and tools | `0` healthy, `1` otherwise |
| `gate` | Run gates, or verify a receipt | `0` passed, `1` otherwise |
| `hygiene` | Scan for secrets and public-release hazards | `0` clean, `1` findings |
| `vacuity` | Reject vacuous specs and verification commands | `0` clean, `1` findings |
| `drift` | Detect specs that are stale relative to code | `0` clean, `1` findings |
| `replay` | Replay ITF traces and check production logs | `0` passed, `1` otherwise |
| `patch-guard` | Inspect a change set | `0` clean, `1` violation or error |
| `loop` | Doom-loop circuit breakers and reviewer rotation | `0` continue, `2` escalate, `1` error |

`init` and `gate --verify-receipt` do not need a config. For every other command a missing or invalid config exits `1`: `doctor` reports it in its own output, the rest print a `config error:` line on stderr.

### `shadow-stack init`

```bash
shadow-stack init [--dir <repo>] [--lang auto|python|node-ts|bun|ts|go|rust|solidity|c|zephyr|generic] [--with-replay none|ts|bun|python] [--force]
```

Writes `AGENTS.md` or a sidecar if an existing guide differs. Detects the language from `pyproject.toml` or `setup.py`, `package.json`, `go.mod`, `Cargo.toml`, or `foundry.toml` (in that order) and writes a starter config plus the playbooks.

### `shadow-stack doctor`

```bash
shadow-stack doctor [--json] [--fix]
```

Reports whether the config loads, whether the watched tree is free of forbidden artifacts (`__pycache__`, `.pytest_cache`, `.ruff_cache`, any `.pyc`), how many gates are configured, and which tools are present. It fails when the config is invalid, the tree is dirty, or no gates are configured.

### `shadow-stack gate`

```bash
shadow-stack gate [all | <target>...] [--no-cache]
shadow-stack gate [<target>...] --verify-receipt <receipt.json>
```

`all` (the default) runs every gate with `required = true`. Naming targets runs them and their transitive `depends_on` in topological order. A gate whose dependency did not pass is recorded as `INFRA_FAIL` without running. The watched tree is hashed before and after each gate, and a difference is an `INFRA_FAIL`.

With `--verify-receipt` nothing is run. The receipt must have a non-empty `expected_targets` manifest, exactly one result per expected target, valid verdicts, matching `verdict`/`ok` fields, `tree_clean` on every pass, and a top-level verdict that agrees with the gates. Any targets you name must be in the manifest.

### `shadow-stack hygiene`

Scans `[hygiene].paths` for API key prefixes, PEM private key headers, absolute home directory paths, em dashes, and your own `denylist` regular expressions. Findings give the file, line, and rule but never echo the matched text. Binary files and symlinks are skipped.

### `shadow-stack vacuity`

Static checks that formal verification is actually verifying something:

- Quint: `val inv = true`, `assume(false)`, a spec with no `action`, a spec with no invariant.
- Dafny: `{:verify false}`, `{:axiom}`, `assume false`, `ensures true`, `decreases *`.
- Command files (`shadow-stack.toml`, `package.json`, `Makefile`, `justfile`, CI workflows): any `quint run` without `--invariant`.
- Specs missing the `covered_files` and `last_checked_*` header (see below).

The gate runner applies the same idea to test output: in recognized test-runner formats, a gate whose output shows zero tests collected, or every test skipped, is `FAILED` even if the command exited `0`.

### `shadow-stack drift`

```bash
shadow-stack drift [--print-digests]
```

Each spec declares which implementation files it covers and when it was last checked against them. If those files changed since, the spec is reported as drifted. `--print-digests` prints the current digest for every spec so you can update the anchor after re-verifying.

### `shadow-stack replay`

```bash
shadow-stack replay [--skip-mutant]
```

Runs every `[[replay.adapters]]` entry over its ITF traces: first as a baseline that must pass, then again with the mutant variable set, where at least one trace must fail. An adapter whose mutant survives is `FAILED` as vacuous. No matching traces, invalid traces, timeouts, and missing executables are `INFRA_FAIL`. It then runs every `[[replay.log_checkers]]` entry over real logs or receipts.

### `shadow-stack loop`

```bash
shadow-stack loop record [--task <id>] [--receipt <path>] [--diff-file <path>] \
                         [--author-family <name>] [--reviewer-family <name>]
shadow-stack loop status [--task <id>]
shadow-stack loop next-reviewer [--task <id>] [--author-family <name>]
shadow-stack loop reset [--task <id>]
```

`record` stores one attempt (receipt plus diff) and prints a JSON decision. `--receipt` defaults to `.runs/gates/latest.json` and the diff defaults to `git diff HEAD`. The decision is one of:

| Decision | Meaning |
| --- | --- |
| `COMPLETE` | The receipt passed. |
| `CONTINUE` | Failed, but within every budget. Try a targeted fix. |
| `ESCALATE_IDENTICAL_DIFF` | The same diff was submitted `max_identical_diff_count` times. |
| `ESCALATE_RETRY_BUDGET` | One failure signature recurred more than `max_retries_per_signature` times. |
| `ESCALATE_STAGNANT_FAILURE` | The same gates failed `max_consecutive_same_test_fail` times in a row. |
| `ESCALATE_MISSING_RECEIPT` | No readable, well-formed receipt. Nothing is recorded. |

Failure signatures are normalized (timestamps, line numbers, temp paths, and addresses are stripped) so the same error is recognized across runs. Every escalation exits `2`. With at least two distinct families configured, `loop next-reviewer` picks the least recently used family other than the author's. With only the author's family configured, it falls back to that family.

### `shadow-stack patch-guard`

```bash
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

### Dafny policy

The Python lexer is a fast defense-in-depth static pre-check, not a complete Dafny compiler front-end. Wave 3 should pair it with `dafny audit` and `dafny verify --allow-axioms:false`. It flags `@VerifyOnly`, unchecked `witness *`, trivial true postconditions and placeholder-only refinement proof bodies. Inherited method statement splices (`...;`) remain distinct from bare `...` placeholders.

The vacuity gate checks Dafny tokens even without a local solver. It rejects `assume`, verification bypass attributes, replaceable modules and missing proof, loop and `forall` statement bodies. Direct non-static trait members may omit proof bodies. Where tokens alone are ambiguous the check reports a missing body, so parenthesize a type test or conversion such as `(x as T<A, B>)` that ends a comma-separated clause. Headers are parsed, not guessed: each clause expression is read by a recursive-descent expression parser, and a parse failure fails closed. A loop, a `forall` statement or a declaration of any kind (lemma, method, function, predicate, constructor, iterator) whose header does not parse is reported as missing its body even when a body follows.

The scanner is a token-level approximation of the Dafny reference grammar, not an implementation of it. It follows the grammar in these points:

- At the top level of a `requires`, `ensures`, `decreases`, `reads` or `modifies` clause of a declaration, a `;` is the deprecated clause terminator after any expression, also after a call. `method M() requires Valid(); modifies Repr; ensures Valid(); { }` is clean.
- Inside an open construct (parentheses, an `if` arm, a `var`, a `match` arm) a `;` continues a statement expression such as `K(); e`.
- The body of a lemma, method, constructor, iterator, loop or `forall` statement is a block of statements. A brace that holds an expression (`{1}`, `{x}`, `{1, 2}`, `{a + b}`, a comprehension) is never a body, so `decreases K(); {1}` is reported.
- An `@` directly after a name or its type arguments, or after `old`, `fresh` or `unchanged`, and in front of arguments is a state label (`K@L()`, `old@L(x)`), and a labeled call is a call like any other. Every other `@` starts an attribute.
- A `match` whose arms are all empty or blocks of statements is a statement wherever a statement can start in a body, also after other statements.

It is deliberately stricter than the grammar in these points, which are all reported as missing bodies:

- A block that holds nothing but empty blocks, such as `{ { } }`, also reads as a display and is not accepted as a body.
- In a function or predicate, whose body is an expression, a `;` directly after a call in front of the body (`ensures Valid(); { 1 }`): drop the `;`.
- In a loop clause, a `;` directly after a call in front of the body (`invariant Valid(); { }`), and in a `forall` statement clause any `;` in front of the body: drop the `;`.
- Nesting too deep to read (thousands of nested brackets) in a header or a body: the declaration, loop or `forall` statement is reported even if a body follows.
- An unparenthesized statement expression such as `K(); P(x)` at the end of a loop or `forall` statement clause: write `(K(); P(x))`.
- A type test or conversion with several type arguments at the end of a comma-separated clause, as described above.

Two seeded grammar fuzz tests check that generated headers without a body are always reported and that their twins with a real body are clean, apart from these documented exceptions.

In `[vacuity]`, `dafny_allowed_abstract_modules = ["Contracts.API"]` exempts only missing bodies in the named abstract module, not nested modules or other rules. The default list is empty.

Set `dafny_audit = true` to also run `dafny audit` on each matched file using the CLI on `PATH`. A missing CLI, a nonzero exit or a 30-second timeout fails the gate. This optional exit-status check does not interpret audit reports or replace proof verification.

## Wave 2: strict repository policy

Start with `uv sync --locked`. The repository pins uv in `uv.toml` so setup-uv and local runs use the same version. Install Quint 0.33.1 separately. The working example is [shadow-stack.toml](shadow-stack.toml). Put `schema_version = 2` and `strict = true` before any table to reject unknown configuration keys. Older configs without a version retain legacy defaults.

### Plan and verify a run

- `shadow-stack plan --json` prints the gate graph and execution order without running gates. Add `--explain-cache` to inspect input and context fingerprints. Cache identity includes tool versions, environment and lockfiles, not just source files.
- `[toolchain]` maps executable names to exact versions. Preflight checks command executables and `required_tools` before cache lookup. Declare tools invoked through wrappers there too, for example `required_tools = ["quint"]`.
- A gate's custom `env_allow` **replaces** `DEFAULT_ENV_ALLOW`. For `patch_guard`, explicitly include `PATH`, `SHADOW_STACK_PATCH_GUARD_BASE`, `SHADOW_STACK_FROZEN_APPROVAL`, `CI`, `GITHUB_ACTIONS` and `GITHUB_BASE_SHA`.
- Run `shadow-stack gate all --no-cache` then `shadow-stack gate --verify-receipt .runs/gates/latest.json`. Preserve the immutable receipt-v2 run file, not just the latest pointer. Check the subject, expected targets, verdict and waivers before accepting evidence. Integrity alone is not a pass.

### Check behavior and contracts

In `[[replay.adapters]]`, set `strict_kills = true`, name each mutant in `expected_kills` (for example `expected_kills = { ignore-identical-diff = "inv" }`) and list transitions in `declared_actions`. `shadow-stack replay` checks baseline success and action witnesses, then runs named mutants individually. On an observed mismatch, exit nonzero and emit one JSON line like:

```json
{"ss_verdict":1,"phase":"verdict","mutant":"ignore-identical-diff","killed_by":"inv","trace":"specs/traces/gate_lifecycle.itf.json","step":3,"timed_out":false}
```

Emit `phase: "setup"` with a null killer for unknown mutants. Crashes, setup failures and unrelated mismatches do not prove a strict kill.

This repo disables caching in `[gates.replay]` (`allow_cache = false`) because `gate-receipts` audits live `.runs/gates/receipt-*.json` logs.

Use `shadow-stack drift --pr-range BASE..HEAD` to check anchors across a PR. `shadow-stack drift remap SPEC --base main` suggests squash replacements without editing files. `[contracts]` selects `languages`, `globs` and `lock_file`. Run `shadow-stack contracts check` against the committed statements. After intentional spec changes, run `shadow-stack contracts lock`, inspect the statement diff and commit it with the spec. Singular `contract` remains supported.

### Coordinate ownership and review

`shadow-stack wave validate` checks the dependency graph and disjoint ownership in `waves.toml`. Use `wave check` for a slice and `wave merge-tree` to test integration. Inspect `lane status --json`, then `lane acquire ID --expected-head SHA --pid PID` for the persistent owner. Use `lane heartbeat` and `lane release` with its generation. Silence alone does not authorize takeover. For configured migration sequences, run `sequence check --check-compat` and inspect `sequence renumber --to next` before adding `--apply`.

`[review]` requires attestation and can customize `families` and `require_files_cover`; `[review_loop]` sets circuit limits. Start `shadow-stack review init ID --kind product --head SHA --base BASE`. Run `review record --id ID --builder --receipt FILE` for the builder, then record each independent reviewer without `--builder`. The `attest` function runs inside review recording and verification, not as a standalone CLI. It checks runtime identity and commit evidence rather than trusting a requested model name. Consult `review status` and `review check-spawn` before another round, `review park` when blocked and `review verify` before merge.


## Dogfooding

Shadow Stack runs its own gates on itself from commit 1:

```bash
npm install --global @informalsystems/quint@0.33.1
uv sync --locked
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

A `pull_request` run executes the PR's own `.github/workflows/ci.yml`. Treat its results as advisory unless a repository ruleset pins a trusted required workflow. The `push` run on `main` is authoritative. Maintainers should review changes to `.github/workflows/**` by hand.

## Configuration

Everything lives in `shadow-stack.toml`. Every section is optional, but `gate all` fails closed when no gates are configured. Values of the wrong type are rejected at load time.

```toml
[project]
name = "my-service"
watched_paths = ["src", "tests", "specs", "shadow-stack.toml"]  # hashed around every gate
forbidden_artifacts = ["__pycache__", ".pytest_cache"]          # must never appear in them
receipts_dir = ".runs/gates"
cache_dir = ".flows"
default_timeout_seconds = 300

[gates.lint]
commands = [["ruff", "check", "src"]]      # argv lists, never shell strings
inputs = ["src/**/*.py", "pyproject.toml"] # read-set; required for caching
timeout_seconds = 120

[gates.test]
commands = [["pytest"]]
inputs = ["src/**/*.py", "tests/**/*.py"]
depends_on = ["lint"]
env = { PYTHONHASHSEED = "0" }
allow_cache = true   # default
required = true      # default; false keeps it out of `gate all`

[hygiene]
paths = ["."]
denylist = ["internal-[a-z]+-\\d+"]

[vacuity]
quint_globs = ["specs/**/*.qnt"]
command_files = ["shadow-stack.toml", "Makefile", ".github/workflows/*.yml"]

[spec_drift]
spec_globs = ["specs/**/*.qnt"]
strict = true

[doom_loop]
max_retries_per_signature = 2
max_identical_diff_count = 2
max_consecutive_same_test_fail = 3
reviewer_families = ["anthropic", "openai", "google"]

[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["node", "tests/replay_adapter.mjs"]  # receives one trace path per run
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"

[[replay.log_checkers]]
name = "gate-receipts"
log_glob = ".runs/gates/receipt-*.json"
command = ["python3", "tests/check_receipt_logs.py"]  # receives every matched path
allow_empty_logs = true
```

Gate commands run with the repository root as the working directory, with `PYTHONDONTWRITEBYTECODE=1` set, and with `RUFF_CACHE_DIR` and `UV_CACHE_DIR` pointed into `.build/` so tool caches stay out of watched trees. A gate's own `env` table is applied last. The gate name `all` is reserved, and dependency cycles are rejected.

## Formal verification workflow

Shadow Stack does not replace Quint or Dafny. It makes sure the work you do with them stays connected to the code.

**1. Write the model and give it a drift header.** The first lines of every spec name the files it models:

```
// covered_files: src/payments/ledger.py, src/payments/retry.py
// last_checked_digest: <64 hex characters>
```

Use `last_checked_sha: <git sha>` instead if you prefer anchoring to a commit.

**2. Check it against a named invariant.** `shadow-stack vacuity` fails any `quint run` in your gates, Makefile, or CI that omits `--invariant`:

```bash
quint run --invariant=inv --max-samples=300 --max-steps=20 specs/ledger.qnt
```

**3. Generate a trace and replay it through the real code.**

```bash
quint run --invariant=inv --mbt --out-itf=specs/traces/ledger.itf.json specs/ledger.qnt
```

Write a small adapter in your own language that reads the ITF file, performs each step against the real implementation, and exits non-zero on the first divergence. Register it under `[[replay.adapters]]`.

**4. Prove the adapter can fail.** In legacy mode, when `REPLAY_MUTANT=1` is set, the adapter must break the implementation in a known way and exit non-zero. `shadow-stack replay` runs both modes and fails the adapter if the mutant survives.

**5. Keep the anchor current.** After editing a covered file, `shadow-stack drift` fails. Re-run the model checker, regenerate traces if behaviour changed, then update the header:

```bash
shadow-stack drift --print-digests
```

**6. Replay production evidence.** Point `[[replay.log_checkers]]` at real logs or receipts and assert the same invariants on them.

This repository applies the workflow to itself: [`specs/gate_lifecycle.qnt`](specs/gate_lifecycle.qnt) is complemented by [`step_cache.qnt`](specs/step_cache.qnt) and [`doom_loop.qnt`](specs/doom_loop.qnt), [`tests/replay_gate_adapter.py`](tests/replay_gate_adapter.py) replays its trace against the real classes, and [`tests/check_receipt_logs.py`](tests/check_receipt_logs.py) re-verifies every receipt the gate runner has written. See [`playbooks/FORMAL-VERIFICATION.md`](playbooks/FORMAL-VERIFICATION.md) and [`playbooks/SPEC-TO-CODE.md`](playbooks/SPEC-TO-CODE.md).

## Using Shadow Stack with coding agents

A typical agent loop looks like this:

```bash
shadow-stack gate all
shadow-stack loop record --task "$TASK" --author-family anthropic
case $? in
  0) ;;                 # COMPLETE or CONTINUE: read the JSON decision
  2) exit 2 ;;          # escalate to a human or another model family
  *) exit 1 ;;
esac
```

Before review, require both the gate command and `shadow-stack gate --verify-receipt .runs/gates/latest.json` to succeed. By default, verification requires a full clean pass, not just digest consistency. Configure at least two distinct families for cross-family review, then run `shadow-stack loop next-reviewer --author-family <family>`. With only the author's family configured, the command returns that family.

[`AGENTS.md`](AGENTS.md) is a short router that tells an agent which playbook to load for the task at hand. `shadow-stack init` copies the playbooks into your repository:

- [`PRINCIPLES.md`](playbooks/PRINCIPLES.md): ten operating rules.
- [`SPEC-TO-CODE.md`](playbooks/SPEC-TO-CODE.md): invariants first, then code.
- [`FORMAL-VERIFICATION.md`](playbooks/FORMAL-VERIFICATION.md): rules for specs and replay.
- [`ADVERSARIAL-REVIEW.md`](playbooks/ADVERSARIAL-REVIEW.md): review and escalation.
- [`PRIMITIVES-CATALOG.md`](playbooks/PRIMITIVES-CATALOG.md): what ships today and what is queued.

## Developing Shadow Stack

Shadow Stack runs its own gates on itself:

```bash
git clone https://github.com/wakesync/shadow-stack
cd shadow-stack
uv sync --locked
npm install --global @informalsystems/quint@0.33.1
uv run --locked shadow-stack doctor
uv run --locked shadow-stack gate all
uv run --locked shadow-stack gate --verify-receipt .runs/gates/latest.json
```

The CLI suppresses bytecode writes automatically. Use `doctor --fix` for existing cache artifacts.

The gates are `contracts`, `wave`, `patch_guard`, `quint`, `hygiene`, `vacuity`, `drift`, `lint` (ruff), `types` (pyright strict), `test` (pytest), and `replay`. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full workflow.

## Security

Please report vulnerabilities privately through GitHub Security Advisories. See [`SECURITY.md`](SECURITY.md) for scope and what to expect.

## License and attribution

MIT. See [`LICENSE`](LICENSE). Shadow Stack generalizes patterns from several open-source projects and papers, credited in [`NOTICE.md`](NOTICE.md).
