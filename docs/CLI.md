# Shadow Stack CLI and configuration reference

Every command, flag, and `shadow-stack.toml` table, checked against `src/shadow_stack/cli.py` and `src/shadow_stack/extensions/`. For the why, read the [README](../README.md). For agent instructions, read [SKILL.md](../SKILL.md).

## Contents

- [Global options and conventions](#global-options-and-conventions)
- [Command index](#command-index)
- [Core commands](#core-commands): `init`, `doctor`, `plan`, `gate`, `hygiene`, `vacuity`, `drift`, `contracts`, `replay`, `patch-guard`, `loop`
- [Coordination commands](#coordination-commands): `wave`, `lane`, `sequence`, `review`, `waive`
- [Wave 3 honesty packs](#wave-3-honesty-packs): `quint-pack`, `conform`, `lean-pack`, `dafny-pack`, `rust`, `structural`, `arch`, `docs`, `verifier-intent`, `properties`
- [Configuration reference](#configuration-reference)

## Global options and conventions

```bash
shadow-stack [--root DIR] [--config PATH] [--version] <command> ...
```

- `--root` defaults to `.`. `--config` defaults to `<root>/shadow-stack.toml`. Both go before the command.
- In a repo that pins dev tools with uv, run `uv run --locked shadow-stack ...` so the pinned `ruff`, `pyright`, `pytest` come first on `PATH`.
- `init`, `gate --verify-receipt`, `lane`, and `properties` do not require `shadow-stack.toml`.
- Missing or invalid required config exits `1`, usually with `config error:` on stderr. `doctor` reports it in its own output. `lean-pack`, `dafny-pack`, `structural`, `arch`, `docs`, and `verifier-intent` emit JSON on stdout; `wave` and `sequence` print `<action>: ...` on stderr.
- The CLI suppresses bytecode writes. Use `doctor --fix` for existing cache artifacts.
- Verdicts are `PASSED`, `FAILED`, or `INFRA_FAIL`. Missing tools, timeouts, unreadable input, and blocked dependencies are never passes.

## Command index

| Command | Purpose | Exit codes |
| --- | --- | --- |
| `init` | Scaffold `shadow-stack.toml`, `AGENTS.md`, `playbooks/` | `0` ok, `1` error |
| `doctor` | Check config, watched tree, tools | `0` healthy, `1` otherwise |
| `plan` | Show gate order and cache eligibility without running | `0` ok, `1` error |
| `gate` | Run gates, or verify a receipt | `0` passed, `1` otherwise |
| `hygiene` | Secrets, home paths, em dashes, denylist | `0` clean, `1` findings |
| `vacuity` | Vacuous specs, bypassed proofs, zero-test suites | `0` clean, `1` findings |
| `drift` | Specs stale relative to covered code | `0` clean, `1` findings |
| `contract` / `contracts` | Lock or check formal contract statements | `0` ok, `1` mismatch or error |
| `replay` | ITF trace replay, mutant kills, log checkers | `0` passed, `1` otherwise |
| `patch-guard` | Inspect a change set | `0` clean, `1` violation or error |
| `loop` | Doom-loop breakers and reviewer rotation | `0` continue, `2` escalate, `1` error |
| `wave` | Validate slice ownership and integration | `0` ok, `1` error |
| `lane` | Worktree leases | `0` ok, `1` error |
| `sequence` | Check or renumber migrations | `0` ok, `1` error |
| `review` | Attested cross-family review state machine | `0` ok, `3` circuit open or not mergeable, `1` error |
| `waive` | Record a temporary gate waiver | `0` ok, `1` error |
| `quint-pack` | Quint honesty checks | `0` ok, `1` findings |
| `conform` | Log-to-ITF conformance | `0` ok, `1` otherwise |
| `lean-pack` | Lean proof scope and axioms | `0` ok, `1` findings |
| `dafny-pack` | Dafny audit and seeded verification | `0` ok, `1` findings |
| `rust` | Rust test, Clippy, Verus, Kani, DST evidence | `0` ok, `1` failed, `124` timeout, `127` missing tool |
| `structural` | ast-grep / Opengrep rule packs | `0` ok, `1` otherwise |
| `arch` | Two-sided architecture matrix | `0` ok, `1` otherwise |
| `docs` | Local Markdown links and index coverage | `0` ok, `1` otherwise |
| `verifier-intent` | Classify, create, verify frozen-path intent | `0` ok, `1` error |
| `properties` | Solid Property Libraries | `0` ok, `1` otherwise |

## Core commands

### `shadow-stack init`

```bash
shadow-stack init [--dir DIR] [--lang LANG] [--with-replay none|ts|bun|python] [--force]
```

- `--lang`: `auto` (default), `python`, `node-ts`, `bun`, `ts`, `go`, `rust`, `solidity`, `c`, `zephyr`, `generic`. Auto-detects from `pyproject.toml` or `setup.py`, then Bun (`bun.lock`, `bun.lockb`, or `bunfig.toml`), `package.json`, `go.mod`, `Cargo.toml`, and `foundry.toml`, in that order.
- Next, `west.yml`, `prj.conf`, or a `CMakeLists.txt` containing `find_package(Zephyr` or `zephyr_library` selects `zephyr`. Other `CMakeLists.txt` files or a `Makefile` with `.c` files in the root or `src/` select `c`. Otherwise the profile is `generic`.
- Writes `shadow-stack.toml`, `playbooks/`, and `AGENTS.md`. An existing `AGENTS.md` is never overwritten, even with `--force`; if it differs, an `AGENTS.shadow-stack.md` sidecar is written instead.
- `--with-replay` with any value except `none` adds `[gates.replay]` and scaffolds a starter ITF trace and replay adapter (`ts`/`bun` or `python`).
- Generated gates: `hygiene`, `vacuity`, `drift`, plus a `test` gate for the language (`pytest`, `npm test`, `bun test`, `go test ./...`, `cargo test`, `forge test`). C uses `make test`; Zephyr runs `cmake --build build && ctest --test-dir build --output-on-failure --no-tests=error` on a configured build tree. `generic` leaves the test gate commented out.

### `shadow-stack doctor`

```bash
shadow-stack doctor [--json] [--fix]
```

Fails when the config is invalid, the watched tree contains `forbidden_artifacts` (`__pycache__`, `.pytest_cache`, `.ruff_cache`, `.pyc`), or no gates are configured. `--fix` removes forbidden artifacts. Reports tools present and absent on `PATH`.

### `shadow-stack plan`

```bash
shadow-stack plan [--target NAME|all] [--json] [--explain-cache]
```

Prints execution order, required tools, matched inputs, and cache eligibility without running anything. `--explain-cache` adds per-gate hit or miss reasons; cache identity includes tool versions, environment, and lockfiles.

### `shadow-stack gate`

```bash
shadow-stack gate [all | TARGET ...] [--no-cache]
shadow-stack gate [TARGET ...] --verify-receipt RECEIPT.json
```

- `all` (default) runs every gate with `required = true`. Named targets run with their transitive `depends_on`, in topological order.
- An unknown target is a config error (exit `1`). An empty target list, duplicate result, missing executable, timeout, failed dependency, or a command that changes the watched tree is `INFRA_FAIL`.
- Recognized test output with zero tests collected, or every test skipped, is `FAILED` even on exit `0`.
- Writes `.runs/gates/receipt-<timestamp>-<scope>-<id>.json` and atomically replaces `latest.json`. Preserve the immutable run file, not just `latest.json`.
- Use `gate all` while editing for feedback. For final evidence, commit (get human authorization first when required), confirm a clean working tree, then rerun `gate all` before verifying. Committing cannot repair an earlier dirty receipt.
- `--verify-receipt` runs nothing. It requires a non-empty `expected_targets` manifest, exactly one result per target, consistent `verdict`/`ok` fields, a clean tree on every pass, a clean subject, and an overall pass. Named targets must be in the manifest.

### `shadow-stack hygiene`

```bash
shadow-stack hygiene
```

Scans `[hygiene].paths` for API key prefixes, PEM private key headers, absolute home directory paths, em dashes, and `denylist` regexes. Findings give file, line, and rule, never the matched text. Binary files and symlinks are skipped.

### `shadow-stack vacuity`

```bash
shadow-stack vacuity
```

- Quint: `val inv = true`, `assume(false)`, specs with no `action` or no invariant.
- Dafny: `{:verify false}`, `{:axiom}`, `assume`, `ensures true`, `decreases *`, `@VerifyOnly`, unchecked `witness *`, missing proof, loop, or `forall` bodies. Headers are parsed by a recursive-descent expression parser; a parse failure fails closed. `dafny_audit = true` also runs `dafny audit` per file.
- Command files (`command_files`): any `quint run` without `--invariant`.
- Specs missing the `covered_files` plus `last_checked_sha` or `last_checked_digest` header (`require_spec_headers`).
- Test files: zero-test suites and focused tests (`forbid_zero_tests`, `forbid_test_only`).

### `shadow-stack drift`

```bash
shadow-stack drift
shadow-stack drift --print-digests
shadow-stack drift --pr-range BASE..HEAD
shadow-stack drift remap SPEC [--base REF]
```

Each spec header names its covered files and an anchor:

```
// covered_files: src/payments/ledger.py, src/payments/retry.py
// last_checked_digest: <64 hex characters>
```

`--print-digests` prints the current digest per spec (update the anchor only after re-verifying). `--pr-range` checks anchors across a PR (`BASE...HEAD` also accepted). `remap` suggests base-branch squash replacements for an orphaned SHA anchor and edits nothing. The three modes are mutually exclusive. Refs may not start with `-`.

### `shadow-stack contracts`

```bash
shadow-stack contracts check
shadow-stack contracts lock
```

`check` byte-compares the formal statements extracted from `[contracts].globs` with `lock_file` (default `verify/contracts.lock`). `lock` rewrites the lock atomically; run it only for reviewed statement changes and commit the diff with the spec. `contract` is an alias.

### `shadow-stack replay`

```bash
shadow-stack replay [--skip-mutant]
```

Runs each `[[replay.adapters]]` over its traces: baseline must pass, then mutants must fail. With `strict_kills = true` each `REPLAY_MUTANT=<name>` runs individually and must emit a verdict-phase mismatch on an invariant listed in `expected_kills`:

```json
{"ss_verdict":1,"phase":"verdict","mutant":"ignore-identical-diff","killed_by":"inv","trace":"specs/traces/gate_lifecycle.itf.json","step":3,"timed_out":false}
```

Setup failures (`phase: "setup"`), crashes, and unrelated mismatches never count as kills. `declared_actions` must be witnessed by the traces. No matching traces, invalid traces, timeouts, and missing executables are `INFRA_FAIL`. Then every `[[replay.log_checkers]]` runs over real logs or receipts.

### `shadow-stack patch-guard`

```bash
shadow-stack patch-guard                         # working tree vs HEAD
shadow-stack patch-guard --base main             # working tree vs main
shadow-stack patch-guard --diff-file fix.diff    # a unified diff ('-' for stdin)
shadow-stack patch-guard --allow-frozen 'specs/traces/**'   # repeatable, one run only
shadow-stack patch-guard --policy-config trusted/shadow-stack.toml --json
```

Rejects path traversal, absolute paths, writes into `.git/`, symlinks escaping the root, binary content outside `allow_binary_globs`, and edits to `frozen_paths`. Unparseable diffs fail closed. `--diff-file` and `--base` are mutually exclusive.

- Globs are anchored at the repo root: `*` and `?` stay in one segment, `**` crosses directories, a trailing `/` covers a directory. Matching is case-insensitive and lexical (freeze the real path, not a symlink alias).
- In CI (`CI` or `GITHUB_ACTIONS` set) a base is required: pass `--base` or set `SHADOW_STACK_PATCH_GUARD_BASE` (or `GITHUB_BASE_SHA`), otherwise `INFRA_FAIL`. Gate subprocesses default `CI=true`, so a `patch_guard` gate needs the base env var locally too.
- `--policy-config` loads policy from a trusted config instead of the candidate's; CI uses `--root <candidate> patch-guard --base <base> --policy-config <trusted-config>` from the base checkout.
- `SHADOW_STACK_FROZEN_APPROVAL=HEAD_SHA:path1,path2` approves exact frozen paths for that exact commit. See [Approving frozen-path changes](../README.md#approving-frozen-path-changes).
- Committed changes are classified as `mechanical_header`, `registry_append`, or `substantive`; see [`verifier-intent`](#shadow-stack-verifier-intent).

### `shadow-stack loop`

```bash
shadow-stack loop record [--task ID] [--receipt PATH] [--diff-file PATH] \
                         [--author-family NAME] [--reviewer-family NAME]
shadow-stack loop status [--task ID]
shadow-stack loop next-reviewer [--task ID] [--author-family NAME]
shadow-stack loop reset [--task ID]
```

`--task` defaults to `default`. `record` reads `--receipt` (default `.runs/gates/latest.json`) and the diff (default `git diff HEAD`), prints a JSON decision, and exits `2` on any escalation:

| Decision | Meaning |
| --- | --- |
| `COMPLETE` | The passing receipt verified against its clean, committed subject. |
| `CONTINUE` | Failed within every budget. Make a targeted fix. |
| `ESCALATE_IDENTICAL_DIFF` | Same diff submitted `max_identical_diff_count` times. |
| `ESCALATE_RETRY_BUDGET` | A failure signature recurred past `max_retries_per_signature`. |
| `ESCALATE_STAGNANT_FAILURE` | Same gates failed `max_consecutive_same_test_fail` times in a row. |
| `ESCALATE_MISSING_RECEIPT` | Missing, malformed, or unverifiable receipt, including a dirty pass. Nothing recorded. |

Signatures strip timestamps, line numbers, temp paths, and addresses. `next-reviewer` returns the least recently used family other than the author's (prints an empty line if no distinct family is configured; it never falls back to the author's family).

## Coordination commands

### `shadow-stack wave`

```bash
shadow-stack wave validate                  # dependency graph and disjoint ownership in waves.toml
shadow-stack wave check SLICE --head SHA    # one slice's changes stay in its owned_paths
shadow-stack wave merge-tree                # test integration of slices
```

### `shadow-stack lane`

```bash
shadow-stack lane status [--json]
shadow-stack lane acquire LANE_ID --expected-head SHA [--pid PID] [--accept-head SHA] [--steal]
shadow-stack lane heartbeat LANE_ID [--pid PID] [--generation N] [--head SHA] [--state STATE]
shadow-stack lane release LANE_ID [--pid PID] [--generation N]
```

`acquire`, `heartbeat`, and `release` require the persistent owner PID via `--pid` or `SHADOW_STACK_HOLDER_PID`. `--state` is one of `queued`, `running`, `blocked`, `paused`, `approval_pending`, `no_progress`, `abandoned`, `done`. Silence alone never authorizes takeover; a head mismatch blocks stealing.

### `shadow-stack sequence`

```bash
shadow-stack sequence check [--base REF] [--check-compat]
shadow-stack sequence renumber --to next [--base REF] [--apply]
```

Checks `[[sequence]]` migration numbering across branches or worktrees. Inspect `renumber` output before adding `--apply`.

### `shadow-stack review`

```bash
shadow-stack review init ID --kind product|tooling_or_test --head SHA [--base REF]
shadow-stack review record --receipt FILE [--id ID] [--builder] [--brief TEXT]
shadow-stack review status ID [--json]
shadow-stack review check-spawn ID ACTION [--apply] [--gate-receipt FILE] [--head SHA] [--base REF] [--brief TEXT] [--reason TEXT]
shadow-stack review park ID --reason TEXT
shadow-stack review verify ID [--head SHA]
```

Use `review record --receipt FILE [--builder]` for `BUILDER` (with `--builder`) and `REVIEW` (without it). Recording attests runtime identity and commit evidence rather than the requested model name. For `check-spawn`, `ACTION` is one of `CI_GREEN`, `CI_REBASE`, `FOLLOWUP`, `SPAWN_FIX`, `SPLIT`, `REWRITE`, `TIMEOUT`, `PARK`, `SLA_EXPIRE`, `MERGE`. Without `--apply`, `check-spawn` only previews; `CI_GREEN --apply` requires `--gate-receipt`. `verify` exits `0` only when the head matches, CI is bound, and the state is mergeable; otherwise `3`.

### `shadow-stack waive`

```bash
shadow-stack waive GATE --reason TEXT --expires 2026-12-31T00:00:00+00:00
```

Writes `.runs/waivers/<gate>.json`. Requires a known gate, a non-empty reason, and a future UTC timestamp. Waived gates are never cached, and receipts record waivers; check them before accepting evidence.

## Wave 3 honesty packs

### `shadow-stack quint-pack`

```bash
shadow-stack quint-pack check [--spec specs/Counter.qnt] [--json]
```

Per-action witnesses, seeded MBT action coverage (`never-fired`), and conjunct mutation (`dead-conjunct`) over `[quint].spec_globs`, plus optional dual-backend checking. See [QUINT-PACK](../playbooks/QUINT-PACK.md).

### `shadow-stack conform`

```bash
shadow-stack conform check [--name NAME] [--json]
```

Projects real logs to complete scalar states per `[[conform]]` rule and replays adjacent states (or hands ITF prefixes to `command`). Requires a `<lock_file>.projections.json` pin when contracts are configured.

### `shadow-stack lean-pack` and `dafny-pack`

```bash
shadow-stack lean-pack check [--mode fast|full] [--json]
shadow-stack dafny-pack check [--spec GLOB] [--json]
```

Lean: axiom allowlist, claimed theorems from `verify/lean_claims.toml`, kernel replay against a fresh toolchain environment, optional `lean4checker`. Dafny: `dafny audit`, seeded stability reruns, static precheck. Repeat `--spec GLOB` for multiple patterns. Archive `--json` receipts with the revision and require `ok: true`. See [PROOF-PACKS](../playbooks/PROOF-PACKS.md).

### `shadow-stack rust`

```bash
shadow-stack rust test|clippy|verus|kani|dst [--output-dir DIR]
```

Runs from the Cargo root. `test` matches successes against the full `--list` inventory with zero ignored tests; `clippy` uses `-D warnings -D clippy::all`; `verus` always passes `--no-cheating`; `kani` requires a complete status summary; `dst` requires one `SS_DST ` JSON line per seed. `--output-dir` re-parses recorded logs (`test-0.txt`, `verus-0.txt`, `dst-0.txt`). Exits `124` on timeout and `127` on a missing tool.

### `shadow-stack structural`

```bash
shadow-stack structural check [--name NAME] [--json]
```

Runs each `[[structural]]` rule pack with `ast-grep` or `opengrep`. The rules directory must be covered by `patch_guard.frozen_paths`, and overlapping `allow_frozen` globs are rejected. By default a declared rule with zero matches fails (use positive probes), unless `allow_unmatched = true`. Shipped starter rules live in `rules/anti-cheat/` (Python, JavaScript, TypeScript, TSX, Rust): constant assertions, unticketed skips, empty tests, mock echoes, focused tests, and blocking scanner directives (`ast-grep-ignore`, `nosemgrep`).

### `shadow-stack arch`

```bash
shadow-stack arch check [--json]
```

Each immediate module or directory under `src_root/package` is a layer. Fails on imports not allowed in `[arch.layers]`, on unknown modules (`fail_on_unknown`), and on allowed edges that are never used (`fail_on_unused_edges`). Static imports count, including inside functions; `.py` and `.pyi` only.

Optional per-layer tables under `[arch]` map layer names to lists. `forbidden_imports`
blocks modules and their descendants. `allowed_external_imports` permits only listed
external top-level packages; `__future__` is automatically allowed unless explicitly
forbidden. `forbidden_loads` blocks builtin references. `forbidden_calls` accepts
builtin names and canonical import targets such as `datetime.datetime.now` and
`time.time`, including simple aliases. These are static checks, not runtime enforcement.

### `shadow-stack docs check [--json]`

Checks local Markdown links in `[docs]` `scan_paths` and `indexes`. Exit 0 means
no violations. Configured paths must exist and be repository-relative. With
`require_indexed = true`, Markdown pages under `docs_dir` must appear in at least
one index unless matched by an `ignore_unindexed` repository-relative glob
(`**` spans directories). `fail_on_symlink` rejects symlinks during traversal
and link checks. Repository escapes always fail.

### `shadow-stack verifier-intent`

```bash
shadow-stack verifier-intent classify [--base REF] [--head REF] [--json]
shadow-stack verifier-intent create --reason TEXT [--file PATH] [--base REF] [--head REF] [--json]
shadow-stack verifier-intent verify [--base REF] [--head REF] [--json]
```

Repeat `--file PATH` for multiple files. `--head` defaults to `HEAD`; `--base` falls back to `SHADOW_STACK_PATCH_GUARD_BASE`, then `GITHUB_BASE_SHA`, then `spec_drift.base_ref`. `classify` labels committed frozen-path changes `mechanical_header` (only a `last_checked_sha` bump), `registry_append` (new `[[targets]]` in an append-only registry), or `substantive`. `create` writes `.runs/verifier-intent/<head>.json` for exactly the substantive set; `create` and `verify` require a trusted Git signature or a matching `SHADOW_STACK_INTENT_APPROVER` listed in `intent_approvers`. Empty `intent_approvers` disables intent. Recheck after every commit.

### `shadow-stack properties`

```bash
shadow-stack properties list [--json]
shadow-stack properties inspect PACK [--json]
shadow-stack properties verify [PACK] [--json]
shadow-stack properties init PACK --dest DIR [--force]
```

Five bounded Quint models with manifests, named mutants, and Python replay adapter templates: `exclusive_lease`, `idempotency_dedup`, `monotonic_conservation`, `bounded_drain_quarantine`, `review_fsm`. `verify` needs Quint 0.33.1. `init` copies a pack into a repository-relative destination and refuses to overwrite without `--force`.

## Configuration reference

Everything lives in `shadow-stack.toml`. Put `schema_version = 2` and `strict = true` before any table to reject unknown top-level keys and tables. Core subtables other than `[patch_guard]` ignore unknown keys. Values of the wrong type fail at load time. `gate all` fails closed when no gates exist. The working example is this repository's [shadow-stack.toml](../shadow-stack.toml).

### Core tables

```toml
schema_version = 2
strict = true

[project]
name = "my-service"
watched_paths = ["src", "tests", "specs", "playbooks", "shadow-stack.toml"]  # hashed around every gate
forbidden_artifacts = ["__pycache__", ".pytest_cache", ".ruff_cache"]
receipts_dir = ".runs/gates"
cache_dir = ".flows"
default_timeout_seconds = 300  # init writes 300; default 600

[gates.lint]
commands = [["ruff", "check", "src"]]       # argv lists, never shell strings
inputs = ["src/**/*.py", "pyproject.toml"]  # read-set; required for caching
required_tools = ["ruff"]                   # preflight, also for wrapped tools
timeout_seconds = 120

[gates.test]
commands = [["pytest"]]
inputs = ["src/**/*.py", "tests/**/*.py"]
depends_on = ["lint"]
env = { PYTHONHASHSEED = "0" }
allow_cache = true          # default
required = true             # default; false keeps it out of `gate all`
# env_allow = [...]         # REPLACES the default allowlist (PATH, LANG, LC_ALL, TERM, TZ,
                            # SYSTEMROOT, SHADOW_STACK_PATCH_GUARD_BASE, SHADOW_STACK_FROZEN_APPROVAL,
                            # CI, GITHUB_ACTIONS, GITHUB_BASE_SHA)
# exclusive_resources = ["db"]

[toolchain]                 # exact versions, checked before cache lookup
quint = "0.33.1"

[hygiene]
paths = ["."]
# exclude = [".git", ".venv", ".build", ".runs", ".flows", "node_modules", ...]
forbid_secrets = true
forbid_home_paths = true
forbid_em_dash = true
denylist = ["internal-[a-z]+-\\d+"]

[vacuity]
quint_globs = ["specs/**/*.qnt"]
dafny_globs = ["specs/**/*.dfy"]
command_files = ["shadow-stack.toml", "Makefile", ".github/workflows/*.yml"]
# test_globs = [...]
require_spec_headers = true
forbid_zero_tests = true
forbid_test_only = true
dafny_allowed_abstract_modules = []
dafny_audit = false

[spec_drift]
spec_globs = ["specs/**/*.qnt", "specs/**/*.dfy"]
strict = true
base_ref = "origin/main"
require_anchor_on_base = false

[doom_loop]
max_retries_per_signature = 2
max_identical_diff_count = 2
max_consecutive_same_test_fail = 3
reviewer_families = ["anthropic", "openai", "google"]
state_dir = ".runs/doom-loop"

[patch_guard]
frozen_paths = ["specs/traces/**", "rules/anti-cheat/**", "verify/**", ".github/workflows/**"]
allow_frozen = []
allow_binary_globs = []
forbid_binary = true
include_untracked = true
intent_approvers = []                               # empty disables verifier intent
intent_dir = ".runs/verifier-intent"
append_only_registries = ["verify/mutation_targets.toml"]
contract_lock_paths = ["verify/contracts.lock"]
approver_env_var = "SHADOW_STACK_INTENT_APPROVER"

[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["node", "tests/replay_adapter.mjs"]     # receives one trace path per run
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"                             # legacy unattributed mode only
require_mutant_fail = true
strict_kills = true  # default false
expected_kills = { ignore-identical-diff = "inv" }
declared_actions = ["init", "step"]
timeout_seconds = 120

[[replay.log_checkers]]
name = "gate-receipts"
log_glob = ".runs/gates/receipt-*.json"
command = ["python3", "tests/check_receipt_logs.py"]  # receives every matched path
allow_empty_logs = true  # default false
timeout_seconds = 120
```

Gate commands run from the repo root. The runner merges `env` over variables inherited through `env_allow`, then enforces isolation. Gate settings cannot override `HOME`, `XDG_CACHE_HOME`, `CI` (inherited or `true`), `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED`, `PYTHONPYCACHEPREFIX`, `INSTA_UPDATE`, or managed cache directories under `.build/` (`UV_CACHE_DIR`, `RUFF_CACHE_DIR`, download caches). Legacy schema v1 can opt out of bytecode suppression if bytecode is not forbidden.

The gate name `all` is reserved and dependency cycles are rejected. A gate is cached only if it declares `inputs`, passed, and left the tree clean.

### Extension tables

```toml
[contracts]
lock_file = "verify/contracts.lock"
languages = ["quint", "dafny"]
globs = ["specs/**/*.qnt"]          # or a per-language table
require_postcondition = []          # requires "dafny" in languages

[review]
require_attestation = true          # must stay true
families = { anthropic = ["anthropic", "claude"], openai = ["openai", "codex"], google = ["google", "gemini"], xai = ["xai", "grok"] }  # default
require_files_cover = ["**/auth/**", "**/migrations/**", "specs/**"]                                                     # default

[review_loop]
state_file = ".runs/review-loop/state.json"
p2_fix_cap = { product = 2, tooling_or_test = 1 }
initial_budget = 18
max_rounds = 4
max_rewrites = 1
max_timeouts = 2
max_ci_rebases = 2
escalate_after_round = 2
parked_sla_hours = 24

[wave]
manifest = "waves.toml"
max_concurrent = 4

[[sequence]]
name = "migrations"
glob = "migrations/*.sql"
pattern = "^(\\d+)_"                # needs a capture group
scope = "branches"                  # branches | worktrees | all
check_expand_contract = false

[quint]
dual_check = false
witness_per_action = true
conjunct_mutation = true
max_samples = 2000
max_steps = 40
seeds = [1, 2, 3]
spec_globs = ["specs/**/*.qnt"]

[[conform]]
name = "ledger-logs"
logs = "logs/ledger.jsonl"
spec = "specs/ledger.qnt"
projection = "verify/projection.toml"
require_nonempty = true
# command = ["python3", "tests/ledger_checker.py"]

[lean]
toolchain_file = "lean-toolchain"
manifest_file = "lake-manifest.json"
targets = ["Proofs"]
allowed_axioms = ["propext", "Classical.choice", "Quot.sound"]
claimed_theorems_file = "verify/lean_claims.toml"
mode = "full"                       # fast | full
require_kernel_replay = false
max_jobs = 2
max_memory_mb = 4096
timeout_seconds = 300.0

[dafny]
spec_globs = ["specs/**/*.dfy"]
solver_audit = true
resource_limit = 2000000
stability_reruns = 0
timeout_seconds = 300.0
run_static_precheck = true

[rust]
timeout = 300                       # seconds per command
entry = "src/lib.rs"                # Verus entry point
no_default_features = false
features = []                       # e.g. ["fast", "fast,io"]

[[structural]]
name = "anti-cheat"
engine = "ast-grep"                 # or "opengrep"
rules = "rules/anti-cheat"          # must be under patch_guard.frozen_paths
paths = ["tests"]
allow_unmatched = false
trusted_grammars = false
timeout_seconds = 120.0

[arch]
package = "my_service"
src_root = "src"
fail_on_unknown = true
fail_on_unused_edges = true
[arch.layers]
__init__ = []
cli = ["core"]                      # or ["*"] for any known layer
core = []

# Optional per-layer restrictions (examples)
[arch.forbidden_imports]
core = ["subprocess"]
[arch.allowed_external_imports]
core = ["time"]
[arch.forbidden_loads]
core = ["open"]
[arch.forbidden_calls]
core = ["time.time"]

[docs]
docs_dir = "docs"
scan_paths = ["README.md", "CONTRIBUTING.md", "docs"]
indexes = ["README.md", "CONTRIBUTING.md"]
require_indexed = true
ignore_unindexed = []
fail_on_symlink = true

[properties]
enabled = ["exclusive_lease"]
extra_dirs = []

[sandbox]
lane_user = "agent"                 # advisory doctor checks of write bits
```
