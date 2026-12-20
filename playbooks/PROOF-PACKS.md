# Proof packs

Use trusted, pinned projects in an isolated checkout. These commands execute build
and solver tools, not a sandbox. Save `--json` receipts with the revision.

## Lean

Run `shadow-stack lean-pack check --json`. Both incremental fast mode and clean full
mode require the Lean driver to replay the reachable project constants against
a fresh toolchain-only environment using `Lean.Environment.replay`. The driver
checks compiled imports against the scanned closure and resolves other modules
only from the toolchain library. `kernel_replay = "driver-passed"` records this
check alone. `passed` additionally indicates external `lean4checker --fresh`
ran for every reachable module. Full mode tries the external checker when
installed; `require_kernel_replay = true` requires it in either mode. Only
interpret these statuses on a successful receipt.

Commit `lean-toolchain` (tested `leanprover/lean4:v4.30.0-rc2`),
`lake-manifest.json`, `lakefile.toml` and nonempty `verify/lean_claims.toml`:

```toml
[[claims]]
name = "Example.identity"
module = "Proofs.Identity"
```

Alternatively use `file = "Proofs/Identity.lean"`. Set `[lean] targets = ["Proofs"]`
to explicit root modules. Use a single package `srcDir`, ordinary namespace and
section syntax and explicit imports. Library-specific source directories, generated
roots and inference from `lean_lib` roots/globs are unsupported. Review excluded
files and both pin hashes. Symlinks fail the project walk; `.lake`, `.git` and
`.venv` contents are excluded. Do not put sources in excluded directories.

Use a dependency-free manifest and declarative library-only Lake project.
Executable `lakefile.lean`, custom build paths, target source overrides,
precompilation, `Lean` imports, syntax quotations and metaprogramming commands
are rejected. The pre-build syntax audit loads only `Init` and validated sysroot
`Init`/`Std` dependencies, without elaborating project files. It rejects `open`,
`namespace` and `export` targeting built-ins with scoped parser syntax (such as
`BitVec` and `Int`) to keep tokenization synchronized with Lake. Files may not introduce tokens
via `notation`, `infix` variants, `prefix`, `postfix`, `mixfix`,
`declare_syntax_cat` or `binder_predicate`.

Short built-in scoped names (`BitVec`, `Int`, `Do`, `Order`) may not be opened or entered as namespaces (including nested).
`SAFE_COMMANDS` limits parsed commands to proof declarations, scope management,
attributes and options. The audit also checks declaration kinds, both sides of
`in` and every command in `mutual`. `SAFE_ATTRIBUTES` permits only listed proof,
simplifier and compiler hints, including for `local` and `scoped` attributes.
Unknown commands, unlisted attributes and attribute removal fail before Lake builds.

Supported `set_option` names (`SAFE_OPTIONS`) are limited to `maxHeartbeats`,
`maxRecDepth`, `autoImplicit` and `warningAsError`. Leave at least one package
`weakLeanArgs` or `moreLeanArgs` unset: a temporary sibling Lake config injects
`-j2 -M4096` (defaults `max_jobs`, `max_memory_mb`) into project compilation.
The audit uses the same flags. These are Lean worker settings, not a hard OS
address-space cap or aggregate build budget. Timeouts apply per command.

The project may not declare axioms or use unsafe escape hatches. `allowed_axioms`
only controls compiled dependencies (defaults `propext`, `Classical.choice`,
`Quot.sound`). A Lean-only driver checks the theorem's defining module and
queries `Lean.collectAxioms` without parsing commands under project syntax.

## Dafny

Run `shadow-stack dafny-pack check --json` for `specs/**/*.dfy`, or repeat
`--spec specs/Example.dfy`. Every transitive include must be a matched file
under the root. Use simple relative quoted paths without escapes or cycles.
Every file is scanned, audited and verified independently by default. `expect`
statements are always rejected. A `by method` body needs its own correctness
row; least and greatest lemmas use the verifier’s `#` suffix.
`[dafny] stability_reruns = 3` adds seeds 1 through 3 at the same resource limit.

Dafny 4.11 CSV results must be Passed and agree with the zero-error summary.
The pack checks correctness results by qualified callable name and multiplicity, plus
well-formedness for functions/predicates with postconditions, explicit decreases
or direct recursion. Pure declarations may generate no rows; witness obligations
may add rows. This is conservative lexical accounting, not a Dafny resolver:
use distinct callable names within a file and give lemmas and methods real
obligations. Empty methods, unusual names or split batches may fail closed.
