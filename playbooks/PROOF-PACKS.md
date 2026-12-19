# Proof packs

Use trusted, pinned projects in an isolated checkout. These commands execute build
and solver tools, not a sandbox. Save `--json` receipts with the revision.

## Lean

Run `shadow-stack lean-pack check --json`. **Check `kernel_replay` separately**:
`passed` means the external checker ran on every reachable module. Full mode
cleans and builds, but can succeed with `unavailable` unless `[lean]`
`require_kernel_replay = true`. Fast mode is incremental (`skipped-fast` unless
required). Without lean4checker, only static restrictions defend against
kernel-check skips. Axiom collection is not independent kernel replay.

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

Executable `lakefile.lean` is rejected. Lean options are limited to `maxHeartbeats`,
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
Every file is scanned, audited and verified independently by default.
`[dafny] stability_reruns = 3` adds seeds 1 through 3 at the same resource limit.

Dafny 4.11 CSV results must be Passed and agree with the zero-error summary.
The pack checks correctness results by callable name and multiplicity, plus
well-formedness for functions/predicates with postconditions, explicit decreases
or direct recursion. Pure declarations may generate no rows; witness obligations
may add rows. This is conservative lexical accounting, not a Dafny resolver:
use distinct callable names within a file and give lemmas and methods real
obligations. Empty methods, unusual names or split batches may fail closed.
