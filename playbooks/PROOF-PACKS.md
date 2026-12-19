# Proof packs

Run `shadow-stack lean-pack check --json` from a trusted Lake project. Commit
`lean-toolchain` (e.g. `leanprover/lean4:v4.20.0`) and `lake-manifest.json`.
Set `[lean] targets = ["Proofs"]` using root modules. The default full mode
cleans Lake outputs, builds targets and replays reachable modules if
`lean4checker` is on PATH. Set `require_kernel_replay = true` to require it.
`--mode fast` builds module facets incrementally. Resource limits are per
process (POSIX virtual memory, default 4096 MiB); raise the ceiling for large
mapped libraries if necessary. Timeouts apply per command.

Add one entry per claim to `verify/lean_claims.toml`:

```toml
[[claims]]
name = "Example.identity"
module = "Proofs.Identity"
```

Alternatively specify `file = "Proofs/Identity.lean"`. Review excluded files,
the two SHA-256 digests and the exact axiom list. Without a claims file only
static and build checks apply. The default allowed list is `propext`,
`Classical.choice`, `Quot.sound`. Use simple dotted module names and explicit
imports; generated roots and arbitrary Lake DSL evaluation are not supported.

Run `shadow-stack dafny-pack check --json` for `specs/**/*.dfy`, or repeat
`--spec specs/Example.dfy` to override. Set `[dafny] stability_reruns = 3`
for a baseline plus seeds 1 through 3 at the same resource limit (2000000).
Review the independent static scan, zero-finding audit and every run. Only
`Dafny program verifier finished with N verified, 0 errors` is accepted.
The conservative policy expects one result per declared lemma, method,
function, predicate or constructor. Split or trivial obligations can violate
this policy; inspect differences rather than weakening contracts. Treat
unknown, timeout, inconclusive or stability drift as failures.
