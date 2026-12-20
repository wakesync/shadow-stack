# Quint honesty and trace replay

Run `shadow-stack quint-pack check --json` or select one model with `--spec specs/Counter.qnt`.
Use a single module per file, `init`, `step`, invariants named `inv`, `invBound`, `inv_1` or `boundInv` and executable runs ending in
`ReachableTest` and `RejectTest`. Use linear chains of declared actions ending in a state-dependent `.expect(...)` for reachability or `.fail()` for rejection.
For example `run tickReachableTest = init.then(tick).expect(x == 1)`.
Use named alternatives in `action step = any { tick, reset }` for MBT attribution.
Every simulation needs `--invariant=inv` (including trace generation).

```toml
[quint]
dual_check = false
witness_per_action = true
conjunct_mutation = true
max_samples = 2000
max_steps = 40
seeds = [1, 2, 3]
spec_globs = ["specs/**/*.qnt"]
```

The receipt records bounds, seeds, per-spec SHA-256 and errors. Inspect `never-fired` actions
before increasing bounds. The runner wraps direct conditional `step` branches in
singleton choices so MBT reports the selected action. A transition credits its
mandatory calls (aliases and `all` members), not unselected `any` alternatives.
`dead-conjunct` includes the zero-based index. Remove literal tautologies
and duplicate clauses; otherwise the runner samples fresh typed states outside `init`
and looks for a violation of `others implies clause` at step zero. A witness proves
independence; absence within bounds is a gate failure, not proof of redundancy.
When testing a short-circuit domain guard, a later division, map lookup or list
index that needs that guard is not evaluated outside its domain.
Domains cover literal neighborhoods and boundary integers, strings, booleans,
small sets/lists/maps, tuples, records and local aliases. Unsupported types fail.
Set `dual_check = true` for temporal declarations. Both Apalache and TLC must pass
safety verification at the configured step bound; TLC also receives temporal names.
Missing tools, timeouts and disagreements fail the gate.

## Replay implementation events

```toml
[[conform]]
name = "counter"
spec = "specs/Counter.qnt"
logs = "logs/*.jsonl"
projection = "verify/projection.toml"
require_nonempty = true
```

In `verify/projection.toml` map every state variable to a field in each JSON object:

```toml
action = "op"
[state]
x = { field = "value", type = "int" }
```

Use `x = "value"` for direct mapping. Scalars are `int`, `str`, or `bool`;
`int` also accepts integer strings. Each file starts a fresh trace, for example:

```jsonl
{"op":"init","value":0}
{"op":"tick","value":1}
```

Run `shadow-stack conform check --name counter --json`. Compare `projection_sha256`
to the frozen projection digest. Failures identify the file, zero-based step and
one-based line. The built-in checker targets self-contained deterministic models:
it requires a concrete action named directly by `step` or in its `any` list,
never an event labeled `step`. It tests the action once from the prior ITF state
with seed 1 and checks every invariant. Nondeterminism within an action can
reject a valid trace. Strings use UTF-8 without quotes, backslashes or ASCII controls. For such models supply `command = ["my-checker"]`
in the conform table. It receives the spec and temporary ITF path as appended
arguments for each successive prefix. Exit zero only for a valid prefix.

## Projection pins

The v1 contracts lock is byte-compared by `shadow-stack contract check` and
cannot contain extra fields. When `[contracts]` is configured or the default
`verify/contracts.lock` exists, commit `<lock_file>.projections.json` alongside
it. Use `{"lock_sha256":"...","projections":{"verify/projection.toml":"..."}}`
with SHA-256 hex digests of the lock bytes and each projection's bytes keyed by
its configured path. `conform check` rejects missing or stale pins. Run contract
check separately to verify the locked statements against the current sources.
