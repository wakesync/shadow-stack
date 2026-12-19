# Quint honesty and trace replay

Run `shadow-stack quint-pack check --json` or select one model with `--spec specs/Counter.qnt`.
Use a single module per file, `init`, `step`, `val inv*` and executable runs ending in
`ReachableTest` and `RejectTest`. Give both a state-dependent `.expect(...)`.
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

The receipt records bounds, seeds and per-spec errors. Inspect `never-fired` actions
before increasing bounds: MBT only identifies actions it reports, not arbitrary nested
helpers. `dead-conjunct` includes the zero-based index. Remove literal tautologies
and duplicate clauses; otherwise the runner negates each clause in isolation and
requires an invariant violation within bounds. This is not a proof of independence.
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
it replays the named action and dispatcher from the prior ITF state with seed 1,
then checks each invariant on the projected state. Nondeterministic alternatives
can reject a valid trace. For such models supply `command = ["my-checker"]`
in the conform table. It receives the spec and temporary ITF path as appended
arguments for each successive prefix. Exit zero only for a valid prefix.
