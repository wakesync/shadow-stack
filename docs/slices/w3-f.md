# W3-F: Solid Property Libraries

Five bounded Quint models generalize Shadow Stack lease, cache, review and retry rules and the MIT-licensed `wakesync/swarmlab` seed specifications (see NOTICE.md). Each installed directory includes a parameterized model, default `spec` instance, manifest and an executable Python adapter.

## Downstream use

For example, a swarmlab Sprint C consumer can start with:

```sh
shadow-stack properties list --json
shadow-stack properties inspect exclusive_lease --json
shadow-stack properties verify exclusive_lease --json
shadow-stack properties init exclusive_lease --dest specs/lease
cd specs/lease
quint test spec.qnt --backend=typescript
quint run spec.qnt --backend=typescript --invariant=inv --max-samples=1 --max-steps=7 --out-itf=lease.itf.json
python adapter_template.py lease.itf.json
REPLAY_MUTANT=allow_stale python adapter_template.py lease.itf.json
```

The last command should exit 1 with `invWrite`. Use the same Python environment as Shadow Stack. Replace the template's `transition` import with a function accepting `(previous_state, event, mutant_name, parameter_value)` and returning observed integer fields. Reset your fixture once per process. An empty mutant means baseline. Inject faults in the implementation, not the oracle. The harness compares every state and emits a single `ss_verdict: 1` record. Setup failures exit 2 and never count as kills.

Change the positive constant in the `spec` import and the matching manifest default together. Adjust the coverage prefix, witness assertions and `witness_steps` when changing bounds. Use `--step=explore` for arbitrary interleavings. The default prefix makes replay deterministic; this is bounded evidence, not exhaustive verification. Quint qualifies imported event names, so verification copies the event into ITF `#meta.action` for Shadow Stack action accounting.

Optional `[properties]` keys `enabled` and `extra_dirs` are validated selection metadata for consumers. Direct CLI commands operate on installed packs, not arbitrary repository Python. `init` requires a repository-relative destination and refuses existing files unless `--force` is supplied.

## Verification receipts

Run `shadow-stack properties verify --json` with Quint 0.33.1 for per-mutant steps, traces, exact invariant names and action coverage. The five default instances cover 27 pack-local actions and 20 named faults. `pytest tests/properties` also exercises unknown mutants through strict replay, expecting `INFRA_FAIL` with phase `setup`.
