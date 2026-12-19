# W3-A: Quint evidence

`packs.quint` owns registration for `[quint]`, `[[conform]]` and both check commands.
Legacy vacuity dispatch remains independent of opt-in bounded checks. The pack
reuses contract-lock tokenization, checks executable witnesses, observes seeded
MBT traces, and passes isolated mutated expressions to Quint without editing specs.
`conform` projects complete scalar states, reports the projection SHA-256 and
replays adjacent states or hands ITF prefixes to a configured checker.
See [the playbook](../../playbooks/QUINT-PACK.md) for bounds and limitations.

## Verification receipts

- Red: new tests initially failed collection with both modules absent.
- Quint 0.33.1: Counter exposes `unused` and `inv[1]`; replay accepts the valid
  prefix and rejects the incorrect tick on line 3, step 2.
- Backend disagreement is tested with a simulated TLC failure, not a live JVM run.
- Reproduce with `uv run --locked pytest -p no:cacheprovider tests/test_pack_quint.py tests/test_conform.py tests/test_registry.py tests/test_shadow_stack.py`.
- Repository checks: Ruff lint and format, Pyright, hygiene, vacuity, patch-guard
  against origin/main and `shadow-stack wave check W3-A --head HEAD`.
