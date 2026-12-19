# W3-B: proof scope and solver evidence

`extensions/proof_packs.py` owns both registry entries and the bounded
subprocess boundary. Pack registration hooks intentionally do nothing.
Lean reuses the contract scanner, walks imports from configured modules,
then queries each claimed name in a separate Lean process. Dafny reuses
`dafny_vacuity` read-only; audit and seeded verification run independently.

Archive `lean-pack check --json` and `dafny-pack check --json` with the
revision. Require a zero exit and `ok: true`. Compare pin digests, scope,
replay status, theorem dependencies, audit status, declaration counts and
seed outcomes. The receipts are observations, not signed attestations.
See [the operator guide](../../playbooks/PROOF-PACKS.md) for limits.
