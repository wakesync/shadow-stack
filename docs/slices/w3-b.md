# W3-B: proof scope and solver evidence

`extensions/proof_packs.py` owns both registry entries and the bounded
subprocess boundary. Pack registration hooks intentionally do nothing.
Lean masks raw literals before the contract scanner, walks imports from configured modules,
then queries each claimed name in a separate Lean process. Dafny reuses
`dafny_vacuity` read-only; audit and seeded verification run independently.

Archive `lean-pack check --json` and `dafny-pack check --json` with the
revision. Require a zero exit and `ok: true`. Compare pin digests, scope,
replay status, theorem dependencies, audit status, declaration counts and
seed outcomes. The receipts are observations, not signed attestations.
See [the operator guide](../../playbooks/PROOF-PACKS.md) for limits.

## Round 1 integration

The drop-in loader requires callable registration hooks on both pack modules;
the extension remains the only owner of command and section registration.
The existing branch `sol/ss-v2-w3-b-proof-packs` is intentional. Run
`LIVE_PROOFS=1 uv run --locked pytest -p no:cacheprovider -q tests/test_pack_{lean,dafny}.py`
with Lake, Lean 4.30.0-rc2 and Dafny 4.11 on PATH. The public Lean API is
`Lean.collectAxioms` in `CoreM`. The driver imports compiled data without
initializing project extensions. Both modes require `Lean.Environment.replay` against a
fresh sysroot-only base and reject unscanned compiled imports. The optional
external checker is an additional check, not a substitute. Only dependency-free
Lake libraries without source overrides or metaprogramming are supported.
Dafny rejects `expect` independently of the precheck and matches qualified CSV
names, including by-method correctness and extremal lemma rows. Lean workers use native memory and thread flags;
subprocess timeouts kill the POSIX process group.

**W3-Z handoff:** in shared registry/CLI planning, declare `lake` and `lean` for
lean-pack, `lean4checker` when required, and `dafny` for dafny-pack. Map missing
required tools and command timeouts (`missing-tool`, `missing-lean4checker`,
`timeout`) to the shared `INFRA_FAIL` exit while preserving JSON findings.
These pack handlers currently return 1 for any failure. Keep solver rejection
and bad evidence distinct from infrastructure errors.
