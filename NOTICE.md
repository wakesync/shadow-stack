# Attribution and Reuse Notice

Shadow Stack composes and generalizes deterministic engineering primitives from aligned open-source projects and prior art.

## Aligned Projects and Prior Art

- **SwarmLab** (`wakesync/swarmlab`, MIT): Tamper-evident receipt gate runner (`scripts/gate.py`), public hygiene patterns, architecture boundary linting, and witness verification receipts.
- **Steward** (`Steward-Fi/steward`, MIT): Formal protocol modeling with Quint, ITF trace replay, mutation proof scripts, and security invariant gates.
- **OpenSwarm** (`dmarzzz/OpenSwarm`, MIT): Receipt-verified deterministic gate pattern and independent witness verification.
- **Smithers** (`smithersai/smithers`, MIT): Durable workflow execution, immutable step-cache ledger semantics (`@smthrs/step-cache`), narrowed target read-sets (`@smthrs/targets`), and replay/time-travel patterns.
- **Vibestack** (`lalalune/vibestack`): Spec-first formal workflow (`spec -> Quint -> Dafny -> code`), narrowed read-set caching, witness verification, and conformance replay.
- **pstack** (`poteto` / Lauren Tan, `backnotprop/pstack`): Mode-routed agent playbooks and 7-layer deterministic governance ("push agent judgment into determinism").
- **Verified-but-Vacuous / AxDafny** (`arXiv:2611.05590`, `arXiv:2606.32007`): Anti-vacuity taxonomy for formal specifications and verifier-in-the-loop repair discipline.
