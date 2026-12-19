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

## Solid Property Libraries

The seed specifications generalize lease, ticket, witness pool, drain, storage and lineage patterns from `wakesync/swarmlab` under the MIT License.

MIT License

Copyright (c) 2026 wakesync and SwarmLab contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
