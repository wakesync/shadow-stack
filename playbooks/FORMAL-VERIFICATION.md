# Formal Verification Playbook

1. Never invoke `quint run` without an explicit `--invariant=<name>`.
2. Reject vacuous specs: no `val inv = true`, no `assume(false)`, no Dafny `{:verify false}`, `{:axiom}`, `assume false`, `ensures true`, or `decreases *`.
3. Every `.qnt` and `.dfy` spec must carry `covered_files` and `last_checked_sha` (or `last_checked_digest`) in its header.
4. Keep findings as findings: never weaken an invariant or loosen a test assertion to turn CI green.
5. Replay real production logs and `.runs/gates/` receipts against the same invariants to catch timing, budget, and state drift synthetic models miss.
6. State invariants over history the transition relation does not itself guard on (ghost counters, snapshots), then mutate a scratch copy of the spec and confirm the invariant fails. An invariant that survives a broken model proves nothing.
7. Replay adapters must compare full observable state with the model after every step, and each `REPLAY_MUTANT=<name>` must mutate real implementation source and trigger a model mismatch matching `expected_kills` under `strict_kills = true`. See `tests/replay_support.py`, `tests/replay_doom_loop_adapter.py`, and `tests/replay_step_cache_adapter.py`.
8. When the model exposes behaviour the implementation should not have, record it in the spec as a known gap with a pinning invariant instead of narrowing the model until it disappears. When the implementation is fixed, delete the pinning invariant, drop the exemption from the affected invariants, and add a replay mutant that reintroduces the gap (see the run-level failure handling in `specs/doom_loop.qnt`).
