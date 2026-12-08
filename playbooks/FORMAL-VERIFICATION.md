# Formal Verification Playbook

1. Never invoke `quint run` without an explicit `--invariant=<name>`.
2. Reject vacuous specs: no `val inv = true`, no `assume(false)`, no Dafny `{:verify false}`, `{:axiom}`, `assume false`, `ensures true`, or `decreases *`.
3. Every `.qnt` and `.dfy` spec must carry `covered_files` and `last_checked_sha` (or `last_checked_digest`) in its header.
4. Keep findings as findings: never weaken an invariant or loosen a test assertion to turn CI green.
5. Replay real production logs and `.runs/gates/` receipts against the same invariants to catch timing, budget, and state drift synthetic models miss.
