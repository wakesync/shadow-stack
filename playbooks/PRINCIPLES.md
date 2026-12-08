# Principles

Ten operating rules for deterministic software delivery:

1. Push agent judgment into deterministic checks wherever possible.
2. Fail closed on missing targets, missing receipts, dirty trees, and timeouts.
3. A check you have never seen fail proves nothing (require mutant or red-first evidence).
4. Narrow every gate's read-set to its true input globs so cache hits stay honest.
5. Never cache failures or INFRA_FAIL runs.
6. One modeling language per protocol (Quint for state machines, Dafny for proofs).
7. Receipts beat self-reports: cite exact receipt paths and exit codes.
8. Rotate reviewer model families; never self-approve high-risk changes.
9. Circuit-break doom loops on retry budget, identical diffs, or stagnant failures.
10. Keep public hygiene clean from commit 1 (no secrets, local paths, or em dashes).
