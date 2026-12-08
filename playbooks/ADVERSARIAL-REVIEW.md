# Adversarial Review and Escalation Playbook

1. Require a verified `.runs/gates/receipt-*.json` covering all expected targets before review (`shadow-stack gate --verify-receipt ...`).
2. Select a reviewer model family distinct from the author family (`shadow-stack loop next-reviewer --author-family <family>`).
3. Audit fail-closed boundaries, error handling, state transitions, and anti-vacuity first.
4. Record each iteration with `shadow-stack loop record`. If any circuit breaker trips (`ESCALATE_RETRY_BUDGET`, `ESCALATE_IDENTICAL_DIFF`, `ESCALATE_STAGNANT_FAILURE`, `ESCALATE_MISSING_RECEIPT`), stop looping immediately and escalate with the receipt path, diff hash, and failure signatures.
