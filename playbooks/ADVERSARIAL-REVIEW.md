# Adversarial Review and Escalation Playbook

1. Require a verified `.runs/gates/receipt-*.json` covering all expected targets before review (`shadow-stack gate --verify-receipt ...`).
2. Select a reviewer model family distinct from the author family (`shadow-stack loop next-reviewer --author-family <family>`).
3. Audit fail-closed boundaries, error handling, state transitions, and anti-vacuity first.
4. Record each iteration with `shadow-stack loop record`. If any circuit breaker trips (`ESCALATE_RETRY_BUDGET`, `ESCALATE_IDENTICAL_DIFF`, `ESCALATE_STAGNANT_FAILURE`, `ESCALATE_MISSING_RECEIPT`), stop looping immediately and escalate with the receipt path, diff hash, and failure signatures.

## Attested review rounds

Initialize `review init` against the exact base and head. Record the builder with `review record --builder --receipt FILE`, then use `review record --receipt FILE` for independent reviews. Check actual runtime family and file coverage, not the requested model. Reject stale evidence after a head change.

Check `review status` and `review check-spawn` before dispatch. Respect round caps: split or rewrite on attrition instead of another point patch. Park blocked work with a reason. Run `review verify` against the final history and require green, unwaived full-gate evidence before merge.
