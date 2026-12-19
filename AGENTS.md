# AGENTS.md

Operating router for every coding agent and human contributor working in `shadow-stack`. Read this first, then load only the playbook for your active mode.

## Canonical Commands

```bash
uv run shadow-stack doctor
uv run --locked shadow-stack plan --json --explain-cache
uv run --locked shadow-stack wave validate
uv run --locked shadow-stack lane status --json
uv run shadow-stack gate all
uv run shadow-stack gate <target>
uv run shadow-stack loop status
```

Respect waves.toml ownership and acquire a lane before edits. Run `contracts lock` only for reviewed statement changes and inspect the diff. Before review, run all v2 gates uncached and verify the receipt. Record attested builder and independent reviewer receipts with `review record`, then run `review verify`.

Keep caches and run artifacts out of tracked source trees (`.runs/`, `.flows/`, `.build/`, `.venv/`). The gate runner hashes watched trees before and after every target and fails closed (`INFRA_FAIL`) if a command mutates source files or leaves bytecode behind.

## Mode Router

Pick one mode before editing:

- **Principles (always on)**: read `playbooks/PRINCIPLES.md`.
- **Feature or protocol implementation**: read `playbooks/SPEC-TO-CODE.md`.
- **Formal models, invariants, trace replay, or vacuity fixes**: read `playbooks/FORMAL-VERIFICATION.md`.
- **Code review, PR verification, or doom-loop escalation**: read `playbooks/ADVERSARIAL-REVIEW.md`.
- **Adding new anti-slop or factory primitives**: read `playbooks/PRIMITIVES-CATALOG.md`.

## Module Boundaries

Imports flow downward only:

- `shadow_stack.config` (Layer 0: config schema, TOML parsing, canonical hashing)
- `shadow_stack.cache` (Layer 1: SQLite step cache, read-set digesting)
- `shadow_stack.hygiene`, `shadow_stack.vacuity`, `shadow_stack.spec_drift`, `shadow_stack.replay`, `shadow_stack.doom_loop`, `shadow_stack.patch_guard` (Layer 1: deterministic checkers and state machines)
- `shadow_stack.runner` (Layer 2: DAG gate execution, watched-tree tamper checks, receipt emission/verification)
- `shadow_stack.scaffold` (Layer 2: `init` templates and `doctor` diagnostics)
- `shadow_stack.cli` (Layer 3: thin CLI entrypoint; only module under `src/` allowed to call `print()`)

## Non-Negotiable Rules

1. Never weaken a gate, invariant, or test to turn CI green.
2. Never claim a pass without a verified `.runs/gates/receipt-*.json` covering all expected targets.
3. Never retry the same failure signature past the doom-loop budget or resubmit an identical diff. Escalate with evidence.
4. Keep public hygiene clean from commit 1: zero secrets, zero local home paths, zero em dashes, zero private hostnames or channel names.
