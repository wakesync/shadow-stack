# AGENTS.md

Operating router for every coding agent and human contributor working in `shadow-stack`. Read this first, then load only the playbook for your active mode. Portable agent instructions for other repos live in [SKILL.md](SKILL.md); the full CLI is in [docs/CLI.md](docs/CLI.md).

## Canonical Commands

```bash
uv sync --locked
uv run --locked shadow-stack doctor
uv run --locked shadow-stack plan --json --explain-cache
uv run --locked shadow-stack wave validate
uv run --locked shadow-stack wave check <SLICE> --head HEAD
uv run --locked shadow-stack lane status --json
SHADOW_STACK_PATCH_GUARD_BASE=origin/main uv run --locked shadow-stack gate all --no-cache
uv run --locked shadow-stack gate --verify-receipt .runs/gates/latest.json
uv run --locked shadow-stack loop record --task <ID> --author-family <family>
```

Respect `waves.toml` ownership and acquire a lane before edits. Run `contracts lock` only for reviewed statement changes and inspect the diff. Record attested builder and independent reviewer receipts with `review record`, then run `review verify`. Changes to frozen paths need [SHADOW_STACK_FROZEN_APPROVAL](README.md#approving-frozen-path-changes). This repo does not configure `intent_approvers`, so verifier intent is disabled.

Gate subprocesses default `CI=true` even locally, so set a trusted patch-guard base (`SHADOW_STACK_PATCH_GUARD_BASE`) when running `gate all` (without a base, the `patch_guard` gate prints `patch-guard: INFRA_FAIL` and `gate all` records `[gate:patch_guard] FAILED`; standalone `patch-guard` compares against `HEAD` unless `CI` or `GITHUB_ACTIONS` is set). For final verification, run the gates on a clean, committed tree.

Keep caches and run artifacts out of tracked source trees (`.runs/`, `.flows/`, `.build/`, `.venv/`). The gate runner fails closed (`INFRA_FAIL`) if a command mutates watched files or leaves bytecode behind.

## Mode Router

Pick one mode before editing:

- **Principles (always on)**: `playbooks/PRINCIPLES.md`.
- **Feature or protocol implementation**: `playbooks/SPEC-TO-CODE.md`.
- **Formal models, invariants, trace replay, vacuity fixes**: `playbooks/FORMAL-VERIFICATION.md`.
- **Quint pack, MBT witnesses, conformance**: `playbooks/QUINT-PACK.md`.
- **Lean or Dafny proof packs**: `playbooks/PROOF-PACKS.md`.
- **Code review, PR verification, doom-loop escalation**: `playbooks/ADVERSARIAL-REVIEW.md`.
- **Adding new anti-slop primitives**: `playbooks/PRIMITIVES-CATALOG.md`.
- **Wave 3 slice details (Rust, structural, patch-guard v2, properties)**: `docs/slices/w3-*.md`.

## Module Boundaries

These layers describe responsibilities, not a strict import order. See the [tested import matrix](tests/test_arch.py). `doom_loop` imports `runner` for receipt verification, and `packs/{dafny,lean}` use helpers from `extensions/proof_packs`.

- Layer 0: `config` (schema, TOML parsing, canonical hashing), `registry` (extension contracts).
- Layer 1, deterministic checkers and state machines: `cache`, `hygiene`, `vacuity`, `dafny_vacuity`, `dafny_expr`, `spec_drift`, `contract_lock`, `replay`, `conform`, `doom_loop`, `patch_guard`, `intent`, `structural`, `arch`, `lanes`, `wave`, `sequence`, `review_fsm`, `attest`, `receipts`, `toolchain`.
- Layer 1 packs: `packs/` (`quint`, `lean`, `dafny`, `rust`) and `properties/` (Solid Property Libraries).
- Layer 2: `runner` (DAG execution, tamper checks, receipts), `scaffold` (`init`, `doctor`).
- Layer 3: `cli` (thin argparse entrypoint) plus `extensions/` (command and section registration via `registry`).

Add commands and config tables through `extensions/` and `registry`, never by editing another command's parser. `wave check` enforces slice ownership.

## Non-Negotiable Rules

1. Never weaken a gate, invariant, rule pack, or test to turn CI green.
2. Never claim a pass without a verified `.runs/gates/receipt-*.json` covering all expected targets.
3. Never retry the same failure signature past the doom-loop budget or resubmit an identical diff. Escalate with evidence.
4. Never edit frozen paths (`specs/traces/**`, `.github/workflows/**`) without explicit approval.
5. Keep public hygiene clean from commit 1: zero secrets, zero local home paths, zero em dashes, zero private hostnames or channel names.
6. When a prose rule here becomes a gate, delete it here.
