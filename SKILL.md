---
name: shadow-stack
description: Install, adopt, and run Shadow Stack, a fail-closed verification stack for coding agents. Use when bootstrapping a repo with deterministic gates, adopting an existing repo incrementally, hardening CI against agent drift, or before claiming any task is done in a repo that has a shadow-stack.toml.
---

# Shadow Stack agent skill

You are working in a repository that uses (or should use) Shadow Stack. Its job is to decide when your work is done, so you do not have to. Your job is to make `shadow-stack gate all` pass honestly and prove it with a verified receipt.

Full command and config reference: <https://github.com/wakesync/shadow-stack/blob/main/docs/CLI.md>. Concepts: <https://github.com/wakesync/shadow-stack#concepts>.

## Hard rules (always on)

1. Never weaken a gate, invariant, assertion, or test to turn a verdict green. Never add `skip`, `xfail`, `.only`, `assume false`, `{:verify false}`, `{:axiom}`, `sorry`, or scanner suppressions to get past a check.
2. Never edit a frozen path (`[patch_guard].frozen_paths`) unless the human explicitly asked for that change. If a fix seems to require it, stop and escalate.
3. Never claim done without `gate all` passing on a clean, committed tree AND `gate --verify-receipt` succeeding. Cite the receipt path.
4. `INFRA_FAIL` is not a flaky pass. Fix the tool, path, or environment; do not retry blindly.
5. When `loop record` exits `2`, stop and escalate with the receipt path, diff hash, and failure signatures.
6. Keep diffs clean: no secrets, no absolute home paths, no em dashes, no private hostnames.

## Step 0: detect the situation

```bash
shadow-stack --version || uv tool install git+https://github.com/wakesync/shadow-stack
ls shadow-stack.toml AGENTS.md .github/workflows 2>/dev/null
```

- `shadow-stack.toml` exists: skip to **The agent loop**.
- No config, little or no existing CI and tests: **Bootstrap a new repo**.
- No config, but real CI, tests, or a homegrown gate script: **Adopt an existing repo**.

In repos that pin Shadow Stack as a dev dependency, prefix commands with `uv run --locked`.

## Bootstrap a new repo

1. `shadow-stack init` (add `--lang python|node-ts|bun|go|rust|solidity|...` if detection is wrong, `--with-replay python|ts` for a starter trace adapter).
2. Add `.runs/`, `.flows/`, `.build/` to `.gitignore`.
3. Put `schema_version = 2` and `strict = true` as the first lines of `shadow-stack.toml`.
4. Edit `[gates.test]` to the real test command. Give every gate tight `inputs` globs.
5. Add a `[patch_guard]` table and freeze the oracles: tests or test vectors, `specs/traces/**`, `.github/workflows/**`, any rule pack and `verify/**`. Add a `[gates.patch_guard]` gate running `shadow-stack patch-guard` with `allow_cache = false`.
6. For stateful protocols, write the invariant first (`playbooks/SPEC-TO-CODE.md`) with a `covered_files` and `last_checked_digest` header.
7. Wire CI (see **Anti-drift contract**). Run `shadow-stack doctor`, then check locally with `SHADOW_STACK_PATCH_GUARD_BASE=<base> shadow-stack gate all`. Commit the setup (get human authorization first if required) and rerun the gates on the clean tree before verifying the receipt.

## Adopt an existing repo (incrementally)

Do not rewrite their CI or reorganize their tests. Wrap first, ratchet later.

1. `shadow-stack init`. An existing `AGENTS.md` is never overwritten; merge the generated `AGENTS.shadow-stack.md` sidecar by hand, keeping the repo's own rules.
2. Replace the generated `test` gate with the exact commands CI already runs (lint, typecheck, tests), one `[gates.<name>]` each, argv lists not shell strings.
3. Run `shadow-stack hygiene` and `shadow-stack vacuity`. Fix real findings. For legacy findings you cannot fix now, open tickets and report them; do not widen `denylist` or disable rules.
4. Freeze only the oracles the team already trusts. Add `patch_guard`.
5. Add specs, `drift`, `contracts`, and `replay` only for the one or two protocols that keep breaking. Add `[[structural]]` with `rules/anti-cheat` and `[arch]` once the baseline is green.
6. Once `shadow-stack doctor` is clean, add `schema_version = 2` and `strict = true` at the top of `shadow-stack.toml`. Hand the human a short list of what is enforced now and what is deferred.

## Anti-drift contract (after setup)

Set these up so the gates outlive the session that installed them:

1. **Pin and single entrypoint.** CI installs a pinned Shadow Stack revision (`uv tool install git+https://github.com/wakesync/shadow-stack@<sha>`, or a locked dev dependency) and runs exactly:
   ```bash
   shadow-stack gate all --no-cache
   shadow-stack gate --verify-receipt .runs/gates/latest.json
   ```
   with `SHADOW_STACK_PATCH_GUARD_BASE` set to the trusted base commit. If the repo has a local `scripts/gate.py` or Makefile gate chain, move its commands into `[gates.*]` and make the script call `shadow-stack gate` (or delete it). Never maintain two gate definitions.
2. **Two-sided arch matrix.** Declare every layer and allowed edge in `[arch]`; keep `fail_on_unknown` and `fail_on_unused_edges` at `true`. Run `shadow-stack arch check`.
3. **Digest anchors and locks.** Every spec has `covered_files` plus an anchor. After intentionally changing covered code, re-verify the spec, then update the anchor from `shadow-stack drift --print-digests`. Pin formal statements with `shadow-stack contracts lock` (reviewed changes only) and gate on `shadow-stack contracts check`.
4. **Freeze the verifiers.** Add rule packs, `verify/contracts.lock`, and registries to `frozen_paths`. Follow the repo's frozen-path approval process, never `--allow-frozen` in CI. Optional `verifier-intent` approvals require trusted approvers in `[patch_guard].intent_approvers`.
5. **Codify, then delete prose.** When an `AGENTS.md` or review-checklist rule becomes a gate or structural rule, delete the prose so there is one source of truth.

## The agent loop

While editing, run `shadow-stack gate all`. Record failed runs with the `loop record` command below. Do not record a dirty pass: verification rejects it, and `loop record` escalates with `ESCALATE_MISSING_RECEIPT` (exit `2`).

For final evidence, commit the changes (ask the human first if authorization is required). Confirm `git status --short` is empty, then generate a fresh receipt and verify it:

```bash
shadow-stack gate all
shadow-stack gate --verify-receipt .runs/gates/latest.json
shadow-stack loop record --task "$TASK" --author-family "$MY_MODEL_FAMILY"
```

Read the `loop record` JSON:

- `COMPLETE` (exit `0`): receipt passed. Report the receipt path and request review from the family printed by `shadow-stack loop next-reviewer --task "$TASK" --author-family "$MY_MODEL_FAMILY"`. If blank, ask the human for an independent reviewer.
- `CONTINUE` (exit `0`): fix the specific failing gates named in `failure_signatures`. Change the implementation, not the oracle.
- `ESCALATE_*` (exit `2`): stop. Report the decision, `reason`, receipt path, `diff_hash`, and signatures to the human. Do not submit the same diff again.

Reading gate output:

- `FAILED`: the check ran and exited non-zero. Either your change is wrong (fix the code), or a `patch_guard` gate is missing its base (its output prints `patch-guard: INFRA_FAIL`; set `SHADOW_STACK_PATCH_GUARD_BASE` and rerun).
- `INFRA_FAIL`: missing tool, timeout, blocked dependency, or watched-tree mutation. Fix the setup (install the tool, stop writing into `src/` from tests) and rerun.
- `pytest-all-skipped` or zero tests: something is skipping or not collecting tests. Find it; do not add more tests just to pad the count.
- `[frozen-path]`: you touched the perimeter. Revert that file.
- `[spec-digest-drift]`: you changed code a spec covers. Re-check the spec against the new behavior, then update the anchor.

Useful single-gate commands while iterating: `shadow-stack gate <target>`, `shadow-stack plan --json`, `shadow-stack hygiene`, `shadow-stack vacuity`, `shadow-stack patch-guard --base <ref>`, `shadow-stack drift`.

## Before handing off

- [ ] Changes committed with any required human authorization; working tree clean.
- [ ] A fresh `shadow-stack gate all` printed `verdict: PASSED`.
- [ ] `shadow-stack gate --verify-receipt .runs/gates/latest.json` printed `receipt verification PASSED`.
- [ ] `shadow-stack loop record` returned `COMPLETE`.
- [ ] No frozen path, gate, rule, or invariant was weakened. No waivers added without the human asking (`shadow-stack waive` needs a reason and expiry and is visible in receipts).
- [ ] Handoff message cites the immutable receipt file and lists anything not verified.
