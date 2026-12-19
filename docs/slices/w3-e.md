# W3-E: reviewing frozen changes

`patch_guard.frozen_paths` selects protected files. The classifier does not
implicitly freeze a project. Add the registry and lock to the trusted frozen
patterns when adopting them. The Python report exposes `classifications` and
`intent_verified`; use `verifier-intent classify --base origin/main --json`
for committed changes. Local patch guard checks the index and working tree.
Standalone diff files lack trusted preimages and get no automatic exemption.

* `mechanical_header`: in configured formal specs, only leading line-comment
  metadata (`covered_files`, `last_checked_sha`, `last_checked_digest`) may
  change. The resulting full SHA must be reachable from the trusted base.
  All other lines, including blank lines and invariant comments, must match.
* `registry_append`: a configured existing regular file keeps its mode and
  every byte through the last newline. The longer result must parse as TOML.
  The default registry is `verify/mutation_targets.toml`.
* `substantive`: everything else, including `verify/contracts.lock` and
  `contract_lock_paths` even if also listed in `append_only_registries`.
  Structural and binary checks remain independent of approvals.

## Approval boundary

Configure `patch_guard.intent_approvers` in trusted policy (empty disables
intent). Run these commands in a trusted checkout with a pinned base:

```sh
shadow-stack verifier-intent classify --base origin/main --json
shadow-stack verifier-intent create --base origin/main --reason 'Reviewed invariant change'
shadow-stack verifier-intent verify --base origin/main --json
shadow-stack patch-guard --base origin/main
```

`--head` defaults to HEAD. Create and verify require the actual current HEAD.
Repeated `--file` options, if supplied, must name exactly the substantive set.
The version 1 JSON receipt at `.runs/verifier-intent/<head>.json` records
SHA-256 of committed blobs (`deleted` for removals), principal, source,
reason and UTC creation time. Keep `intent_dir` outside frozen paths.
Creation is exclusive. Recheck after every new commit.

The JSON is not an authority. Both operations require either a trusted Git
signature (`G` and exact signer identity using administrator-controlled Git
and signing configuration) or a matching trusted `SHADOW_STACK_INTENT_APPROVER`
(configurable via `approver_env_var`). Setting that variable authorizes the
current commit, not the prose in a receipt. Inject it only for an explicitly
reviewed HEAD in a protected job. Never inherit lane-controlled variables,
policy, verifier binaries or Git configuration. A lane controlling the verifier
environment can impersonate an approver. The existing exact-path
`SHADOW_STACK_FROZEN_APPROVAL` mechanism remains independent.

`[sandbox].lane_user` enables advisory doctor checks of Unix owner, group
and other write bits. These checks do not model ACLs or replace isolation.

## Verification receipts

`tests/test_patch_guard_v2.py` exercises real Git snapshots and POSIX warnings.
`tests/test_intent.py` checks creation, verification, forgery, revocation,
digest mismatch and stale HEAD rejection. Run both with the existing CLI,
shadow-stack and Wave 2 integration suites before merging.
