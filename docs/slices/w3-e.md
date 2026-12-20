# W3-E: reviewing frozen changes

`patch_guard.frozen_paths` selects protected files. The classifier does not
implicitly freeze a project. Add the registry and lock to the trusted frozen
patterns when adopting them. The Python report exposes `classifications` and
`intent_verified`; use `verifier-intent classify --base origin/main --json`
for committed changes. Local patch guard checks the index and working tree.
Standalone diff files lack trusted preimages and get no automatic exemption.

* `mechanical_header`: only the full hexadecimal `last_checked_sha` token in
  an existing leading line-comment header can change. Both headers require
  coverage and a full SHA. The new commit must be reachable from the trusted
  base. Any digest must be 64 hex digits. Coverage, digest, comments, line
  endings and body must remain byte-identical. Only LF and CRLF delimit
  header lines; controls other than tab and Unicode line separators are rejected.
* `registry_append`: preserve mode and the entire newline-terminated prefix
  (or empty file). Append only new `[[targets]]` tables with unique nonblank
  names. The original, suffix and result must parse separately as TOML, with
  no changes to prior tables or root keys. Default: `verify/mutation_targets.toml`.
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
and other write bits, including replacement via writable, searchable ancestor
directories up to the project root, subject to sticky-bit ownership. These checks do not model ACLs or replace isolation.

## Verification receipts

`tests/test_patch_guard_v2.py` exercises real Git snapshots and POSIX warnings.
`tests/test_intent.py` checks creation, verification, forgery, revocation,
digest mismatch and stale HEAD rejection. Run both with the existing CLI,
shadow-stack and Wave 2 integration suites before merging.

## W3-Z handoff

Expose `classifications`, `intent_verified` and `intent_error` in `patch-guard
--json`. Frozen findings already include the rejection reason. In CI, provision
trusted signer configuration independently of the checkout, including the SSH
allowed-signers file. `log.showSignature` need not be disabled globally.

For `git-signer`, set `gpg.ssh.allowedSignersFile` to an absolute path in
administrator-controlled global or system Git configuration. Keep that file,
the verifier environment and Git metadata protected from concurrent lane writes.
Repository and worktree `gpg.*` settings (including includes and `gpg.format`)
are rejected. Use `git -c gpg.format=ssh commit -S` for one-off signing.
