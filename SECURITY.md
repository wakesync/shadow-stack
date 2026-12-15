# Security Policy

## Supported versions

Shadow Stack is pre-1.0. Security fixes are made on `main` and included in the next release. Only the latest release is supported.

| Version | Supported |
| --- | --- |
| Latest `0.x` release and `main` | Yes |
| Older releases | No |

## Reporting a vulnerability

Please do not open a public issue, discussion, or pull request for a suspected vulnerability.

Report it privately with GitHub Security Advisories:

1. Go to <https://github.com/wakesync/shadow-stack/security/advisories/new>, or open the repository's **Security** tab and choose **Report a vulnerability**.
2. Describe the issue, the affected version or commit, and the impact you expect.
3. Include a minimal reproduction if you can: a `shadow-stack.toml`, the command you ran, and what happened.

Do not include real credentials or private data in a report. If a secret was exposed while you were investigating, rotate it first.

## What to expect

- Maintainers review advisory reports on a best-effort basis. This is a small project and there is no guaranteed response time.
- We will tell you whether we can reproduce the issue and how we rate its severity, and keep you informed while a fix is prepared.
- Fixes are prepared privately through the advisory and published together with it. Reporters are credited unless they ask not to be.
- Please give us a reasonable chance to ship a fix before disclosing details publicly. If you have a disclosure deadline, say so in the report.

## Scope

Shadow Stack is a local developer and CI tool. Its job is to make verification results trustworthy, so the following are treated as security issues:

- A way to obtain a `PASSED` verdict, a passing `gate --verify-receipt`, or a `COMPLETE` loop decision without the configured gates actually passing.
- Step-cache poisoning: serving a cached pass for inputs that differ from the ones that were verified, or caching a `FAILED` or `INFRA_FAIL` result.
- Bypassing watched-tree tamper detection, spec drift detection, or the mutant requirement in `replay` without a visible config change.
- Reading or writing files outside the repository root through crafted globs, task identifiers, traces, or receipts.
- `hygiene` output or receipts leaking the secret values they are meant to detect.
- Command execution that the repository's `shadow-stack.toml` did not ask for.

The following are out of scope:

- Anything that requires editing `shadow-stack.toml` or the gate commands themselves. The config is trusted input: it defines which commands run, and those commands run with your privileges. Review changes to it the way you review changes to CI.
- Missed detections by the `hygiene` patterns. It is a tripwire for common mistakes and is not a complete secret scanner. Suggestions for new patterns are welcome as normal issues.
- Vulnerabilities in third-party tools that a gate invokes (test runners, linters, Quint, Dafny). Please report those upstream.
- Denial of service by a gate command that the repository itself configured.

## Hardening notes for users

- Treat `shadow-stack.toml`, replay adapters, and log checkers as code. Require review for changes to them.
- Verify receipts in a separate CI step (`shadow-stack gate --verify-receipt`) instead of trusting a pass reported by the process that produced it.
- Receipts store command output. Keep `.runs/` out of version control and avoid printing secrets from gate commands.
- Run gates for untrusted contributions in an isolated CI environment without deployment credentials.
