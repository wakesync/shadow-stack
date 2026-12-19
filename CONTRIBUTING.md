# Contributing to Shadow Stack

Thanks for helping. Shadow Stack holds itself to the rules it enforces on other repositories, so the contribution workflow is the tool's own workflow.

By contributing you agree that your work is licensed under the [MIT License](LICENSE).

## Ground rules

1. **Never weaken a check to make it pass.** Do not loosen an assertion, delete an invariant, drop `--invariant` from a `quint run`, or skip the `REPLAY_MUTANT=<name>` proof. If a check is wrong, say so in the pull request and fix the check on its own merits.
2. **Receipts beat claims.** A change is ready when `gate all` passes and the receipt verifies, not when it looks right.
3. **Fail closed.** New code paths that cannot determine a result must report `INFRA_FAIL` or raise, never pass.
4. **Keep the tree public-clean.** No secrets, no absolute home directory paths, no private hostnames, no em dashes. The `hygiene` gate enforces most of this.

## Setup

You need Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), and `git`. [Quint](https://quint-lang.org/) is required for the full gate suite.

```bash
git clone https://github.com/wakesync/shadow-stack
cd shadow-stack
uv sync --locked
npm install --global @informalsystems/quint@0.33.1
uv run --locked shadow-stack doctor
```

The CLI suppresses bytecode writes automatically. Use `uv run --locked shadow-stack doctor --fix` to clean existing cache artifacts. Set `PYTHONDONTWRITEBYTECODE=1` when running pytest directly.

## The gate

Run this before every commit and before opening a pull request:

```bash
uv run --locked shadow-stack gate all --no-cache
uv run --locked shadow-stack gate --verify-receipt .runs/gates/latest.json
```

CI includes these two commands. The gates are:

| Gate | What it runs |
| --- | --- |
| `patch_guard` | Check changes against repository policy |
| `quint` | Check formal models and traces |
| `hygiene` | `shadow-stack hygiene` |
| `vacuity` | `shadow-stack vacuity` |
| `drift` | `shadow-stack drift` |
| `lint` | `ruff check` and `ruff format --check` on `src` and `tests` |
| `types` | `pyright` in strict mode |
| `test` | `pytest` (depends on `hygiene`, `vacuity`, `drift`) |
| `replay` | `shadow-stack replay` (depends on `test`) |

While iterating you can run one target, for example `uv run --locked shadow-stack gate lint`, or the underlying tool directly (`uv run --locked pytest -k doom_loop`). Use `uv run --locked ruff format src tests` to apply formatting.

## Making a change

1. Branch from `main`. Keep each pull request to one logical change.
2. Read [`AGENTS.md`](AGENTS.md) and the playbook for the kind of change you are making. These apply to human contributors as much as to agents.
3. Write or update tests first. A bug fix needs a test that fails without the fix.
4. Respect the module layering described in `AGENTS.md`: imports flow downward only, and `cli.py` is the only module under `src/` that may call `print()`.
5. Keep the package free of runtime dependencies. Development tools go in the `dev` dependency group, and `uv.lock` must be updated in the same commit.
6. Run the gate and verify the receipt.

### Tests

- Tests live in `tests/` and run with `pytest`. Use `tmp_path` for anything that touches the filesystem. Tests must not write inside the repository.
- Prefer assertions on exact verdicts, rule names, and messages over "does not crash".
- Cover the failure path of anything you add. For a new check, include an input that must be rejected and one that must be accepted.
- Do not build strings that look like real secrets or home directory paths as literals. Assemble them from pieces, as the existing hygiene tests do, so the `hygiene` gate stays clean.
- Code under `tests/` is type-checked in strict mode too.

### Specs, traces, and replay adapters

If you edit a file listed in a spec's `covered_files` header, the `drift` gate fails until the spec is re-verified:

1. Decide whether the model still describes the code. Update the model if behaviour changed.
2. Re-run the checker with its invariant, for example:

   ```bash
   quint run --invariant=inv --max-samples=300 --max-steps=20 specs/gate_lifecycle.qnt
   ```

3. If the model changed, regenerate the trace with `--invariant=inv --mbt --out-itf=specs/traces/<name>.itf.json` and confirm the replay adapter still passes at baseline and kills each `REPLAY_MUTANT=<name>` on its declared `expected_kills` invariant.
4. Update the anchor from the output of `uv run --locked shadow-stack drift --print-digests`.

Updating the digest without doing steps 1 to 3 defeats the purpose of the gate. Reviewers will ask what was re-verified.

### Adding a primitive

New checks and state machines are proposed in [`playbooks/PRIMITIVES-CATALOG.md`](playbooks/PRIMITIVES-CATALOG.md) under "Queued Next" and move to "Shipped" once they have:

- a Layer 1 module with no upward imports,
- a CLI surface with documented exit codes,
- tests that show the check failing on bad input (fail-first evidence),
- a README entry.

## Commits and pull requests

- Use short imperative subjects with a conventional prefix: `feat(runner): ...`, `fix(vacuity): ...`, `docs: ...`, `test: ...`.
- Explain why in the body when it is not obvious from the diff.
- In the pull request description, include the `verdict:` line printed by `gate all` and note anything you could not verify locally.
- Do not commit `.runs/`, `.flows/`, `.build/`, virtual environments, or caches.

## Reporting bugs and proposing features

Open an issue at <https://github.com/wakesync/shadow-stack/issues> with the command you ran, the output, your OS and Python version, and a minimal `shadow-stack.toml` if the problem involves configuration. Receipts are useful, but check them for sensitive command output before attaching one.

Security problems must not be reported in public issues. Follow [`SECURITY.md`](SECURITY.md).
