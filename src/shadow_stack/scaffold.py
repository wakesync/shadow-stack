"""Repository scaffolding (`init`) and environment diagnostics (`doctor`)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from shadow_stack.config import DEFAULT_CONFIG_FILENAME, ConfigError, load_config
from shadow_stack.runner import (
    compute_watched_tree_digest,
    is_bytecode_forbidden,
    is_forbidden_artifact,
)

PLAYBOOK_TEMPLATES: dict[str, str] = {
    "PRINCIPLES.md": """# Principles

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
""",
    "SPEC-TO-CODE.md": """# Spec to Code Playbook

1. Write the invariants before editing implementation code.
2. Encode stateful protocols in Quint with `covered_files` and `last_checked_sha` headers.
3. Generate non-empty ITF traces (`quint run --invariant=inv --mbt --out-itf=...`) and wire a replay adapter into the real implementation.
4. Prove the replay adapter can fail (`REPLAY_MUTANT=1` must exit non-zero).
5. Implement the smallest change that satisfies the spec, then run `shadow-stack gate all`.
""",
    "FORMAL-VERIFICATION.md": """# Formal Verification Playbook

1. Never run `quint run` without an explicit `--invariant=<name>`.
2. Reject vacuous specs: no `val inv = true`, no `assume(false)`, no Dafny `{:verify false}`, `{:axiom}`, or `assume false`.
3. Every spec header must list `covered_files` and `last_checked_sha` (or `last_checked_digest`).
4. Keep findings as findings: never weaken an invariant to turn CI green.
5. Replay real production logs and gate receipts against the same invariants to catch drift synthetic traces miss.
""",
    "ADVERSARIAL-REVIEW.md": """# Adversarial Review and Escalation Playbook

1. Require a verified `.runs/gates/receipt-*.json` covering all expected targets before review.
2. Use a reviewer model family distinct from the author family (`shadow-stack loop next-reviewer`).
3. Audit fail-closed boundaries, error handling, migration safety, and anti-vacuity first.
4. If `shadow-stack loop record` trips any circuit breaker (retry budget, identical diff, stagnant failure, missing receipt), stop looping immediately and escalate with the receipt and failure signatures.
""",
    "PRIMITIVES-CATALOG.md": """# Primitives Catalog

Living catalog of anti-slop and anti-doom-loop primitives packaged in Shadow Stack:

- Fail-closed DAG gate runner with typed verdicts (`PASSED | FAILED | INFRA_FAIL`) and expected-target manifests.
- Content-addressed SQLite step cache with immutable ledger + head rows (Smithers pattern).
- Watched-tree before/after SHA-256 tamper detection and forbidden cache-artifact guard (SwarmLab / OpenSwarm pattern).
- Public hygiene scanner: secrets, private keys, local home paths, em dashes, configurable denylist.
- Anti-vacuity checker: Quint `--invariant` enforcement, Dafny bypass detection, zero-test and all-skipped suite rejection.
- Spec-to-code drift detector (`covered_files` + `last_checked_sha` / `last_checked_digest`).
- Language-agnostic ITF trace replay + mandatory `REPLAY_MUTANT=1` mutation proof + production log-trace checker.
- Anti-doom-loop circuit breaker: failure-signature retry budgets, identical-diff detector, stagnant-failure detector, reviewer-family rotation, missing-receipt block.
- Mode-routed short playbooks (pstack pattern).
""",
}


def detect_language(root: Path) -> str:
    """Auto-detect primary repository language from standard manifest files."""
    if (root / "pyproject.toml").is_file() or (root / "setup.py").is_file():
        return "python"
    if (root / "package.json").is_file():
        return "ts"
    if (root / "go.mod").is_file():
        return "go"
    if (root / "Cargo.toml").is_file():
        return "rust"
    if (root / "foundry.toml").is_file():
        return "solidity"
    return "generic"


def render_default_config(project_name: str, lang: str) -> str:
    """Generate a language-appropriate shadow-stack.toml starter config."""
    base = f"""[project]
name = "{project_name}"
watched_paths = ["src", "tests", "specs", "playbooks", "shadow-stack.toml"]
forbidden_artifacts = ["__pycache__", ".pytest_cache", ".ruff_cache"]
receipts_dir = ".runs/gates"
cache_dir = ".flows"
default_timeout_seconds = 300

[hygiene]
paths = ["."]
forbid_secrets = true
forbid_home_paths = true
forbid_em_dash = true
denylist = []

[vacuity]
quint_globs = ["specs/**/*.qnt", "packages/**/quint/**/*.qnt"]
dafny_globs = ["specs/**/*.dfy", "packages/**/dafny/**/*.dfy"]
command_files = [
  "shadow-stack.toml",
  "package.json",
  "Makefile",
  "justfile",
  ".github/workflows/*.yml",
  ".github/workflows/*.yaml",
]
require_spec_headers = true
forbid_zero_tests = true

[spec_drift]
spec_globs = ["specs/**/*.qnt", "specs/**/*.dfy"]
strict = true

[doom_loop]
max_retries_per_signature = 2
max_identical_diff_count = 2
max_consecutive_same_test_fail = 3
reviewer_families = ["anthropic", "openai", "google"]
state_dir = ".runs/doom-loop"

[gates.hygiene]
commands = [["shadow-stack", "hygiene"]]
inputs = ["src/**/*", "tests/**/*", "specs/**/*", "playbooks/**/*", "shadow-stack.toml", "*.md"]
timeout_seconds = 60

[gates.vacuity]
commands = [["shadow-stack", "vacuity"]]
inputs = ["specs/**/*", "shadow-stack.toml", "package.json", "Makefile", "justfile", ".github/workflows/*.yml"]
timeout_seconds = 60

[gates.drift]
commands = [["shadow-stack", "drift"]]
inputs = ["specs/**/*", "src/**/*"]
allow_cache = false
timeout_seconds = 60
"""

    lang_gates: dict[str, str] = {
        "python": """
[gates.test]
commands = [["pytest"]]
inputs = ["src/**/*.py", "tests/**/*.py", "pyproject.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "ts": """
[gates.test]
commands = [["bun", "test"]]
inputs = ["src/**/*", "tests/**/*", "package.json"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "go": """
[gates.test]
commands = [["go", "test", "./..."]]
inputs = ["**/*.go", "go.mod", "go.sum"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "rust": """
[gates.test]
commands = [["cargo", "test"]]
inputs = ["src/**/*.rs", "tests/**/*.rs", "Cargo.toml", "Cargo.lock"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "solidity": """
[gates.test]
commands = [["forge", "test"]]
inputs = ["src/**/*.sol", "test/**/*.sol", "foundry.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "generic": """
# Add your project test/lint/formal commands here, for example:
# [gates.test]
# commands = [["make", "test"]]
# inputs = ["src/**/*", "tests/**/*"]
# depends_on = ["hygiene", "vacuity"]
""",
    }
    return base + lang_gates.get(lang, lang_gates["generic"])


def init_repo(
    root: Path,
    *,
    lang: str = "auto",
    force: bool = False,
) -> tuple[str, list[Path]]:
    """Scaffold shadow-stack.toml and playbooks/ into an existing repository."""
    resolved = root.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    detected = detect_language(resolved) if lang == "auto" else lang
    created: list[Path] = []

    cfg_path = resolved / DEFAULT_CONFIG_FILENAME
    if force or not cfg_path.exists():
        cfg_path.write_text(render_default_config(resolved.name, detected), encoding="utf-8")
        created.append(cfg_path)

    playbooks_dir = resolved / "playbooks"
    playbooks_dir.mkdir(parents=True, exist_ok=True)
    for fname, body in PLAYBOOK_TEMPLATES.items():
        target = playbooks_dir / fname
        if force or not target.exists():
            target.write_text(body, encoding="utf-8")
            created.append(target)

    return detected, created


def _is_safe_watched_dir(resolved_root: Path, entry: str) -> Path | None:
    """Validate a watched directory entry stays inside root with no symlink traversal."""
    entry_path = Path(entry)
    if entry_path.is_absolute():
        return None
    current = resolved_root
    for part in entry_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        current = current / part
        if current.is_symlink() or not current.exists():
            return None
    if not current.is_dir():
        return None
    try:
        current.resolve().relative_to(resolved_root)
    except ValueError:
        return None
    return current


def clean_forbidden_artifacts(
    root: Path,
    watched_paths: tuple[str, ...],
    forbidden_artifacts: tuple[str, ...],
) -> list[str]:
    """Safely remove forbidden cache artifacts inside watched paths without following symlinks."""
    resolved_root = root.resolve()
    forbidden_set = set(forbidden_artifacts)
    forbid_pyc = is_bytecode_forbidden(forbidden_artifacts)
    removed: set[str] = set()

    for entry in watched_paths:
        target = _is_safe_watched_dir(resolved_root, entry)
        if target is None:
            continue
        for dirpath_str, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            dirpath = Path(dirpath_str)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = dirpath / dname
                if dpath.is_symlink():
                    continue
                if dname in forbidden_set:
                    shutil.rmtree(dpath)
                    removed.add(dpath.relative_to(resolved_root).as_posix())
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = dirpath / fname
                if fpath.is_symlink():
                    continue
                if is_forbidden_artifact(fname, fpath.suffix, forbidden_set, forbid_pyc=forbid_pyc):
                    fpath.unlink(missing_ok=True)
                    removed.add(fpath.relative_to(resolved_root).as_posix())

    return sorted(removed)


@dataclass(frozen=True)
class DoctorReport:
    """Structured environment and repository readiness report."""

    ok: bool
    config_ok: bool
    config_message: str
    tree_clean: bool
    artifact_violations: tuple[str, ...]
    tools: dict[str, bool]
    gate_count: int
    cleaned_artifacts: tuple[str, ...] = ()


def run_doctor(
    root: Path,
    config_path: Path | None = None,
    *,
    fix: bool = False,
) -> DoctorReport:
    """Inspect config validity, watched tree hygiene, and available tools."""
    resolved = root.resolve()
    tools = {
        name: shutil.which(name) is not None
        for name in (
            "python3",
            "git",
            "uv",
            "bun",
            "node",
            "go",
            "cargo",
            "forge",
            "quint",
            "dafny",
        )
    }
    try:
        cfg = load_config(resolved, config_path)
    except ConfigError as exc:
        return DoctorReport(
            ok=False,
            config_ok=False,
            config_message=str(exc),
            tree_clean=False,
            artifact_violations=(),
            tools=tools,
            gate_count=0,
        )

    cleaned: tuple[str, ...] = ()
    if fix:
        cleaned = tuple(
            clean_forbidden_artifacts(cfg.root, cfg.watched_paths, cfg.forbidden_artifacts)
        )

    _digest, violations = compute_watched_tree_digest(
        cfg.root, cfg.watched_paths, cfg.forbidden_artifacts
    )
    tree_clean = len(violations) == 0
    return DoctorReport(
        ok=tree_clean and len(cfg.gates) > 0,
        config_ok=True,
        config_message=f"Loaded {len(cfg.gates)} gate(s) from {cfg.config_path.name}",
        tree_clean=tree_clean,
        artifact_violations=tuple(violations),
        tools=tools,
        gate_count=len(cfg.gates),
        cleaned_artifacts=cleaned,
    )
