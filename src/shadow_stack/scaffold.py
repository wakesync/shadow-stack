"""Repository scaffolding (`init`) and environment diagnostics (`doctor`)."""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import re
import shutil
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, cast

from shadow_stack.config import DEFAULT_CONFIG_FILENAME, ConfigError, VacuityConfig, load_config
from shadow_stack.runner import (
    compute_watched_tree_digest,
    is_bytecode_forbidden,
    is_forbidden_artifact,
    resolve_safe_watched_path,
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


TS_ITF_HELPER_TEMPLATE = """/**
 * Zero-dependency Quint ITF trace replay helper for Node 24+ native TS and Bun.
 */

import { readFileSync } from "node:fs";

export interface ItfState {
  "#meta"?: {
    index?: number;
    action?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface ItfTrace {
  "#meta"?: Record<string, unknown>;
  vars: string[];
  states: ItfState[];
}

export interface ReplayContext {
  tracePath: string;
  mutant: boolean;
}

export function loadItfTrace(tracePath: string): ItfTrace {
  const raw = readFileSync(tracePath, "utf8");
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`ITF trace ${tracePath}: root must be a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  if (!Array.isArray(obj.states) || obj.states.length === 0) {
    throw new Error(`ITF trace ${tracePath}: missing non-empty 'states' array`);
  }
  const vars = Array.isArray(obj.vars)
    ? obj.vars.filter((v): v is string => typeof v === "string")
    : [];
  return { vars, states: obj.states as ItfState[] };
}

export function decodeItfBigInt(value: unknown): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error('Expected a safe integer; use {"#bigint": "..."} for larger integers');
    }
    return BigInt(value);
  }
  if (
    typeof value === "object" &&
    value !== null &&
    "#bigint" in value &&
    typeof (value as Record<string, unknown>)["#bigint"] === "string"
  ) {
    return BigInt((value as Record<string, string>)["#bigint"]);
  }
  throw new Error(`Expected ITF bigint/int, got ${JSON.stringify(value)}`);
}

export function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

export async function runItfReplay(
  handler: (trace: ItfTrace, ctx: ReplayContext) => void | Promise<void>,
  argv: string[] = process.argv.slice(2),
  env: Record<string, string | undefined> = process.env,
): Promise<void> {
  const tracePath = argv[0];
  if (!tracePath) {
    throw new Error("Usage: replay_adapter.ts <trace.itf.json>");
  }
  const trace = loadItfTrace(tracePath);
  await handler(trace, { tracePath, mutant: env.REPLAY_MUTANT === "1" });
}
"""

TS_REPLAY_ADAPTER_TEMPLATE = """#!/usr/bin/env node
/**
 * Starter Quint ITF trace replay adapter (Node 24+ native TS and Bun).
 * Replace the sample counter with your real protocol implementation.
 */

import { assertEqual, decodeItfBigInt, runItfReplay } from "./itf.ts";

runItfReplay((trace, { mutant }) => {
  let count = 0n;
  for (let idx = 0; idx < trace.states.length; idx += 1) {
    const state = trace.states[idx];
    const action = String(state["#meta"]?.action ?? "");
    if (action === "init") {
      count = 0n;
    } else if (action === "inc") {
      count += mutant ? 2n : 1n;
    } else {
      throw new Error(`State ${idx}: unknown ITF action '${action}'`);
    }
    assertEqual(count, decodeItfBigInt(state.count), `State ${idx}: count mismatch`);
  }
}).catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[replay] FAIL: ${msg}\\n`);
  process.exit(1);
});
"""

PY_REPLAY_ADAPTER_TEMPLATE = """#!/usr/bin/env python3
\"\"\"Starter Quint ITF trace replay adapter (Python 3.12+).\"\"\"

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: replay_adapter.py <trace.itf.json>", file=sys.stderr)
        return 2
    data: dict[str, Any] = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    mutant = os.environ.get("REPLAY_MUTANT") == "1"
    count = 0
    for idx, state in enumerate(data["states"]):
        action = str(state.get("#meta", {}).get("action", ""))
        if action == "init":
            count = 0
        elif action == "inc":
            count += 2 if mutant else 1
        else:
            raise AssertionError(f"State {idx}: unknown ITF action '{action}'")
        raw = state["count"]
        expected = int(raw["#bigint"]) if isinstance(raw, dict) else int(raw)
        if count != expected:
            print(f"State {idx}: expected {expected}, got {count}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
"""

EXAMPLE_ITF_TRACE_TEMPLATE = (
    json.dumps(
        {
            "#meta": {"format": "ITF", "source": "shadow-stack init --with-replay"},
            "vars": ["count"],
            "states": [
                {"#meta": {"index": 0, "action": "init"}, "count": {"#bigint": "0"}},
                {"#meta": {"index": 1, "action": "inc"}, "count": {"#bigint": "1"}},
                {"#meta": {"index": 2, "action": "inc"}, "count": {"#bigint": "2"}},
            ],
        },
        indent=2,
    )
    + "\n"
)


def _detect_package_json_profile(pkg_path: Path) -> str:
    """Classify a package.json repo into bun, node-ts (Node 24 native TS), or generic ts."""
    try:
        raw: Any = json.loads(pkg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "ts"
    if not isinstance(raw, dict):
        return "ts"
    pkg = cast(dict[str, Any], raw)
    pkg_mgr = str(pkg.get("packageManager", "")).lower()
    raw_scripts = pkg.get("scripts", {})
    scripts: dict[str, str] = (
        {str(k): str(v) for k, v in cast(dict[Any, Any], raw_scripts).items()}
        if isinstance(raw_scripts, dict)
        else {}
    )
    test_cmd = scripts.get("test", "")
    start_cmd = scripts.get("start", "")

    if pkg_mgr.startswith("bun") or re.search(r"\bbun\s+test\b", test_cmd):
        return "bun"
    if re.search(r"\bnode\b.*--test\b", test_cmd):
        return "node-ts"
    if re.search(r"\bnode\b[^\n]*\.ts\b", start_cmd) and "build" not in scripts:
        return "node-ts"
    raw_engines = pkg.get("engines", {})
    if isinstance(raw_engines, dict) and "build" not in scripts:
        node_ver = str(cast(dict[Any, Any], raw_engines).get("node", ""))
        ver_match = re.search(r"(\d+)(?:\.(\d+))?", node_ver)
        if ver_match:
            major = int(ver_match.group(1))
            minor = int(ver_match.group(2) or 0)
            if major >= 24 or (major == 23 and minor >= 6):
                return "node-ts"
    return "ts"


def _detect_c_or_zephyr(root: Path) -> str | None:
    """Detect Zephyr RTOS or C/CMake/Make repositories."""
    if (root / "west.yml").is_file() or (root / "prj.conf").is_file():
        return "zephyr"
    cmake = root / "CMakeLists.txt"
    if cmake.is_file():
        text = cmake.read_text(encoding="utf-8", errors="replace")
        if "find_package(Zephyr" in text or "zephyr_library" in text:
            return "zephyr"
        return "c"
    if (root / "Makefile").is_file() and (any(root.glob("*.c")) or any((root / "src").glob("*.c"))):
        return "c"
    return None


def detect_language(root: Path) -> str:
    """Auto-detect primary repository language/runtime from standard manifest files."""
    if (root / "pyproject.toml").is_file() or (root / "setup.py").is_file():
        return "python"
    if (
        (root / "bun.lock").is_file()
        or (root / "bun.lockb").is_file()
        or (root / "bunfig.toml").is_file()
    ):
        return "bun"
    pkg = root / "package.json"
    if pkg.is_file():
        return _detect_package_json_profile(pkg)
    if (root / "go.mod").is_file():
        return "go"
    if (root / "Cargo.toml").is_file():
        return "rust"
    if (root / "foundry.toml").is_file():
        return "solidity"
    c_kind = _detect_c_or_zephyr(root)
    if c_kind is not None:
        return c_kind
    return "generic"


def render_agents_md(project_name: str, lang: str) -> str:
    """Generate a concise AGENTS.md guide wired to Shadow Stack gates and playbooks."""
    return f"""# AGENTS.md ({project_name})

Profile: `{lang}` (managed with Shadow Stack fail-closed gates).

## Core Workflow
1. Read the relevant playbook under `playbooks/` before editing.
2. Keep watched source trees clean of cache artifacts (`shadow-stack doctor`).
3. Run `shadow-stack gate all` before committing and cite the receipt path under `.runs/gates/`.
4. Never weaken tests, drop `--invariant` from `quint run`, or bypass `REPLAY_MUTANT=1`.
5. Rotate reviewer model families (`shadow-stack loop next-reviewer`) before sign-off.

## Playbooks
- `playbooks/PRINCIPLES.md`: fail-closed engineering rules
- `playbooks/SPEC-TO-CODE.md`: formal spec to implementation workflow
- `playbooks/FORMAL-VERIFICATION.md`: Quint/Dafny anti-vacuity rules
- `playbooks/ADVERSARIAL-REVIEW.md`: cross-family review and escalation
"""


def render_default_config(
    project_name: str,
    lang: str,
    *,
    with_replay: str = "none",
) -> str:
    """Generate a language-appropriate shadow-stack.toml starter config."""
    watched = ["src", "tests", "specs", "playbooks", "shadow-stack.toml"]
    if lang in ("node-ts", "bun", "ts"):
        watched = [
            "src",
            "test",
            "tests",
            "specs",
            "playbooks",
            "shadow-stack.toml",
            "package.json",
        ]
    elif lang == "python":
        watched = ["src", "tests", "specs", "playbooks", "shadow-stack.toml", "pyproject.toml"]
    elif lang == "rust":
        watched = ["src", "tests", "specs", "playbooks", "shadow-stack.toml", "Cargo.toml"]
    elif lang == "go":
        watched = ["cmd", "internal", "pkg", "specs", "playbooks", "shadow-stack.toml", "go.mod"]
    elif lang in ("c", "zephyr"):
        watched = ["src", "include", "tests", "specs", "playbooks", "shadow-stack.toml"]

    watched_toml = ", ".join(f'"{p}"' for p in watched)
    base = f"""[project]
name = "{project_name}"
watched_paths = [{watched_toml}]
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
quint_globs = {json.dumps(VacuityConfig.quint_globs)}
dafny_globs = {json.dumps(VacuityConfig.dafny_globs)}
command_files = {json.dumps(VacuityConfig.command_files)}
require_spec_headers = true
forbid_zero_tests = true
forbid_test_only = true

[spec_drift]
spec_globs = ["specs/**/*.qnt", "specs/**/*.dfy"]
strict = true

[doom_loop]
max_retries_per_signature = 2
max_identical_diff_count = 2
max_consecutive_same_test_fail = 3
reviewer_families = ["anthropic", "openai", "google"]
state_dir = ".runs/doom-loop"
"""

    replay_section = ""
    if with_replay == "ts":
        replay_section = """
[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["node", "tests/replay_adapter.ts"]
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"
require_mutant_fail = true
timeout_seconds = 60
"""
    elif with_replay == "bun":
        replay_section = """
[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["bun", "run", "tests/replay_adapter.ts"]
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"
require_mutant_fail = true
timeout_seconds = 60
"""
    elif with_replay == "python":
        replay_section = """
[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["python3", "-B", "tests/replay_adapter.py"]
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"
require_mutant_fail = true
timeout_seconds = 60
"""

    vacuity_inputs = (
        "src/**/*",
        "packages/**/*",
        "**/__tests__/**/*",
        *VacuityConfig.test_globs,
        *VacuityConfig.command_files,
        *VacuityConfig.quint_globs,
        *VacuityConfig.dafny_globs,
    )
    core_gates = f"""
[gates.hygiene]
commands = [["shadow-stack", "hygiene"]]
allow_cache = false
inputs = ["src/**/*", "test/**/*", "tests/**/*", "specs/**/*", "playbooks/**/*", "shadow-stack.toml", "*.md"]
timeout_seconds = 60

[gates.vacuity]
commands = [["shadow-stack", "vacuity"]]
# Never cached: the checker scans tests and command files across the whole tree.
allow_cache = false
inputs = {json.dumps(vacuity_inputs)}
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
allow_cache = false
inputs = ["src/**/*.py", "tests/**/*.py", "pyproject.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "node-ts": """
[gates.test]
commands = [["npm", "test"]]
allow_cache = false
inputs = ["src/**/*", "test/**/*", "tests/**/*", "package.json"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "bun": """
[gates.test]
commands = [["bun", "test"]]
allow_cache = false
inputs = ["src/**/*", "test/**/*", "tests/**/*", "packages/**/*", "package.json", "bunfig.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "ts": """
[gates.test]
commands = [["npm", "test"]]
allow_cache = false
inputs = ["src/**/*", "test/**/*", "tests/**/*", "package.json", "tsconfig.json"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "go": """
[gates.test]
commands = [["go", "test", "./..."]]
allow_cache = false
inputs = ["**/*.go", "go.mod", "go.sum"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "rust": """
[gates.test]
commands = [["cargo", "test"]]
allow_cache = false
inputs = ["src/**/*.rs", "tests/**/*.rs", "Cargo.toml", "Cargo.lock"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "solidity": """
[gates.test]
commands = [["forge", "test"]]
allow_cache = false
inputs = ["src/**/*.sol", "test/**/*.sol", "foundry.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "zephyr": """
[gates.test]
# Assumes the CMake build tree is build/ (configure and build it first) and CMake 3.20+.
# --no-tests=error makes a run that registers zero tests fail instead of passing.
commands = [["sh", "-c", "cmake --build build && ctest --test-dir build --output-on-failure --no-tests=error"]]
allow_cache = false
inputs = ["src/**/*", "include/**/*", "tests/**/*", "CMakeLists.txt", "prj.conf"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 300
""",
        "c": """
[gates.test]
commands = [["make", "test"]]
allow_cache = false
inputs = ["src/**/*", "include/**/*", "tests/**/*", "Makefile", "CMakeLists.txt"]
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

    replay_gate = ""
    if with_replay in ("ts", "bun", "python"):
        replay_gate = """
[gates.replay]
commands = [["shadow-stack", "replay"]]
allow_cache = false
inputs = ["src/**/*", "specs/traces/*.itf.json", "tests/replay_adapter.*", "tests/itf.ts", "shadow-stack.toml"]
depends_on = ["hygiene", "vacuity"]
timeout_seconds = 120
"""

    return (
        base
        + replay_section
        + core_gates
        + lang_gates.get(lang, lang_gates["generic"])
        + replay_gate
    )


class ScaffoldError(ValueError):
    """Raised when a scaffold output cannot be written safely inside the repository."""


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def resolve_scaffold_target(root: Path, relative: str, *, overwrite: bool = False) -> Path:
    """Validate a scaffold output path without writing anything.

    Refuses absolute paths, `.` and `..` components, any existing parent that is a
    symlink or not a directory, and a target that is a symlink (dangling or not) or
    not a regular file. With `overwrite`, also refuses a target that has other hard
    links, since writing to it would change a file outside the scaffold set.
    """
    resolved_root = root.resolve()
    parts = relative.replace("\\", "/").split("/")
    if (
        PurePosixPath(relative).is_absolute()
        or PureWindowsPath(relative).is_absolute()
        or PureWindowsPath(relative).drive
        or any(part in ("", ".", "..") for part in parts)
    ):
        raise ScaffoldError(f"Invalid scaffold path: {relative!r}")

    current = resolved_root
    for index, part in enumerate(parts[:-1]):
        current = current / part
        shown = "/".join(parts[: index + 1])
        info = _lstat_or_none(current)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ScaffoldError(f"Refusing to write through symlink: {shown}")
        if not stat.S_ISDIR(info.st_mode):
            raise ScaffoldError(f"Refusing to write under non-directory: {shown}")

    target = current / parts[-1]
    info = _lstat_or_none(target)
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ScaffoldError(f"Refusing to write to symlink: {relative}")
        if not stat.S_ISREG(info.st_mode):
            raise ScaffoldError(f"Refusing to write to non-regular file: {relative}")
        if overwrite and info.st_nlink > 1:
            raise ScaffoldError(f"Refusing to overwrite hard-linked file: {relative}")
    if not target.resolve().is_relative_to(resolved_root):
        raise ScaffoldError(f"Scaffold path escapes repository: {relative}")
    return target


def write_scaffold_file(root: Path, relative: str, body: str, *, replace: bool = True) -> Path:
    """Write one scaffold output inside `root`, refusing symlinks and path escapes."""
    target = resolve_scaffold_target(root, relative, overwrite=replace)
    resolved_root = root.resolve()
    parts = target.relative_to(resolved_root).parts

    if not (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and {os.open, os.mkdir} <= os.supports_dir_fd
    ):
        raise ScaffoldError("Safe descriptor-relative writes are unavailable")
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with contextlib.ExitStack() as stack:
            parent = os.open(root, directory)
            stack.callback(os.close, parent)
            for part in parts[:-1]:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, dir_fd=parent)
                parent = os.open(part, directory, dir_fd=parent)
                stack.callback(os.close, parent)
            flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
            if not replace:
                flags |= os.O_EXCL
            fd = os.open(parts[-1], flags, 0o666, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                raise ScaffoldError(f"Refusing to write to linked or non-regular file: {relative}")
            os.ftruncate(fd, 0)
            with open(fd, "w", encoding="utf-8", closefd=False) as handle:
                handle.write(body)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
            raise ScaffoldError(f"Refusing symlink or non-directory: {relative}") from exc
        raise
    return target


def init_repo(
    root: Path,
    *,
    lang: str = "auto",
    force: bool = False,
    with_replay: str = "none",
) -> tuple[str, list[Path]]:
    """Scaffold shadow-stack.toml, AGENTS.md, playbooks/, and optional replay pack.

    Raises ScaffoldError before writing anything if any output would be written
    through a symlink, onto a non-regular file, or outside the repository.
    """
    resolved = root.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    detected = detect_language(resolved) if lang == "auto" else lang
    created: list[Path] = []

    # An existing AGENTS.md is never overwritten, even under force. A symlink to a
    # real file counts as existing; a dangling one is refused instead of written through.
    agents_path = resolved / "AGENTS.md"
    agents_info = _lstat_or_none(agents_path)
    if agents_info is not None and stat.S_ISLNK(agents_info.st_mode) and not agents_path.exists():
        raise ScaffoldError("Refusing to write through dangling symlink: AGENTS.md")
    agents_body = render_agents_md(resolved.name, detected)

    files = {
        DEFAULT_CONFIG_FILENAME: render_default_config(
            resolved.name, detected, with_replay=with_replay
        ),
        **{f"playbooks/{name}": body for name, body in PLAYBOOK_TEMPLATES.items()},
    }
    if agents_info is None:
        files["AGENTS.md"] = agents_body
    elif not (
        stat.S_ISREG(agents_info.st_mode)
        and agents_path.read_bytes() == agents_body.encode("utf-8")
    ):
        # The existing AGENTS.md differs from the generated one: emit a sidecar instead.
        # An AGENTS.md that already matches needs no sidecar, which keeps reruns idempotent.
        files["AGENTS.shadow-stack.md"] = agents_body
    if with_replay in ("ts", "bun", "python"):
        files["specs/traces/example.itf.json"] = EXAMPLE_ITF_TRACE_TEMPLATE
        if with_replay in ("ts", "bun"):
            files["tests/itf.ts"] = TS_ITF_HELPER_TEMPLATE
            files["tests/replay_adapter.ts"] = TS_REPLAY_ADAPTER_TEMPLATE
        else:
            files["tests/replay_adapter.py"] = PY_REPLAY_ADAPTER_TEMPLATE

    # Validate every destination before creating any part of the scaffold.
    pending: list[tuple[str, str]] = []
    for name, body in files.items():
        target = resolve_scaffold_target(resolved, name, overwrite=force)
        if force or not target.exists():
            pending.append((name, body))
    for name, body in pending:
        try:
            created.append(
                write_scaffold_file(resolved, name, body, replace=force and name != "AGENTS.md")
            )
        except FileExistsError:
            logging.getLogger(__name__).warning("Preserved existing file: %s", name)

    return detected, created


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
        target = resolve_safe_watched_path(resolved_root, entry)
        if target is None:
            continue
        target_rel = target.relative_to(resolved_root)
        if target.is_dir() and any(part in forbidden_set for part in target_rel.parts):
            shutil.rmtree(target)
            removed.add(target_rel.as_posix())
            continue
        if target.is_file():
            if any(part in forbidden_set for part in target_rel.parts) or is_forbidden_artifact(
                target.name, target.suffix, forbidden_set, forbid_pyc=forbid_pyc
            ):
                target.unlink(missing_ok=True)
                removed.add(target_rel.as_posix())
            continue
        if not target.is_dir():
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
    warnings: tuple[str, ...] = ()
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
        warnings=cfg.warnings
        + lane_warnings(resolved, cfg.sections.get("sandbox", ""), cfg.patch_guard.frozen_paths),
        cleaned_artifacts=cleaned,
    )


type _GlobPositions = frozenset[tuple[int, int]]


def lane_warnings(root: Path, user: str, patterns: tuple[str, ...]) -> tuple[str, ...]:
    if not user:
        return ()
    from shadow_stack.patch_guard import _normalize_for_match, path_matches_any  # pyright: ignore[reportPrivateUsage]

    try:
        import pwd

        account = pwd.getpwnam(user)
        groups = os.getgrouplist(user, account.pw_gid)
    except (ImportError, KeyError, OSError, ValueError):
        return (f"Cannot resolve sandbox lane_user {user}",)
    warnings: list[str] = []
    uid = account.pw_uid

    def permissions(info: os.stat_result) -> int:
        shift = 6 if uid == info.st_uid else 3 if info.st_gid in groups else 0
        return (info.st_mode >> shift) & 7

    root = root.resolve()

    def writable(path: Path) -> bool:
        entry = path.lstat()
        if uid == 0 or (
            not stat.S_ISLNK(entry.st_mode) and (uid == entry.st_uid or permissions(entry) & 2)
        ):
            return True
        while path != root and path != path.parent:
            path = path.parent
            parent = path.stat()
            if uid == parent.st_uid or (
                permissions(parent) & 3 == 3
                and (not parent.st_mode & stat.S_ISVTX or uid == entry.st_uid)
            ):
                return True
            entry = parent
        return False

    def tokens(pattern: str) -> list[str]:
        # Mirror glob_to_regex. A **/ can skip the entire group only at
        # entry, not halfway through a directory name.
        pat = unicodedata.normalize("NFC", pattern.strip().replace(chr(92), "/")).casefold()
        while pat.startswith("./"):
            pat = pat[2:]
        pat = pat.lstrip("/")
        if pat.endswith("/"):
            pat += "**"
        result: list[str] = []
        for token in re.findall(r"\*\*/|\*\*|.", pat, re.DOTALL):
            if token == "**/":
                result.extend(("skip_dirs", "**", "/"))
            else:
                result.append(token)
        return result

    globs = [tokens(p) for p in patterns if p.strip()]

    def prefix_states(rel: str) -> _GlobPositions:
        # Consume the separator too: only states that can still match a
        # descendant matter. Full matches (including optional /**) are
        # handled separately by path_matches_any.
        active = {(i, 0) for i in range(len(globs))}
        for char in _normalize_for_match(rel) + "/" if rel else "":
            following: set[tuple[int, int]] = set()
            for i, offset in active:
                glob = globs[i]
                while offset < len(glob):
                    token = glob[offset]
                    if token == "skip_dirs":
                        following.add((i, offset + 1))
                        if char == "/":
                            following.add((i, offset + 3))
                        offset += 3
                    elif token in ("*", "**"):
                        if token == "**" or char != "/":
                            following.add((i, offset))
                        offset += 1
                    else:
                        if token == char or (token == "?" and char != "/"):
                            following.add((i, offset + 1))
                        break
            active = following
            if not active:
                break
        return frozenset((i, j) for i, j in active if j < len(globs[i]))

    def resolve_entry(path: Path) -> tuple[Path, bool]:
        # Parent is already physical. Expand components before interpreting '..'.
        current = path.parent
        remaining = [path.name]
        replaceable = False
        hops = 0
        while remaining:
            part = remaining.pop()
            if part == "..":
                replaceable |= writable(current)
                current = current.parent
                continue
            current /= part
            if stat.S_ISLNK(current.lstat().st_mode):
                hops += 1
                if hops > 40:
                    raise OSError("Too many symlink hops")
                replaceable |= writable(current)
                remaining.extend(reversed(current.readlink().parts))
                current = current.parent
        return current, replaceable

    visited: set[tuple[int, int, bool, bool, _GlobPositions]] = set()
    pending = [(root, "", frozenset[tuple[int, int]](), False, False)]
    for _ in range(100_000):
        if not pending:
            break
        path, rel, ancestors, inherited, replaceable = pending.pop()
        frozen = inherited or bool(rel and path_matches_any(rel, patterns))
        positions = frozenset[tuple[int, int]]() if frozen else prefix_states(rel)
        concrete = any(
            "**" not in globs[i][:j] and "skip_dirs" not in globs[i][:j] for i, j in positions
        )
        required = frozen or concrete
        if not frozen and not positions:
            continue
        try:
            if path.is_symlink():
                path, unsafe = resolve_entry(path)
                if not required and not path.is_relative_to(root):
                    continue
                replaceable |= unsafe
            info = path.stat()
            if frozen and (replaceable or writable(path)):
                warnings.append(
                    f"Frozen path {rel} is writable by lane_user {user} (ownership allows chmod)"
                )
            if not stat.S_ISDIR(info.st_mode):
                continue
            identity = (info.st_dev, info.st_ino)
            if identity in ancestors:
                if required:
                    warnings.append(f"Cannot inspect frozen path {rel}: directory cycle")
                continue
            # Aliases are equivalent only with the same remaining glob states.
            state = (*identity, frozen, replaceable, positions)
            if state in visited:
                continue
            visited.add(state)
            seen = ancestors | {identity}
            for child in path.iterdir():
                if frozen or child.name not in {".git", ".venv", "node_modules", "__pycache__"}:
                    name = f"{rel}/{child.name}" if rel else child.name
                    pending.append((child, name, seen, frozen, replaceable))
        except (OSError, RuntimeError):
            if required:
                warnings.append(f"Cannot inspect frozen path {rel}")
    if pending:
        warnings.append("Frozen path inspection truncated at visit limit")
    return tuple(warnings)
