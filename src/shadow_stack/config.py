"""Configuration schema, TOML loader, and canonical hashing primitives."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from shadow_stack import registry

TOP_LEVEL_KEYS = frozenset({"schema_version", "strict"})
GateVerdict = Literal["PASSED", "FAILED", "INFRA_FAIL"]
VALID_VERDICTS: tuple[GateVerdict, ...] = ("PASSED", "FAILED", "INFRA_FAIL")
DEFAULT_CONFIG_FILENAME = "shadow-stack.toml"
DEFAULT_TIMEOUT_SECONDS = 600.0
DEFAULT_FORBIDDEN_ARTIFACTS: tuple[str, ...] = (
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
)


class ConfigError(ValueError):
    """Raised when shadow-stack.toml is missing, invalid, or fails closed."""


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible object deterministically with sorted keys."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    """Return the lowercase SHA-256 hex digest of text or raw bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _empty_str_dict() -> dict[str, str]:
    return {}


def _empty_str_tuple_dict() -> dict[str, tuple[str, ...]]:
    return {}


def _empty_gate_dict() -> dict[str, GateSpec]:
    return {}


@dataclass(frozen=True)
class GateSpec:
    """Single deterministic gate target declared in shadow-stack.toml."""

    name: str
    commands: tuple[tuple[str, ...], ...]
    inputs: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    allow_cache: bool = True
    required: bool = True
    env: dict[str, str] = field(default_factory=_empty_str_dict)
    # Declared tool names/paths for plan and Wave 2 toolchain preflight.
    required_tools: tuple[str, ...] | None = None
    exclusive_resources: tuple[str, ...] = ()
    env_allow: tuple[str, ...] | None = None


@dataclass(frozen=True)
class HygieneConfig:
    """Configuration for the public hygiene and anti-slop gate."""

    paths: tuple[str, ...] = (".",)
    exclude: tuple[str, ...] = (
        ".git",
        ".venv",
        ".build",
        ".runs",
        ".flows",
        "node_modules",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
    )
    forbid_secrets: bool = True
    forbid_home_paths: bool = True
    forbid_em_dash: bool = True
    denylist: tuple[str, ...] = ()


JS_TEST_EXTENSIONS = ("ts", "tsx", "js", "jsx", "mts", "cts", "mjs", "cjs")


@dataclass(frozen=True)
class VacuityConfig:
    """Configuration for the formal-verification and test anti-vacuity gate."""

    quint_globs: tuple[str, ...] = ("specs/**/*.qnt", "packages/**/quint/**/*.qnt")
    dafny_globs: tuple[str, ...] = ("specs/**/*.dfy", "packages/**/dafny/**/*.dfy")
    command_files: tuple[str, ...] = (
        "shadow-stack.toml",
        "package.json",
        "Makefile",
        "justfile",
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
    )
    test_globs: tuple[str, ...] = (
        "src/**/*.test.*",
        "src/**/*.spec.*",
        "test/**/*.test.*",
        "test/**/*.spec.*",
        "tests/**/*.test.*",
        "tests/**/*.spec.*",
        *(f"*.{kind}.{ext}" for kind in ("test", "spec") for ext in JS_TEST_EXTENSIONS),
        *(f"**/__tests__/**/*.{ext}" for ext in JS_TEST_EXTENSIONS),
        *(
            f"{workspace}/**/*.{kind}.*"
            for workspace in ("packages", "apps")
            for kind in ("test", "spec")
        ),
    )
    require_spec_headers: bool = True
    forbid_zero_tests: bool = True
    forbid_test_only: bool = True
    dafny_allowed_abstract_modules: tuple[str, ...] = ()
    dafny_audit: bool = False


@dataclass(frozen=True)
class SpecDriftConfig:
    """Configuration for spec-to-code drift detection."""

    spec_globs: tuple[str, ...] = (
        "specs/**/*.qnt",
        "specs/**/*.dfy",
        "packages/**/quint/**/*.qnt",
        "packages/**/dafny/**/*.dfy",
    )
    strict: bool = True
    base_ref: str = "origin/main"
    require_anchor_on_base: bool = False


@dataclass(frozen=True)
class DoomLoopConfig:
    """Configuration for anti-doom-loop circuit breakers."""

    max_retries_per_signature: int = 2
    max_identical_diff_count: int = 2
    max_consecutive_same_test_fail: int = 3
    reviewer_families: tuple[str, ...] = ("anthropic", "openai", "google")
    state_dir: str = ".runs/doom-loop"


@dataclass(frozen=True)
class PatchGuardConfig:
    """Configuration for the patch guard (structural diff safety checks)."""

    frozen_paths: tuple[str, ...] = ()
    allow_frozen: tuple[str, ...] = ()
    allow_binary_globs: tuple[str, ...] = ()
    forbid_binary: bool = True
    include_untracked: bool = True
    intent_approvers: tuple[str, ...] = ()
    intent_dir: str = ".runs/verifier-intent"
    append_only_registries: tuple[str, ...] = ("verify/mutation_targets.toml",)
    contract_lock_paths: tuple[str, ...] = ("verify/contracts.lock",)
    approver_env_var: str = "SHADOW_STACK_INTENT_APPROVER"
    spec_globs: tuple[str, ...] = SpecDriftConfig.spec_globs


@dataclass(frozen=True)
class ReplayAdapterConfig:
    """One language-agnostic ITF trace replay adapter + mutant proof check."""

    name: str
    trace_glob: str
    command: tuple[str, ...]
    mutant_env_var: str = "REPLAY_MUTANT"
    mutant_env_value: str = "1"
    require_mutant_fail: bool = True
    timeout_seconds: float = 120.0
    strict_kills: bool = False
    expected_kills: dict[str, tuple[str, ...]] = field(default_factory=_empty_str_tuple_dict)
    declared_actions: tuple[str, ...] = ()


@dataclass(frozen=True)
class LogCheckerConfig:
    """One production log or receipt invariant checker."""

    name: str
    log_glob: str
    command: tuple[str, ...]
    timeout_seconds: float = 120.0
    allow_empty_logs: bool = False


@dataclass(frozen=True)
class ReplayConfig:
    """Configuration for model-to-code trace replay and log-trace checking."""

    adapters: tuple[ReplayAdapterConfig, ...] = ()
    log_checkers: tuple[LogCheckerConfig, ...] = ()


@dataclass(frozen=True)
class ShadowStackConfig:
    """Top-level configuration loaded from shadow-stack.toml."""

    project_name: str
    root: Path
    config_path: Path
    watched_paths: tuple[str, ...] = ("src", "tests", "specs", "playbooks", "shadow-stack.toml")
    forbidden_artifacts: tuple[str, ...] = DEFAULT_FORBIDDEN_ARTIFACTS
    receipts_dir: str = ".runs/gates"
    cache_dir: str = ".flows"
    default_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    gates: dict[str, GateSpec] = field(default_factory=_empty_gate_dict)
    hygiene: HygieneConfig = field(default_factory=HygieneConfig)
    vacuity: VacuityConfig = field(default_factory=VacuityConfig)
    spec_drift: SpecDriftConfig = field(default_factory=SpecDriftConfig)
    doom_loop: DoomLoopConfig = field(default_factory=DoomLoopConfig)
    replay: ReplayConfig = field(default_factory=ReplayConfig)
    patch_guard: PatchGuardConfig = field(default_factory=PatchGuardConfig)
    schema_version: int = 1
    strict: bool = False
    sections: dict[str, Any] = field(default_factory=dict[str, Any])
    warnings: tuple[str, ...] = ()


def _as_table(raw: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"{field_name} must be a table")
    return cast(dict[str, Any], raw)


def _as_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError(f"{field_name} must be a list of strings")
    items = cast(list[Any], raw)
    if not all(isinstance(item, str) for item in items):
        raise ConfigError(f"{field_name} must be a list of strings")
    return tuple(cast(list[str], items))


def validate_git_ref(value: object, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ConfigError(
            f"{field_name} requires a non-empty git ref without a leading '-', "
            "whitespace or control characters"
        )
    return value


def _nonempty_strings(raw: Any, field_name: str) -> tuple[str, ...]:
    values = tuple(dict.fromkeys(value.strip() for value in _as_str_tuple(raw, field_name)))
    if "" in values:
        raise ConfigError(f"{field_name} requires non-empty strings")
    return values


def _expected_kills(raw: Any, field_name: str) -> dict[str, tuple[str, ...]]:
    result: dict[str, tuple[str, ...]] = {}
    for mutant, value in _as_table(raw, field_name).items():
        mutant = mutant.strip()
        if mutant in result:
            raise ConfigError(f"{field_name} duplicate mutant id after stripping: {mutant!r}")
        invariants = _nonempty_strings(
            [value] if isinstance(value, str) else value, f"{field_name}.{mutant}"
        )
        if not mutant or not invariants:
            raise ConfigError(f"{field_name} requires non-empty mutant ids and invariant names")
        result[mutant] = invariants
    return result


def _as_commands(raw: Any, field_name: str) -> tuple[tuple[str, ...], ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError(f"{field_name} must be a non-empty list of argv lists")
    raw_list = cast(list[Any], raw)
    parsed: list[tuple[str, ...]] = []
    for idx, cmd in enumerate(raw_list):
        if not isinstance(cmd, list) or not cmd:
            raise ConfigError(f"{field_name}[{idx}] must be a non-empty list of non-empty strings")
        cmd_parts = cast(list[Any], cmd)
        if not all(isinstance(part, str) and part != "" for part in cmd_parts):
            raise ConfigError(f"{field_name}[{idx}] must be a non-empty list of non-empty strings")
        parsed.append(tuple(cast(list[str], cmd_parts)))
    return tuple(parsed)


def _as_positive_float(raw: Any, field_name: str, default: float) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or float(raw) <= 0:
        raise ConfigError(f"{field_name} must be a positive number")
    return float(raw)


def _as_positive_int(raw: Any, field_name: str, default: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ConfigError(f"{field_name} must be a positive integer")
    return raw


def _as_bool(raw: Any, field_name: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ConfigError(f"{field_name} must be a boolean")
    return raw


def _as_glob_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    items = _as_str_tuple(raw, field_name)
    if any(not item.strip() for item in items):
        raise ConfigError(f"{field_name} must not contain empty patterns")
    return items


_PATCH_GUARD_KEYS: frozenset[str] = frozenset(
    {
        "frozen_paths",
        "allow_frozen",
        "allow_binary_globs",
        "forbid_binary",
        "include_untracked",
        "intent_approvers",
        "intent_dir",
        "append_only_registries",
        "contract_lock_paths",
        "approver_env_var",
    }
)


def _validate_dag(gates: dict[str, GateSpec]) -> None:
    """Fail closed on unknown dependencies or dependency cycles."""
    for name, spec in gates.items():
        for dep in spec.depends_on:
            if dep not in gates:
                raise ConfigError(f"Gate '{name}' depends on unknown gate '{dep}'")

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str, trail: list[str]) -> None:
        if node in visited:
            return
        if node in visiting:
            cycle = " -> ".join([*trail, node])
            raise ConfigError(f"Cyclic gate dependency detected: {cycle}")
        visiting.add(node)
        for dep in gates[node].depends_on:
            dfs(dep, [*trail, node])
        visiting.remove(node)
        visited.add(node)

    for gate_name in gates:
        dfs(gate_name, [])


def select_gate_targets(cfg: ShadowStackConfig, targets: list[str] | None) -> list[str]:
    if not targets or targets == ["all"]:
        return sorted(name for name, gate in cfg.gates.items() if gate.required)
    return list(targets)


def resolve_execution_order(gates: dict[str, GateSpec], targets: list[str]) -> list[str]:
    """Expand requested targets with transitive dependencies in topological order."""
    if not targets:
        raise ConfigError("At least one gate target is required")

    seen_req: set[str] = set()
    for target in targets:
        if target in seen_req:
            raise ConfigError(f"Duplicate gate target requested: '{target}'")
        if target not in gates:
            raise ConfigError(f"Unknown gate target: '{target}'")
        seen_req.add(target)

    ordered: list[str] = []
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visited:
            return
        for dep in gates[name].depends_on:
            visit(dep)
        visited.add(name)
        ordered.append(name)

    for target in targets:
        visit(target)
    return ordered


def compile_denylist(patterns: tuple[str, ...]) -> list[tuple[str, re.Pattern[str]]]:
    compiled_denylist: list[tuple[str, re.Pattern[str]]] = []
    for raw_pattern in patterns:
        try:
            compiled_denylist.append((raw_pattern, re.compile(raw_pattern)))
        except (re.error, OverflowError) as exc:
            raise ConfigError(
                f"hygiene.denylist entry {raw_pattern!r} is not a valid regular expression: {exc}"
            ) from exc
    return compiled_denylist


def _required_tools(raw: Any, field_name: str) -> tuple[str, ...]:
    tools = tuple(tool.strip() for tool in _as_str_tuple(raw, field_name))
    if any(not tool.strip("/") for tool in tools):
        raise ConfigError(f"{field_name} requires non-empty tool names or paths")
    return tools


def load_config(
    root: Path, config_path: Path | None = None, *, require_patch_guard: bool = False
) -> ShadowStackConfig:
    """Load and strictly validate shadow-stack.toml from disk."""
    registry.discover_extensions()
    resolved_root = root.resolve()
    cfg_file = (
        config_path.resolve()
        if config_path is not None
        else resolved_root / DEFAULT_CONFIG_FILENAME
    )
    if not cfg_file.is_file():
        raise ConfigError(f"Config file not found: {cfg_file}")

    try:
        raw = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse {cfg_file}: {exc}") from exc

    version = raw.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2):
        raise ConfigError("schema_version must be integer 1 or 2")
    strict = _as_bool(raw.get("strict"), "strict", False)
    if strict and version != 2:
        raise ConfigError("strict = true requires schema_version = 2")
    specs = registry.get_sections()
    warnings: list[str] = []
    for key in sorted(set(raw) - registry.CORE_TABLES - set(specs) - TOP_LEVEL_KEYS):
        value = raw[key]
        if isinstance(value, dict):
            warnings.append(f"Unknown table [{key}]")
        elif (
            isinstance(value, list)
            and value
            and all(isinstance(item, dict) for item in cast(list[Any], value))
        ):
            warnings.append(f"Unknown table array [[{key}]]")
        else:
            warnings.append(f"Unknown key '{key}'")
    if strict and warnings:
        raise ConfigError("; ".join(warnings))
    sections: dict[str, Any] = {}
    for name, spec in sorted(specs.items()):
        try:
            if name in raw:
                raw_section = raw[name]
                if spec.is_array:
                    if not isinstance(raw_section, list) or not all(
                        isinstance(item, dict) for item in cast(list[Any], raw_section)
                    ):
                        raise ConfigError(f"[[{name}]] must be an array of tables")
                    raw_section = cast(list[dict[str, Any]], raw_section)
                else:
                    raw_section = _as_table(raw_section, f"[{name}]")
                sections[name] = spec.parser(copy.deepcopy(raw_section), resolved_root)
            else:
                sections[name] = spec.default_factory()
        except ConfigError:
            raise
        except Exception as exc:
            label = f"[[{name}]]" if spec.is_array else f"[{name}]"
            raise ConfigError(f"{label} invalid configuration: {exc}") from exc

    project = _as_table(raw.get("project", {}), "[project]")

    project_name = project.get("name", resolved_root.name)
    if not isinstance(project_name, str) or not project_name.strip():
        raise ConfigError("project.name must be a non-empty string")

    watched_paths = _as_str_tuple(
        project.get("watched_paths", ["src", "tests", "specs", "playbooks", "shadow-stack.toml"]),
        "project.watched_paths",
    )
    forbidden_artifacts = _as_str_tuple(
        project.get("forbidden_artifacts", list(DEFAULT_FORBIDDEN_ARTIFACTS)),
        "project.forbidden_artifacts",
    )
    receipts_dir = project.get("receipts_dir", ".runs/gates")
    cache_dir = project.get("cache_dir", ".flows")
    if not isinstance(receipts_dir, str) or not receipts_dir.strip():
        raise ConfigError("project.receipts_dir must be a non-empty string")
    if not isinstance(cache_dir, str) or not cache_dir.strip():
        raise ConfigError("project.cache_dir must be a non-empty string")
    default_timeout = _as_positive_float(
        project.get("default_timeout_seconds"),
        "project.default_timeout_seconds",
        DEFAULT_TIMEOUT_SECONDS,
    )

    raw_gates = _as_table(raw.get("gates", {}), "[gates]")
    gates: dict[str, GateSpec] = {}
    for gate_name, raw_gate_body in raw_gates.items():
        if not gate_name.strip():
            raise ConfigError("Gate names must be non-empty strings")
        if gate_name == "all":
            raise ConfigError("Gate name 'all' is reserved")
        gate_body = _as_table(raw_gate_body, f"[gates.{gate_name}]")
        commands = _as_commands(gate_body.get("commands"), f"gates.{gate_name}.commands")
        inputs = _as_str_tuple(gate_body.get("inputs", []), f"gates.{gate_name}.inputs")
        depends_on = _as_str_tuple(gate_body.get("depends_on", []), f"gates.{gate_name}.depends_on")
        timeout = _as_positive_float(
            gate_body.get("timeout_seconds"),
            f"gates.{gate_name}.timeout_seconds",
            default_timeout,
        )
        allow_cache = _as_bool(gate_body.get("allow_cache"), f"gates.{gate_name}.allow_cache", True)
        required = _as_bool(gate_body.get("required"), f"gates.{gate_name}.required", True)
        raw_env = _as_table(gate_body.get("env", {}), f"gates.{gate_name}.env")
        if not all(isinstance(v, str) for v in raw_env.values()):
            raise ConfigError(f"gates.{gate_name}.env must be a string-to-string table")
        gates[gate_name] = GateSpec(
            name=gate_name,
            exclusive_resources=_nonempty_strings(
                gate_body.get("exclusive_resources"), f"gates.{gate_name}.exclusive_resources"
            ),
            env_allow=_nonempty_strings(gate_body["env_allow"], f"gates.{gate_name}.env_allow")
            if "env_allow" in gate_body
            else None,
            commands=commands,
            required_tools=_required_tools(
                gate_body["required_tools"], f"gates.{gate_name}.required_tools"
            )
            if "required_tools" in gate_body
            else None,
            inputs=inputs,
            depends_on=depends_on,
            timeout_seconds=timeout,
            allow_cache=allow_cache,
            required=required,
            env={k: str(v) for k, v in raw_env.items()},
        )

    _validate_dag(gates)

    raw_hygiene = _as_table(raw.get("hygiene", {}), "[hygiene]")
    hygiene = HygieneConfig(
        paths=_as_str_tuple(raw_hygiene.get("paths", ["."]), "hygiene.paths"),
        exclude=_as_str_tuple(
            raw_hygiene.get("exclude", list(HygieneConfig.exclude)), "hygiene.exclude"
        ),
        forbid_secrets=_as_bool(raw_hygiene.get("forbid_secrets"), "hygiene.forbid_secrets", True),
        forbid_home_paths=_as_bool(
            raw_hygiene.get("forbid_home_paths"), "hygiene.forbid_home_paths", True
        ),
        forbid_em_dash=_as_bool(raw_hygiene.get("forbid_em_dash"), "hygiene.forbid_em_dash", True),
        denylist=_as_str_tuple(raw_hygiene.get("denylist", []), "hygiene.denylist"),
    )

    compile_denylist(hygiene.denylist)

    raw_vacuity = _as_table(raw.get("vacuity", {}), "[vacuity]")
    dafny_audit = raw_vacuity.get("dafny_audit", False)
    if not isinstance(dafny_audit, bool):
        raise ConfigError("vacuity.dafny_audit must be a boolean")
    vacuity = VacuityConfig(
        dafny_audit=dafny_audit,
        dafny_allowed_abstract_modules=_as_str_tuple(
            raw_vacuity.get("dafny_allowed_abstract_modules", []),
            "vacuity.dafny_allowed_abstract_modules",
        ),
        quint_globs=_as_str_tuple(
            raw_vacuity.get("quint_globs", list(VacuityConfig.quint_globs)),
            "vacuity.quint_globs",
        ),
        dafny_globs=_as_str_tuple(
            raw_vacuity.get("dafny_globs", list(VacuityConfig.dafny_globs)),
            "vacuity.dafny_globs",
        ),
        command_files=_as_str_tuple(
            raw_vacuity.get("command_files", list(VacuityConfig.command_files)),
            "vacuity.command_files",
        ),
        test_globs=_as_str_tuple(
            raw_vacuity.get("test_globs", list(VacuityConfig.test_globs)),
            "vacuity.test_globs",
        ),
        forbid_test_only=_as_bool(
            raw_vacuity.get("forbid_test_only"), "vacuity.forbid_test_only", True
        ),
        require_spec_headers=_as_bool(
            raw_vacuity.get("require_spec_headers"), "vacuity.require_spec_headers", True
        ),
        forbid_zero_tests=_as_bool(
            raw_vacuity.get("forbid_zero_tests"), "vacuity.forbid_zero_tests", True
        ),
    )

    raw_drift = _as_table(raw.get("spec_drift", {}), "[spec_drift]")
    base_ref = raw_drift.get("base_ref", SpecDriftConfig.base_ref)
    base_ref = validate_git_ref(base_ref, "spec_drift.base_ref")
    spec_drift = SpecDriftConfig(
        base_ref=base_ref,
        require_anchor_on_base=_as_bool(
            raw_drift.get("require_anchor_on_base"), "spec_drift.require_anchor_on_base", False
        ),
        spec_globs=_as_str_tuple(
            raw_drift.get("spec_globs", list(SpecDriftConfig.spec_globs)),
            "spec_drift.spec_globs",
        ),
        strict=_as_bool(raw_drift.get("strict"), "spec_drift.strict", True),
    )

    raw_loop = _as_table(raw.get("doom_loop", {}), "[doom_loop]")
    doom_loop = DoomLoopConfig(
        max_retries_per_signature=_as_positive_int(
            raw_loop.get("max_retries_per_signature"),
            "doom_loop.max_retries_per_signature",
            2,
        ),
        max_identical_diff_count=_as_positive_int(
            raw_loop.get("max_identical_diff_count"),
            "doom_loop.max_identical_diff_count",
            2,
        ),
        max_consecutive_same_test_fail=_as_positive_int(
            raw_loop.get("max_consecutive_same_test_fail"),
            "doom_loop.max_consecutive_same_test_fail",
            3,
        ),
        reviewer_families=_as_str_tuple(
            raw_loop.get("reviewer_families", ["anthropic", "openai", "google"]),
            "doom_loop.reviewer_families",
        ),
        state_dir=str(raw_loop.get("state_dir", ".runs/doom-loop")),
    )

    if require_patch_guard and "patch_guard" not in raw:
        raise ConfigError("Trusted config does not contain [patch_guard]")
    raw_guard = _as_table(raw.get("patch_guard", {}), "[patch_guard]")
    unknown_guard_keys = sorted(set(raw_guard) - _PATCH_GUARD_KEYS)
    if unknown_guard_keys:
        # A misspelled frozen_paths key must never silently disable the guard.
        raise ConfigError(f"[patch_guard] has unknown keys: {unknown_guard_keys}")
    directory = raw_guard.get("intent_dir", PatchGuardConfig.intent_dir)
    env = raw_guard.get("approver_env_var", PatchGuardConfig.approver_env_var)
    if not isinstance(env, str) or not re.fullmatch("[A-Za-z_][A-Za-z_0-9]*", env):
        raise ConfigError("invalid patch_guard.approver_env_var")
    registries = _as_glob_tuple(
        raw_guard.get("append_only_registries", list(PatchGuardConfig.append_only_registries)),
        "patch_guard.append_only_registries",
    )
    locks = _as_glob_tuple(
        raw_guard.get("contract_lock_paths", list(PatchGuardConfig.contract_lock_paths)),
        "patch_guard.contract_lock_paths",
    )
    frozen = _as_glob_tuple(raw_guard.get("frozen_paths", []), "patch_guard.frozen_paths")
    allowed = _as_glob_tuple(raw_guard.get("allow_frozen", []), "patch_guard.allow_frozen")
    for pattern in (directory, *registries, *locks, *frozen, *allowed):
        if (
            not isinstance(pattern, str)
            or pattern.strip() != pattern
            or not pattern.isprintable()
            or any(c in pattern for c in (":", chr(92)))
            or any(
                part.casefold() in ("", ".", "..", ".git")
                for part in pattern.removesuffix("/").split("/")
            )
        ):
            raise ConfigError("expected canonical repository-relative patch_guard path")
    if directory.endswith("/") or any(c in directory for c in "*?[]"):
        raise ConfigError("expected literal intent_dir")
    parent = resolved_root
    for component in directory.split("/"):
        parent /= component
        if parent.is_symlink():
            raise ConfigError("Symlink in intent_dir")
    patch_guard = PatchGuardConfig(
        spec_globs=spec_drift.spec_globs,
        intent_approvers=_nonempty_strings(
            raw_guard.get("intent_approvers", []), "patch_guard.intent_approvers"
        ),
        intent_dir=directory,
        approver_env_var=env,
        append_only_registries=registries,
        contract_lock_paths=locks,
        frozen_paths=frozen,
        allow_frozen=allowed,
        allow_binary_globs=_as_glob_tuple(
            raw_guard.get("allow_binary_globs", []), "patch_guard.allow_binary_globs"
        ),
        forbid_binary=_as_bool(raw_guard.get("forbid_binary"), "patch_guard.forbid_binary", True),
        include_untracked=_as_bool(
            raw_guard.get("include_untracked"), "patch_guard.include_untracked", True
        ),
    )

    raw_replay = _as_table(raw.get("replay", {}), "[replay]")

    adapters: list[ReplayAdapterConfig] = []
    raw_adapters = raw_replay.get("adapters", [])
    if not isinstance(raw_adapters, list):
        raise ConfigError("replay.adapters must be an array of tables")
    for idx, raw_item in enumerate(cast(list[Any], raw_adapters)):
        item = _as_table(raw_item, f"replay.adapters[{idx}]")
        name = item.get("name")
        trace_glob = item.get("trace_glob")
        cmd = item.get("command")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"replay.adapters[{idx}].name must be a non-empty string")
        if not isinstance(trace_glob, str) or not trace_glob.strip():
            raise ConfigError(f"replay.adapters[{idx}].trace_glob must be a non-empty string")
        if not isinstance(cmd, list) or not cmd:
            raise ConfigError(f"replay.adapters[{idx}].command must be a non-empty argv list")
        cmd_parts = cast(list[Any], cmd)
        if not all(isinstance(p, str) and p for p in cmd_parts):
            raise ConfigError(f"replay.adapters[{idx}].command must be a non-empty argv list")
        adapters.append(
            ReplayAdapterConfig(
                name=name,
                trace_glob=trace_glob,
                strict_kills=_as_bool(
                    item.get("strict_kills"), f"replay.adapters[{idx}].strict_kills", False
                ),
                expected_kills=_expected_kills(
                    item.get("expected_kills", {}), f"replay.adapters[{idx}].expected_kills"
                ),
                declared_actions=_nonempty_strings(
                    item.get("declared_actions"), f"replay.adapters[{idx}].declared_actions"
                ),
                command=tuple(cast(list[str], cmd_parts)),
                mutant_env_var=str(item.get("mutant_env_var", "REPLAY_MUTANT")),
                mutant_env_value=str(item.get("mutant_env_value", "1")),
                require_mutant_fail=_as_bool(
                    item.get("require_mutant_fail"),
                    f"replay.adapters[{idx}].require_mutant_fail",
                    True,
                ),
                timeout_seconds=_as_positive_float(
                    item.get("timeout_seconds"),
                    f"replay.adapters[{idx}].timeout_seconds",
                    120.0,
                ),
            )
        )

    log_checkers: list[LogCheckerConfig] = []
    raw_log_checkers = raw_replay.get("log_checkers", [])
    if not isinstance(raw_log_checkers, list):
        raise ConfigError("replay.log_checkers must be an array of tables")
    for idx, raw_item in enumerate(cast(list[Any], raw_log_checkers)):
        item = _as_table(raw_item, f"replay.log_checkers[{idx}]")
        name = item.get("name")
        log_glob = item.get("log_glob")
        cmd = item.get("command")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"replay.log_checkers[{idx}].name must be a non-empty string")
        if not isinstance(log_glob, str) or not log_glob.strip():
            raise ConfigError(f"replay.log_checkers[{idx}].log_glob must be a non-empty string")
        if not isinstance(cmd, list) or not cmd:
            raise ConfigError(f"replay.log_checkers[{idx}].command must be a non-empty argv list")
        cmd_parts = cast(list[Any], cmd)
        if not all(isinstance(p, str) and p for p in cmd_parts):
            raise ConfigError(f"replay.log_checkers[{idx}].command must be a non-empty argv list")
        log_checkers.append(
            LogCheckerConfig(
                name=name,
                log_glob=log_glob,
                command=tuple(cast(list[str], cmd_parts)),
                timeout_seconds=_as_positive_float(
                    item.get("timeout_seconds"),
                    f"replay.log_checkers[{idx}].timeout_seconds",
                    120.0,
                ),
                allow_empty_logs=_as_bool(
                    item.get("allow_empty_logs"),
                    f"replay.log_checkers[{idx}].allow_empty_logs",
                    False,
                ),
            )
        )

    return ShadowStackConfig(
        schema_version=version,
        strict=strict,
        sections=sections,
        warnings=tuple(warnings),
        project_name=project_name,
        root=resolved_root,
        config_path=cfg_file,
        watched_paths=watched_paths,
        forbidden_artifacts=forbidden_artifacts,
        receipts_dir=receipts_dir,
        cache_dir=cache_dir,
        default_timeout_seconds=default_timeout,
        gates=gates,
        hygiene=hygiene,
        vacuity=vacuity,
        spec_drift=spec_drift,
        doom_loop=doom_loop,
        replay=ReplayConfig(adapters=tuple(adapters), log_checkers=tuple(log_checkers)),
        patch_guard=patch_guard,
    )
