"""Validation and fail-closed behaviour of shadow_stack.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from shadow_stack.cli import main as cli_main
from shadow_stack.config import (
    DEFAULT_FORBIDDEN_ARTIFACTS,
    DEFAULT_TIMEOUT_SECONDS,
    ConfigError,
    GateSpec,
    HygieneConfig,
    canonical_json,
    load_config,
    resolve_execution_order,
    sha256_hex,
)

_OK_GATE = '[gates.a]\ncommands = [["true"]]\n'

# (case id, shadow-stack.toml body, fragment the ConfigError must contain)
_INVALID_CONFIGS: tuple[tuple[str, str, str], ...] = (
    ("toml-syntax", "[project\nname = 1", "Failed to parse"),
    ("project-not-table", "project = 3\n", "[project] must be a table"),
    ("project-name-empty", '[project]\nname = "  "\n', "project.name must be a non-empty string"),
    ("project-name-type", "[project]\nname = 7\n", "project.name must be a non-empty string"),
    ("watched-not-list", '[project]\nwatched_paths = "src"\n', "project.watched_paths must be"),
    ("watched-not-strings", "[project]\nwatched_paths = [1]\n", "project.watched_paths must be"),
    (
        "forbidden-not-list",
        "[project]\nforbidden_artifacts = 3\n",
        "project.forbidden_artifacts must be a list of strings",
    ),
    ("receipts-dir-empty", '[project]\nreceipts_dir = ""\n', "project.receipts_dir must be"),
    ("cache-dir-type", "[project]\ncache_dir = 3\n", "project.cache_dir must be"),
    ("timeout-zero", "[project]\ndefault_timeout_seconds = 0\n", "must be a positive number"),
    ("timeout-bool", "[project]\ndefault_timeout_seconds = true\n", "must be a positive number"),
    ("timeout-str", '[project]\ndefault_timeout_seconds = "9"\n', "must be a positive number"),
    ("gates-not-table", "gates = 1\n", "[gates] must be a table"),
    ("gate-reserved", '[gates.all]\ncommands = [["true"]]\n', "Gate name 'all' is reserved"),
    ("gate-blank-name", '[gates." "]\ncommands = [["true"]]\n', "Gate names must be non-empty"),
    ("gate-not-table", "[gates]\na = 3\n", "[gates.a] must be a table"),
    ("commands-missing", "[gates.a]\ninputs = []\n", "gates.a.commands must be a non-empty list"),
    ("commands-empty", "[gates.a]\ncommands = []\n", "gates.a.commands must be a non-empty list"),
    ("commands-flat", '[gates.a]\ncommands = ["true"]\n', "gates.a.commands[0] must be"),
    ("command-empty-argv", "[gates.a]\ncommands = [[]]\n", "gates.a.commands[0] must be"),
    ("command-empty-part", '[gates.a]\ncommands = [["a", ""]]\n', "gates.a.commands[0] must be"),
    (
        "command-non-string",
        '[gates.a]\ncommands = [["a"], ["b", 1]]\n',
        "gates.a.commands[1] must be",
    ),
    ("inputs-not-list", _OK_GATE + 'inputs = "src"\n', "gates.a.inputs must be a list of strings"),
    ("depends-not-list", _OK_GATE + "depends_on = 1\n", "gates.a.depends_on must be"),
    ("gate-timeout", _OK_GATE + "timeout_seconds = -1\n", "gates.a.timeout_seconds must be"),
    ("allow-cache-type", _OK_GATE + 'allow_cache = "yes"\n', "gates.a.allow_cache must be"),
    ("required-type", _OK_GATE + "required = 1\n", "gates.a.required must be a boolean"),
    ("env-not-table", _OK_GATE + 'env = "A=1"\n', "gates.a.env must be a table"),
    ("env-non-string", _OK_GATE + "env = { A = 1 }\n", "gates.a.env must be a string-to-string"),
    ("unknown-dep", _OK_GATE + 'depends_on = ["nope"]\n', "depends on unknown gate 'nope'"),
    ("self-cycle", _OK_GATE + 'depends_on = ["a"]\n', "Cyclic gate dependency detected: a -> a"),
    ("hygiene-not-table", "hygiene = 1\n", "[hygiene] must be a table"),
    ("hygiene-paths", '[hygiene]\npaths = "."\n', "hygiene.paths must be a list of strings"),
    ("hygiene-exclude", "[hygiene]\nexclude = [1]\n", "hygiene.exclude must be"),
    ("hygiene-denylist", "[hygiene]\ndenylist = 1\n", "hygiene.denylist must be"),
    ("vacuity-not-table", "vacuity = []\n", "[vacuity] must be a table"),
    ("vacuity-globs", '[vacuity]\nquint_globs = "x"\n', "vacuity.quint_globs must be"),
    ("vacuity-dafny", "[vacuity]\ndafny_globs = [2]\n", "vacuity.dafny_globs must be"),
    ("vacuity-files", "[vacuity]\ncommand_files = 2\n", "vacuity.command_files must be"),
    ("drift-not-table", 'spec_drift = "x"\n', "[spec_drift] must be a table"),
    ("drift-globs", "[spec_drift]\nspec_globs = 1\n", "spec_drift.spec_globs must be"),
    ("loop-not-table", "doom_loop = 1\n", "[doom_loop] must be a table"),
    (
        "loop-retries-zero",
        "[doom_loop]\nmax_retries_per_signature = 0\n",
        "doom_loop.max_retries_per_signature must be a positive integer",
    ),
    (
        "loop-diff-bool",
        "[doom_loop]\nmax_identical_diff_count = true\n",
        "doom_loop.max_identical_diff_count must be a positive integer",
    ),
    (
        "loop-stagnant-float",
        "[doom_loop]\nmax_consecutive_same_test_fail = 1.5\n",
        "doom_loop.max_consecutive_same_test_fail must be a positive integer",
    ),
    ("loop-families", '[doom_loop]\nreviewer_families = "a"\n', "doom_loop.reviewer_families"),
    ("hygiene-bool", '[hygiene]\nforbid_secrets = "false"\n', "hygiene.forbid_secrets must be"),
    ("hygiene-bool-int", "[hygiene]\nforbid_em_dash = 0\n", "hygiene.forbid_em_dash must be"),
    ("hygiene-bool-home", '[hygiene]\nforbid_home_paths = "no"\n', "hygiene.forbid_home_paths"),
    ("vacuity-bool", '[vacuity]\nforbid_zero_tests = "false"\n', "vacuity.forbid_zero_tests"),
    ("vacuity-bool-headers", "[vacuity]\nrequire_spec_headers = 1\n", "vacuity.require_spec_"),
    ("drift-bool", '[spec_drift]\nstrict = "false"\n', "spec_drift.strict must be a boolean"),
    (
        "adapter-mutant-bool",
        '[[replay.adapters]]\nname = "n"\ntrace_glob = "t"\ncommand = ["x"]\n'
        'require_mutant_fail = "false"\n',
        "replay.adapters[0].require_mutant_fail must be a boolean",
    ),
    (
        "checker-empty-bool",
        '[[replay.log_checkers]]\nname = "n"\nlog_glob = "l"\ncommand = ["x"]\n'
        'allow_empty_logs = "false"\n',
        "replay.log_checkers[0].allow_empty_logs must be a boolean",
    ),
    ("replay-not-table", "replay = 1\n", "[replay] must be a table"),
    ("adapters-not-array", '[replay]\nadapters = "x"\n', "replay.adapters must be an array"),
    ("adapter-not-table", "[replay]\nadapters = [1]\n", "replay.adapters[0] must be a table"),
    (
        "adapter-name",
        '[[replay.adapters]]\ntrace_glob = "t/*.json"\ncommand = ["x"]\n',
        "replay.adapters[0].name must be a non-empty string",
    ),
    (
        "adapter-glob",
        '[[replay.adapters]]\nname = "n"\ntrace_glob = " "\ncommand = ["x"]\n',
        "replay.adapters[0].trace_glob must be a non-empty string",
    ),
    (
        "adapter-command-empty",
        '[[replay.adapters]]\nname = "n"\ntrace_glob = "t"\ncommand = []\n',
        "replay.adapters[0].command must be a non-empty argv list",
    ),
    (
        "adapter-command-blank",
        '[[replay.adapters]]\nname = "n"\ntrace_glob = "t"\ncommand = ["x", ""]\n',
        "replay.adapters[0].command must be a non-empty argv list",
    ),
    (
        "adapter-timeout",
        '[[replay.adapters]]\nname = "n"\ntrace_glob = "t"\ncommand = ["x"]\ntimeout_seconds = 0\n',
        "replay.adapters[0].timeout_seconds must be a positive number",
    ),
    ("checkers-not-array", "[replay]\nlog_checkers = 3\n", "replay.log_checkers must be an array"),
    ("checker-not-table", '[replay]\nlog_checkers = ["x"]\n', "replay.log_checkers[0] must be"),
    (
        "checker-name",
        '[[replay.log_checkers]]\nname = ""\nlog_glob = "l"\ncommand = ["x"]\n',
        "replay.log_checkers[0].name must be a non-empty string",
    ),
    (
        "checker-glob",
        '[[replay.log_checkers]]\nname = "n"\ncommand = ["x"]\n',
        "replay.log_checkers[0].log_glob must be a non-empty string",
    ),
    (
        "checker-command-type",
        '[[replay.log_checkers]]\nname = "n"\nlog_glob = "l"\ncommand = "x"\n',
        "replay.log_checkers[0].command must be a non-empty argv list",
    ),
    (
        "checker-command-non-string",
        '[[replay.log_checkers]]\nname = "n"\nlog_glob = "l"\ncommand = ["x", 2]\n',
        "replay.log_checkers[0].command must be a non-empty argv list",
    ),
    (
        "checker-timeout",
        '[[replay.log_checkers]]\nname = "n"\nlog_glob = "l"\ncommand = ["x"]\n'
        'timeout_seconds = "1"\n',
        "replay.log_checkers[0].timeout_seconds must be a positive number",
    ),
)


@pytest.mark.parametrize(
    ("body", "fragment"),
    [(body, fragment) for _, body, fragment in _INVALID_CONFIGS],
    ids=[case_id for case_id, _, _ in _INVALID_CONFIGS],
)
def test_load_config_rejects_invalid_config(tmp_path: Path, body: str, fragment: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(body, encoding="utf-8")
    with pytest.raises(ConfigError) as excinfo:
        load_config(tmp_path)
    assert fragment in str(excinfo.value)


def test_load_config_missing_file_and_explicit_path(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Config file not found"):
        load_config(tmp_path)
    with pytest.raises(ConfigError, match="Config file not found"):
        load_config(tmp_path, tmp_path / "other.toml")
    # A directory in place of the config file is not a config file either.
    (tmp_path / "shadow-stack.toml").mkdir()
    with pytest.raises(ConfigError, match="Config file not found"):
        load_config(tmp_path)

    alt = tmp_path / "configs" / "alt.toml"
    alt.parent.mkdir()
    alt.write_text('[project]\nname = "alt"\n', encoding="utf-8")
    cfg = load_config(tmp_path, alt)
    assert cfg.project_name == "alt"
    assert cfg.config_path == alt.resolve()
    assert cfg.root == tmp_path.resolve()


def test_load_config_defaults_for_empty_file(tmp_path: Path) -> None:
    repo = tmp_path / "my-repo"
    repo.mkdir()
    (repo / "shadow-stack.toml").write_text("", encoding="utf-8")
    cfg = load_config(repo)
    assert cfg.project_name == "my-repo"
    assert cfg.gates == {}
    assert cfg.watched_paths == ("src", "tests", "specs", "playbooks", "shadow-stack.toml")
    assert cfg.forbidden_artifacts == DEFAULT_FORBIDDEN_ARTIFACTS
    assert cfg.receipts_dir == ".runs/gates"
    assert cfg.cache_dir == ".flows"
    assert cfg.default_timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert cfg.hygiene == HygieneConfig()
    assert cfg.hygiene.forbid_secrets and cfg.hygiene.forbid_home_paths
    assert cfg.vacuity.require_spec_headers and cfg.vacuity.forbid_zero_tests
    assert cfg.spec_drift.strict is True
    assert cfg.doom_loop.max_retries_per_signature == 2
    assert cfg.doom_loop.max_identical_diff_count == 2
    assert cfg.doom_loop.max_consecutive_same_test_fail == 3
    assert cfg.doom_loop.reviewer_families == ("anthropic", "openai", "google")
    assert cfg.replay.adapters == () and cfg.replay.log_checkers == ()


def test_load_config_parses_every_section(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        """
[project]
name = "full"
watched_paths = ["lib"]
forbidden_artifacts = ["junk"]
receipts_dir = "out/receipts"
cache_dir = "out/cache"
default_timeout_seconds = 42

[hygiene]
paths = ["lib", "docs"]
exclude = ["vendor"]
forbid_secrets = false
forbid_home_paths = false
forbid_em_dash = false
denylist = ["internal-[0-9]+"]

[vacuity]
quint_globs = ["m/*.qnt"]
dafny_globs = ["m/*.dfy"]
command_files = ["Makefile"]
require_spec_headers = false
forbid_zero_tests = false

[spec_drift]
spec_globs = ["m/*.qnt"]
strict = false

[doom_loop]
max_retries_per_signature = 5
max_identical_diff_count = 4
max_consecutive_same_test_fail = 6
reviewer_families = ["a", "b"]
state_dir = "out/loop"

[[replay.adapters]]
name = "itf"
trace_glob = "traces/*.itf.json"
command = ["node", "replay.mjs"]
mutant_env_var = "MUTATE"
mutant_env_value = "yes"
require_mutant_fail = false
timeout_seconds = 7

[[replay.log_checkers]]
name = "logs"
log_glob = "logs/*.json"
command = ["node", "check.mjs"]
allow_empty_logs = true

[gates.build]
commands = [["make", "build"], ["make", "lint"]]
inputs = ["lib/**/*"]
env = { CI = "1" }
allow_cache = false
required = false

[gates.test]
commands = [["make", "test"]]
depends_on = ["build"]
timeout_seconds = 9
""",
        encoding="utf-8",
    )
    cfg = load_config(tmp_path)
    assert cfg.project_name == "full"
    assert cfg.watched_paths == ("lib",)
    assert cfg.forbidden_artifacts == ("junk",)
    assert (cfg.receipts_dir, cfg.cache_dir) == ("out/receipts", "out/cache")
    assert cfg.hygiene == HygieneConfig(
        paths=("lib", "docs"),
        exclude=("vendor",),
        forbid_secrets=False,
        forbid_home_paths=False,
        forbid_em_dash=False,
        denylist=("internal-[0-9]+",),
    )
    assert cfg.vacuity.quint_globs == ("m/*.qnt",)
    assert cfg.vacuity.command_files == ("Makefile",)
    assert not cfg.vacuity.require_spec_headers and not cfg.vacuity.forbid_zero_tests
    assert cfg.spec_drift.spec_globs == ("m/*.qnt",) and cfg.spec_drift.strict is False
    assert cfg.doom_loop.max_retries_per_signature == 5
    assert cfg.doom_loop.max_identical_diff_count == 4
    assert cfg.doom_loop.max_consecutive_same_test_fail == 6
    assert cfg.doom_loop.reviewer_families == ("a", "b")
    assert cfg.doom_loop.state_dir == "out/loop"

    (adapter,) = cfg.replay.adapters
    assert adapter.command == ("node", "replay.mjs")
    assert (adapter.mutant_env_var, adapter.mutant_env_value) == ("MUTATE", "yes")
    assert adapter.require_mutant_fail is False and adapter.timeout_seconds == 7.0
    (checker,) = cfg.replay.log_checkers
    assert checker.allow_empty_logs is True and checker.timeout_seconds == 120.0

    build = cfg.gates["build"]
    assert build.commands == (("make", "build"), ("make", "lint"))
    assert build.env == {"CI": "1"}
    assert build.allow_cache is False and build.required is False
    # Gates inherit the project default timeout unless they set their own.
    assert build.timeout_seconds == 42.0
    assert cfg.gates["test"].timeout_seconds == 9.0
    assert cfg.gates["test"].depends_on == ("build",)


def test_load_config_reports_full_dependency_cycle(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        """
[gates.a]
commands = [["true"]]
depends_on = ["b"]

[gates.b]
commands = [["true"]]
depends_on = ["c"]

[gates.c]
commands = [["true"]]
depends_on = ["a"]
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="a -> b -> c -> a"):
        load_config(tmp_path)


def test_resolve_execution_order_is_topological_and_fail_closed() -> None:
    def gate(name: str, *deps: str) -> GateSpec:
        return GateSpec(name=name, commands=(("true",),), depends_on=deps)

    gates = {
        "test": gate("test", "lint", "build"),
        "lint": gate("lint"),
        "build": gate("build", "lint"),
        "docs": gate("docs"),
    }
    # Dependencies are pulled in, each gate appears once, dependencies come first.
    assert resolve_execution_order(gates, ["test"]) == ["lint", "build", "test"]
    assert resolve_execution_order(gates, ["docs", "build"]) == ["docs", "lint", "build"]
    assert resolve_execution_order(gates, ["test", "lint"]) == ["lint", "build", "test"]

    with pytest.raises(ConfigError, match="At least one gate target"):
        resolve_execution_order(gates, [])
    with pytest.raises(ConfigError, match="Duplicate gate target requested: 'lint'"):
        resolve_execution_order(gates, ["lint", "lint"])
    with pytest.raises(ConfigError, match="Unknown gate target: 'nope'"):
        resolve_execution_order(gates, ["lint", "nope"])


def test_canonical_json_and_sha256_are_deterministic() -> None:
    assert canonical_json({"b": 1, "a": [2, {"d": 1, "c": 2}]}) == '{"a":[2,{"c":2,"d":1}],"b":1}'
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})
    # Non-ASCII text is kept verbatim so digests do not depend on escaping style.
    assert canonical_json({"k": "caf\u00e9"}) == '{"k":"caf\u00e9"}'
    empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256_hex("") == empty
    assert sha256_hex(b"") == empty
    assert sha256_hex("caf\u00e9") == sha256_hex("caf\u00e9".encode())
    assert sha256_hex("a") != sha256_hex("b")


def test_invalid_denylist_fails_config_and_doctor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        _OK_GATE + '[hygiene]\ndenylist = ["("]\n', encoding="utf-8"
    )
    with pytest.raises(ConfigError, match=r"hygiene\.denylist.*not a valid regular expression"):
        load_config(tmp_path)
    assert cli_main(["--root", str(tmp_path), "doctor"]) == 1
    assert "config: FAIL (hygiene.denylist" in capsys.readouterr().out
