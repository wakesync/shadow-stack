"""Anti-vacuity and 'Verified-but-Vacuous' static and output checker.

Catches common ways formal checks and test suites report green while proving
nothing:
- `quint run` invoked without `--invariant`
- Trivial Quint invariants (`val inv = true`) or `assume(false)`
- Dafny verification bypasses (`{:verify false}`, `{:axiom}`, `assume false`, `ensures true`)
- Zero-test or skipped-everything test suite outputs
- Missing spec-drift headers on formal specifications

The optional Dafny audit checks CLI availability and exit status only. It does
not parse version-dependent audit reports, including findings printed on success.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from shadow_stack import dafny_vacuity
from shadow_stack.cache import expand_input_globs
from shadow_stack.config import VacuityConfig

QUINT_RUN_CMD = re.compile(r"\bquint\s+run\b([^\n;&|]*)")
QUINT_INV_FLAG = re.compile(r"--invariant(?:=|\s+)([A-Za-z_][A-Za-z0-9_]*)")
QUINT_TRIVIAL_INV = re.compile(
    r"^\s*(?:pure\s+)?val\s+[A-Za-z0-9_]*inv[A-Za-z0-9_]*\s*(?::\s*bool\s*)?=\s*true\s*$",
    re.IGNORECASE,
)
QUINT_ASSUME_FALSE = re.compile(r"\bassume\s*\(\s*false\s*\)")

ZERO_TEST_OUTPUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jest-zero-tests", re.compile(r"\bNo tests found, exiting with code 0\b")),
    ("mocha-zero-tests", re.compile(r"(?m)^\s*0 passing\b")),
    ("pytest-zero-tests", re.compile(r"\b(?:collected 0 items|no tests ran)\b", re.IGNORECASE)),
    ("node-zero-tests", re.compile(r"(?m)^\s*(?:#|\u2139)\s*tests\s+0\s*$")),
    ("bun-zero-tests", re.compile(r"\bRan\s+0\s+tests\b", re.IGNORECASE)),
    ("vitest-zero-tests", re.compile(r"\bNo test files found\b", re.IGNORECASE)),
    ("ctest-zero-tests", re.compile(r"(?m)^\s*No tests were found!!!\s*$")),
    ("go-no-tests", re.compile(r"\[no test files\]")),
)
JS_ZERO_TESTS = re.compile(r"\b0\s+pass(?:ed)?\b.*\b0\s+fail", re.IGNORECASE)
ANY_NONZERO_PASS = re.compile(r"\b[1-9]\d*\s+pass(?:ed)?\b", re.IGNORECASE)

ALL_SKIPPED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "jest-all-skipped",
        re.compile(r"^Tests:\s+([1-9]\d*) skipped,\s+\1 total$"),
    ),
    (
        "pytest-all-skipped",
        re.compile(
            r"^(?=.*(?<![A-Za-z0-9_=])[1-9]\d*\s+skipped(?![A-Za-z0-9_=]))"
            r"(?=.*\bin\s+\d+(?:\.\d+)?s\b)(?!.*\b[1-9]\d*\s+passed\b).*$",
            re.IGNORECASE,
        ),
    ),
    (
        "vitest-all-skipped",
        re.compile(
            r"^\s*Tests\s+(?=.*\b[1-9]\d*\s+skipped\b)(?!.*\b[1-9]\d*\s+passed\b).*$",
            re.IGNORECASE,
        ),
    ),
)

# Consume comments, quoted strings and common regex literals as complete tokens.
# Quoted strings cannot span unescaped line terminators in JavaScript.
JS_TOKEN = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*' """.rstrip()
    + r"|(?P<regex>/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\[\n])+/[a-z]*)"
    + r"|(?P<jsx>(?<=\>)[^<>{}\n]+(?=</))|[`{}]"
)
JS_TEMPLATE_TOKEN = re.compile(r"\\[\s\S]|\$\{|`|[^\\`$]+|.", re.DOTALL)
JS_FOCUS_TAIL = (
    r"(?:\s*\.\s*(?:concurrent|sequential|shuffle|serial|parallel))*\s*\.\s*only(?:\s*\.\s*each)?"
)
JS_TEST_CHAIN = r"(?:\s*\.\s*describe)?"
JS_TEST_NAMES = frozenset({"test"})
JS_RUNNER_NAMES = frozenset({"it", "describe", "suite", "context", "specify"})
JS_FOCUSED_NAMES = frozenset({"fit", "fdescribe"})
JS_TEST_MODULES = frozenset(
    {"vitest", "node:test", "bun:test", "@jest/globals", "mocha", "playwright/test"}
)
JS_TEST_MODULE_PREFIXES = ("@playwright/",)
JS_IMPORT = re.compile(
    r"(?<![\w$.])import\b\s*(?P<type>type\b\s*(?!from\b|,))?"
    r"(?:(?P<default>[\w$]+)\s*(?:,\s*)?)?"
    r"(?:\*\s*as\s+(?P<ns>[\w$]+)\s*|\{(?P<named>[^{}]*)\}\s*)?"
    r"from(?![\w$])"
)
JS_REQUIRE = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s*(?:(?P<ns>[\w$]+)|\{(?P<named>[^{}]*)\})\s*=\s*"
    r"(?:require|await\s+import)\s*\("
)
JS_TRIVIA = r"(?:\s|//[^\r\n]*(?:\r?\n|\Z)|/\*(?:[^*]|\*(?!/))*\*/)*"
JS_MODULE_SPECIFIER = re.compile(rf"{JS_TRIVIA}(?P<quote>['\"])(?P<name>[^'\"\n]+)(?P=quote)")
JS_CALL_CLOSE = re.compile(rf"{JS_TRIVIA}(?:,{JS_TRIVIA})?\)")
JS_IMPORT_BINDING = re.compile(r"^(?P<name>[\w$]+)(?:\s+as\s+|\s*:\s*)(?P<alias>[\w$]+)$")


def _focus_pattern(
    tests: frozenset[str] = JS_TEST_NAMES,
    runners: frozenset[str] = JS_RUNNER_NAMES,
    focused: frozenset[str] = JS_FOCUSED_NAMES,
    namespaces: frozenset[str] = frozenset(),
) -> re.Pattern[str]:
    """Build the focused-call matcher for the given local test framework names."""
    heads = "|".join(
        [
            *(re.escape(name) + JS_TEST_CHAIN for name in sorted(tests)),
            *(re.escape(name) for name in sorted(runners)),
        ]
    )
    direct = "|".join(re.escape(name) for name in sorted(focused))
    prefix = ""
    if namespaces:
        names = "|".join(re.escape(name) for name in sorted(namespaces))
        prefix = rf"(?:(?:{names})\s*\.\s*)?"
    return re.compile(rf"(?<![\w$.]){prefix}(?:{direct}|(?:{heads}){JS_FOCUS_TAIL})\s*\(")


def _is_test_module(name: str) -> bool:
    return name in JS_TEST_MODULES or name.startswith(JS_TEST_MODULE_PREFIXES)


def _focus_pattern_for(text: str, code: str) -> re.Pattern[str]:
    """Extend the focused-call matcher with local aliases of test framework imports.

    `code` is the masked form of `text` with identical offsets, so statements are
    located in real code while module specifiers are read from the original text.
    """
    tests = set(JS_TEST_NAMES)
    runners = set(JS_RUNNER_NAMES)
    focused = set(JS_FOCUSED_NAMES)
    namespaces: set[str] = set()
    for pattern in (JS_IMPORT, JS_REQUIRE):
        for match in pattern.finditer(code):
            groups = match.groupdict()
            if groups.get("type"):
                continue
            module = JS_MODULE_SPECIFIER.match(text, match.end())
            if module is None or not _is_test_module(module["name"]):
                continue
            if pattern is JS_REQUIRE and JS_CALL_CLOSE.match(text, module.end()) is None:
                continue
            # A default or whole-module binding is both the test function and a namespace.
            for whole in (groups.get("default"), groups.get("ns")):
                if whole:
                    tests.add(whole)
                    namespaces.add(whole)
            for binding in (groups.get("named") or "").split(","):
                parsed = JS_IMPORT_BINDING.match(binding.strip())
                if parsed is None:
                    continue
                name, alias = parsed["name"], parsed["alias"]
                if name in JS_TEST_NAMES or name == "default":
                    tests.add(alias)
                elif name in JS_RUNNER_NAMES:
                    runners.add(alias)
                elif name in JS_FOCUSED_NAMES:
                    focused.add(alias)
    return _focus_pattern(
        frozenset(tests), frozenset(runners), frozenset(focused), frozenset(namespaces)
    )


def _js_code(text: str, jsx: bool) -> str:
    """Mask non-code without changing offsets; scan template expressions as code."""
    chars = list(text)
    template = False
    braces: list[int] = []
    pos = 0
    while pos < len(text):
        if template:
            match = JS_TEMPLATE_TOKEN.match(text, pos)
            assert match is not None
            if match[0] == "${":
                braces.append(0)
                template = False
            elif match[0] == "`":
                template = False
        else:
            match = JS_TOKEN.search(text, pos)
            if match is None:
                break
            token = match[0]
            if match.lastgroup == "jsx" and not jsx:
                pos = match.start() + 1
                continue
            if match.lastgroup == "regex":
                prefix = text[: match.start()].rstrip()
                if prefix and prefix[-1] not in "=(:,[!&|?;{}" and not prefix.endswith("return"):
                    pos = match.start() + 1
                    continue
            if token == "`":
                template = True
            elif token in ("{", "}"):
                if braces:
                    braces[-1] += 1 if token == "{" else -1
                    if braces[-1] < 0:
                        braces.pop()
                        template = True
                pos = match.end()
                continue
        chars[match.start() : match.end()] = re.sub(r"[^\n]", " ", match[0])
        pos = match.end()
    return "".join(chars)


CARGO_RUNNING_ZERO = re.compile(r"\brunning 0 tests\b")
CARGO_RUNNING_NONZERO = re.compile(r"\brunning [1-9]\d* tests?\b")
CARGO_ALL_IGNORED = re.compile(
    r"test result:\s*ok\.\s*0\s+passed;\s*0\s+failed;\s*[1-9]\d*\s+ignored;"
)
CARGO_SOME_PASSED = re.compile(r"test result:\s*ok\.\s*[1-9]\d*\s+passed;")
NODE_PASS_ZERO = re.compile(r"(?m)^\s*(?:#|\u2139)\s*pass\s+0\s*$")
NODE_PASS_NONZERO = re.compile(r"(?m)^\s*(?:#|\u2139)\s*pass\s+[1-9]\d*\s*$")
NODE_SKIPPED_NONZERO = re.compile(r"(?m)^\s*(?:#|\u2139)\s*(?:skipped|todo)\s+[1-9]\d*\s*$")
BUN_PASS_ZERO = re.compile(r"(?m)^\s*0\s+pass\s*$")
BUN_PASS_NONZERO = re.compile(r"(?m)^\s*[1-9]\d*\s+pass\s*$")
BUN_FAIL_ZERO = re.compile(r"(?m)^\s*0\s+fail\s*$")
BUN_SKIP_NONZERO = re.compile(r"(?m)^\s*[1-9]\d*\s+skip\s*$")


@dataclass(frozen=True)
class VacuityFinding:
    """Single anti-vacuity finding."""

    path: str
    line: int
    rule: str
    message: str


def _has_spec_drift_header(text: str) -> bool:
    has_covered = bool(re.search(r"covered_files\s*:", text))
    has_anchor = bool(re.search(r"last_checked_(?:sha|digest)\s*:", text))
    return has_covered and has_anchor


def check_quint_spec(rel_path: str, text: str, require_headers: bool) -> list[VacuityFinding]:
    """Audit one Quint specification for vacuous invariants or missing structure."""
    findings: list[VacuityFinding] = []
    if require_headers and not _has_spec_drift_header(text):
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="missing-spec-header",
                message="Quint spec missing covered_files + last_checked_sha/last_checked_digest header",
            )
        )

    has_action = False
    has_invariant = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("//", 1)[0]
        if re.search(r"\baction\s+[A-Za-z_]", stripped):
            has_action = True
        if re.search(r"\bval\s+[A-Za-z0-9_]*inv[A-Za-z0-9_]*\b", stripped, re.IGNORECASE):
            has_invariant = True
        if QUINT_TRIVIAL_INV.match(stripped):
            findings.append(
                VacuityFinding(
                    path=rel_path,
                    line=lineno,
                    rule="quint-trivial-invariant",
                    message="Quint invariant is hardcoded to true",
                )
            )
        if QUINT_ASSUME_FALSE.search(stripped):
            findings.append(
                VacuityFinding(
                    path=rel_path,
                    line=lineno,
                    rule="quint-assume-false",
                    message="Quint spec contains assume(false)",
                )
            )

    if not has_action:
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="quint-no-actions",
                message="Quint spec declares no action transitions",
            )
        )
    if not has_invariant:
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="quint-no-invariant",
                message="Quint spec declares no invariant value (val *inv*)",
            )
        )
    return findings


def check_dafny_spec(
    rel_path: str,
    text: str,
    require_headers: bool,
    *,
    allowed_abstract_modules: tuple[str, ...] = (),
) -> list[VacuityFinding]:
    """Audit one Dafny specification for verification bypasses."""
    findings: list[VacuityFinding] = []
    if require_headers and not _has_spec_drift_header(text):
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="missing-spec-header",
                message="Dafny spec missing covered_files + last_checked_sha/last_checked_digest header",
            )
        )

    for rule, line in dafny_vacuity.scan(text, allowed_abstract_modules):
        findings.append(
            VacuityFinding(rel_path, line, rule.value, f"Dafny policy violation ({rule})")
        )
    return findings


def _audit_dafny(root: Path, rel: str) -> list[VacuityFinding]:
    """Supplement, never replace, the lexical checks with a bounded CLI audit."""
    executable = shutil.which("dafny")
    if executable is None:
        return [VacuityFinding(rel, 1, "dafny-audit-unavailable", "Dafny not found on PATH")]
    try:
        subprocess.run(
            [executable, "audit", str(root / rel)],
            cwd=root,
            timeout=30,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [
            VacuityFinding(
                rel, 1, "dafny-audit-failed", f"Dafny audit failed: {type(exc).__name__}"
            )
        ]
    return []


def _argv_has_quint_run_without_inv(argv: list[str]) -> bool:
    for idx in range(len(argv) - 1):
        cmd_name = Path(argv[idx]).name
        if cmd_name == "quint" and argv[idx + 1] == "run":
            rest = argv[idx + 2 :]
            has_inv = any(
                part.startswith("--invariant=") or (part == "--invariant" and j + 1 < len(rest))
                for j, part in enumerate(rest)
            )
            if not has_inv:
                return True
    return False


def check_command_file(rel_path: str, text: str) -> list[VacuityFinding]:
    """Check build/CI/config files for vacuous formal verification invocations."""
    findings: list[VacuityFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in QUINT_RUN_CMD.finditer(line):
            args_segment = match.group(1)
            # Ignore `quint run --mbt --out-itf` trace generation commands only if
            # `--invariant` is also supplied; MBT without invariants can still hide violations.
            if not QUINT_INV_FLAG.search(args_segment):
                findings.append(
                    VacuityFinding(
                        path=rel_path,
                        line=lineno,
                        rule="quint-run-missing-invariant",
                        message="quint run invoked without --invariant=<name>",
                    )
                )

    if rel_path.endswith(".toml"):
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            parsed = {}
        raw_gates = parsed.get("gates", {})
        if isinstance(raw_gates, dict):
            for gate_name, gate_body in cast(dict[str, Any], raw_gates).items():
                if not isinstance(gate_body, dict):
                    continue
                commands = cast(dict[str, Any], gate_body).get("commands", [])
                if not isinstance(commands, list):
                    continue
                for raw_cmd in cast(list[Any], commands):
                    if isinstance(raw_cmd, list) and all(
                        isinstance(x, str) for x in cast(list[Any], raw_cmd)
                    ):
                        argv = cast(list[str], raw_cmd)
                        if _argv_has_quint_run_without_inv(argv):
                            findings.append(
                                VacuityFinding(
                                    path=rel_path,
                                    line=1,
                                    rule="quint-run-missing-invariant",
                                    message=f"Gate '{gate_name}' invokes quint run without --invariant=<name>",
                                )
                            )
    return findings


def check_test_file_vacuity(rel_path: str, text: str) -> list[VacuityFinding]:
    """Detect focused `.only(...)` test calls that silently skip sibling tests."""
    findings: list[VacuityFinding] = []
    code = _js_code(text, rel_path.endswith((".jsx", ".tsx")))
    previous = 0
    lineno = 1
    for match in _focus_pattern_for(text, code).finditer(code):
        lineno += code.count("\n", previous, match.start())
        previous = match.start()
        if not code[:previous].rstrip().endswith("."):
            findings.append(
                VacuityFinding(
                    path=rel_path,
                    line=lineno,
                    rule="js-test-only",
                    message="Focused `.only(...)` test call silently skips sibling tests",
                )
            )
    return findings


def check_test_output_vacuity(gate_name: str, combined_output: str) -> list[VacuityFinding]:
    """Inspect test command output for zero-test or skipped-everything runs."""
    findings: list[VacuityFinding] = []
    for rule, pattern in ZERO_TEST_OUTPUT_PATTERNS:
        if pattern.search(combined_output):
            findings.append(
                VacuityFinding(
                    path=f"gate:{gate_name}",
                    line=1,
                    rule=rule,
                    message=f"Test suite executed zero tests ({rule})",
                )
            )

    if JS_ZERO_TESTS.search(combined_output) and not ANY_NONZERO_PASS.search(combined_output):
        findings.append(
            VacuityFinding(
                path=f"gate:{gate_name}",
                line=1,
                rule="js-zero-tests",
                message="Test suite executed zero tests (js-zero-tests)",
            )
        )

    # Cargo workspaces often emit `running 0 tests` for empty doc-tests alongside passing unit tests.
    if CARGO_RUNNING_ZERO.search(combined_output) and not CARGO_RUNNING_NONZERO.search(
        combined_output
    ):
        findings.append(
            VacuityFinding(
                path=f"gate:{gate_name}",
                line=1,
                rule="cargo-zero-tests",
                message="Test suite executed zero tests (cargo-zero-tests)",
            )
        )
    if CARGO_ALL_IGNORED.search(combined_output) and not CARGO_SOME_PASSED.search(combined_output):
        findings.append(
            VacuityFinding(
                path=f"gate:{gate_name}",
                line=1,
                rule="cargo-all-ignored",
                message="Test suite ignored every test (cargo-all-ignored)",
            )
        )

    # Node --test multi-line TAP/spec summary all-skipped detection.
    if (
        NODE_PASS_ZERO.search(combined_output)
        and NODE_SKIPPED_NONZERO.search(combined_output)
        and not NODE_PASS_NONZERO.search(combined_output)
    ):
        findings.append(
            VacuityFinding(
                path=f"gate:{gate_name}",
                line=1,
                rule="node-all-skipped",
                message="Test suite skipped every test (node-all-skipped)",
            )
        )

    # Bun test multi-line summary zero-test and all-skipped detection.
    if BUN_PASS_ZERO.search(combined_output) and not BUN_PASS_NONZERO.search(combined_output):
        if BUN_SKIP_NONZERO.search(combined_output):
            findings.append(
                VacuityFinding(
                    path=f"gate:{gate_name}",
                    line=1,
                    rule="bun-all-skipped",
                    message="Test suite skipped every test (bun-all-skipped)",
                )
            )
        elif BUN_FAIL_ZERO.search(combined_output) and not any(
            f.rule == "bun-zero-tests" for f in findings
        ):
            findings.append(
                VacuityFinding(
                    path=f"gate:{gate_name}",
                    line=1,
                    rule="bun-zero-tests",
                    message="Test suite executed zero tests (bun-zero-tests)",
                )
            )

    for line in combined_output.splitlines():
        for rule, pattern in ALL_SKIPPED_PATTERNS:
            if pattern.match(line.strip()):
                findings.append(
                    VacuityFinding(
                        path=f"gate:{gate_name}",
                        line=1,
                        rule=rule,
                        message=f"Test suite skipped every test ({rule})",
                    )
                )
    return findings


def run_vacuity_check(root: Path, cfg: VacuityConfig) -> list[VacuityFinding]:
    """Run all static anti-vacuity checks over configured specs and command files."""
    resolved_root = root.resolve()
    findings: list[VacuityFinding] = []

    for rel in expand_input_globs(resolved_root, cfg.quint_globs):
        text = (resolved_root / rel).read_text(encoding="utf-8", errors="replace")
        findings.extend(check_quint_spec(rel, text, cfg.require_spec_headers))

    for rel in expand_input_globs(resolved_root, cfg.dafny_globs):
        text = (resolved_root / rel).read_text(encoding="utf-8", errors="replace")
        findings.extend(
            check_dafny_spec(
                rel,
                text,
                cfg.require_spec_headers,
                allowed_abstract_modules=cfg.dafny_allowed_abstract_modules,
            )
        )
        if cfg.dafny_audit:
            findings.extend(_audit_dafny(resolved_root, rel))

    for rel in expand_input_globs(resolved_root, cfg.command_files):
        text = (resolved_root / rel).read_text(encoding="utf-8", errors="replace")
        findings.extend(check_command_file(rel, text))

    if cfg.forbid_test_only:
        for rel in expand_input_globs(resolved_root, cfg.test_globs):
            text = (resolved_root / rel).read_text(encoding="utf-8", errors="replace")
            findings.extend(check_test_file_vacuity(rel, text))

    return findings
