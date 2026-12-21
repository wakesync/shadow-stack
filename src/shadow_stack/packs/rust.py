"""Rust evidence gates. Counts are per invocation, never pooled across feature jobs."""

import json
import math
import os
import re
import shutil
import tempfile
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import ConfigError
from shadow_stack.contract_lock import _lex_verus  # pyright: ignore[reportPrivateUsage]
from shadow_stack.toolchain import capture


@dataclass(frozen=True)
class Policy:
    timeout: float = 300
    entry: str = "src/lib.rs"
    features: tuple[str, ...] = ()
    no_default_features: bool = False


def local(root: Path, name: str) -> Path:
    rel = Path(name)
    if not re.fullmatch(r"[\w.][\w./-]*", name) or rel.is_absolute() or ".." in rel.parts:
        raise ValueError("unsafe Rust path: " + name)
    try:
        root = root.resolve(strict=True)
        path = root
        for part in rel.parts:
            path /= part
            if path.is_symlink():
                raise ValueError("symlink in Rust path: " + name)
        if path.resolve().is_relative_to(root):
            return path
    except (RuntimeError, OSError) as exc:
        raise ValueError("unsafe Rust path: " + name) from exc
    raise ValueError("unsafe Rust path: " + name)


def parse(raw: dict[str, Any], root: Path) -> Policy:
    t = raw.get("timeout", 300)
    entry = raw.get("entry", "src/lib.rs")
    features: list[Any] = raw.get("features", [])
    nd = raw.get("no_default_features", False)
    if (
        raw.keys() - {"timeout", "entry", "features", "no_default_features"}
        or type(t) not in (float, int)
        or not 0 < t <= 86400
        or type(nd) is not bool
        or not isinstance(entry, str)
        or not entry.endswith(".rs")
        or set(Path(entry).parts) & {"target", ".git", ".venv"}
        or type(features) is not list
        or any(
            not isinstance(f, str)
            or not re.fullmatch(r"[A-Za-z0-9_][\w-]*(?:,[A-Za-z0-9_][\w-]*)*", f)
            for f in features
        )
    ):
        raise ConfigError("invalid rust settings")
    try:
        local(root, entry)
    except (ValueError, RuntimeError, OSError) as e:
        raise ConfigError(str(e)) from e
    return Policy(t, entry, tuple(features), nd)


def scan(tool: str, source: str) -> None:
    tokens = [
        t.text.removeprefix("r#") if t.kind != "literal" else "LITERAL" for t in _lex_verus(source)
    ]
    depth = 0
    for i, token in enumerate(tokens):
        # Include macros may be imported by alias or forwarded as macro arguments.
        if token in {"include", "include_str", "include_bytes"}:
            raise ValueError("unscanned Rust input: " + token)
        # A standalone hash can be spliced into an attribute by a macro.
        following = tokens[i + 1 : i + 2]
        if token == "macro_rules" and following == ["!"]:
            raise ValueError("unscanned Rust input: macro_rules!")
        if token == "#" and following != ["["] and tokens[i + 1 : i + 3] != ["!", "["]:
            raise ValueError("unscanned Rust input: #")
        if token == "[" and (
            depth or tokens[i - 1 : i] == ["#"] or tokens[i - 2 : i] == ["#", "!"]
        ):
            depth += 1
        if not depth:
            continue
        if token == "]":
            depth -= 1
        if token == "$" or (token == "path" and following == ["="]):
            raise ValueError("unscanned Rust input: " + token)
        if tool == "clippy" and (
            token == "automatically_derived"
            or (token in {"allow", "expect"} and following == ["("])
            or (token == "msrv" and following == ["="])
            or (token == "clippy" and following != ["::"])
        ):
            raise ValueError("Rust lint suppression")
    if tool == "clippy":
        return
    forbidden = {"admit", "assume"}
    if tool == "verus":
        forbidden.update(
            {
                "external",
                "external_body",
                "external_fn_specification",
                "external_trait_specification",
                "external_type_specification",
                "assume_specification",
                "assume_termination",
                "exec_allows_no_decreases_clause",
            }
        )
    else:
        forbidden.update({"stub", "stub_verified", "should_panic"})
    for i, token in enumerate(tokens):
        following = tokens[i + 1 : i + 4]
        if (
            tool == "kani"
            and token == "unwind"
            and (
                len(following) != 3
                or following[0] != "("
                or following[2] != ")"
                or not _positive_integer(following[1])
            )
        ):
            raise ValueError("require positive literal unwind bound")
        # Only direct Kani predicates with a symbolic operand are eligible.
        # Kani's reachability and cover results still have to corroborate them.
        if (
            tool == "kani"
            and token == "assume"
            and i >= 2
            and tokens[i - 2 : i] == ["kani", "::"]
            and following[:1] == ["("]
        ):
            depth = 1
            symbolic = False
            for arg in tokens[i + 2 :]:
                depth += int(arg == "(") - int(arg == ")")
                if not depth:
                    break
                if arg.isidentifier() and arg not in {"false", "true", "LITERAL"}:
                    symbolic = True
            if not depth and symbolic:
                continue
        if token in forbidden:
            raise ValueError("forbidden proof construct: " + token)


def _positive_integer(token: str) -> bool:
    literal = re.sub(r"[ui](?:8|16|32|64|128|size)$", "", token)
    if not re.fullmatch(r"(?:0x[\da-fA-F_]+|0b[01_]+|0o[0-7_]+|[0-9][0-9_]*)", literal):
        return False
    digits = literal.replace("_", "")
    return int(digits, 0 if digits.startswith(("0x", "0o", "0b")) else 10) > 0


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(items)) != len(items):
        raise ValueError("duplicate receipt field")
    return dict(items)


def _finite(value: str) -> float:
    if not math.isfinite(float(value)):
        raise ValueError("nonfinite receipt")
    return float(value)


def dst(text: str) -> int:
    def decode(s: str) -> Any:
        return json.loads(s, object_pairs_hook=_pairs, parse_float=_finite, parse_constant=_finite)

    try:
        data = decode(text)
    except json.JSONDecodeError:
        data = [decode(line) for line in text.splitlines() if line.strip()]
    rows = cast(list[Any], data) if isinstance(data, list) else [data]
    if not rows:
        raise ValueError("no DST runs")
    seeds: set[int] = set()
    for item in rows:
        row = cast(dict[str, Any], item)
        if (
            not isinstance(item, dict)
            or row.keys()
            - {
                "seed",
                "cases",
                "steps",
                "invariants_checked",
                "verdict",
                "shrunk_counterexample",
                "failed_invariants",
            }
            or row.get("verdict") != "PASS"
            or row.get("failed_invariants", []) != []
            or not row.keys() & {"steps", "cases"}
            or any(
                type(row.get(k)) is not int or row[k] <= 0
                for k in {"seed", "invariants_checked"} | (row.keys() & {"steps", "cases"})
            )
        ):
            raise ValueError("invalid or failed DST run")
        if row["seed"] in seeds:
            raise ValueError("duplicate DST seed")
        seeds.add(row["seed"])
    return len(rows)


def validate(
    tool: str, text: str, rc: int = 0, expected: list[str] | None = None, *, exact: bool = False
) -> int:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text) if tool != "dst" else text
    if rc or not text.strip():
        raise ValueError(f"{tool}: empty output or exit {rc}")
    count = 0
    if tool == "test":
        seen: list[str] = []
        passed = 0
        pending = None
        for line in map(str.strip, text.splitlines()):
            if header := re.fullmatch(r"running (\d+) tests?", line):
                if pending is not None:
                    raise ValueError("missing cargo summary")
                pending = int(header[1])
                passed = 0
            elif result := re.fullmatch(r"test (.+) \.\.\. ok", line):
                if pending is None:
                    raise ValueError("unexpected test result")
                seen.append(re.sub(r" - (?:should panic|compile(?: fail)?)$", "", result[1]))
                passed += 1
            elif line.startswith("test result:"):
                m = re.fullmatch(
                    r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; (\d+) filtered out(?:; finished in [\d.]+s)?",
                    line,
                )
                if not m or (not exact and int(m[2])) or pending != int(m[1]) or passed != pending:
                    raise ValueError("failed or malformed cargo summary")
                count += int(m[1])
                pending = None
        if expected is not None and Counter(seen) != Counter(expected):
            raise ValueError("cargo test list mismatch")
        if pending is not None:
            raise ValueError("missing cargo summary")
    elif tool == "clippy":
        if not re.search(
            r'(?im)\b(?:warning|error)(?:\[|:)|"level"\s*:\s*"(?:warning|error)"', text
        ) and re.search(r"(?m)^\s*Finished\b", text):
            count = 1
    elif tool == "verus":
        if re.search(r"(?im)^\s*error(?:\[|:)", text):
            raise ValueError("Verus error")
        lines = [
            s.strip() for s in text.splitlines() if s.strip().startswith("verification results")
        ]
        if len(lines) == 1 and (
            m := re.fullmatch(r"verification results:: (\d+) verified, 0 errors", lines[0])
        ):
            count = int(m[1])
    elif tool == "kani":
        statuses = re.findall(r"(?m)^\s*VERIFICATION:\s*-?\s*([^\n]*)", text)
        n = len(statuses)
        headers = len(re.findall(r"(?m)^\s*Checking harness\b", text))
        totals = re.findall(
            r"(?m)^[ \t]*Complete - (\d+) successfully verified harness(?:es)?, 0 failures?, (\d+) total\.?[ \t]*$",
            text,
        )
        if (
            not re.search(r"\b(?:FAILED|UNDETERMINED|UNREACHABLE|UNSATISFIED|FAILURE)\b", text)
            and not re.search(
                r"(?i)\b[1-9]\d*\s+(?:unreachable|undetermined|failed|unsatisfied|skipped)\b|\b0 of 0 failed\b|\b0 of 0 cover properties satisfied\b|\bverification failed\b|warning.*stub",
                text,
            )
            and all(
                int(a) == int(b) > 0
                for a, b in re.findall(r"(\d+) of (\d+) cover propert(?:y|ies) satisfied", text)
            )
            and all(s.strip() == "SUCCESSFUL" for s in statuses)
            and len(totals) == 1
            and headers in (0, n)
            and text.count("Complete -") == len(totals)
            and all(int(a) == int(b) == n for a, b in totals)
        ):
            count = n
    elif tool == "dst":
        count = dst(text)
    if not count:
        raise ValueError(f"{tool}: no trustworthy successful evidence")
    return count


class MissingTool(RuntimeError):
    pass


def rustup_proxy_home() -> Path | None:
    """Recognize standard rustup symlinks and hard links on PATH."""
    cargo = Path(shutil.which("cargo") or "")
    if not cargo.is_absolute() or cargo.parent.parts[-2:] != (".cargo", "bin"):
        return None
    proxy = cargo.with_name("rustup")
    if proxy.is_file() and cargo.samefile(proxy):
        return cargo.parents[1]
    return None


def tool_env(home: Path) -> dict[str, str]:
    env = {
        k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "RUSTUP_TOOLCHAIN") if k in os.environ
    }
    proxy = rustup_proxy_home()
    rustup = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
    if not (rustup / "settings.toml").is_file() and proxy:
        rustup = proxy.parent / ".rustup"
    if (rustup / "settings.toml").is_file():
        env["RUSTUP_HOME"] = str(rustup)
    cargo = home / ".cargo"
    cargo.mkdir(parents=True)
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for name in ("registry", "git"):
        source = cache / name
        if not source.is_dir() and proxy:
            source = proxy / name
        if source.is_dir():
            (cargo / name).symlink_to(source.resolve(), target_is_directory=True)
    env.update(
        CARGO_ENCODED_RUSTFLAGS="",
        RUSTC_WRAPPER="",
        RUSTC_WORKSPACE_WRAPPER="",
        HOME=str(home),
        CARGO_HOME=str(cargo),
        CARGO_TERM_COLOR="never",
    )
    return env


SKIP = {".git", ".venv", "target"}


def source_path(root: Path, path: Path) -> Path:
    rel = path.relative_to(root)
    if SKIP.intersection(rel.parts) or path.suffix != ".rs":
        raise ValueError("unscanned Cargo source")
    return local(root, str(rel))


def audit_tables(root: Path, base: Path, data: dict[str, Any]) -> None:
    if any(data.get("lib", {}).get(key) for key in ("proc-macro", "proc_macro")):
        raise ValueError("local proc-macro")
    for key in ("crate-type", "crate_type"):
        types = data.get("lib", {}).get(key, [])
        if not isinstance(types, (list, str)) or "proc-macro" in types:
            raise ValueError("local proc-macro target")
    for section in ("package", "project"):
        if section in data:
            build = data[section].get("build")
            if build or (build is not False and (base / "build.rs").is_file()):
                raise ValueError("local custom-build")
    workspace = data.get("workspace", {})
    for package in (data.get("package", {}), data.get("project", {}), workspace.get("package", {})):
        if "rust-version" in package:
            raise ValueError("manifest rust-version override")
    for table in (data, workspace):
        for group in ("rust", "clippy"):
            for lint in table.get("lints", {}).get(group, {}).values():
                if lint == "allow" or (
                    isinstance(lint, dict) and cast(dict[str, Any], lint).get("level") == "allow"
                ):
                    raise ValueError("manifest lint suppression")
    patches = data.get("patch", {})
    if any(name != "crates-io" for name in patches):
        raise ValueError("unscanned Cargo dependency: patch registry")
    groups = [data.get("replace", {}), *patches.values()]
    for table in (data, workspace, *data.get("target", {}).values()):
        for name in (
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ):
            groups.append(table.get(name, {}))
    for group in groups:
        for dep in group.values():
            if not isinstance(dep, dict):
                continue
            for key in ("git", "registry-index", "registry_index", "registry"):
                if key in dep:
                    raise ValueError("unscanned Cargo dependency: " + key)
            if "path" in dep:
                path = (base / cast(dict[str, str], dep)["path"]).resolve()
                if not path.is_relative_to(root) or SKIP.intersection(path.relative_to(root).parts):
                    raise ValueError("unscanned Cargo dependency")
    if (
        any(
            data.get(table, {}).get(key) is False
            for table in ("package", "project")
            for key in ("autotests", "autobins", "autolib")
        )
        or any(data.get("lib", {}).get(key) is False for key in ("doctest", "test"))
        or any(
            item.get("required-features") or item.get("test") is False
            for kind in ("test", "bin")
            for item in data.get(kind, [])
        )
    ):
        raise ValueError("disabled Cargo tests")


def audit(root: Path, tool: str) -> set[Path]:
    manifests: set[Path] = set()
    for folder, dirs, files in os.walk(root, onerror=_raise):
        base = Path(folder)
        names = set(dirs + files)
        if (
            names.intersection(
                {"rust-toolchain", "rust-toolchain.toml", "clippy.toml", ".clippy.toml"}
            )
            or (base.name == ".cargo" and names.intersection({"config", "config.toml"}))
            or (".cargo" in names and (base / ".cargo").is_symlink())
        ):
            raise ValueError("local Rust configuration")
        if "Cargo.toml" not in files or SKIP.intersection(base.relative_to(root).parts[:1]):
            continue
        manifest = local(root, str((base / "Cargo.toml").relative_to(root)))
        manifests.add(manifest)
        data = tomllib.loads(manifest.read_text())
        try:
            audit_tables(root, base, data)
            for section in ("workspace", "package", "project"):
                table = data.get(section, {})
                if tool == "kani" and "kani" in table.get("metadata", {}):
                    raise ValueError("Kani metadata")
            for kind in ("lib", "bin", "test", "example", "bench"):
                for item in [data.get("lib", {})] if kind == "lib" else data.get(kind, []):
                    if kind in ("lib", "bin", "test") and (
                        item.get("test") is False or item.get("harness") is False
                    ):
                        raise ValueError("disabled Cargo tests")
                    if "path" in item:
                        source_path(root, base / item["path"])
        except (AttributeError, TypeError, KeyError) as exc:
            raise ValueError("invalid Cargo manifest") from exc
    return manifests


def invoke(cmd: list[str], root: Path, env: dict[str, str], timeout: float) -> tuple[str, str]:
    try:
        p = capture(tuple(cmd), root, env, timeout)
    except FileNotFoundError as exc:
        raise MissingTool(cmd[0]) from exc
    if p.returncode == 127 or "no such command:" in p.stderr:
        raise MissingTool(" ".join(cmd))
    if p.returncode or "[truncated]" in p.stdout + p.stderr:
        raise ValueError(f"{cmd[1]}: exit {p.returncode} or truncated evidence")
    return p.stdout, p.stderr


TRUSTED_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}


def metadata(root: Path, env: dict[str, str], timeout: float, manifests: set[Path]) -> bool:
    cmd = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    primary = root / "Cargo.toml"
    covered: set[Path] = set()
    docs = False
    for manifest in [primary, *sorted(manifests - {primary})]:
        if manifest in covered:
            continue
        args = [] if manifest == primary else ["--manifest-path", str(manifest)]
        stdout, _ = invoke(cmd + args, root, env, timeout)
        info = json.loads(stdout)
        workspace = Path(info["workspace_root"])
        if (manifest == primary and workspace != root) or workspace / "Cargo.toml" not in manifests:
            raise ValueError("external workspace")
        for package in info["packages"]:
            source = package.get("source")
            if source is not None:
                if not isinstance(source, str) or source not in TRUSTED_SOURCES:
                    raise ValueError("unscanned Cargo source")
                continue
            path = Path(package["manifest_path"])
            if path not in manifests:
                raise ValueError("unaudited member")
            covered.add(path)
            for target in package["targets"]:
                kinds = set(target.get("kind", []))
                if kinds.intersection({"proc-macro", "custom-build"}):
                    raise ValueError("local proc-macro or custom-build")
                source_path(root, Path(target["src_path"]))
                if manifest != primary or package["id"] not in info["workspace_members"]:
                    continue
                docs |= target["doctest"]
                if not target["test"] and not kinds.intersection({"example", "bench"}):
                    raise ValueError("disabled target")
    return docs


def live_tests(
    cmd: list[str], root: Path, env: dict[str, str], timeout: float, is_dst: bool, docs: bool
) -> tuple[int, str]:
    def run(args: list[str]) -> str:
        return invoke(args, root, env, timeout)[0]

    def inventory(args: list[str]) -> list[str]:
        listing = run([*args, "--", "--list", "--format", "terse"])
        return re.findall(r"(?m)^(.+): test$", listing)

    tests = cmd if is_dst else [*cmd, "--tests"]
    run([*tests, "--no-run"])
    count = 0
    receipts: list[str] = []
    mismatch = None
    # Cargo invokes each matching target separately, even for shared test names.
    for name, multiplicity in Counter(inventory(tests)).items():
        args = [*tests, "--", "--exact", name, "--test-threads=1"]
        if is_dst:
            args.append("--show-output")
        result = run(args)
        try:
            count += validate("test", result, expected=[name] * multiplicity, exact=True)
        except ValueError as exc:
            # Still execute the remaining names after a premature zero exit.
            mismatch = exc
        if is_dst:
            receipts.extend(
                s.removeprefix("SS_DST ") for s in result.splitlines() if s.startswith("SS_DST ")
            )
    if mismatch:
        raise mismatch
    if docs and not is_dst:
        doc = [*cmd, "--doc"]
        if names := inventory(doc):
            count += validate("test", run([*doc, "--", "--test-threads=1"]), expected=names)
    if not count:
        raise ValueError("empty test inventory")
    return count, "\n".join(receipts)


def check(root: Path, cfg: Policy, tool: str, output: str | None = None) -> list[int]:
    root = root.resolve()
    target = local(root, "target")
    if (
        not local(root, "Cargo.toml").is_file()
        or (root / os.environ.get("CARGO_TARGET_DIR", "target")).resolve() != target
    ):
        raise ValueError("require Cargo.toml and worktree-local target")
    manifests = audit(root, tool)
    if tool in ("verus", "kani", "clippy"):
        if tool == "verus" and not local(root, cfg.entry).is_file():
            raise ValueError("missing Rust entry")
        scanned = 0
        for folder, dirs, files in os.walk(root, onerror=_raise):
            if Path(folder) == root:
                dirs[:] = sorted(set(dirs) - {".git", "target", ".venv"})
            for d in dirs:
                local(root, str((Path(folder) / d).relative_to(root)))
            for file in sorted(files):
                if file.endswith(".rs"):
                    scanned += 1
                    scan(
                        tool, local(root, str((Path(folder) / file).relative_to(root))).read_text()
                    )
        if not scanned:
            raise ValueError("no Rust source")
    jobs = {
        "test": [["cargo", "test", "--workspace"]],
        "clippy": [["cargo", "clippy", "--workspace", "--all-targets"]],
        "verus": [["verus", "--no-cheating", cfg.entry]],
        "kani": [["cargo", "kani"]],
        "dst": [["cargo", "test", "--workspace", "--test", "dst"]],
    }[tool]
    if tool in ("test", "clippy"):
        base = jobs[0]
        if cfg.no_default_features:
            jobs.append([*base, "--no-default-features"])
        jobs.extend([*base, "--features", f] for f in cfg.features)
        if tool == "clippy":
            for job in jobs:
                job.extend(["--", "-D", "warnings", "-D", "clippy::all"])
    counts: list[int] = []
    for i, cmd in enumerate(jobs):
        if output is not None:
            path = local(root, output) / f"{tool}-{i}.txt"
            text = local(root, str(path.relative_to(root))).read_text()
        else:
            with tempfile.TemporaryDirectory() as home:
                env = tool_env(Path(home))
                env["CARGO_TARGET_DIR"] = str(target)
                docs = tool != "verus" and metadata(root, env, cfg.timeout, manifests)
                if tool in ("test", "dst"):
                    count, text = live_tests(cmd, root, env, cfg.timeout, tool == "dst", docs)
                    if tool == "test":
                        counts.append(count)
                        continue
                else:
                    stdout, stderr = invoke(cmd, root, env, cfg.timeout)
                    text = stdout + "\n" + stderr
        counts.append(validate(tool, text))
    return counts


def _raise(error: OSError) -> None:
    raise error


def register() -> None:
    """Discovery requires this hook; extensions.rust_pack owns all registrations."""
