"""Rust evidence gates. Counts are per invocation, never pooled across feature jobs."""

import json
import math
import os
import re
import shutil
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
        if (token == "path" and following[:1] == ["="]) or (
            token in {"include", "include_str", "include_bytes"} and following[:1] == ["!"]
        ):
            raise ValueError("unscanned Rust input: " + token)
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


def validate(tool: str, text: str, rc: int = 0) -> int:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text) if tool != "dst" else text
    if rc or not text.strip():
        raise ValueError(f"{tool}: empty output or exit {rc}")
    count = 0
    if tool == "test":
        pending = None
        for line in map(str.strip, text.splitlines()):
            if header := re.fullmatch(r"running (\d+) tests?", line):
                if pending is not None:
                    raise ValueError("missing cargo summary")
                pending = int(header[1])
            elif line.startswith("test result"):
                m = re.fullmatch(
                    r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; \d+ measured; 0 filtered out(?:; finished in [\d.]+s)?",
                    line,
                )
                if not m or pending != int(m[1]) + int(m[2]):
                    raise ValueError("failed or malformed cargo summary")
                count += int(m[1])
                pending = None
        if pending is not None:
            raise ValueError("missing cargo summary")
    elif tool == "clippy":
        if not re.search(
            r'(?im)\b(?:warning|error)(?:\[|:)|"level"\s*:\s*"(?:warning|error)"', text
        ) and re.search(r"(?m)^\s*Finished\b", text):
            count = 1
    elif tool == "verus":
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
            and not re.search(r"(?i)\b[1-9]\d* unreachable\b|warning.*stub", text)
            and all(
                int(a) == int(b)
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


def tool_env() -> dict[str, str]:
    env = {
        k: os.environ[k]
        for k in [
            "HOME",
            "PATH",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
            "CC",
            "CXX",
            "TMPDIR",
            "LD_LIBRARY_PATH",
            "PKG_CONFIG_PATH",
            "SSL_CERT_FILE",
            "LANG",
            "LC_ALL",
        ]
        if k in os.environ
    }
    # Gate HOME is isolated. Recover only rustup metadata, not Cargo credentials/config.
    if "RUSTUP_HOME" not in env and not (Path.home() / ".rustup").exists():
        proxy_home = rustup_proxy_home()
        if proxy_home is not None:
            rustup = proxy_home.parent / ".rustup"
            if (rustup / "settings.toml").is_file():
                env["RUSTUP_HOME"] = str(rustup)
    return env


def check(root: Path, cfg: Policy, tool: str, output: str | None = None) -> list[int]:
    root = root.resolve()
    target = local(root, "target")
    if (
        not local(root, "Cargo.toml").is_file()
        or (root / os.environ.get("CARGO_TARGET_DIR", "target")).resolve() != target
    ):
        raise ValueError("require Cargo.toml and worktree-local target")
    if tool in ("verus", "kani"):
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
        "test": [["cargo", "test"]],
        "clippy": [["cargo", "clippy", "--all-targets"]],
        "verus": [["verus", "--no-cheating", cfg.entry]],
        "kani": [["cargo", "kani"]],
        "dst": [["cargo", "test", "--test", "dst", "--", "--nocapture"]],
    }[tool]
    if tool in ("test", "clippy"):
        base = jobs[0]
        if cfg.no_default_features:
            jobs.append([*base, "--no-default-features"])
        jobs.extend([*base, "--features", f] for f in cfg.features)
        if tool == "clippy":
            for job in jobs:
                job.extend(["--", "-F", "warnings", "-F", "clippy::all"])
    counts: list[int] = []
    for i, cmd in enumerate(jobs):
        if output is not None:
            path = local(root, output) / f"{tool}-{i}.txt"
            text = local(root, str(path.relative_to(root))).read_text()
            rc = 0
        else:
            env = tool_env()
            env.update(CARGO_TARGET_DIR=str(target), CARGO_TERM_COLOR="never")
            try:
                p = capture(tuple(cmd), root, env, cfg.timeout)
            except FileNotFoundError as exc:
                raise MissingTool(cmd[0]) from exc
            if p.returncode == 127 or "no such command:" in p.stderr:
                raise MissingTool(" ".join(cmd))
            if "[truncated]" in p.stdout + p.stderr:
                raise ValueError("truncated Rust evidence")
            text = p.stdout + "\n" + p.stderr
            rc = p.returncode
            if tool == "dst":
                validate("test", text, rc)
                text = "\n".join(
                    s.removeprefix("SS_DST ")
                    for s in p.stdout.splitlines()
                    if s.startswith("SS_DST ")
                )
        counts.append(validate(tool, text, rc))
    return counts


def _raise(error: OSError) -> None:
    raise error


def register() -> None:
    """Discovery requires this hook; extensions.rust_pack owns all registrations."""
