"""Rust evidence gates. Counts are per invocation, never pooled across feature jobs."""

import json
import math
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import ConfigError
from shadow_stack.contract_lock import _lex_verus  # pyright: ignore[reportPrivateUsage]


@dataclass(frozen=True)
class Policy:
    timeout: float = 300
    entry: str = "src/lib.rs"
    features: tuple[str, ...] = ()
    no_default_features: bool = False


def local(root: Path, name: str) -> Path:
    if (
        not re.fullmatch(r"[\w.][\w./-]*", name)
        or ".." in Path(name).parts
        or (root / name).resolve() != root / name
    ):
        raise ValueError("unsafe Rust path: " + name)
    return root / name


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
    tokens = " ".join(
        t.text.removeprefix("r#") if t.kind != "literal" else "LITERAL" for t in _lex_verus(source)
    )
    pattern = (
        r"\b(?:assume|admit) \(|\bexternal_body\b|\bverifier : ?: external\b"
        if tool == "verus"
        else r"\bkani : ?: assume (?:\( )+false \)|\bunwind (?:\( )+0+ \)"
    )
    if m := re.search(pattern, tokens):
        raise ValueError("forbidden proof construct: " + m[0])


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
    return len(rows)


def validate(tool: str, text: str, rc: int = 0) -> int:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text) if tool != "dst" else text
    if rc or not text.strip():
        raise ValueError(f"{tool}: empty output or exit {rc}")
    count = 0
    if tool == "test":
        summaries = 0
        for line in text.splitlines():
            if line.strip().startswith("test result"):
                summaries += 1
                m = re.fullmatch(
                    r"test result: ok\. (\d+) passed; 0 failed; \d+ ignored(?:; \d+ measured; \d+ filtered out(?:; finished in [\d.]+s)?)?",
                    line.strip(),
                )
                if not m:
                    raise ValueError("failed or malformed cargo summary")
                count += int(m[1])
        binaries = len(re.findall(r"(?m)^running \d+ tests?$", text))
        if binaries and binaries != summaries:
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
            r"Complete - (\d+) successfully verified harness(?:es)?, 0 failures?, (\d+) total", text
        )
        if (
            not re.search(r"\b(?:FAILED|UNDETERMINED)\b", text)
            and all(s.strip() == "SUCCESSFUL" for s in statuses)
            and (headers or totals)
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
        "clippy": [["cargo", "clippy", "--", "-D", "warnings"]],
        "verus": [["verus", "--no-cheating", cfg.entry]],
        "kani": [["cargo", "kani"]],
        "dst": [["cargo", "test", "--test", "dst", "--", "--nocapture"]],
    }[tool]
    if tool == "test":
        if cfg.no_default_features:
            jobs.append(["cargo", "test", "--no-default-features"])
        jobs.extend(["cargo", "test", "--features", f] for f in cfg.features)
    counts: list[int] = []
    for i, cmd in enumerate(jobs):
        if output is not None:
            path = local(root, output) / f"{tool}-{i}.txt"
            text = local(root, str(path.relative_to(root))).read_text()
            rc = 0
        else:
            env = {k: os.environ[k] for k in ("HOME", "PATH") if k in os.environ}
            env.update(CARGO_TARGET_DIR=str(target), CARGO_TERM_COLOR="never")
            p = subprocess.run(
                cmd,
                cwd=root,
                env=env,
                timeout=cfg.timeout,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
            )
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
