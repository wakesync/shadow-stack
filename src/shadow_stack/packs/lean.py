"""Lean module closure, pin evidence, elaboration and axiom checks."""

import json
import os
import re
import secrets
import shutil
import tempfile
import tomllib
from pathlib import Path
from typing import cast

from shadow_stack.config import ConfigError, sha256_hex
from shadow_stack.contract_lock import _lex_lean  # pyright: ignore[reportPrivateUsage]
from shadow_stack.extensions.proof_packs import Table, local, run, validate

NAME = r"[^\W\d][\w']*(?:\.[^\W\d][\w']*)*"


def register() -> None:
    """Registered by proof_packs."""


def defaults() -> Table:
    return dict(
        toolchain_file="lean-toolchain",
        manifest_file="lake-manifest.json",
        targets=["Proofs"],
        allowed_axioms=["propext", "Classical.choice", "Quot.sound"],
        claimed_theorems_file="verify/lean_claims.toml",
        mode="full",
        require_kernel_replay=False,
        max_jobs=2,
        max_memory_mb=4096,
        timeout_seconds=300.0,
    )


def parse(raw: Table, root: Path) -> Table:
    c = validate(raw, defaults())
    for key in ("toolchain_file", "manifest_file", "claimed_theorems_file"):
        local(root, c[key])
    if (
        c["mode"] not in ("fast", "full")
        or not all(re.fullmatch(NAME, s) for s in c["targets"] + c["allowed_axioms"])
        or "sorryAx" in c["allowed_axioms"]
    ):
        raise ConfigError("invalid Lean mode, target or axiom")
    return c


def dotted(tokens: list[str], i: int) -> str:
    if i >= len(tokens):
        return ""
    end = i + 1
    while end + 1 < len(tokens) and tokens[end] == ".":
        end += 2
    return "".join(tokens[i:end])


DRIVER = """import Lean
open Lean
def main (args : List String) : IO Unit := do
  let [mod, decl, nonce] := args | throw (IO.userError "args")
  initSearchPath (← findSysroot)
  let env ← importModules #[{module := mod.toName}] {}
  let n := decl.toName
  let some idx := env.getModuleIdxFor? n | throw (IO.userError "missing")
  unless env.contains n && env.header.moduleNames[idx.toNat]! == mod.toName do
    throw (IO.userError "owner")
  unless (env.find? n).any (·.isTheorem) do throw (IO.userError "not theorem")
  let (axs, _) ← (collectAxioms n : CoreM _).toIO {fileName := "", fileMap := default} {env}
  IO.println (toJson (nonce, axs.map toString)).compress
"""

BANNED = {
    "sorry",
    "admit",
    "sorryAx",
    "native_decide",
    "axiom",
    "axioms",
    "opaque",
    "unsafe",
    "partial",
    "extern",
    "implemented_by",
    "ofReduceBool",
    "trustCompiler",
    "skipKernelTC",
}
SAFE_OPTIONS = {"maxHeartbeats", "maxRecDepth", "autoImplicit", "warningAsError"}


def lake_options(table: Table) -> None:
    for key, value in table.items():
        if key in {"moreLeanArgs", "weakLeanArgs", "moreServerArgs", "weakServerArgs"}:
            if not isinstance(value, list) or any(
                not re.fullmatch(
                    r"-D(?:maxHeartbeats|maxRecDepth|autoImplicit|warningAsError)=(?:true|false|[0-9]+)",
                    a,
                )
                for a in cast(list[str], value)
            ):
                raise ValueError("unsafe Lake arguments:" + key)
        elif key == "leanOptions":
            if not isinstance(value, dict) or not set(cast(Table, value)) <= SAFE_OPTIONS:
                raise ValueError("unsafe leanOptions")
        elif isinstance(value, dict):
            lake_options(cast(Table, value))
        elif isinstance(value, list):
            for item in cast(list[object], value):
                if isinstance(item, dict):
                    lake_options(cast(Table, item))


def sources(base: Path) -> list[Path]:
    result: list[Path] = []

    def fail(exc: OSError) -> None:
        raise exc

    for folder, dirs, files in os.walk(base, followlinks=False, onerror=fail):
        for name in dirs + files:
            path = Path(folder) / name
            if path.is_symlink():
                raise ValueError(f"symlink:{path}")
        result.extend(Path(folder) / name for name in files if name.endswith(".lean"))
        dirs[:] = [d for d in dirs if d not in {".git", ".lake", ".venv"}]
    return sorted(result)


def declared(tokens: list[str]) -> set[str]:
    scope: list[str] = []
    names: set[str] = set()
    for i, t in enumerate(tokens):
        if t == "namespace":
            scope.append(dotted(tokens, i + 1))
        elif t == "section":
            scope.append("")
        elif t == "end" and scope:
            scope.pop()
        elif t in {"theorem", "lemma"}:
            n = dotted(tokens, i + 1)
            names.add(n[7:] if n.startswith("_root_.") else ".".join(filter(None, [*scope, n])))
    return names


def graph(root: Path, c: Table, r: Table) -> dict[str, list[str]]:
    modules: dict[str, list[str]] = {}
    edges: dict[str, list[str]] = {}
    paths: dict[str, str] = {}
    if local(root, "lakefile.lean").exists():
        raise ValueError("unsupported lakefile.lean")
    lake = local(root, "lakefile.toml")
    table = tomllib.loads(lake.read_text())
    lake_options(table)
    base = local(root, table.get("srcDir", "."))
    r["source_root"] = base.relative_to(root).as_posix()
    for p in sources(root):
        rel = p.relative_to(root).as_posix()
        local(root, rel)
        tokens = [t.text for t in _lex_lean(p.read_text(encoding="utf8"))]
        if p.is_relative_to(base):
            module = ".".join(p.relative_to(base).with_suffix("").parts)
            modules[module] = tokens
            paths[module] = rel
            edges[module] = [dotted(tokens, i + 1) for i, t in enumerate(tokens) if t == "import"]
        for i, t in enumerate(tokens):
            if t.strip("«»") in BANNED or (
                t == "set_option" and dotted(tokens, i + 1) not in SAFE_OPTIONS
            ):
                r["findings"].append(f"{rel}:{t}")
    pending = list(c["targets"])
    seen: set[str] = set()
    while pending:
        m = pending.pop()
        if m in seen:
            continue
        if m not in modules:
            if m in c["targets"]:
                r["findings"].append("missing-target:" + m)
            continue
        seen.add(m)
        pending.extend(edges[m])
    r["excluded"] = sorted(paths[m] for m in modules.keys() - seen)
    r["reachable"] = sorted(seen)
    return {m: modules[m] for m in seen}


def audit(root: Path, c: Table, r: Table, modules: dict[str, list[str]], claim: Table) -> None:
    name = claim["name"]
    module = claim.get("module")
    if "file" in claim:
        path = local(root, claim["file"])
        owner = ".".join(path.relative_to(root / r["source_root"]).with_suffix("").parts)
        if path.suffix != ".lean" or module not in (None, owner):
            raise ValueError("invalid owner")
        module = owner
    if (
        not isinstance(module, str)
        or not re.fullmatch(NAME, module)
        or not re.fullmatch(NAME, name)
    ):
        raise ValueError("invalid claim")
    if module not in modules:
        r["findings"].append("unreachable-claimed-file:" + module)
        return
    if name not in declared(modules[module]):
        r["findings"].append("missing-theorem:" + name)
        return
    nonce = secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as d:
        driver = Path(d) / "Audit.lean"
        driver.write_text(DRIVER)
        err, out = run(
            root,
            c,
            [
                "lake",
                "env",
                "lean",
                f"-j{c['max_jobs']}",
                f"-M{c['max_memory_mb']}",
                "--run",
                str(driver),
                module,
                name,
                nonce,
            ],
        )
    try:
        response = json.loads(out)
        if (
            err
            or not isinstance(response, list)
            or len(cast(list[object], response)) != 2
            or response[0] != nonce
            or not isinstance(response[1], list)
        ):
            raise ValueError
        axioms = cast(list[object], response[1])
        if not all(isinstance(a, str) and re.fullmatch(NAME, a) for a in axioms):
            raise ValueError
    except ValueError:
        r["findings"].append(f"axiom-audit:{name}:{err or 'invalid-output'}")
        return
    r["axioms"][name] = axioms
    for ax in axioms:
        if ax not in c["allowed_axioms"]:
            r["findings"].append(f"{name}:unlisted-axiom:{ax}")


def check(root: Path, c: Table) -> Table:
    r: Table = dict(
        mode=c["mode"],
        findings=[],
        axioms={},
        kernel_replay="skipped-fast" if c["mode"] == "fast" else "unavailable",
    )
    try:
        parse(c, root)
        for key in ("toolchain_file", "manifest_file"):
            data = local(root, c[key]).read_bytes()
            r[key + "_sha256"] = sha256_hex(data)
            if not data.strip() or (
                key == "toolchain_file"
                and not re.fullmatch(
                    r"(?:[\w.-]+/[\w.-]+:)?v?\d+\.\d+\.\d+(?:-[\w.-]+)?", data.decode().strip()
                )
            ):
                raise ValueError("invalid pin:" + key)
        c = {**c, "pin": local(root, c["toolchain_file"]).read_text().strip()}
        modules = graph(root, c, r)
        path = local(root, c["claimed_theorems_file"])
        claims = tomllib.loads(path.read_text())["claims"]
        if not isinstance(claims, list) or not claims:
            raise ValueError("invalid claims")
        if r["findings"]:
            return r
        targets = c["targets"]
        full = c["mode"] == "full"
        commands = (
            [["lake", "clean"], ["lake", "build", *targets]]
            if full
            else [["lake", "build", *["+" + t for t in targets]]]
        )
        if full or c["require_kernel_replay"]:
            r["kernel_replay"] = "unavailable"
            if shutil.which("lean4checker"):
                r["kernel_replay"] = "pending"
                commands.extend(["lake", "env", "lean4checker", m] for m in sorted(modules))
            elif c["require_kernel_replay"]:
                r["findings"].append("missing-lean4checker")
        for cmd in commands:
            if "build" in cmd:
                raw = (root / "lakefile.toml").read_text()
                config = tomllib.loads(raw)
                key = next((k for k in ("weakLeanArgs", "moreLeanArgs") if k not in config), None)
                if not key:
                    raise ValueError("reserve one Lake argument array for limits")
                with tempfile.NamedTemporaryFile(mode="w", dir=root, suffix=".toml") as f:
                    f.write(f'{key}=["-j{c["max_jobs"]}","-M{c["max_memory_mb"]}"]\n' + raw)
                    f.flush()
                    err, out = run(root, c, ["lake", "-f", Path(f.name).name, *cmd[1:]])
                if re.search(
                    r"declaration uses .sorry.|warning:.*(?:sorry|axiom|unsafe|skipKernelTC)",
                    out,
                    re.I,
                ):
                    err = "unsound-build-warning"
            else:
                err, _ = run(root, c, cmd)
            if err:
                if "lean4checker" in cmd:
                    r["kernel_replay"] = "failed"
                r["findings"].append(" ".join(cmd) + ":" + err)
                return r
            if "lean4checker" in cmd:
                r["kernel_replay"] = "passed"
        for key in ("toolchain_file", "manifest_file"):
            if sha256_hex(local(root, c[key]).read_bytes()) != r[key + "_sha256"]:
                r["findings"].append("pin-changed:" + key)
        for claim in cast(list[Table], claims):
            audit(root, c, r, modules, claim)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        r["findings"].append(str(exc).replace(str(root) + "/", ""))
    return r
