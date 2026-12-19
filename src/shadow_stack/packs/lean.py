"""Lean module closure, pin evidence, elaboration and axiom checks."""

import re
import shutil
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


def graph(root: Path, c: Table, r: Table) -> dict[str, list[str]]:
    modules: dict[str, list[str]] = {}
    edges: dict[str, list[str]] = {}
    paths: dict[str, str] = {}
    base = root
    lake = local(root, "lakefile.toml")
    if lake.is_file():
        base = local(root, tomllib.loads(lake.read_text()).get("srcDir", "."))
    r["source_root"] = base.relative_to(root).as_posix()
    for p in sorted(base.rglob("*.lean")):
        if ".lake" in p.parts or p == root / "lakefile.lean":
            continue
        rel = p.relative_to(root).as_posix()
        local(root, rel)
        module = ".".join(p.relative_to(base).with_suffix("").parts)
        tokens = [t.text for t in _lex_lean(p.read_text(encoding="utf8"))]
        modules[module] = tokens
        paths[module] = rel
        edges[module] = []
        for i, t in enumerate(tokens):
            if t == "import":
                edges[module].append(dotted(tokens, i + 1))
            if t in ("sorry", "admit", "native_decide") or (
                t == "axiom" and dotted(tokens, i + 1) not in c["allowed_axioms"]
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
    tokens = modules[module]
    if not any(
        t in ("theorem", "lemma") and dotted(tokens, i + 1) in (name, name.split(".")[-1])
        for i, t in enumerate(tokens)
    ):
        r["findings"].append("missing-theorem:" + name)
        return
    err, out = run(
        root,
        c,
        ["lake", "env", "lean", f"-j{c['max_jobs']}", f"-M{c['max_memory_mb']}", "--stdin"],
        f"import {module}\n#print axioms {name}\n",
    )
    m = re.fullmatch(
        rf"'{re.escape(name)}' (?:does not depend on any axioms|depends on axioms:\s*\[({NAME}(?:,\s*{NAME})*)\])",
        out,
    )
    if err or not m:
        r["findings"].append(f"axiom-audit:{name}:{err or 'invalid-output'}")
        return
    axioms = re.split(r",\s*", m[1]) if m[1] else []
    r["axioms"][name] = axioms
    for ax in axioms:
        if ax not in c["allowed_axioms"]:
            r["findings"].append(f"{name}:unlisted-axiom:{ax}")


def check(root: Path, c: Table) -> Table:
    r: Table = dict(mode=c["mode"], findings=[], axioms={}, kernel_replay="not-run")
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
        targets = c["targets"]
        full = c["mode"] == "full"
        commands = (
            [["lake", "clean"], ["lake", "build", *targets]]
            if full
            else [["lake", "build", *["+" + t for t in targets]]]
        )
        if full or c["require_kernel_replay"]:
            if shutil.which("lean4checker"):
                commands.extend(["lake", "env", "lean4checker", m] for m in sorted(modules))
            elif c["require_kernel_replay"]:
                r["findings"].append("missing-lean4checker")
        for cmd in commands:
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
        path = local(root, c["claimed_theorems_file"])
        if path.exists() or c["claimed_theorems_file"] != defaults()["claimed_theorems_file"]:
            claims = tomllib.loads(path.read_text())["claims"]
            if not isinstance(claims, list) or not claims:
                raise ValueError("invalid claims")
            for claim in cast(list[Table], claims):
                audit(root, c, r, modules, claim)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        r["findings"].append(str(exc).replace(str(root) + "/", ""))
    return r
