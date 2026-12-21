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
    while (
        end + 1 < len(tokens)
        and tokens[end] == "."
        and re.fullmatch(NAME + r"|«[^»]+»", tokens[end + 1])
    ):
        end += 2
    return "".join(tokens[i:end])


RESERVED = {"Init", "Std", "Lean", "Lake", "LakeMain", "Leanc", "LeanIR", "LeanChecker"}

DRIVER = """import Lean
import Lean.Replay
open Lean
def main (args : List String) : IO Unit := do
  let dir :: mod :: decl :: nonce :: project := args | throw (IO.userError "args")
  let lib ← getLibDir (← findSysroot)
  for m in project do
    if ["Init", "Std", "Lean", "Lake", "LakeMain", "Leanc", "LeanIR", "LeanChecker"].contains m.toName.getRoot.toString then
      throw (IO.userError "reserved module")
  searchPathRef.set [dir, lib]
  let env ← importModules (project.toArray.map fun m => {module := m.toName}) {}
  let mut trusted : Array Import := #[]
  let mut constants : Std.HashMap Name ConstantInfo := ∅
  for m in env.header.moduleNames, data in env.header.moduleData do
    if project.contains m.toString then
      for ci in data.constants do
        constants := constants.insert ci.name ci
    else
      unless [`Init, `Std].contains m.getRoot do throw (IO.userError "unsupported import")
      let path ← IO.FS.realPath (← findOLean m)
      unless path.toString.startsWith ((← IO.FS.realPath lib).toString ++ "/") do
        throw (IO.userError "unscanned import")
      trusted := trusted.push {module := m}
  searchPathRef.set [lib]
  let base ← importModules trusted {}
  let checked ← Environment.replay constants base
  unless (checked.toKernelEnv.find? decl.toName).isSome && !base.contains decl.toName do
    throw (IO.userError "missing replay")
  let n := decl.toName
  let some idx := env.getModuleIdxFor? n | throw (IO.userError "missing")
  unless env.contains n && env.header.moduleNames[idx.toNat]! == mod.toName do
    throw (IO.userError "owner")
  unless (env.find? n).any (·.isTheorem) do throw (IO.userError "not theorem")
  let (axs, _) ← (collectAxioms n : CoreM _).toIO {fileName := "", fileMap := default} {env := checked}
  IO.println (toJson (nonce, axs.map toString)).compress
"""

PARSER_HOOKS = {
    "term_parser",
    "command_parser",
    "tactic_parser",
    "doElem_parser",
    "attr_parser",
    "stx_parser",
    "prio_parser",
    "prec_parser",
    "run_parser_attribute_hooks",
    "run_builtin_parser_attribute_hooks",
}
ATTRIBUTE_HOOKS = {
    *PARSER_HOOKS,
    "init",
    "tactic",
    "try_tactic",
    "grind_tactic",
    "doElem_elab",
    "doElem_control_info",
    "sym_simproc",
    "sym_discharger",
    "macro",
    "delab",
    "app_unexpander",
}
HASH_COMMANDS = {"eval", "guard", "check_failure", "reduce"}
BANNED = {
    *PARSER_HOOKS,
    "ParserDescr",
    "TrailingParserDescr",
    "simproc_decl",
    "dsimproc_decl",
    "cbv_simproc",
    "cbv_simproc_decl",
    "builtin_simproc_decl",
    "builtin_dsimproc_decl",
    "builtin_cbv_simproc",
    "builtin_cbv_simproc_decl",
    "grind_propagator",
    "builtin_grind_propagator",
    "tactic_extension",
    "register_sym_simp",
    "register_tactic_tag",
    "register_error_explanation",
    "simproc_pattern",
    "cbv_simproc_pattern",
    "simproc_pattern%",
    "cbv_simproc_pattern%",
    "prelude",
    "throwNamedError",
    "throwNamedErrorAt",
    "logNamedError",
    "logNamedErrorAt",
    "logNamedWarning",
    "logNamedWarningAt",
    *("builtin_" + hook for hook in ATTRIBUTE_HOOKS),
    "dbg_trace",
    "trace",
    "simproc",
    "dsimproc",
    "builtin_simproc",
    "builtin_dsimproc",
    "addDeclCore",
    "addAndCompile",
    "modifyEnv",
    "setEnv",
    "derive_handler",
    "builtin_command_elab",
    "builtin_term_elab",
    "builtin_tactic_elab",
    "app_unexpander",
    "delab",
    "linter",
    "env_linter",
    "run_meta",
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
    "elab",
    "elab_rules",
    "macro",
    "macro_rules",
    "notation",
    "infix",
    "infixl",
    "infixr",
    "prefix",
    "postfix",
    "mixfix",
    "declare_syntax_cat",
    "declare_simp_like_tactic",
    "register_try?_tactic",
    "set_library_suggestions",
    "binder_predicate",
    "bv_decide?",
    "bv_check",
    "include_str",
    "by_elab",
    "syntax",
    "run_cmd",
    "initialize",
    "builtin_initialize",
    "addDecl",
    "run_elab",
    "run_tac",
    "command_elab",
    "tactic_elab",
    "term_elab",
    "`",
}
SAFE_OPTIONS = {"maxHeartbeats", "maxRecDepth", "autoImplicit", "warningAsError"}
SAFE_ATTRIBUTES = {
    "simp",
    "ext",
    "inline",
    "noinline",
    "always_inline",
    "reducible",
    "irreducible",
    "semireducible",
    "instance",
    "default_instance",
    "coe",
    "match_pattern",
    "deprecated",
    "expose",
    "inherit_doc",
    "specialize",
    "nospecialize",
    "grind",
    "grind_cases",
    "bv_normalize",
    "congr",
    "refl",
    "symm",
    "trans",
    "class",
    "simp_arith",
    "norm_cast",
    "push_cast",
}
SAFE_COMMANDS = {
    "Lean.Parser.Command." + kind
    for kind in (
        "eoi",
        "in",
        "mutual",
        "declaration",
        "attribute",
        "set_option",
        "namespace",
        "open",
        "section",
        "end",
        "universe",
        "variable",
        "definition",
        "theorem",
        "example",
        "abbrev",
        "instance",
        "inductive",
        "structure",
    )
}


def lake_options(table: Table, nested: bool = False) -> None:
    for key, value in table.items():
        if key not in {
            "name",
            "version",
            "defaultTargets",
            "lean_lib",
            "srcDir",
            "roots",
            "globs",
            "leanOptions",
            "moreLeanArgs",
            "weakLeanArgs",
            "moreServerArgs",
            "weakServerArgs",
        } or (nested and key == "srcDir"):
            raise ValueError("unsupported Lake field:" + key)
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
            lake_options(cast(Table, value), True)
        elif isinstance(value, list):
            for item in cast(list[object], value):
                if isinstance(item, dict):
                    lake_options(cast(Table, item), True)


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


def lex(source: str) -> list[str]:
    # Mask raw literals only at token boundaries, never inside comments or literals.
    pieces: list[str] = []
    pos = depth = 0
    token = re.compile(
        r"""--[^\n]*|"(?:\\.|[^"\\])*"|«[^»]*»|'(?:\\.|[^'\\\n])'|[\w'][\w'₀-₟]*|.""", re.S
    )
    raw = re.compile(r'r(#*)"')

    def literal(level: int) -> None:
        nonlocal pos
        if level > 100:
            raise ValueError("nested interpolation limit")
        while pos < len(source):
            if source.startswith("\\", pos):
                pos += 2
            elif source[pos] == "{":
                pos += 1
                pieces.append(" ")
                scan(level)
            elif source[pos] == '"':
                pos += 1
                return
            else:
                pos += 1
        raise ValueError("unterminated interpolation")

    def scan(level: int) -> None:
        nonlocal pos, depth
        braces = 0
        previous = ""
        trace_brackets: list[bool] = []
        while pos < len(source):
            if source.startswith("/-", pos):
                depth += 1
                pos += 2
                pieces.append(" ")
            elif depth:
                if source.startswith("-/", pos):
                    depth -= 1
                    pos += 2
                else:
                    pos += 1
            elif m := raw.match(source, pos):
                close = '"' + m[1]
                end = source.find(close, m.end())
                if end < 0:
                    raise ValueError("unterminated raw string")
                previous = ""
                pos = end + len(close)
                pieces.append(' "" ')
            elif source[pos] == '"' and previous in {"attached!", "dbg_trace", "trace]"}:
                previous = ""
                pos += 1
                pieces.append(' "" ')
                literal(level + 1)
            else:
                m = token.match(source, pos)
                if not m or m[0] in {'"', "«"}:
                    raise ValueError("invalid literal")
                if level:
                    braces += int(m[0] == "{") - int(m[0] == "}")
                    if braces < 0:
                        pos = m.end()
                        pieces.append(" ")
                        return
                text = m[0]
                pieces.append(text)
                pos = m.end()
                if text.isspace() or text.startswith("--"):
                    continue
                if text == "[":
                    trace_brackets.append(previous == "trace")
                if text == "]" and trace_brackets and trace_brackets.pop():
                    previous = "trace]"
                elif (
                    source.startswith("!", pos)
                    and text in {"s", "f", "println"}
                    and previous != "."
                ):
                    # Consume only an attached suffix, never unary Boolean negation.
                    pieces.append("!")
                    pos += 1
                    previous = "attached!"
                else:
                    previous = text
        if depth or level:
            raise ValueError("unterminated comment or interpolation")

    scan(0)
    return [t.text for t in _lex_lean("".join(pieces))]


def imported(tokens: list[str], i: int) -> str:
    while i < len(tokens) and tokens[i] in {"all", "public", "private", "meta"}:
        i += 1
    return ".".join(x.strip("«»") for x in dotted(tokens, i).split("."))


def declared(tokens: list[str]) -> set[str]:
    # Quotations are unsupported by policy; never count their contents as declarations.
    depth = 0
    scope: list[str] = []
    names: set[str] = set()
    for i, t in enumerate(tokens):
        if depth or (t == "(" and i and tokens[i - 1] == "`"):
            depth += int(t == "(") - int(t == ")")
            continue
        if t == "namespace":
            scope.extend(dotted(tokens, i + 1).split("."))
        elif t in {"section", "mutual"}:
            scope.append("")
        elif t == "end" and scope:
            label = dotted(tokens, i + 1).split(".")
            if scope[-len(label) :] == label:
                del scope[-len(label) :]
            else:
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
    table = tomllib.loads(lake.read_text(encoding="utf-8"))
    lake_options(table)
    base = local(root, table.get("srcDir", "."))
    if set(base.relative_to(root).parts) & {".venv", ".lake", ".git"}:
        raise ValueError("excluded Lake source")
    for manifest in {local(root, c["manifest_file"]), local(root, "lake-manifest.json")}:
        if manifest.exists():
            metadata = json.loads(manifest.read_text(encoding="utf-8"))
            if (
                metadata.get("packages", []) != []
                or metadata.get("packagesDir", ".lake/packages") != ".lake/packages"
            ):
                raise ValueError("unsupported Lake dependencies")
    r["source_root"] = base.relative_to(root).as_posix()
    for p in sources(root):
        rel = p.relative_to(root).as_posix()
        local(root, rel)
        tokens = lex(p.read_text(encoding="utf-8"))
        if p.is_relative_to(base):
            module = ".".join(p.relative_to(base).with_suffix("").parts)
            if (
                module.split(".")[0] in RESERVED
                or not re.fullmatch(NAME, module)
                or module in modules
            ):
                raise ValueError("invalid project module:" + module)
            modules[module] = tokens
            paths[module] = rel
            edges[module] = [imported(tokens, i + 1) for i, t in enumerate(tokens) if t == "import"]
        attr_depth = 0
        for i, t in enumerate(tokens):
            if attr_depth:
                attr_depth += int(t == "[") - int(t == "]")
            elif t == "[" and i and tokens[i - 1] in {"@", "attribute"}:
                attr_depth = 1
            if (
                (t == "#" and i + 1 < len(tokens) and tokens[i + 1] in HASH_COMMANDS)
                or (attr_depth and t.strip("«»") in ATTRIBUTE_HOOKS)
                or t.strip("«»") in BANNED
                or (t == "bv_decide" and tokens[i + 1 : i + 2] == ["?"])
                or tokens[i : i + 3] == ["register_try", "?", "_tactic"]
                or (t == "set_option" and dotted(tokens, i + 1) not in SAFE_OPTIONS)
            ):
                r["findings"].append(f"{rel}:{t}")
    for owner, imports in edges.items():
        for dep in imports:
            if dep not in modules and dep.split(".")[0] not in {"Init", "Std"}:
                r["findings"].append(f"{paths[owner]}:import:{dep}")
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


def artifacts(root: Path, modules: dict[str, list[str]]) -> Path:
    lib = root / ".lake/build/lib/lean"
    for parent in (lib, *lib.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise ValueError("symlink in build path")
    allowed = {m.replace(".", "/") for m in modules if m.split(".")[0] not in RESERVED}

    def visit(folder: Path) -> None:
        for path in folder.iterdir():
            if path.is_symlink():
                raise ValueError("symlink in build tree")
            if path.is_dir():
                visit(path)
            elif (
                path.parent.relative_to(lib) / path.name.split(".", 1)[0]
            ).as_posix() not in allowed:
                raise ValueError("unexpected artifact:" + str(path))

    if lib.exists():
        visit(lib)
    return lib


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
                shutil.which("lean") or "lean",
                f"-j{c['max_jobs']}",
                f"-M{c['max_memory_mb']}",
                "--run",
                str(driver),
                str(artifacts(root, modules)),
                module,
                name,
                nonce,
                *sorted(modules),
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


# testParseModule runs parseHeader and parseCommand without elaboration. Reject
# early terminal commands too: only eoi certifies the entire file was read.
SYNTAX_AUDIT = r"""
import Lean.Parser
import Init
open Lean Parser

def banned : List String := $BANNED
def safeAttributes : List String := $SAFE_ATTRIBUTES
def safeCommands : List String := $SAFE_COMMANDS

partial def checkCommand (s : Syntax) : IO Unit := do
  let kind := s.getKind
  unless safeCommands.contains kind.toString do
    throw (IO.userError s!"forbidden command: {kind}")
  if kind == ``Command.in then
    checkCommand s[0]
    checkCommand s[2]
  if kind == ``Command.mutual then
    for cmd in s[1].getArgs do checkCommand cmd
  if kind == ``Command.declaration then checkCommand s[1]
def safeOptions : List String := $SAFE_OPTIONS

-- Include relative names conservatively, without elaborating namespace commands.
partial def checkScope (scopes : List Name) (s : Syntax) : IO Unit := do
  if s.isIdent then
    let mut n := s.getId.replacePrefix `_root_ .anonymous
    while !n.isAnonymous do
      if scopes.any (n.isSuffixOf ·) then
        throw (IO.userError s!"scoped parser namespace: {n}")
      n := n.getPrefix
  for child in s.getArgs do checkScope scopes child

partial def inspectTree (mods : List String) (scopes : List Name) (s : Syntax) : IO Unit := do
  let checkWord := fun (word : String) => do
    if banned.contains word then
      throw (IO.userError s!"forbidden syntax: {word}")
  match s with
  | .missing => throw (IO.userError "missing syntax")
  | .atom _ value => checkWord value
  | .ident _ _ name _ =>
    for part in name.components do checkWord part.toString
  | .node _ kind children =>
    if children.any (fun c => c.isAtom && ["open", "namespace", "export"].contains c.getAtomVal) then
      checkScope scopes s
    if kind == ``Command.eraseAttr then throw (IO.userError "attribute removal")
    if kind == ``Term.attrInstance then
      -- Child zero holds locality; the payload starts with a keyword or simple identifier.
      let head := s[1][0]
      let key := if head.isIdent then head.getId.toString else head.getAtomVal
      unless safeAttributes.contains key do
        throw (IO.userError s!"forbidden attribute: {key}")
    if kind == ``Command.exit || kind == ``Command.import then
      throw (IO.userError "early terminal command")
    if kind == ``Module.import then
      let dep := s[4].getId
      unless dep.getRoot == `Init || dep.getRoot == `Std || mods.contains dep.toString do
        throw (IO.userError s!"invalid import: {dep}")
    let isOption := [``Command.set_option, ``Term.set_option, ``Tactic.set_option].contains kind
    if isOption then
      unless s[1].isIdent && safeOptions.contains s[1].getId.toString do
        throw (IO.userError "forbidden option")
    for child in (if isOption then children.drop 1 else children) do
      inspectTree mods scopes child

unsafe def main (args : List String) : IO Unit := do
  searchPathRef.set (← getBuiltinSearchPath (← findSysroot))
  enableInitializersExecution
  let base ← importModules #[{module := `Init}] {} (loadExts := true)
  let mods := args.takeWhile (· != "--syntax")
  let mut files := #[]
  let mut deps : Std.HashMap String (List Name) := {}
  for path in args.drop (mods.length + 1), mod in mods do
    let text ← IO.FS.readFile path
    let (header, _, msgs) ← parseHeader (mkInputContext text path)
    if msgs.hasErrors then throw (IO.userError "invalid header")
    inspectTree mods [] header.raw
    let imports := header.raw[2].getArgs.toList.map (fun i => i[4].getId)
    deps := deps.insert mod imports
    files := files.push (path, text, imports)
  let mut cache : Std.HashMap (List Name) Environment := {}
  cache := cache.insert [] base
  for (path, text, imports) in files do
    -- Follow project edges as data only; never load a project olean.
    let mut todo := imports
    let mut seen : List Name := []
    let mut trusted := []
    while !todo.isEmpty do
      let n := todo.head!
      todo := todo.tail!
      if seen.contains n then continue
      seen := n :: seen
      if [`Init, `Std].contains n.getRoot then
        if n != `Init then trusted := n :: trusted
      else
        todo := deps.getD n.toString [] ++ todo
    let key := trusted.mergeSort Name.quickLt
    let env ← match cache[key]? with
      | some env => pure env
      | none => do
        enableInitializersExecution
        importModules ((`Init :: key).toArray.map fun n => {module := n}) {} (loadExts := true)
    cache := cache.insert key env
    let entries := (parserExtension.ext.getState env).scopedEntries.map
    let scopes := entries.fold (fun acc n _ => n :: acc) []
    let tree ← testParseModule env path text
    for cmd in tree[1].getArgs do checkCommand cmd
    inspectTree mods scopes tree
"""


def syntax_audit(root: Path, c: Table, base: Path) -> None:
    files = sources(root)
    mods = [
        ".".join(p.relative_to(base).with_suffix("").parts) if p.is_relative_to(base) else ""
        for p in files
    ]
    banned = BANNED | {"set_option", "#eval!"} | {"#" + name for name in HASH_COMMANDS}
    script = SYNTAX_AUDIT.replace("$BANNED", json.dumps(sorted(banned)))
    script = script.replace("$SAFE_ATTRIBUTES", json.dumps(sorted(SAFE_ATTRIBUTES)))
    script = script.replace("$SAFE_COMMANDS", json.dumps(sorted(SAFE_COMMANDS)))
    script = script.replace("$SAFE_OPTIONS", json.dumps(sorted(SAFE_OPTIONS)))
    with tempfile.NamedTemporaryFile(mode="w", suffix=".lean", encoding="utf-8") as f:
        f.write(script)
        f.flush()
        err, out = run(root, c, ["lean", "--run", f.name, *mods, "--syntax", *map(str, files)])
    if err:
        raise ValueError(f"syntax-audit:{err}:{out[:500]}")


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
        c = {**c, "pin": local(root, c["toolchain_file"]).read_text(encoding="utf-8").strip()}
        modules = graph(root, c, r)
        path = local(root, c["claimed_theorems_file"])
        claims = tomllib.loads(path.read_text(encoding="utf-8"))["claims"]
        if not isinstance(claims, list) or not claims:
            raise ValueError("invalid claims")
        if r["findings"]:
            return r
        targets = c["targets"]
        full = c["mode"] == "full"
        artifacts(root, modules)
        syntax_audit(root, c, root / r["source_root"])
        # Lake traces do not authenticate existing outputs. Fast mode limits
        # the targets, but must start from clean artifacts just like full mode.
        build_targets = targets if full else ["+" + t for t in targets]
        commands = [["lake", "clean"], ["lake", "build", *build_targets]]
        if full or c["require_kernel_replay"]:
            r["kernel_replay"] = "unavailable"
            if shutil.which("lean4checker"):
                r["kernel_replay"] = "pending"
                commands.extend(
                    ["lake", "env", "lean4checker", "--fresh", m] for m in sorted(modules)
                )
            elif c["require_kernel_replay"]:
                r["findings"].append("missing-lean4checker")
        for cmd in commands:
            if "build" in cmd:
                raw = (root / "lakefile.toml").read_text(encoding="utf-8")
                config = tomllib.loads(raw)
                key = next((k for k in ("weakLeanArgs", "moreLeanArgs") if k not in config), None)
                if not key:
                    raise ValueError("reserve one Lake argument array for limits")
                with tempfile.NamedTemporaryFile(mode="w", dir=root, suffix=".toml") as f:
                    f.write(f'{key}=["-j{c["max_jobs"]}","-M{c["max_memory_mb"]}"]\n' + raw)
                    f.flush()
                    err, out = run(root, c, ["lake", "-f", Path(f.name).name, *cmd[1:]])
                artifacts(root, modules)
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
        if not r["findings"] and r["kernel_replay"] != "passed":
            r["kernel_replay"] = "driver-passed"
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        r["findings"].append(str(exc).replace(str(root) + "/", ""))
    return r
