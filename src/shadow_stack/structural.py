"""Frozen structural rules and engine-independent hit accounting."""

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
import unicodedata
from pathlib import Path
from textwrap import dedent
from typing import Any, cast

from shadow_stack.arch import Table, local, resolved
from shadow_stack.config import ConfigError
from shadow_stack.patch_guard import path_matches_any

DEFAULTS: Table = {
    "paths": ["."],
    "allow_unmatched": False,
    "trusted_grammars": False,
    "timeout_seconds": 120.0,
}


def text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate(
    data: Table, root: Path, frozen: tuple[str, ...] | None = None, allowed: tuple[str, ...] = ()
) -> Table:
    gate = DEFAULTS | data
    timeout = gate["timeout_seconds"]
    if (
        data.keys() - DEFAULTS.keys() - {"name", "engine", "rules"}
        or not text(data.get("name"))
        or gate.get("engine") not in ("ast-grep", "opengrep")
        or not text(data.get("rules"))
        or not isinstance(gate["paths"], list)
        or not gate["paths"]
        or any(type(gate[k]) is not bool for k in ("trusted_grammars", "allow_unmatched"))
        or type(timeout) not in (float, int)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ConfigError("invalid structural gate")
    for p in cast(list[str], gate["paths"]):
        local(root, p)
    folder = local(root, gate["rules"]).relative_to(resolved(root)).as_posix()
    # Reject globs whose literal prefix could reach the rules subtree.
    directory = unicodedata.normalize("NFC", folder).casefold() + "/"
    for pattern in allowed:
        glob = unicodedata.normalize("NFC", pattern.strip().replace("\\", "/")).casefold()
        while glob.startswith("./"):
            glob = glob[2:]
        prefix = re.split(r"[?*]", glob.lstrip("/"), maxsplit=1)[0]
        if directory.startswith(prefix) or prefix.startswith(directory) or folder == ".":
            raise ConfigError("allow_frozen overlaps structural rules")
    if (
        frozen is not None
        and not path_matches_any(folder, frozen)
        and not path_matches_any(folder + "/.coverage", frozen)
    ):
        raise ConfigError("structural rules must be in patch_guard.frozen_paths")
    return gate


def settings(raw: list[Table], root: Path) -> list[Table]:
    # Only the execution handler has the active config's patch guard.
    gates = [validate(g, root) for g in raw]
    if not gates or len({g["name"] for g in gates}) != len(gates):
        raise ConfigError("expected unique structural names")
    return gates


def unique(pairs: list[tuple[str, Any]]) -> Table:
    if len(dict(pairs)) != len(pairs):
        raise ConfigError("duplicate rule key")
    return dict(pairs)


def document(source: str) -> Table:
    # YAML 1.2 JSON profile plus simple indented mappings. Only re-serialized
    # values go to engines: unsupported forms cannot hide extra directives.
    if source.lstrip().startswith("{"):
        return json.loads(source, object_pairs_hook=unique)
    if source.strip().startswith("rules:\n"):
        items = dedent(source.strip().split("\n", 1)[1])
        if not items.startswith("- "):
            raise ConfigError("expected rule list")
        return {
            "rules": [
                document(dedent("  " + item)) for item in re.split(r"^- ", items, flags=re.M)[1:]
            ]
        }
    result: Table = {}
    stack: list[tuple[int, Table]] = [(0, result)]
    for line in source.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.fullmatch(r"( *)([\w-]+):(?: +(.*))?", line.rstrip())
        if not m:
            raise ConfigError("unsupported YAML; use JSON-compatible YAML")
        indent, key, value = m.groups()
        while len(indent) < stack[-1][0]:
            stack.pop()
        depth, parent = stack[-1]
        if depth != len(indent) or key in parent:
            raise ConfigError("invalid YAML mapping")
        if not value:
            parent[key] = {}
            stack.append((depth + 2, parent[key]))
        elif value[0] in '[{"':
            parent[key] = json.loads(value, object_pairs_hook=unique)
        elif value.startswith("'") and value.endswith("'"):
            parent[key] = value[1:-1].replace("''", "'")
        elif (
            value[0] in "'!&*|>" or value in ("null", "~", "true", "false") or value.startswith("#")
        ):
            raise ConfigError("unsupported YAML scalar")
        else:
            parent[key] = value
    return result


def guard(source: str, trusted: bool) -> None:
    if not trusted and re.search(
        r"""(?:^|[,{])\s*["']?(?:(?:customLanguages|libraryPath)["']?\s*:|(?:grammar|parser|library|path)["']?\s*:[^,\n]*\.(?:so|dll|dylib)\b)""",
        source,
        re.I | re.M,
    ):
        raise ConfigError("native grammar requires trusted_grammars")


def ruleset(root: Path, gate: Table, frozen: tuple[str, ...]) -> tuple[str, dict[str, Table]]:
    root = resolved(root)
    folder = local(root, gate["rules"])
    if not folder.is_dir():
        raise ConfigError("missing rules directory")
    digest = hashlib.sha256()
    rules: dict[str, Table] = {}
    trusted = gate["trusted_grammars"]
    for ext in ("yaml", "yml"):
        config = root / f"sgconfig.{ext}"
        if config.exists():
            guard(config.read_text(), trusted)
    for file in sorted(folder.rglob("*")):
        if file.is_symlink():
            raise ConfigError("linked rule")
        if file.is_dir():
            continue
        if not path_matches_any(file.relative_to(root).as_posix(), frozen):
            raise ConfigError("unfrozen rule file")
        body = file.read_bytes()
        for part in (file.relative_to(folder).as_posix().encode(), body):
            digest.update(len(part).to_bytes(8, "big") + part)
        if file.suffix not in (".yaml", ".yml"):
            continue
        source = body.decode()
        guard(source, trusted)
        if file.stem == "sgconfig":
            continue
        for chunk in re.split(r"^---[ \t]*$", source, flags=re.M):
            if not chunk.strip():
                continue
            doc = document(chunk)
            guard(json.dumps(doc), trusted)
            entries: list[Table] = doc.get("rules", []) if gate["engine"] == "opengrep" else [doc]
            if type(entries) is not list or not entries:
                raise ConfigError("empty rules")
            for entry in entries:
                if (
                    type(entry) is not dict
                    or not all(text(entry.get(k)) for k in ("id", "message", "note"))
                    or entry["id"] in rules
                ):
                    raise ConfigError("rules require unique id, message and note")
                if str(entry.get("severity")).lower() in ("off", "hint"):
                    raise ConfigError("inactive severity")
                rules[entry["id"]] = entry
    if not rules:
        raise ConfigError("no rules")
    return digest.hexdigest(), rules


NO_IGNORE = [
    arg
    for kind in ("hidden", "dot", "vcs", "parent", "exclude", "global")
    for arg in ("--no-ignore", kind)
]
ROOT_EXCLUSIONS = {".git", ".venv"}

EXTENSIONS = {
    "python": "py pyi pyw py3 bzl bazel",
    "javascript": "js jsx mjs cjs",
    "typescript": "ts mts cts",
    "tsx": "tsx",
    "rust": "rs",
}


def preflight(root: Path, paths: list[str], rules: dict[str, Table]) -> None:
    languages = {
        str(lang).lower()
        for rule in rules.values()
        for lang in rule.get("languages", [rule.get("language")])
    }
    extensions = {"." + ext for lang in languages for ext in EXTENSIONS.get(lang, "").split()}

    def inspect(path: Path) -> None:
        if path.is_symlink():
            raise ConfigError(f"symlink in scan: {path}")
        if path.suffix.lower() not in extensions:
            return
        if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
            raise ConfigError(f"expected regular source at most 2 MiB: {path}")
        try:
            if "\0" in path.read_bytes().decode("utf-8"):
                raise ConfigError(f"binary source: {path}")
        except UnicodeDecodeError as exc:
            raise ConfigError(f"expected UTF-8: {path}") from exc

    def failed(error: OSError) -> None:
        raise error

    for name in paths:
        base = Path(name)
        if base.is_symlink() or not base.is_dir():
            inspect(base)
            continue
        for folder, dirs, files in os.walk(base, onerror=failed, followlinks=False):
            if Path(folder) == root:
                dirs[:] = [d for d in dirs if d not in ROOT_EXCLUSIONS]
            for child in dirs:
                if (Path(folder) / child).is_symlink():
                    raise ConfigError(f"symlink in scan: {folder}/{child}")
            for child in files:
                inspect(Path(folder) / child)


def command(gate: Table, config: Path, paths: list[str]) -> list[str]:
    if gate["engine"] == "ast-grep":
        return ["ast-grep", "scan", *NO_IGNORE, "--json=stream", "--rule", str(config), *paths]
    return [
        "opengrep",
        "--disable-nosem",
        "--json",
        "--no-rewrite-rule-ids",
        "--config",
        str(config),
        *paths,
    ]


def parse(engine: str, output: str) -> list[Table]:
    if engine == "opengrep":
        payload: Table = json.loads(output)
        if payload.get("errors"):
            raise ConfigError("opengrep scan errors")
        rows = payload.get("results")
    elif output.lstrip().startswith("["):
        rows = json.loads(output)
    else:
        rows = [json.loads(line) for line in output.splitlines() if line.strip()]
    if not isinstance(rows, list):
        raise ConfigError("invalid scan results")
    hits = cast(list[Table], rows)
    for hit in hits:
        if type(hit) is not dict:
            raise ConfigError("invalid engine row")
        if engine == "ast-grep":
            try:
                offset = hit["range"]["byteOffset"]["start"]
            except (KeyError, TypeError) as exc:
                raise ConfigError("invalid engine range") from exc
            if (
                not text(hit.get("file"))
                or type(offset) is not int
                or not isinstance(hit.get("text"), str)
            ):
                raise ConfigError("invalid engine location or text")
        elif not text(hit.get("path")):
            raise ConfigError("invalid engine path")
    return hits


def audit_directives(
    cwd: str, paths: list[str], timeout: float, rules: dict[str, Table], rows: list[Table]
) -> None:
    # scan suppresses even the rule on an inline ignore comment. run -k
    # queries the comment AST directly, without applying scan directives.
    def location(row: Table) -> tuple[str, str, int]:
        return row["ruleId"], row["file"], row["range"]["byteOffset"]["start"]

    for key, rule in rules.items():
        if not rule.get("metadata", {}).get("auditDirectives"):
            continue
        seen = {location(row) for row in rows if row.get("ruleId") == key}
        language = rule["language"]
        kind = "line_comment, block_comment" if language == "Rust" else "comment"
        if language.lower() in ("javascript", "typescript", "tsx"):
            kind = "comment, html_comment"
        result = subprocess.run(
            ["ast-grep", "run", "-l", language, "-k", kind, "--json=stream", *NO_IGNORE, *paths],
            cwd=cwd,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode and not (
            result.returncode == 1 and not result.stdout and not result.stderr
        ):
            raise ConfigError(f"comment audit failed: {result.stderr.strip()}")
        for hit in parse("ast-grep", result.stdout):
            hit["ruleId"] = key
            if re.search("ast-grep-ignore|nosemgrep", hit["text"]) and location(hit) not in seen:
                rows.append(hit)


def execute(root: Path, gate: Table, rules: dict[str, Table]) -> list[Table]:
    paths = [str(local(root, p)) for p in gate["paths"]]
    if not all(Path(p).exists() for p in paths):
        raise ConfigError("missing scan path")
    root = resolved(root)
    targets: list[str] = []
    for path in map(Path, paths):
        if path == root and gate["engine"] == "ast-grep":
            targets.extend(
                str(child) for child in sorted(root.iterdir()) if child.name not in ROOT_EXCLUSIONS
            )
        elif path == root or path.relative_to(root).parts[0] not in ROOT_EXCLUSIONS:
            targets.append(str(path))
    if not targets:
        return []
    paths = targets
    preflight(root, paths, rules)
    with tempfile.TemporaryDirectory() as cwd:
        config = Path(cwd) / "rules.yml"
        if gate["engine"] == "ast-grep":
            (Path(cwd) / "sgconfig.yml").write_text("ruleDirs: []\n")
            source = "\n---\n".join(map(json.dumps, rules.values()))
        else:
            entries: list[Table] = []
            for rule in rules.values():
                item = rule.copy()
                item.pop("note")
                entries.append(item)
            source = json.dumps({"rules": entries})
        config.write_text(source)
        proc = subprocess.run(
            command(gate, config, paths),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=gate["timeout_seconds"],
            check=False,
        )
        if proc.returncode not in (0, 1) or (proc.returncode and not proc.stdout.strip()):
            raise ConfigError(f"{gate['engine']} failed: {proc.stderr.strip()}")
        try:
            rows = parse(gate["engine"], proc.stdout)
        except json.JSONDecodeError as exc:
            if proc.returncode:
                raise ConfigError(f"{gate['engine']} failed: {proc.stderr.strip()}") from exc
            raise
        if proc.returncode and not rows:
            raise ConfigError(f"{gate['engine']} failed: {proc.stderr.strip()}")
        if gate["engine"] == "ast-grep":
            audit_directives(cwd, paths, gate["timeout_seconds"], rules, rows)
        for row in rows:
            for field in ("file", "path"):
                if field in row and Path(row[field]).is_absolute():
                    row[field] = Path(row[field]).relative_to(resolved(root)).as_posix()
        return rows


def check(root: Path, data: Table, frozen: tuple[str, ...], allowed: tuple[str, ...] = ()) -> Table:
    gate = validate(data, root, frozen, allowed)
    digest, rules = ruleset(root, gate, frozen)
    counts = dict.fromkeys(rules, 0)
    violations: list[Table] = []
    suppressions: dict[str, int] = {}
    for hit in execute(root, gate, rules):
        if type(hit) is not dict:
            raise ConfigError("invalid hit")
        key = hit.get("ruleId" if gate["engine"] == "ast-grep" else "check_id")
        if not isinstance(key, str) or key not in rules:
            raise ConfigError("unknown rule hit")
        rule = rules[key]
        counts[key] += 1
        if (
            str(rule.get("severity")).lower() == "info"
            or rule.get("metadata", {}).get("kind") == "ratchet"
        ):
            suppressions[key] = counts[key]
        else:
            violations.append(hit | {"message": rule["message"], "note": rule["note"]})
    unmatched = sorted(k for k, v in counts.items() if not v)
    return {
        "name": gate["name"],
        "rules_digest": digest,
        "matches": counts,
        "unmatched": unmatched,
        "violations": violations,
        "suppressions": suppressions,
        "ok": not violations and (not unmatched or gate["allow_unmatched"]),
    }
