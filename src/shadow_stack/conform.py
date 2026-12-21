"""Project scalar JSONL events and replay each edge as a Quint test."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import ConfigError, load_config
from shadow_stack.packs.quint import (
    Table,
    block,
    declarations,
    execute,
    expand,
    invariant,
    module_end,
    quint_env,
    safe,
    split,
    temporary_model,
    unwrap,
)


def rules(raw: list[Table], root: Path = Path(".")) -> list[Table]:
    names: set[str] = set()
    for r in raw:
        required = {"name", "logs", "spec", "projection"}
        if (
            not isinstance(cast(object, r), dict)
            or r.keys() - required - {"command", "require_nonempty"}
            or any(not isinstance(r.get(k), str) or not r[k].strip() for k in required)
        ):
            raise ConfigError("invalid conform fields")
        if r["name"] in names or type(r.get("require_nonempty", True)) is not bool:
            raise ConfigError("duplicate name or invalid require_nonempty")
        names.add(r["name"])
        for k in required - {"name"}:
            safe(root, r[k])
        if not r["spec"].endswith(".qnt") or not r["projection"].endswith(".toml"):
            raise ConfigError("invalid spec or projection")
        if "command" in r and (
            not isinstance(r["command"], list)
            or not r["command"]
            or not all(isinstance(a, str) and a.strip() for a in cast(list[Any], r["command"]))
        ):
            raise ConfigError("invalid command")
    return raw


def scalar(event: Table, mapping: Any) -> str | int | bool:
    field = mapping if isinstance(mapping, str) else mapping["field"]
    value = event[field]
    kind = None if isinstance(mapping, str) else mapping.get("type")
    if kind == "int" and isinstance(value, str):
        if not re.fullmatch(r"0|-?[1-9][0-9]*", value):
            raise ValueError("invalid integer")
        value = int(value)
    if type(value) not in (str, int, bool) or (kind and type(value).__name__ != kind):
        raise ValueError(f"invalid field {field}")
    return value


def replay(
    spec: Path, source: str, states: list[Table], ds: dict[str, dict[str, list[str]]]
) -> None:
    """Rehydrate the prior ITF state; test the named edge, dispatcher and each invariant."""
    action = states[-1]["mbt::actionTaken"]
    if (len(states) == 1) != (action == "init"):
        raise ValueError("invalid transition " + action)
    invs = [k for k in (ds["val"] | ds["def"]) if invariant(k)]
    if not invs:
        raise ValueError("missing invariant")

    def state_expr(state: Table, assignment: bool) -> str:
        terms: list[str] = []
        for k in ds["var"]:
            v = state[k]
            if isinstance(v, str):
                if re.search(r'["\\\x00-\x1f\x7f]', v):
                    raise ValueError("unsafe Quint string")
                literal = f'"{v}"'
            elif isinstance(v, dict):
                literal = cast(Table, v)["#bigint"]
                if not re.fullmatch(r"0|-?[1-9][0-9]*", literal):
                    raise ValueError("invalid bigint")
            elif isinstance(v, bool):
                literal = json.dumps(v)
            else:
                raise ValueError("invalid scalar")
            terms.append(f"{k}' = {literal}" if assignment else f"{k} == {literal}")
        return "all { " + ", ".join(terms) + " }" if assignment else " and ".join(terms)

    tests: dict[str, str] = {}
    expected = state_expr(states[-1], False)
    if action not in ds["action"] or action == "step":
        raise ValueError("invalid concrete action")
    if len(states) > 1:
        dispatcher = unwrap(ds["action"]["step"])
        choices = split(dispatcher[2:-1], ",") if block(dispatcher, ("any",)) else [dispatcher]
        if [action] not in [unwrap(p) for p in choices]:
            raise ValueError("transition outside step: " + action)
        start = f"({state_expr(states[-2], True)}).then({action})"
    else:
        start = action
    tests["transition " + action] = f"{start}.expect({expected})"
    for inv in invs:
        tests["invariant " + inv] = f"({state_expr(states[-1], True)}).expect({inv})"
    runs = {f"ssReplay{i}Test": label for i, label in enumerate(tests)}
    body = "\n".join(f"run {name} = {tests[label]}" for name, label in runs.items())
    with tempfile.TemporaryDirectory() as tmp:
        model = temporary_model(
            spec, Path(tmp), source[: module_end(source)] + "\n" + body + "\n}\n"
        )
        proc = subprocess.run(
            [
                "quint",
                "test",
                str(model),
                "--backend=typescript",
                "--seed=1",
                "--match=^ssReplay[0-9]+Test$",
            ],
            env=quint_env(),
            capture_output=True,
            text=True,
            timeout=180,
        )
        for name, label in runs.items():
            if f"{name} failed" in proc.stdout:
                raise ValueError(label + " failed")
        if proc.returncode or any(f"{name} passed" not in proc.stdout for name in runs):
            raise ValueError("Quint replay unavailable for " + action)


def reject_constant(value: str) -> None:
    raise ValueError("invalid JSON constant: " + value)


def unique_fields(pairs: list[tuple[str, Any]]) -> Table:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate event field")
    return result


def check(
    root: Path, r: Table, lock_name: str = "verify/contracts.lock", require_lock: bool = False
) -> Table:
    result: Table = {"name": r["name"], "ok": False, "records": 0}
    try:
        rules([r], root)
        spec = safe(root, r["spec"]).resolve()
        source = spec.read_text()
        ds = declarations(source, spec if "command" not in r else None)
        data = safe(root, r["projection"]).read_bytes()
        result["projection_sha256"] = hashlib.sha256(data).hexdigest()
        lock = safe(root, lock_name)
        if require_lock or lock.exists() or lock_name != "verify/contracts.lock":
            raw = json.loads(
                safe(root, lock_name + ".projections.json").read_bytes(),
                object_pairs_hook=unique_fields,
            )
            pins = cast(Table, raw)
            if not (
                isinstance(raw, dict)
                and set(pins) == {"lock_sha256", "projections"}
                and isinstance(pins["lock_sha256"], str)
                and re.fullmatch("[0-9a-f]{64}", pins["lock_sha256"])
                and isinstance(pins["projections"], dict)
                and all(
                    k and isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
                    for k, v in cast(Table, pins["projections"]).items()
                )
            ):
                raise ConfigError("invalid projection lock schema")
            if (
                pins["lock_sha256"] != hashlib.sha256(lock.read_bytes()).hexdigest()
                or cast(Table, pins["projections"]).get(r["projection"])
                != result["projection_sha256"]
            ):
                raise ValueError("projection lock mismatch")
            result["projection_locked"] = True
        if "command" not in r:
            result["replay"] = (
                "direct step alias or any member; concrete action sampled once (seed 1)"
            )
        proj = tomllib.loads(data.decode())
        state = cast(Table, proj.get("state", {}))
        if (
            set(proj) != {"action", "state"}
            or not isinstance(proj["action"], str)
            or not proj["action"].strip()
            or not isinstance(proj.get("state"), dict)
            or not state
            or set(state) != set(ds["var"])
        ):
            raise ValueError("invalid projection fields")
        for m in state.values():
            if isinstance(m, str) and m.strip():
                continue
            if (
                not isinstance(m, dict)
                or set(cast(Table, m)) - {"field", "type"}
                or not isinstance(cast(Table, m).get("field"), str)
                or not cast(Table, m)["field"].strip()
                or cast(Table, m).get("type") not in ("int", "str", "bool")
            ):
                raise ValueError("invalid projection mapping")
        for path in expand(root, r["logs"]):
            result.pop("line", None)
            result.pop("step", None)
            rel = str(path.relative_to(root))
            result["log"] = rel
            states: list[Table] = []
            for i, line in enumerate(safe(root, rel).read_text().splitlines()):
                result.update(step=i, line=i + 1)
                raw_event = json.loads(
                    line, parse_constant=reject_constant, object_pairs_hook=unique_fields
                )
                if not isinstance(raw_event, dict):
                    raise ValueError("expected JSON object")
                event = cast(Table, raw_event)
                action = event[proj["action"]]
                if not isinstance(action, str) or action == "step" or action not in ds["action"]:
                    raise ValueError("invalid action")
                current = {k: scalar(event, v) for k, v in state.items()}
                states.append(
                    {
                        "#meta": {"index": i},
                        "mbt::actionTaken": action,
                        **{
                            k: {"#bigint": str(v)} if type(v) is int else v
                            for k, v in current.items()
                        },
                    }
                )
                if "command" in r:
                    with tempfile.TemporaryDirectory() as tmp:
                        trace = Path(tmp) / "trace.itf.json"
                        trace.write_text(
                            json.dumps(
                                {
                                    "#meta": {"format": "ITF"},
                                    "vars": [*state, "mbt::actionTaken"],
                                    "states": states,
                                },
                                sort_keys=True,
                            )
                        )
                        execute([*r["command"], str(spec), str(trace)])
                else:
                    replay(spec, source, states, ds)
                result["records"] += 1
            if not states and r.get("require_nonempty", True):
                raise ValueError("empty log")
        if not result["records"] and r.get("require_nonempty", True):
            raise ValueError("no records")
        result["ok"] = True
    except (ValueError, TypeError, KeyError, IndexError, OSError, subprocess.TimeoutExpired) as exc:
        result["error"] = str(exc)
    return result


def parser(sub: Any) -> None:
    p = sub.add_parser("conform")
    p.add_argument("action", choices=["check"])
    p.add_argument("--name")
    p.add_argument("--json", action="store_true")


def handle(args: argparse.Namespace, root: Path) -> int:
    cfg = load_config(root, Path(args.config).resolve() if args.config else None)
    configured = "contracts" in tomllib.loads(cfg.config_path.read_text())
    rows = [
        check(root, r, cfg.sections["contracts"].lock_file, configured)
        for r in cfg.sections["conform"]
        if args.name is None or args.name == r["name"]
    ]
    ok = bool(rows) and all(row["ok"] for row in rows)
    sys.stdout.write(json.dumps(dict(ok=ok, checks=rows), sort_keys=True) + "\n")
    return int(not ok)
