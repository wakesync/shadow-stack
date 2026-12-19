"""Bound run receipts, atomic publication and UTC waiver records."""

import json
import math
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from shadow_stack.cache import digest
from shadow_stack.config import ConfigError, ShadowStackConfig, canonical_json

Record = dict[str, Any]
SCHEMA: Record = json.loads(
    Path(__file__).with_name("schemas").joinpath("receipt-v2.json").read_text()
)


def validate(value: Any, rule: Record = SCHEMA) -> None:
    """Validate the closed subset of JSON Schema used by our bundled schema."""
    if "$ref" in rule:
        rule = SCHEMA["$defs"][rule["$ref"].split("/")[-1]]
    types = {
        "array": (list,),
        "object": (dict,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
        "string": (str,),
    }
    if (
        type(value) not in types[rule["type"]]
        or value not in rule.get("enum", [value])
        or value != rule.get("const", value)
    ):
        raise ValueError("schema: invalid value")
    if "minimum" in rule and (not math.isfinite(value) or value < rule["minimum"]):
        raise ValueError("schema: invalid count or duration")
    if "pattern" in rule and not re.fullmatch(rule["pattern"], value):
        raise ValueError("schema: invalid digest")
    if rule["type"] == "array":
        for item in cast(list[Any], value):
            validate(item, rule["items"])
    if rule["type"] == "object":
        if set(rule.get("required", [])) - set(value):
            raise ValueError("schema: missing fields")
        for key, item in cast(Record, value).items():
            child = rule.get("properties", {}).get(key, rule["additionalProperties"])
            if not child:
                raise ValueError(f"schema: unexpected {key}")
            validate(item, child)


def subject(cfg: ShadowStackConfig) -> Record:
    def git(*args: str) -> str:
        result = subprocess.run(
            ["git", *args], cwd=cfg.root, capture_output=True, text=True, timeout=10, check=True
        )
        return result.stdout.strip()

    try:
        head = git("rev-parse", "HEAD")
        tree = git("rev-parse", "HEAD^{tree}")
        dirty = bool(git("status", "--porcelain"))
        base = git("rev-list", "--parents", "-n", "1", "HEAD").split()
        return dict(
            repo=cfg.project_name,
            base_sha=base[1] if len(base) > 1 else head,
            head_sha=head,
            tree_sha=tree,
            dirty=dirty,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return dict(repo=cfg.project_name, base_sha="", head_sha="", tree_sha="", dirty=True)


def publish(path: Path, data: Record, *, immutable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write((canonical_json(data) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            if immutable:
                # link is atomic and cannot replace an existing run, even under races.
                os.link(tmp, path)
                tmp.unlink()
                tmp.symlink_to(path.name)
                os.replace(tmp, path.parent / "latest.json")
            else:
                os.replace(tmp, path)
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def safe_name(name: str) -> str:
    if len(name.encode()) <= 60 and re.fullmatch(r"[\w.-]+", name) and name not in (".", ".."):
        return name
    return "~" + digest(name)[:32]


def waiver_path(root: Path, name: str) -> Path:
    path = root / ".runs" / "waivers" / f"{safe_name(name)}.json"
    if path.resolve() != path.absolute():
        raise ConfigError("unsafe waiver path")
    return path


def expired(record: Record) -> bool:
    validate(record, SCHEMA["$defs"]["waiver"])
    stamp = datetime.fromisoformat(record["expires"])
    if stamp.utcoffset() != timedelta() or not record["reason"].strip():
        raise ConfigError("waiver needs a reason and UTC timestamp")
    return stamp <= datetime.now(UTC)


def read_waiver(root: Path, name: str) -> Record | None:
    path = waiver_path(root, name)
    if not path.exists():
        return None
    record: Record = json.loads(path.read_text())
    expired(record)
    if record["gate"] != name:
        raise ConfigError("waiver gate mismatch")
    return record


def write_receipt(path: Path, data: Record) -> None:
    data["receipt_digest"] = digest({k: v for k, v in data.items() if k != "receipt_digest"})
    validate(data)
    publish(path, data, immutable=True)


def passing_gate(gate: Record) -> bool:
    """Check pass semantics after validating the command schema."""
    return (
        gate.get("verdict") == "PASSED"
        and gate.get("ok") is True
        and gate.get("tree_clean") is True
        and gate.get("status") in ("PASSED", "CACHED")
        and (gate["status"] != "CACHED" or gate.get("cache_hit") is True)
        and type(gate.get("exit")) is int
        and gate["exit"] == 0
        and gate.get("waivers", []) == []
        and "error" not in gate
        and bool(gate["commands"])
        and all(c["returncode"] == 0 and not c["timed_out"] for c in gate["commands"])
    )


def _verify(
    receipt_path: Path | str | Record,
    require_full: bool = True,
    *,
    integrity_only: bool = False,
    required_targets: list[str] | None = None,
) -> tuple[bool, list[str]]:
    try:
        raw: Any = (
            json.loads(Path(receipt_path).read_text())
            if isinstance(receipt_path, (Path, str))
            else receipt_path
        )
        if not isinstance(raw, dict):
            return False, ["invalid receipt"]
        data = cast(Record, raw)
        if data.get("schema_version") != 2:
            return False, ["unbound"]
        validate(data)
        errors: list[str] = []
        if (
            digest({k: v for k, v in data.items() if k != "receipt_digest"})
            != data["receipt_digest"]
        ):
            errors.append("receipt digest mismatch")
        names = [g["gate"] for g in data["gates"]]
        empty_failure = (
            integrity_only
            and data["verdict"] == "INFRA_FAIL"
            and isinstance(data.get("error"), str)
            and data["error"].strip()
        )
        if (
            (not names and not empty_failure)
            or not all(names)
            or names != data["expected_targets"]
            or len(set(names)) != len(names)
        ):
            errors.append("invalid gate manifest")
        waived = {w["gate"] for w in data["waivers"]}
        waiver_gates = {
            g["gate"] for g in data["gates"] if g.get("error") in ("WAIVED", "expired waiver")
        }
        if waived != waiver_gates or len(waived) != len(data["waivers"]):
            errors.append("inconsistent waivers")
        expected = "PASSED" if names else "INFRA_FAIL"
        for gate in data["gates"]:
            verdict = gate["verdict"]
            if verdict == "PASSED":
                if not passing_gate(gate) or gate["gate"] in waived:
                    errors.append("nonpassing gate: " + gate["gate"])
            else:
                if expected == "PASSED" or verdict == "INFRA_FAIL":
                    expected = verdict
                status = (
                    "WAIVED"
                    if verdict == "FAILED"
                    and gate["gate"] in waived
                    and gate.get("error") == "WAIVED"
                    else verdict
                )
                if gate["ok"] or gate["status"] != status or not gate["exit"]:
                    errors.append("nonpassing gate: " + gate["gate"])
        if (
            data["verdict"] != expected
            or data["ok"] != (expected == "PASSED")
            or not waived.issubset(names)
            or (expected == "PASSED" and (waived or "error" in data))
        ):
            errors.append("inconsistent receipt verdict")
        if integrity_only:
            return not errors, errors
        binding = data["subject"]
        if binding["dirty"] is not False:
            errors.append("dirty subject")
        if not binding["head_sha"].strip() or not binding["tree_sha"].strip():
            errors.append("unbound")
        if require_full and (data["targeted"] or data["requested_targets"]):
            errors.append("targeted run")
        missing = [n for n in required_targets or [] if n not in names]
        if missing:
            errors.append(f"Receipt missing required targets: {missing}")
        if any(expired(w) for w in data["waivers"]):
            errors.append("expired waiver")
        if data["waivers"] or not data["ok"] or data["verdict"] != "PASSED":
            errors.append("not a passing run")
        return not errors, errors
    except (OSError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        return False, [str(exc)]


def verify_integrity(receipt: Path | str | Record) -> tuple[bool, list[str]]:
    """Check publication integrity, not whether the run passed."""
    return _verify(receipt, integrity_only=True)


def verify_pass(
    receipt: Path | str | Record, *, required_targets: list[str] | None = None
) -> tuple[bool, list[str]]:
    return _verify(receipt, required_targets=required_targets)


def verify_receipt(
    receipt_path: Path | str | Record,
    require_full: bool = True,
    *,
    require_clean: bool = True,
    required_targets: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Compatibility entry point. require_clean=False cannot weaken pass verification."""
    return _verify(receipt_path, require_full, required_targets=required_targets)
