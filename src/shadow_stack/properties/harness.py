"""Typed ITF adapter and live strict replay verifier."""

import json
import os
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from shadow_stack.config import ReplayAdapterConfig
from shadow_stack.replay import ReplayOutcome, run_adapter

from .catalog import PACKS, catalog
from .reference import State

type Transition = Callable[[State, str, str, int], State]


def violation(name: str, p: State, s: State, e: str, n: int) -> str | None:
    if name == "exclusive_lease":
        if s["owner"] not in (1, 2) or s["oldGen"] >= s["gen"]:
            return "invFence"
        if e == "takeover" and not p["dead"] and p != s:
            return "invLive"
        if e == "wrongHead" and p != s:
            return "invHead"
        if e == "takeover" and p["dead"] and (p["owner"] == s["owner"] or s["gen"] != p["gen"] + 1):
            return "invFence"
        if e == "staleWrite" and s["wrote"]:
            return "invWrite"
    elif name == "idempotency_dedup":
        if e == "evict" and p["ttl"] and s != p:
            return "invActive"
        if e in ("submit", "alternate"):
            if not p["ttl"]:
                if s["applied"] != p["applied"] + 1:
                    return "invExpired"
            elif p["payload"] == (1 if e == "submit" else 2):
                if s["applied"] != p["applied"] or s["result"] != p["applied"]:
                    return "invCached"
            elif s["result"] or s["applied"] != p["applied"]:
                return "invConflict"
    elif name == "bounded_drain_quarantine":
        if s["blocked"] and s["active"]:
            return "invIdentity"
        if e == "admit" and p["draining"] and p != s:
            return "invDrain"
        if not s["left"] and s["jobs"]:
            return "invDeadline"
        if e == "tick" and p["left"] > 1 and s["jobs"] != p["jobs"]:
            return "invGrace"
    elif name == "monotonic_conservation":
        if s["frontier"] < p["frontier"]:
            return "invFrontier"
        if s["debit"] + s["credit"] != n:
            return "invSum"
        if min(s["debit"], s["credit"]) < 0:
            return "invBalance"
        if e == "transfer" and p["spent"] and p != s:
            return "invOnce"
    elif name == "review_fsm":
        if e == "authorVote" and s != p:
            return "invAuthor"
        if s["merged"] and not s["a"] == s["b"] == s["head"]:
            return "invFamilies"
        if s["merged"] and s["ci"] != s["head"]:
            return "invGreen"
        if s["retries"] > n or (s["retries"] == n and (not s["parked"] or s["merged"])):
            return "invCap"
    return None


def decode(raw: dict[str, Any]) -> State:
    return {k: int(v["#bigint"]) for k, v in raw.items()}


def main(name: str, transition: Transition, manifest: Path) -> int:
    m = os.getenv("REPLAY_MUTANT", "")
    trace = sys.argv[1] if len(sys.argv) == 2 else ""
    step = 0
    killer = None
    phase = "setup"
    try:
        data = tomllib.loads(manifest.read_text())
        if data["name"] != name or name not in catalog():
            raise ValueError("Wrong pack manifest")
        if m and m not in data["expected_kills"]:
            raise ValueError("Unknown mutant")
        limit = int(next(iter(data["parameters"].values()))["default"])
        states = json.loads(Path(trace).read_text())["states"]
        if len(states) < 2:
            raise ValueError("Empty trace")
        prefix = "spec::model::"
        current = decode(states[0][prefix + "s"])
        for step, row in enumerate(states[1:], 1):
            e = row[prefix + "event"]
            if e not in data["actions"] or decode(row[prefix + "prev"]) != current:
                raise ValueError(f"Invalid transition at {step}")
            expected = decode(row[prefix + "s"])
            if violation(name, current, expected, e, limit):
                raise ValueError("Invalid model state")
            observed = transition(current.copy(), e, m, limit)
            killer = violation(name, current, observed, e, limit)
            if killer or observed != expected:
                killer = killer or "state_mismatch"
                break
            current = observed
        phase = "verdict"
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
    sys.stdout.write(
        json.dumps(
            dict(
                ss_verdict=1,
                phase=phase,
                mutant=m,
                killed_by=killer,
                trace=trace,
                step=step,
                timed_out=False,
            )
        )
        + "\n"
    )
    return 2 if phase == "setup" else int(killer is not None)


def verify(name: str, *, unknown: bool = False) -> ReplayOutcome:
    data = catalog()[name]
    folder = PACKS / name
    spec = str(folder / "spec.qnt")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        trace = root / "trace.itf.json"
        for command in (
            ["typecheck", spec],
            ["test", spec, "--backend=typescript"],
            [
                "run",
                spec,
                "--backend=typescript",
                "--invariant=inv",
                "--max-samples=1",
                f"--max-steps={data['witness_steps']}",
                f"--out-itf={trace}",
            ],
        ):
            result = subprocess.run(
                ["quint", *command], cwd=root, capture_output=True, text=True, timeout=90
            )
            if result.returncode:
                raise ValueError(result.stderr + result.stdout)
        # Quint qualifies imported variables. Preserve them and expose replay's action alias.
        raw = json.loads(trace.read_text())
        for row in raw["states"]:
            row["#meta"]["action"] = row["spec::model::event"]
        trace.write_text(json.dumps(raw))
        kills = (
            {"unknown": ("invUnknown",)}
            if unknown
            else {m: (i,) for m, i in data["expected_kills"].items()}
        )
        return run_adapter(
            root,
            ReplayAdapterConfig(
                name,
                trace.name,
                (sys.executable, str(folder / data["template"])),
                strict_kills=True,
                expected_kills=kills,
                declared_actions=tuple(data["actions"]),
            ),
        )
