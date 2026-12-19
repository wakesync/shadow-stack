"""Shared helpers for ITF trace replay adapters.

Provides ITF value decoding, a mismatch exception, source-level mutant loading,
and the baseline / REPLAY_MUTANT=1 driver used by every adapter.

Mutants are produced by rewriting the source text of the real implementation
module and executing the result as a separate in-memory module. Nothing is
written to disk and the imported implementation is left untouched.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import types
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast


class ReplayMismatch(AssertionError):
    """The implementation diverged from the model at a specific trace state."""


class AttributedMismatch(ReplayMismatch):
    def __init__(self, invariant: str, step: int, message: str) -> None:
        super().__init__(message)
        self.invariant = invariant
        self.step = step


def witness(ok: bool, invariant: str, step: int, message: str) -> None:
    if not ok:
        raise AttributedMismatch(invariant, step, message)


class MutantNotApplied(RuntimeError):
    """A mutant's source anchor was not found, so no mutation took place."""


@dataclass(frozen=True)
class Mutant:
    """One source-level mutation of an implementation module.

    Each replacement is (old, new, expected_occurrences). The mutant only
    applies when every anchor occurs exactly the expected number of times.
    """

    name: str
    description: str
    module: str
    replacements: tuple[tuple[str, str, int], ...]


def check(condition: bool, message: str) -> None:
    """Raise ReplayMismatch unless the replayed condition holds."""
    if not condition:
        raise ReplayMismatch(message)


def decode_itf(value: Any) -> Any:
    """Decode an ITF JSON value into plain Python values.

    Sets become frozensets, maps become dicts, tuples become tuples, and big
    integers become ints. Records stay dicts and lists stay lists.
    """
    if isinstance(value, list):
        return [decode_itf(item) for item in cast(list[Any], value)]
    if not isinstance(value, dict):
        return value
    obj = cast(dict[str, Any], value)
    if "#bigint" in obj:
        return int(obj["#bigint"])
    if "#set" in obj:
        return frozenset(_hashable(decode_itf(item)) for item in obj["#set"])
    if "#tup" in obj:
        return tuple(decode_itf(item) for item in obj["#tup"])
    if "#map" in obj:
        return {_hashable(decode_itf(k)): decode_itf(v) for k, v in obj["#map"]}
    return {key: decode_itf(item) for key, item in obj.items()}


def _hashable(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return tuple(_hashable(item) for item in cast(list[Any], value))
    if isinstance(value, dict):
        items = cast(dict[Any, Any], value).items()
        return tuple(sorted((str(k), _hashable(v)) for k, v in items))
    return value


def load_states(trace_path: Path, required_vars: Sequence[str]) -> list[dict[str, Any]]:
    """Load and decode the states of an ITF trace, checking it is usable."""
    data: Any = json.loads(trace_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ReplayMismatch(f"{trace_path.name}: ITF root is not an object")
    raw_states = cast(dict[str, Any], data).get("states")
    if not isinstance(raw_states, list) or len(cast(list[Any], raw_states)) < 2:
        raise ReplayMismatch(f"{trace_path.name}: trace needs an initial state and one step")
    states: list[dict[str, Any]] = []
    for idx, raw in enumerate(cast(list[Any], raw_states)):
        if not isinstance(raw, dict):
            raise ReplayMismatch(f"{trace_path.name}: state {idx} is not an object")
        state = cast(dict[str, Any], decode_itf(raw))
        missing = [name for name in required_vars if name not in state]
        if missing:
            raise ReplayMismatch(f"{trace_path.name}: state {idx} is missing variables {missing}")
        states.append(state)
    return states


def load_mutant_module(mutant: Mutant) -> types.ModuleType:
    """Return an in-memory copy of `mutant.module` with the mutation applied."""
    spec = importlib.util.find_spec(mutant.module)
    if spec is None or spec.origin is None:
        raise MutantNotApplied(f"cannot locate source for module {mutant.module}")
    source = Path(spec.origin).read_text(encoding="utf-8")
    for old, new, expected in mutant.replacements:
        found = source.count(old)
        if found != expected or old == new:
            raise MutantNotApplied(
                f"anchor for mutant '{mutant.name}' occurs {found} time(s), expected {expected}"
            )
        source = source.replace(old, new)
    alias = f"_replay_mutant_{mutant.module.replace('.', '_')}_{mutant.name.replace('-', '_')}"
    module = types.ModuleType(alias)
    module.__file__ = spec.origin
    sys.modules[alias] = module
    try:
        exec(compile(source, spec.origin, "exec", dont_inherit=True), module.__dict__)
    except Exception as exc:
        del sys.modules[alias]
        raise MutantNotApplied(f"mutant '{mutant.name}' does not import: {exc!r}") from exc
    return module


def run_adapter_main(
    argv: Sequence[str],
    *,
    script: str,
    replay: Callable[[Path, types.ModuleType | None], None],
    mutants: Sequence[Mutant],
) -> int:
    """Drive one adapter.

    Baseline: exit 0 when the real implementation follows the trace, 1 otherwise.
    REPLAY_MUTANT=1: exit 1 only when every mutant was applied and then caught
    by a replay mismatch. A mutant that survives, cannot be applied, or dies for
    an unrelated reason leaves the exit code at 0, which the replay gate reports
    as a surviving mutant.
    """
    if len(argv) != 2:
        print(f"usage: {script} <trace.itf.json>", file=sys.stderr)
        return 2
    trace_path = Path(argv[1])

    if os.environ.get("REPLAY_MUTANT") != "1":
        try:
            replay(trace_path, None)
        except ReplayMismatch as exc:
            print(f"replay mismatch: {exc}", file=sys.stderr)
            return 1
        print(f"replay ok: {trace_path.name}")
        return 0

    if not mutants:
        print("no mutants defined: mutant check is vacuous", file=sys.stderr)
        return 0
    survivors: list[str] = []
    for mutant in mutants:
        try:
            module = load_mutant_module(mutant)
        except MutantNotApplied as exc:
            survivors.append(f"{mutant.name} (not applied: {exc})")
            continue
        try:
            replay(trace_path, module)
        except ReplayMismatch as exc:
            print(f"mutant killed: {mutant.name}: {str(exc)[:160]}", file=sys.stderr)
        except Exception as exc:
            survivors.append(f"{mutant.name} (crashed instead of mismatching: {exc!r})")
        else:
            survivors.append(f"{mutant.name} (survived: {mutant.description})")
    if survivors:
        for item in survivors:
            print(f"mutant NOT killed: {item}")
        return 0
    print(f"all {len(mutants)} mutants killed", file=sys.stderr)
    return 1
