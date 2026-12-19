#!/usr/bin/env python3
"""ITF trace replay adapter for specs/review_lifecycle.qnt.

Drives the real shadow_stack.review_fsm.advance across every modeled action
(BUILDER, REVIEW, FOLLOWUP, CI_GREEN, SPAWN_FIX, REWRITE, SPLIT, PARK,
SLA_EXPIRE, MERGE, and NEW_PR) and verifies all 5 core invariants plus
inv_no_stranded_head and exact state equality at every step.

When REPLAY_MUTANT=1, applies each source-level mutant in memory, verifies
that every mutant is killed by the trace, emits an `ss_verdict` JSON line on
each kill, and exits 1 only when all mutants are killed.
"""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path
from typing import Any

from replay_support import (
    Mutant,
    ReplayMismatch,
    check,
    load_mutant_module,
    load_states,
)
from shadow_stack import review_fsm

_MODULE = "shadow_stack.review_fsm"

MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        name="p2-cap",
        description="allow one extra P2 point-patch fix beyond p2_fix_cap",
        module=_MODULE,
        replacements=(
            (
                "s.fixes < limits.p2_fix_cap[s.kind]",
                "s.fixes <= limits.p2_fix_cap[s.kind]",
                1,
            ),
        ),
    ),
    Mutant(
        name="attrition-point-patch",
        description="allow point-patch fix on streak == 2 attrition",
        module=_MODULE,
        replacements=(
            (
                "return s.streak < 2 and",
                "return s.streak <= 2 and",
                1,
            ),
        ),
    ),
    Mutant(
        name="unsafe-merge",
        description="allow merge readiness with only one reviewer family",
        module=_MODULE,
        replacements=(
            (
                "and len(set(self.families)) >= 2",
                "and len(set(self.families)) >= 1",
                1,
            ),
        ),
    ),
    Mutant(
        name="parked-alert",
        description="emit alert while parked within human SLA",
        module=_MODULE,
        replacements=(
            (
                '            phase="PARKED_ON_HUMAN",\n'
                "            reason=reason.strip(),\n"
                "            parked_at=now,\n"
                "            alert=False,\n",
                '            phase="PARKED_ON_HUMAN",\n'
                "            reason=reason.strip(),\n"
                "            parked_at=now,\n"
                "            alert=True,\n",
                1,
            ),
        ),
    ),
)


class InvariantFailure(ReplayMismatch):
    def __init__(self, step: int, invariant: str):
        super().__init__(f"state {step}: {invariant}")
        self.step = step
        self.invariant = invariant


def _check_invariants(
    s: Any,
    *,
    event: str,
    prev_budget: int,
    prior_streak: int,
    limits: Any,
    idx: int,
) -> None:
    def require(condition: bool, invariant: str) -> None:
        if not condition:
            raise InvariantFailure(idx, invariant)

    p2_cap = limits.p2_fix_cap[s.kind]
    if s.phase in ("READY_TO_MERGE", "MERGED"):
        require(
            bool(s.author)
            and len(set(s.families)) >= 2
            and s.author not in s.families
            and s.ci is True
            and s.p0 == 0
            and s.p1 == 0
            and (s.p2 == 0 or bool(s.followup.strip())),
            "inv_safe_merge",
        )
    require(
        s.fixes <= p2_cap
        and not (s.phase == "FIX_REQUIRED" and s.p0 == 0 and s.p1 == 0 and s.fixes >= p2_cap),
        "inv_no_p2_doom_loop",
    )
    require(
        (event != "SPAWN_FIX" or prior_streak < 2) and (s.phase != "FIX_REQUIRED" or s.streak < 2),
        "inv_no_point_patch_on_attrition",
    )
    require(
        s.budget >= 0
        and (
            s.budget == prev_budget
            if event == "SLA_EXPIRE"
            else event in ("init", "NEW_PR") or s.budget < prev_budget
        ),
        "inv_strict_progress",
    )
    require(
        (s.phase != "PARKED_ON_HUMAN" or s.alert is False)
        and (s.phase != "ESCALATED" or s.alert is True),
        "inv_parked_not_alerting",
    )
    require(
        (s.phase != "PARKED_ON_HUMAN" or not s.sla_expired)
        and not (
            s.phase == "AWAITING_REVIEW" and len(s.families) == 0 and s.rounds >= limits.max_rounds
        ),
        "inv_no_stranded_head",
    )


def replay(path: Path, mutant: types.ModuleType | None) -> None:
    impl = mutant or review_fsm
    limits = impl.Limits()
    states = load_states(path, ["s"])
    s: Any = None
    prev_budget = limits.initial_budget + 1
    prior_streak = 0

    for i, row in enumerate(states):
        m = row["s"]
        event = str(m["event"])
        if i == 0:
            check(event == "init", "expected init")
            s = impl.State(head=f"pr-{m['prId']}-0", kind=str(m["kind"]), author="")
            prev_budget = limits.initial_budget + 1
            prior_streak = 0
        elif event == "NEW_PR":
            s = impl.State(head=f"pr-{m['prId']}-{i}", kind=str(m["kind"]), author="")
            prev_budget = limits.initial_budget + 1
            prior_streak = 0
        else:
            prev_budget = s.budget
            prior_streak = s.streak
            if event == "BUILDER":
                s = impl.advance(s, "BUILDER", limits, family=str(m["lastFamily"]))
            elif event == "REVIEW":
                sev = str(m["lastSev"])
                findings = (
                    [] if sev == "CLEAN" else [{"file": str(m["lastModule"]), "severity": sev}]
                )
                s = impl.advance(
                    s, "REVIEW", limits, family=str(m["lastFamily"]), findings=findings
                )
            elif event == "FOLLOWUP":
                s = impl.advance(s, "FOLLOWUP", limits, reason="issue-1")
            elif event == "CI_GREEN":
                s = impl.advance(s, "CI_GREEN", limits)
            elif event in ("SPAWN_FIX", "REWRITE"):
                s = impl.advance(s, event, limits, head=f"pr-{m['prId']}-{i}")
            elif event == "SPLIT":
                s = impl.advance(s, "SPLIT", limits)
            elif event == "PARK":
                s = impl.advance(s, "PARK", limits, reason="human", now=100.0)
            elif event == "SLA_EXPIRE":
                s = impl.advance(
                    s,
                    "SLA_EXPIRE",
                    limits,
                    now=100.0 + limits.parked_sla_hours * 3600.0,
                )
            elif event == "MERGE":
                s = impl.advance(s, "MERGE", limits)
            else:
                raise ReplayMismatch(f"state {i}: unknown model event {event!r}")

        _check_invariants(
            s,
            event=event,
            prev_budget=prev_budget,
            prior_streak=prior_streak,
            limits=limits,
            idx=i,
        )
        for key in (
            "phase",
            "author",
            "budget",
            "rounds",
            "fixes",
            "rewrites",
            "p0",
            "p1",
            "p2",
            "streak",
            "ci",
            "followup",
            "signal",
            "alert",
        ):
            check(
                getattr(s, key) == m[key],
                f"state {i} ({event}): {key} mismatch: impl={getattr(s, key)!r} model={m[key]!r}",
            )
        check(
            s.module == m["targetMod"],
            f"state {i} ({event}): module mismatch: impl={s.module!r} model={m['targetMod']!r}",
        )
        check(
            s.sla_expired == m["slaExpired"],
            f"state {i} ({event}): sla_expired mismatch",
        )
        check(
            frozenset(s.families) == m["families"],
            f"state {i} ({event}): families mismatch: impl={s.families!r} model={m['families']!r}",
        )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    mode = os.getenv("REPLAY_MUTANT", "")
    trace = args[1] if len(args) == 2 else ""
    record: dict[str, Any] = dict(
        ss_verdict=1,
        phase="setup",
        mutant=mode,
        trace=trace,
        step=0,
        timed_out=False,
        killed_by=None,
    )
    try:
        if not trace:
            raise ValueError("expected a trace path")
        replay(Path(trace), None)
        if mode in ("", "0"):
            return 0
        selected = [m for m in MUTANTS if mode in ("1", m.name)]
        if not selected:
            raise ValueError("unknown mutant")
        killed = 0
        for mutant in selected:
            record.update(mutant=mutant.name, step=0, killed_by=None)
            module = load_mutant_module(mutant)
            try:
                replay(Path(trace), module)
            except InvariantFailure as exc:
                record.update(step=exc.step, killed_by=exc.invariant)
                killed += 1
            print(json.dumps(dict(record, phase="verdict")))
        return int(killed == len(selected))
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        if mode:
            print(json.dumps(record))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
