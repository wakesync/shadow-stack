"""Review transitions. Each successful action consumes one unit of budget."""

from dataclasses import dataclass, field, replace
from typing import Any


@dataclass(frozen=True)
class Limits:
    state_file: str = ".runs/review-loop/state.json"
    max_rounds: int = 4
    p2_fix_cap: dict[str, int] = field(default_factory=lambda: {"product": 2, "tooling_or_test": 1})
    max_rewrites: int = 1
    max_timeouts: int = 2
    max_ci_rebases: int = 2
    initial_budget: int = 18
    escalate_after_round: int = 2
    parked_sla_hours: int = 24


@dataclass(frozen=True)
class State:
    head: str
    kind: str
    author: str
    budget: int = 18
    phase: str = "AWAITING_REVIEW"
    families: list[str] = field(default_factory=list[str])
    p0: int = 0
    p1: int = 0
    p2: int = 0
    fixes: int = 0
    rounds: int = 0
    rewrites: int = 0
    rebases: int = 0
    timeouts: int = 0
    failed_brief: str = ""
    module: str = ""
    streak: int = 0
    ci: bool = False
    followup: str = ""
    reason: str = ""
    parked_at: float = 0
    signal: str = ""

    def safe(self) -> bool:
        return bool(
            self.ci
            and self.author
            and self.author not in self.families
            and len(set(self.families)) >= 2
            and not (self.p0 or self.p1)
            and (not self.p2 or self.followup.strip())
        )


class CircuitOpen(ValueError):
    pass


def can_fix(s: State, limits: Limits) -> bool:
    return s.streak < 2 and (s.p0 + s.p1 > 0 or s.fixes < limits.p2_fix_cap[s.kind])


def advance(
    s: State,
    action: str,
    limits: Limits = Limits(),
    *,
    head: str = "",
    family: str = "",
    findings: list[dict[str, Any]] | None = None,
    brief: str = "",
    reason: str = "",
    now: float = 0,
) -> State:
    if s.budget <= 0 or s.phase in ("MERGED", "ESCALATED", "PARKED_ON_HUMAN"):
        raise CircuitOpen(s.phase)
    n = replace(s, budget=s.budget - 1, signal="")
    if action == "PARK" and reason.strip():
        return replace(n, phase="PARKED_ON_HUMAN", reason=reason, parked_at=now)
    if action == "MERGE" and s.safe() and s.phase == "READY_TO_MERGE":
        return replace(n, phase="MERGED")
    if action == "BUILDER" and not s.author and family and s.phase == "AWAITING_REVIEW":
        n = replace(n, author=family)
    elif (
        action == "REVIEW"
        and s.phase == "AWAITING_REVIEW"
        and s.rounds < limits.max_rounds
        and family
        and family != s.author
        and family not in s.families
        and findings is not None
    ):
        sev = [f["severity"] for f in findings]
        module = next((str(f["file"]) for f in findings if f["severity"] != "P3"), "")
        n = replace(
            n,
            families=[*s.families, family],
            p0=s.p0 + sev.count("P0"),
            p1=s.p1 + sev.count("P1"),
            p2=s.p2 + sev.count("P2"),
            rounds=s.rounds + 1,
            module=module or s.module,
            streak=s.streak + 1 if module == s.module else 1 if module else s.streak,
        )
        if n.rounds == limits.escalate_after_round:
            n = replace(n, signal="ESCALATE_MODEL_TIER")
        if n.p0 + n.p1 + n.p2:
            phase = (
                "FIX_REQUIRED"
                if can_fix(n, limits)
                else "REWRITE_REQUIRED"
                if n.rewrites < limits.max_rewrites
                else "SPLIT_AND_SIGNOFF"
            )
            n = replace(n, phase=phase)
        if n.rounds >= limits.max_rounds and not n.safe() and len(n.families) < 2:
            n = replace(n, phase="ESCALATED")
    elif action == "FOLLOWUP" and reason.strip() and s.p2 and not (s.p0 + s.p1):
        n = replace(n, followup=reason, phase="AWAITING_REVIEW")
    elif action == "CI_GREEN":
        n = replace(n, ci=True)
    elif action == "TIMEOUT" and brief and brief != s.failed_brief:
        n = replace(
            n,
            timeouts=s.timeouts + 1,
            failed_brief=brief,
            phase="SPLIT_AND_SIGNOFF" if s.timeouts + 1 >= limits.max_timeouts else s.phase,
        )
    elif action == "SPLIT":
        n = replace(n, phase="SPLIT_AND_SIGNOFF")
    elif action in ("SPAWN_FIX", "REWRITE", "CI_REBASE") and head and head != s.head:
        if s.failed_brief and (not brief or brief == s.failed_brief):
            raise CircuitOpen("change brief")
        if action == "SPAWN_FIX" and s.phase == "FIX_REQUIRED" and can_fix(s, limits):
            n = replace(n, fixes=s.fixes + int(not (s.p0 + s.p1)))
        elif (
            action == "REWRITE"
            and s.phase == "REWRITE_REQUIRED"
            and s.rewrites < limits.max_rewrites
        ):
            n = replace(n, rewrites=s.rewrites + 1)
        elif (
            action == "CI_REBASE"
            and s.phase == "SPLIT_AND_SIGNOFF"
            and s.rebases < limits.max_ci_rebases
        ):
            n = replace(n, rebases=s.rebases + 1)
        else:
            raise CircuitOpen(action)
        n = replace(
            n,
            head=head,
            author="",
            families=[],
            ci=False,
            followup="",
            p0=0,
            p1=0,
            p2=0,
            phase="AWAITING_REVIEW",
        )
    else:
        raise CircuitOpen(action)
    if n.safe() and n.phase not in ("SPLIT_AND_SIGNOFF", "ESCALATED"):
        n = replace(n, phase="READY_TO_MERGE")
    return replace(n, phase="ESCALATED") if not n.budget else n
