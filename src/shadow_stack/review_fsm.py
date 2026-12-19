"""Review transitions. Each successful action except SLA expiry consumes one unit of budget."""

import math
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
    ci_receipt_digest: str = ""
    followup: str = ""
    reason: str = ""
    parked_at: float = 0
    signal: str = ""
    alert: bool = False
    sla_expired: bool = False

    def safe(self) -> bool:
        return bool(
            self.ci
            and self.author
            and self.author not in self.families
            and len(set(self.families)) >= 2
            and self.p0 == 0
            and self.p1 == 0
            and (self.p2 == 0 or bool(self.followup.strip()))
            and self.phase in ("AWAITING_REVIEW", "READY_TO_MERGE")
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
    receipt_digest: str = "",
) -> State:
    if action in ("PARK", "SLA_EXPIRE") and (
        type(now) not in (int, float) or now <= 0 or not math.isfinite(now)
    ):
        raise CircuitOpen(s.phase)
    if action == "SLA_EXPIRE":
        if (
            s.phase == "PARKED_ON_HUMAN"
            and not s.sla_expired
            and now - s.parked_at >= limits.parked_sla_hours * 3600
        ):
            return replace(
                s,
                phase="ESCALATED",
                sla_expired=True,
                alert=True,
                signal="ESCALATE_MODEL_TIER",
            )
        raise CircuitOpen(action)
    if s.budget <= 0 or s.phase in ("MERGED", "ESCALATED", "PARKED_ON_HUMAN"):
        raise CircuitOpen(s.phase)
    n = replace(s, budget=s.budget - 1, signal="")
    if action == "PARK" and reason.strip():
        return replace(
            n,
            phase="PARKED_ON_HUMAN",
            reason=reason.strip(),
            parked_at=now,
            alert=False,
            sla_expired=False,
        )
    if action == "MERGE" and s.safe() and s.phase == "READY_TO_MERGE":
        return replace(n, phase="MERGED", alert=False)
    if action == "BUILDER" and not s.author and family and s.phase == "AWAITING_REVIEW":
        if s.failed_brief and (not brief or brief == s.failed_brief):
            raise CircuitOpen("change brief")
        n = replace(n, author=family, failed_brief="")
    elif (
        action == "REVIEW"
        and s.phase == "AWAITING_REVIEW"
        and bool(s.author)
        and (s.rounds < limits.max_rounds or bool(s.families))
        and family
        and family != s.author
        and family not in s.families
        and findings is not None
    ):
        sev = [str(f["severity"]) for f in findings]
        p0_new = sev.count("P0")
        p1_new = sev.count("P1")
        p2_new = sev.count("P2")
        module = next(
            (str(f["file"]) for f in findings if f["severity"] in ("P0", "P1", "P2")),
            "",
        )
        if module:
            new_module = module
            new_streak = s.streak + 1 if module == s.module else 1
        else:
            new_module = s.module
            new_streak = s.streak
        new_rounds = s.rounds + (0 if s.families else 1)
        new_followup = "" if p2_new > 0 else s.followup
        n = replace(
            n,
            families=[*s.families, family],
            p0=s.p0 + p0_new,
            p1=s.p1 + p1_new,
            p2=s.p2 + p2_new,
            rounds=new_rounds,
            module=new_module,
            streak=new_streak,
            followup=new_followup,
        )
        unresolved = n.p0 > 0 or n.p1 > 0 or (n.p2 > 0 and not n.followup.strip())
        if unresolved:
            if n.rounds >= limits.max_rounds:
                n = replace(n, phase="ESCALATED", signal="ESCALATE_MODEL_TIER", alert=True)
            else:
                phase = (
                    "FIX_REQUIRED"
                    if can_fix(n, limits)
                    else "REWRITE_REQUIRED"
                    if n.rewrites < limits.max_rewrites
                    else "SPLIT_AND_SIGNOFF"
                )
                sig = "ESCALATE_MODEL_TIER" if n.rounds >= limits.escalate_after_round else ""
                n = replace(n, phase=phase, signal=sig)
    elif (
        action == "FOLLOWUP"
        and s.phase == "FIX_REQUIRED"
        and reason.strip()
        and s.p2 > 0
        and s.p0 == 0
        and s.p1 == 0
        and s.streak < 2
    ):
        n = replace(n, followup=reason.strip(), phase="AWAITING_REVIEW")
    elif action == "CI_GREEN" and not s.ci and s.phase != "READY_TO_MERGE":
        n = replace(n, ci=True, ci_receipt_digest=receipt_digest or s.ci_receipt_digest)
    elif (
        action == "TIMEOUT"
        and s.phase in ("AWAITING_REVIEW", "FIX_REQUIRED", "REWRITE_REQUIRED")
        and brief
        and brief != s.failed_brief
    ):
        n = replace(
            n,
            timeouts=s.timeouts + 1,
            failed_brief=brief,
            phase="SPLIT_AND_SIGNOFF" if s.timeouts + 1 >= limits.max_timeouts else s.phase,
        )
    elif action == "SPLIT" and s.phase != "SPLIT_AND_SIGNOFF":
        n = replace(n, phase="SPLIT_AND_SIGNOFF")
    elif action in ("SPAWN_FIX", "REWRITE", "CI_REBASE") and head and head != s.head:
        if s.failed_brief and (not brief or brief == s.failed_brief):
            raise CircuitOpen("change brief")
        if action == "SPAWN_FIX" and s.phase == "FIX_REQUIRED" and can_fix(s, limits):
            if s.rounds >= limits.max_rounds:
                return replace(n, phase="ESCALATED", signal="ESCALATE_MODEL_TIER", alert=True)
            n = replace(n, fixes=s.fixes + int(not (s.p0 + s.p1)))
        elif (
            action == "REWRITE"
            and s.phase == "REWRITE_REQUIRED"
            and s.rewrites < limits.max_rewrites
        ):
            if s.rounds >= limits.max_rounds:
                return replace(n, phase="ESCALATED", signal="ESCALATE_MODEL_TIER", alert=True)
            n = replace(n, rewrites=s.rewrites + 1, streak=0, module="")
        elif (
            action == "CI_REBASE"
            and s.phase == "SPLIT_AND_SIGNOFF"
            and s.rebases < limits.max_ci_rebases
        ):
            if s.rounds >= limits.max_rounds:
                return replace(n, phase="ESCALATED", signal="ESCALATE_MODEL_TIER", alert=True)
            n = replace(n, rebases=s.rebases + 1)
        else:
            raise CircuitOpen(action)
        n = replace(
            n,
            head=head,
            author="",
            families=[],
            ci=False,
            ci_receipt_digest="",
            followup="",
            failed_brief="",
            p0=0,
            p1=0,
            p2=0,
            phase="AWAITING_REVIEW",
        )
    else:
        raise CircuitOpen(action)
    if n.phase == "AWAITING_REVIEW" and n.safe():
        n = replace(n, phase="READY_TO_MERGE")
    if not n.budget and n.phase not in ("MERGED", "PARKED_ON_HUMAN"):
        return replace(n, phase="ESCALATED", alert=True, signal="ESCALATE_MODEL_TIER")
    return n
