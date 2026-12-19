import sys
import types
from pathlib import Path

from replay_support import Mutant, check, load_states, run_adapter_main
from shadow_stack import review_fsm

MUTANTS = (
    Mutant(
        "p2-cap",
        "allow one extra P2 fix",
        "shadow_stack.review_fsm",
        (("s.fixes < limits.p2_fix_cap", "s.fixes <= limits.p2_fix_cap", 1),),
    ),
)


def replay(path: Path, mutant: types.ModuleType | None) -> None:
    impl = mutant or review_fsm
    s = impl.State("first", "tooling_or_test", "author")
    for i, row in enumerate(load_states(path, ["s"])):
        m = row["s"]
        event = m["event"]
        if i == 0:
            check(event == "init", "expected init")
        elif event in ("p2", "clean"):
            findings = [{"file": m["file"], "severity": "P2"}] if event == "p2" else []
            s = impl.advance(s, "REVIEW", family=str(i), findings=findings)
        else:
            s = impl.advance(s, event, head=str(i), reason="human")
        check(not (s.phase == "FIX_REQUIRED" and s.fixes >= 1), "inv_no_p2_doom_loop")
        for key in ("phase", "fixes", "budget", "streak", "ci", "p2"):
            check(getattr(s, key) == m[key], f"{i}: {key} mismatch")
        check(len(s.families) == m["count"], "family count")


if __name__ == "__main__":
    raise SystemExit(
        run_adapter_main(
            sys.argv, script="replay_review_fsm_adapter.py", replay=replay, mutants=MUTANTS
        )
    )
