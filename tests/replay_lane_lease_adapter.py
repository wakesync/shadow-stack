"""Replay with real child lifetimes, a temporary git repository and the disk lease."""

import json
import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path

from replay_support import Mutant, load_mutant_module, load_states
from shadow_stack import lanes
from shadow_stack.wave import git, resolve

MUTANTS = (
    Mutant(
        "allow-double-acquire",
        "ignore existing writer",
        "shadow_stack.lanes",
        (("if held and (", "if held and steal and (", 1),),
    ),
    Mutant(
        "allow-steal-on-silence",
        "ignore process liveness",
        "shadow_stack.lanes",
        (("alive(record) is not False", "False", 1),),
    ),
    Mutant(
        "allow-steal-on-head-mismatch",
        "ignore stale head",
        "shadow_stack.lanes",
        (
            (
                'if held and record["expected_head"] != (',
                'if False and record["expected_head"] != (',
                1,
            ),
        ),
    ),
    Mutant(
        "stale-generation-write",
        "ignore fencing token",
        "shadow_stack.lanes",
        (('or generation not in (None, record["generation"])', "or False", 1),),
    ),
)
MUTANTS_BY_NAME = {m.name: m for m in MUTANTS}


def replay_trace(path: Path, module: types.ModuleType | None) -> tuple[int, str | None]:
    api = module or lanes
    states = load_states(path, ("lease", "before", "event", "accepted"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        git(root, "init")
        git(root, "config", "user.name", "Replay")
        git(root, "config", "user.email", "test@example.org")
        git(root, "commit", "--allow-empty", "-m", "base")
        heads = [resolve(root, "HEAD")]
        children: list[subprocess.Popen[bytes]] = []
        try:
            for i, step in enumerate(states):
                event = step["event"]
                model = step["lease"]
                holder = step["before"]["holder"]
                ok = True
                if event == "init":
                    ok = False
                elif event == "head_advance":
                    git(root, "commit", "--allow-empty", "-m", "advance")
                    heads.append(resolve(root, "HEAD"))
                elif event == "process_exit":
                    children[-1].terminate()
                    children[-1].wait()
                elif event == "go_silent":
                    lock = root / ".runs/lane.lock"
                    record = json.loads(lock.read_text())
                    record["heartbeat"] = 0
                    lock.write_text(json.dumps(record))
                elif event in ("acquire", "steal_attempt", "recover"):
                    child = subprocess.Popen(["sleep", "60"])
                    children.append(child)
                    try:
                        api.lease(
                            root,
                            "acquire",
                            "lane_b" if holder == "lane_a" else "lane_a",
                            heads[-1],
                            event != "acquire",
                            accept_head=heads[int(step["before"]["expected_head"])]
                            if event == "recover"
                            else None,
                            pid=child.pid,
                        )
                    except ValueError:
                        ok = False
                        children.pop()
                        child.terminate()
                        child.wait()
                elif event == "stale_write":
                    try:
                        api.lease(
                            root,
                            "heartbeat",
                            holder,
                            heads[-1],
                            pid=children[-1].pid,
                            generation=step["before"]["generation"] - 1,
                        )
                    except ValueError:
                        ok = False
                else:
                    api.lease(
                        root,
                        event,
                        holder,
                        heads[-1] if event == "heartbeat" else "",
                        pid=children[-1].pid,
                    )
                actual = api.lease(root, "status")
                matches = (
                    ok == step["accepted"]
                    and actual["generation"] == model["generation"]
                    and actual["state"] == model["state"]
                    and actual["alive"] == model["holder_alive"]
                    and (actual.get("holder") if actual["state"] != "done" else "")
                    == model["holder"]
                    and model["head"] == len(heads) - 1
                    and (
                        not model["holder"]
                        or actual["expected_head"] == heads[int(model["expected_head"])]
                    )
                )
                if not matches:
                    invariant = "inv_single_writer"
                    if event == "stale_write":
                        invariant = "inv_no_stale_generation_write"
                    elif event == "steal_attempt":
                        invariant = (
                            "inv_no_takeover_on_silence"
                            if step["before"]["holder_alive"]
                            else "inv_no_steal_on_head_mismatch"
                        )
                    return i, invariant
            return len(states) - 1, None
        finally:
            for proc in children:
                proc.terminate()
                proc.wait()


def main() -> int:
    trace = sys.argv[1] if len(sys.argv) == 2 else ""
    raw = os.getenv("REPLAY_MUTANT", "").strip()
    name = None if raw in ("", "0") else raw
    phase = "verdict"
    try:
        if name == "1":
            results = [replay_trace(Path(trace), load_mutant_module(m)) for m in MUTANTS]
            step, killed = next((r for r in results if r[1] is None), results[0])
            if killed:
                print(f"all {len(MUTANTS)} mutants killed", file=sys.stderr)
        else:
            module = load_mutant_module(MUTANTS_BY_NAME[name]) if name else None
            step, killed = replay_trace(Path(trace), module)
    except Exception as exc:
        print(exc, file=sys.stderr)
        phase, step, killed = "setup", 0, None
    print(
        json.dumps(
            dict(
                ss_verdict=1,
                phase=phase,
                mutant=name,
                killed_by=killed,
                trace=trace,
                step=step,
                timed_out=False,
            )
        )
    )
    return int(phase == "setup" or killed is not None)


if __name__ == "__main__":
    raise SystemExit(main())
