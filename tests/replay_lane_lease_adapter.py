"""Replay with real child lifetimes, a temporary git repository and the disk lease."""

import json
import subprocess
import sys
import tempfile
import types
from pathlib import Path

from replay_support import Mutant, check, load_states, run_adapter_main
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
)


def replay_trace(path: Path, module: types.ModuleType | None) -> None:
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
                elif event in ("acquire", "steal_attempt"):
                    child = subprocess.Popen(["sleep", "60"])
                    children.append(child)
                    try:
                        api.lease(
                            root,
                            "acquire",
                            "lane_b" if holder == "lane_a" else "lane_a",
                            heads[-1],
                            event == "steal_attempt",
                            pid=child.pid,
                        )
                    except ValueError:
                        ok = False
                        children.pop()
                        child.terminate()
                        child.wait()
                else:
                    api.lease(root, event, holder, pid=children[-1].pid)
                actual = api.lease(root, "status")
                matches = (
                    ok == step["accepted"]
                    and actual["generation"] == model["generation"]
                    and actual["state"] == model["state"]
                    and actual["alive"] == model["holder_alive"]
                    and (actual.get("lane_id") if actual["state"] != "done" else "")
                    == model["holder"]
                    and model["head"] == len(heads) - 1
                    and (
                        not model["holder"]
                        or actual["expected_head"] == heads[int(model["expected_head"])]
                    )
                )
                print(
                    json.dumps(
                        {
                            "ss_verdict": "pass" if matches else "fail",
                            "step": i,
                            "action": event,
                            "mutant": module.__name__ if module else None,
                        }
                    )
                )
                check(matches, f"state {i}: {event} lease mismatch")
        finally:
            for proc in children:
                proc.terminate()
                proc.wait()


if __name__ == "__main__":
    raise SystemExit(
        run_adapter_main(
            sys.argv, script="replay_lane_lease_adapter.py", replay=replay_trace, mutants=MUTANTS
        )
    )
