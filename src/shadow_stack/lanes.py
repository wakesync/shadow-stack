"""Serialize atomic lease replacements by locking the stable directory inode."""

import fcntl
import json
import math
import os
import socket
import time
from pathlib import Path
from typing import Any, cast

from shadow_stack.wave import resolve

STATES = (
    "queued",
    "running",
    "blocked",
    "paused",
    "approval_pending",
    "no_progress",
    "abandoned",
    "done",
)


def alive(record: dict[str, Any]) -> bool | None:
    if record["host"] != socket.gethostname():
        return None
    pid = record["pid"]
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid holder pid")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def lease(
    root: Path,
    action: str,
    lane_id: str = "",
    expected_head: str = "",
    steal: bool = False,
    state: str | None = None,
    *,
    pid: int | None = None,
    accept_head: str | None = None,
    generation: int | None = None,
) -> dict[str, Any]:
    if generation is not None and type(generation) is not int:
        raise ValueError("invalid generation")
    directory = root / ".runs"
    directory.mkdir(exist_ok=True)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        record: dict[str, Any]
        try:
            source = os.open("lane.lock", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            record = {"generation": 0, "state": "done"}
        else:
            with os.fdopen(source) as stream:
                raw: Any = json.load(stream)
            if not isinstance(raw, dict):
                raise ValueError("invalid lane.lock")
            record = cast(dict[str, Any], raw)
            heartbeat = record.get("heartbeat", 0)
            if not (
                record.keys()
                <= {
                    "holder",
                    "host",
                    "expected_head",
                    "generation",
                    "pid",
                    "state",
                    "heartbeat",
                    "lane_id",
                }
                and (
                    type(heartbeat) is int
                    or (type(heartbeat) is float and math.isfinite(heartbeat))
                )
                and all(
                    isinstance(record.get(k), str) and record[k].strip()
                    for k in ("holder", "host", "expected_head", "lane_id")
                )
                and type(record.get("generation")) is int
                and record["generation"] >= 1
                and type(record.get("pid")) is int
                and record["pid"] > 0
                and record.get("state") in STATES
            ):
                raise ValueError("invalid lane.lock")
        held = record["state"] != "done"
        if action == "status":
            return {**record, "alive": alive(record) if held else False}
        if not lane_id.strip():
            raise ValueError("empty lane id")
        owner = os.getpid() if pid is None else pid
        if type(owner) is not int or owner <= 0:
            raise ValueError("invalid holder pid")
        if action == "acquire":
            head = resolve(root, "HEAD")
            if resolve(root, expected_head) != head:
                raise ValueError("expected head mismatch")
            if held and (not steal or alive(record) is not False):
                raise ValueError("lease held")
            if accept_head is not None and not (held and steal):
                raise ValueError("accept-head requires takeover")
            if held and record["expected_head"] != (
                resolve(root, accept_head) if accept_head is not None else head
            ):
                raise ValueError("head mismatch")
            if alive(dict(pid=owner, host=socket.gethostname())) is not True:
                raise ValueError("dead holder pid")
            record = dict(
                holder=lane_id,
                lane_id=lane_id,
                generation=record["generation"] + 1,
                pid=owner,
                host=socket.gethostname(),
                expected_head=head,
                state="running",
            )
        else:
            if (
                not held
                or record["holder"] != lane_id
                or record["pid"] != owner
                or record["host"] != socket.gethostname()
                or generation not in (None, record["generation"])
            ):
                raise ValueError("not lease owner")
            if action == "heartbeat" and expected_head:
                head = resolve(root, "HEAD")
                if resolve(root, expected_head) != head:
                    raise ValueError("head mismatch")
                record["expected_head"] = head
            if action == "release":
                record["state"] = "done"
            elif action != "heartbeat" or (state is not None and state not in STATES):
                raise ValueError("invalid heartbeat")
            elif state:
                record["state"] = state
        record["heartbeat"] = time.time()
        tmp = ".lease-" + os.urandom(16).hex()
        temp_fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
        try:
            with os.fdopen(temp_fd, "w") as out:
                json.dump(record, out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, "lane.lock", src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            os.unlink(tmp, dir_fd=fd)
            raise
        os.fsync(fd)
        return record
    finally:
        os.close(fd)
