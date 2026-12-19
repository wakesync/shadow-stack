"""Resolve the exact executable and environment used by a gate before cache lookup."""

import os
import re
import selectors
import shutil
import signal
import subprocess
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from shadow_stack.config import ConfigError, GateSpec, ShadowStackConfig
from shadow_stack.receipts import safe_name

SECRET = re.compile(
    r"password|passwd|token|secret|credential|api_?key|key|authorization|^AWS_", re.I
)
VERSION = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+)+(?:[-+][\w.+-]+)?)(?![\w.])")
DEFAULT_ENV_ALLOW = (
    "PATH",
    "LANG",
    "LC_ALL",
    "TERM",
    "TZ",
    "SYSTEMROOT",
    "SHADOW_STACK_PATCH_GUARD_BASE",
    "SHADOW_STACK_FROZEN_APPROVAL",
    "CI",
    "GITHUB_ACTIONS",
    "GITHUB_BASE_SHA",
)
LIMIT = 65536


def pins(raw: dict[str, Any], root: Path) -> dict[str, str]:
    if any(
        not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", k)
        or not isinstance(v, str)
        or not VERSION.fullmatch(v)
        for k, v in raw.items()
    ):
        raise ConfigError("toolchain pins must be exact version strings")
    return raw


def gate_env(cfg: ShadowStackConfig, spec: GateSpec, *, create: bool = True) -> dict[str, str]:
    allow = DEFAULT_ENV_ALLOW if spec.env_allow is None else spec.env_allow
    env = {k: os.environ[k] for k in allow if k in os.environ}
    env.setdefault("PATH", os.defpath)
    # Keep the isolated CI default and prevent gate config from overriding the parent.
    ci = env.get("CI", "true")
    env.update(spec.env)
    home = cfg.root / ".build" / "home" / safe_name(spec.name)
    cache = home / "cache"
    if cache.resolve() != cache.absolute():
        raise ConfigError("unsafe cache path")
    if create:
        cache.mkdir(parents=True, exist_ok=True)
    env.update(
        HOME=str(home),
        XDG_CACHE_HOME=str(cache),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONUNBUFFERED="1",
        PYTHONPYCACHEPREFIX=str(cfg.root / ".build/pycache"),
        CI=ci,
        INSTA_UPDATE="no",
        UV_CACHE_DIR=str(cache / "uv"),
        RUFF_CACHE_DIR=str(cache / "ruff"),
    )
    # Legacy projects can explicitly opt out of the bytecode policy.
    if cfg.schema_version == 1 and not set(cfg.forbidden_artifacts).intersection(
        {"__pycache__", "*.pyc", ".pyc"}
    ):
        if "PYTHONDONTWRITEBYTECODE" in spec.env:
            env["PYTHONDONTWRITEBYTECODE"] = spec.env["PYTHONDONTWRITEBYTECODE"]
        else:
            env.pop("PYTHONDONTWRITEBYTECODE")
    else:
        env["PYTHONDONTWRITEBYTECODE"] = "1"
    for resource in spec.exclusive_resources:
        if resource.startswith("dl:"):
            name = resource[3:]
            if not re.fullmatch(r"[\w-]+", name):
                raise ConfigError("invalid download resource")
            env[name.upper().replace("-", "_") + "_CACHE_DIR"] = str(
                cfg.root / ".build/downloads" / name
            )
    return env


def redact(text: str, env: dict[str, str]) -> str:
    for k, v in env.items():
        if len(v) >= 8 and SECRET.search(k):
            text = text.replace(v, "[redacted]")
    text = re.sub(r"(?i)\b(?:sk-|ghp_|github_pat_)[\w.-]+", "[redacted]", text)
    return re.sub(
        r"(?i)((?:password|token|secret|api[_-]?key|authorization|bearer)\s*[:= ]\s*)(?:bearer\s+)?[^\s]+",
        r"\1[redacted]",
        text,
    )


def capture(
    cmd: tuple[str, ...], root: Path, env: dict[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Drain both pipes concurrently, retaining bounded head and tail per stream."""
    deadline = time.monotonic() + timeout
    with (
        subprocess.Popen(
            cmd,
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as p,
        selectors.DefaultSelector() as sel,
    ):

        def clean(buf: bytearray) -> str:
            text = buf.decode(errors="replace")
            if len(buf) > LIMIT:
                text = text[: LIMIT // 2] + "\n...\n" + text[-LIMIT // 2 :] + "\n...[truncated]"
            return text

        streams = [bytearray(), bytearray()]
        for index, pipe in enumerate((p.stdout, p.stderr)):
            assert pipe is not None
            sel.register(pipe, selectors.EVENT_READ, index)
        try:
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in sel.select(left):
                    block = os.read(key.fd, 16384)
                    if not block:
                        sel.unregister(key.fd)
                        continue
                    buf = streams[int(key.data)]
                    buf.extend(block)
                    if len(buf) > LIMIT:
                        del buf[LIMIT // 2 : -LIMIT // 2 - 1]
            p.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException as exc:
            with suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            if isinstance(exc, subprocess.TimeoutExpired):
                exc.output = redact(clean(streams[0]), env).encode()
                exc.stderr = redact(clean(streams[1]), env).encode()
            raise

        return subprocess.CompletedProcess(cmd, p.returncode, clean(streams[0]), clean(streams[1]))


def preflight(cfg: ShadowStackConfig, spec: GateSpec, env: dict[str, str]) -> dict[str, str]:
    versions: dict[str, str] = {}
    pinned: dict[str, str] = cfg.sections.get("toolchain", {})
    search = os.pathsep.join(
        str(cfg.root / d) for d in env.get("PATH", os.defpath).split(os.pathsep)
    )
    for tool in sorted({cmd[0] for cmd in spec.commands} | set(spec.required_tools or ())):
        path = shutil.which(str(cfg.root / tool) if "/" in tool else tool, path=search)
        if not path:
            raise FileNotFoundError(f"Failed to execute command '{tool}': missing tool")
        pin = pinned.get(tool, pinned.get(Path(tool).name))
        actual = ""
        if (
            pin
            or tool in (spec.required_tools or ())
            or Path(tool).name
            in (
                "python",
                "python3",
                "uv",
                "pytest",
                "ruff",
                "quint",
                "dafny",
                "node",
                "cargo",
                "git",
                "pyright",
            )
        ):
            try:
                probe = capture((path, "--version"), cfg.root, env, min(5, spec.timeout_seconds))
            except subprocess.TimeoutExpired:
                if pin:
                    raise
                versions[tool] = "sha256:" + binary_digest(Path(path))
                continue
            lines = (probe.stdout + "\n" + probe.stderr).splitlines()
            match = VERSION.search(lines[0]) or VERSION.search(" ".join(lines))
            if match and probe.returncode == 0:
                actual = match[1]
        if pin and actual != pin.removeprefix("v"):
            raise ValueError(f"wrong version: {tool} expected {pin}, got {actual or 'unknown'}")
        versions[tool] = (actual + "+" if actual else "") + "sha256:" + binary_digest(Path(path))
    return versions


def binary_digest(path: Path) -> str:
    import hashlib

    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
