"""Thin CLI entrypoint for Shadow Stack."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import fields, is_dataclass
from enum import Enum
from functools import partial
from pathlib import Path
from typing import Any, NoReturn, cast

from shadow_stack import __version__, registry
from shadow_stack.cache import expand_input_globs
from shadow_stack.config import (
    ConfigError,
    ShadowStackConfig,
    load_config,
    resolve_execution_order,
    select_gate_targets,
    validate_git_ref,
)
from shadow_stack.doom_loop import DoomLoopGuard, select_next_reviewer_family
from shadow_stack.hygiene import run_hygiene_check
from shadow_stack.patch_guard import run_patch_guard
from shadow_stack.replay import run_all_replays
from shadow_stack.runner import run_gates, verify_receipt
from shadow_stack.scaffold import init_repo, run_doctor
from shadow_stack.spec_drift import (
    compute_covered_digest,
    parse_spec_header,
    run_spec_drift_check,
)
from shadow_stack.vacuity import run_vacuity_check


def _git_diff_text(root: Path) -> str:
    proc = subprocess.run(
        ["git", "diff", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout
    working = subprocess.run(
        ["git", "diff"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    return working.stdout if working.returncode == 0 else ""


def _cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    try:
        lang, created = init_repo(
            root,
            lang=args.lang,
            force=args.force,
            with_replay=args.with_replay,
        )
    except (ValueError, OSError) as exc:
        print(f"init error: {exc}", file=sys.stderr)
        return 1
    print(f"shadow-stack init: language={lang}, files_written={len(created)}")
    for path in created:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = str(path)
        print(f"  + {rel}")
    return 0


def _show_warnings(warnings: tuple[str, ...]) -> None:
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)


def _load_config(
    root: Path, path: Path | None, *, require_patch_guard: bool = False
) -> ShadowStackConfig:
    cfg = load_config(root, path, require_patch_guard=require_patch_guard)
    _show_warnings(cfg.warnings)
    return cfg


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cfg_path = Path(args.config).resolve() if args.config else None
    report = run_doctor(root, cfg_path, fix=bool(getattr(args, "fix", False)))
    _show_warnings(report.warnings)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": report.ok,
                    "warnings": list(report.warnings),
                    "config_ok": report.config_ok,
                    "config_message": report.config_message,
                    "tree_clean": report.tree_clean,
                    "artifact_violations": list(report.artifact_violations),
                    "cleaned_artifacts": list(report.cleaned_artifacts),
                    "gate_count": report.gate_count,
                    "tools": report.tools,
                },
                indent=2,
            )
        )
        return 0 if report.ok else 1

    status = "OK" if report.ok else "FAIL"
    print(f"shadow-stack doctor: {status}")
    print(f"  config: {'OK' if report.config_ok else 'FAIL'} ({report.config_message})")
    print(f"  watched_tree: {'CLEAN' if report.tree_clean else 'DIRTY'}")
    if report.cleaned_artifacts:
        print(f"  cleaned: {len(report.cleaned_artifacts)} artifact(s)")
    if report.artifact_violations:
        print(f"  violations: {list(report.artifact_violations[:5])}")
        print(
            "  hint: run 'shadow-stack doctor --fix' to remove forbidden cache artifacts "
            "(or export PYTHONDONTWRITEBYTECODE=1 for direct Python invocations)"
        )
    available = [k for k, v in sorted(report.tools.items()) if v]
    missing = [k for k, v in sorted(report.tools.items()) if not v]
    print(f"  tools present: {', '.join(available) or 'none'}")
    print(f"  tools absent: {', '.join(missing) or 'none'}")
    return 0 if report.ok else 1


def _cmd_gate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if args.verify_receipt:
        receipt_file = Path(args.verify_receipt).resolve()
        if not receipt_file.is_file():
            print(f"receipt verification FAILED: file not found: {receipt_file}")
            return 1
        try:
            data: Any = json.loads(receipt_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"receipt verification FAILED: unreadable receipt: {exc}")
            return 1
        if not isinstance(data, dict):
            print("receipt verification FAILED: root is not a JSON object")
            return 1
        data_dict = cast(dict[str, Any], data)
        req = args.targets if args.targets and args.targets != ["all"] else None
        ok, errs = verify_receipt(data_dict, required_targets=req)
        if ok:
            print(f"receipt verification PASSED: {receipt_file}")
            return 0
        print(f"receipt verification FAILED: {receipt_file}")
        for err in errs:
            print(f"  - {err}")
        return 1

    cfg = _load_config(root, Path(args.config) if args.config else None)
    summary = run_gates(cfg, args.targets, use_cache=not args.no_cache)
    for g in summary.gates:
        tag = "CACHED" if g.get("cache_hit") else g["verdict"]
        print(f"[gate:{g['gate']}] {tag} ({g.get('duration_seconds', 0.0)}s)")
        if g["verdict"] != "PASSED":
            if g.get("error"):
                print(f"  error: {g['error']}")
            for cmd in g.get("commands", []):
                if cmd.get("returncode", 0) != 0:
                    print(f"  cmd failed ({cmd['returncode']}): {' '.join(cmd['cmd'])}")
                    if cmd.get("stdout"):
                        print(str(cmd["stdout"]).rstrip())
                    if cmd.get("stderr"):
                        print(str(cmd["stderr"]).rstrip())

    try:
        rel_receipt = summary.receipt_path.relative_to(cfg.root).as_posix()
    except ValueError:
        rel_receipt = str(summary.receipt_path)
    print(f"verdict: {summary.verdict} | receipt: {rel_receipt}")
    return 0 if summary.ok else 1


def _cmd_hygiene(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cfg = _load_config(root, Path(args.config) if args.config else None)
    findings = run_hygiene_check(cfg.root, cfg.hygiene)
    if not findings:
        print("hygiene: PASSED (0 violations)")
        return 0
    print(f"hygiene: FAILED ({len(findings)} violation(s))")
    for item in findings:
        print(f"  {item.path}:{item.line} [{item.rule}] {item.message}")
    return 1


def _cmd_vacuity(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cfg = _load_config(root, Path(args.config) if args.config else None)
    findings = run_vacuity_check(cfg.root, cfg.vacuity)
    if not findings:
        print("vacuity: PASSED (0 violations)")
        return 0
    print(f"vacuity: FAILED ({len(findings)} violation(s))")
    for item in findings:
        print(f"  {item.path}:{item.line} [{item.rule}] {item.message}")
    return 1


def _invoke_hook(name: str, hook: Callable[..., Any], *args: Any) -> int:
    result = hook(*args)
    if not isinstance(result, int) or isinstance(result, bool):
        raise ConfigError(f"hook {name} must return an int exit code, got {type(result).__name__}")
    return result


def _cmd_drift(args: argparse.Namespace) -> int:
    remap = args.drift_cmd == "remap"
    if sum((remap, args.print_digests, args.pr_range is not None)) > 1:
        print("drift remap, --print-digests and --pr-range are mutually exclusive", file=sys.stderr)
        return 1
    if remap:
        if not args.spec.strip():
            raise ConfigError("drift remap spec must not be blank")
        if args.base is not None:
            validate_git_ref(args.base, "--base")
    if args.pr_range is not None:
        base, separator, head = args.pr_range.partition("..")
        head = head.removeprefix(".")
        if not separator or head.startswith(".") or ".." in head:
            raise ConfigError("--pr-range requires BASE..HEAD or BASE...HEAD")
        validate_git_ref(base, "--pr-range base")
        validate_git_ref(head, "--pr-range head")

    root = Path(args.root).resolve()
    cfg = _load_config(root, Path(args.config) if args.config else None)
    if remap or args.pr_range is not None:
        name = "drift.remap" if remap else "drift.pr_range"
        hook = registry.get_hook(name)
        if hook is None:
            mode = "remap" if remap else "--pr-range"
            print(f"drift {mode} is not available (extension not registered)", file=sys.stderr)
            return 1
        return _invoke_hook(name, hook, cfg, args)
    if args.print_digests:
        for spec_rel in expand_input_globs(cfg.root, cfg.spec_drift.spec_globs):
            text = (cfg.root / spec_rel).read_text(encoding="utf-8", errors="replace")
            header = parse_spec_header(text)
            if header is None or not header.covered_patterns:
                print(f"{spec_rel}: missing covered_files")
                continue
            matched = expand_input_globs(cfg.root, header.covered_patterns)
            if not matched:
                print(f"{spec_rel}: covered_files matched 0 files")
                continue
            print(f"{spec_rel}: {compute_covered_digest(cfg.root, matched)}")
        return 0

    findings = run_spec_drift_check(cfg.root, cfg.spec_drift)
    if not findings:
        print("spec-drift: PASSED (0 drifted specs)")
        return 0
    print(f"spec-drift: FAILED ({len(findings)} finding(s))")
    for item in findings:
        print(f"  {item.spec_path} [{item.rule}] {item.message}")
    return 1


def _cmd_replay(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cfg = _load_config(root, Path(args.config) if args.config else None)
    outcomes = run_all_replays(cfg.root, cfg.replay, verify_mutant=not args.skip_mutant)
    if not outcomes:
        print("replay: PASSED (no adapters or log checkers configured)")
        return 0
    all_ok = True
    for item in outcomes:
        print(f"[replay:{item.kind}:{item.name}] {item.verdict} - {item.message}")
        if item.verdict != "PASSED":
            all_ok = False
    return 0 if all_ok else 1


def _cmd_patch_guard(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    policy = args.policy_config or args.config
    cfg = _load_config(
        root, Path(policy) if policy else None, require_patch_guard=bool(args.policy_config)
    )
    if args.diff_file is not None and args.base is not None:
        print("patch-guard: INFRA_FAIL (--diff-file and --base are mutually exclusive)")
        return 1

    diff_text: str | None = None
    if args.diff_file is not None:
        try:
            raw = (
                sys.stdin.buffer.read()
                if args.diff_file == "-"
                else Path(args.diff_file).read_bytes()
            )
        except OSError as exc:
            print(f"patch-guard: INFRA_FAIL (cannot read diff file: {exc.strerror})")
            return 1
        diff_text = raw.decode("utf-8", errors="surrogateescape")

    report = run_patch_guard(
        cfg.root,
        cfg.patch_guard,
        base=args.base,
        diff_text=diff_text,
        diff_label="diff:stdin" if args.diff_file == "-" else "diff-file",
        allow_frozen=tuple(args.allow_frozen or ()),
    )
    if args.json:
        print(
            json.dumps(
                {
                    "verdict": report.verdict,
                    "ok": report.ok,
                    "source": report.source,
                    "files_checked": report.files_checked,
                    "error": report.error,
                    "findings": [
                        {"path": f.path, "rule": f.rule, "message": f.message}
                        for f in report.findings
                    ],
                },
                indent=2,
            )
        )
        return 0 if report.ok else 1

    if report.verdict == "INFRA_FAIL":
        print(f"patch-guard: INFRA_FAIL ({report.error})")
        return 1
    if report.ok:
        print(f"patch-guard: PASSED ({report.files_checked} file(s) checked, 0 violations)")
        return 0
    print(
        f"patch-guard: FAILED ({len(report.findings)} violation(s) "
        f"across {report.files_checked} file(s))"
    )
    for item in report.findings:
        print(f"  {item.path!r} [{item.rule}] {item.message}")
    return 1


def _cmd_loop(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cfg = _load_config(root, Path(args.config) if args.config else None)
    guard = DoomLoopGuard(cfg.root / cfg.doom_loop.state_dir, cfg.doom_loop)

    if args.loop_cmd == "reset":
        guard.reset(args.task)
        print(f"doom-loop state reset for task '{args.task}'")
        return 0

    if args.loop_cmd == "status":
        state = guard.load_state(args.task)
        print(json.dumps(state, indent=2))
        return 0

    if args.loop_cmd == "next-reviewer":
        state = guard.load_state(args.task)
        nxt = select_next_reviewer_family(
            cfg.doom_loop.reviewer_families,
            author_family=args.author_family,
            recent_reviewers=list(state.get("recent_reviewers", [])),
        )
        print(nxt or "")
        return 0

    if args.loop_cmd == "record":
        receipt_path = (
            Path(args.receipt).resolve()
            if args.receipt
            else (cfg.root / cfg.receipts_dir / "latest.json")
        )
        try:
            diff_text = (
                Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
                if args.diff_file
                else _git_diff_text(cfg.root)
            )
        except OSError as exc:
            print(f"loop record: cannot read diff file: {exc}", file=sys.stderr)
            return 1
        decision = guard.record_attempt(
            task_id=args.task,
            receipt_path=receipt_path,
            diff_text=diff_text,
            author_family=args.author_family,
            reviewer_family=args.reviewer_family,
        )
        print(
            json.dumps(
                {
                    "decision": decision.decision,
                    "should_escalate": decision.should_escalate,
                    "reason": decision.reason,
                    "attempt_number": decision.attempt_number,
                    "recommended_reviewer_family": decision.recommended_reviewer_family,
                    "failure_signatures": list(decision.failure_signatures),
                    "diff_hash": decision.diff_hash,
                },
                indent=2,
            )
        )
        return 2 if decision.should_escalate else 0

    return 1


def encode_plan_value(value: Any, root: Path) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: getattr(value, f.name) for f in fields(value)}
    if isinstance(value, Path):
        if not value.is_absolute():
            return value.as_posix()
        try:
            return value.resolve().relative_to(root.resolve()).as_posix()
        except (ValueError, OSError, RuntimeError):
            return value.as_posix()
    if isinstance(value, Mapping):
        return dict(cast(Mapping[Any, Any], value))
    if isinstance(value, (set, frozenset)):
        encode = partial(encode_plan_value, root=root)
        return sorted(
            cast(set[Any] | frozenset[Any], value),
            key=lambda item: json.dumps(item, sort_keys=True, default=encode),
        )
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Unsupported section value: {type(value).__name__}")


def _cmd_plan(args: argparse.Namespace) -> int:
    cfg = _load_config(Path(args.root), Path(args.config) if args.config else None)
    targets = select_gate_targets(cfg, [args.target])
    order = resolve_execution_order(cfg.gates, targets)
    gates: list[dict[str, Any]] = []
    for name in order:
        gate = cfg.gates[name]
        tools = gate.required_tools
        if tools is None:
            tools = tuple(Path(cmd[0]).name for cmd in gate.commands)
        gates.append(
            dict(
                name=name,
                depends_on=sorted(set(gate.depends_on)),
                required=gate.required,
                allow_cache=gate.allow_cache,
                cache_eligible=gate.allow_cache and bool(gate.inputs),
                required_tools=sorted(set(tools)),
                matched_inputs=expand_input_globs(cfg.root, gate.inputs),
                timeout_seconds=gate.timeout_seconds,
            )
        )
    plan = dict(
        plan_format=1,
        schema_version=cfg.schema_version,
        strict=cfg.strict,
        warnings=cfg.warnings,
        target=args.target,
        execution_order=order,
        gates=gates,
        sections=cfg.sections,
        property_packs=sorted(registry.get_property_packs()),
    )

    if args.explain_cache:
        hook = registry.get_hook("plan.explain_cache")
        if hook is None:
            print(
                "plan --explain-cache is not available (extension not registered)", file=sys.stderr
            )
            return 1
        return _invoke_hook("plan.explain_cache", hook, cfg, args, plan)

    if args.json:
        encode = partial(encode_plan_value, root=cfg.root)
        try:
            print(json.dumps(plan, sort_keys=True, default=encode, allow_nan=False))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Cannot serialize plan: {exc}") from exc
    else:
        print(f"Plan for {args.target}: " + " -> ".join(order))
        for item in gates:
            print(
                f"{item['name']}: tools={','.join(item['required_tools'])} inputs={len(item['matched_inputs'])} cache={item['cache_eligible']}"
            )
    return 0


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse treats a separate dash-prefixed ref as a missing option value.
        if self.prog.endswith((" drift", " drift remap")) and message.startswith(
            ("argument --base:", "argument --pr-range:")
        ):
            raise ConfigError(f"{message}; git refs cannot start with '-'")
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    registry.discover_extensions()
    parser = _ArgumentParser(
        prog="shadow-stack",
        description="Language-agnostic deterministic dev stack and anti-doom-loop toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"shadow-stack {__version__}")
    parser.add_argument("--root", default=".", help="Repository root directory (default: .)")
    parser.add_argument("--config", default=None, help="Explicit path to shadow-stack.toml")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold shadow-stack.toml and playbooks into a repo.")
    p_init.add_argument("--dir", default=".", help="Target repository directory")
    p_init.add_argument(
        "--lang",
        default="auto",
        choices=[
            "auto",
            "python",
            "node-ts",
            "bun",
            "ts",
            "go",
            "rust",
            "solidity",
            "c",
            "zephyr",
            "generic",
        ],
    )
    p_init.add_argument(
        "--with-replay",
        default="none",
        choices=["none", "ts", "bun", "python"],
        help="Scaffold a starter Quint ITF trace replay adapter pack",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config/playbooks")
    p_init.set_defaults(func=_cmd_init)

    p_doc = sub.add_parser("doctor", help="Check environment, config validity, and tree hygiene.")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_doc.add_argument(
        "--fix",
        action="store_true",
        help="Remove forbidden cache artifacts from watched trees",
    )
    p_doc.set_defaults(func=_cmd_doctor)

    p_gate = sub.add_parser("gate", help="Run configured DAG gates with step cache and receipts.")
    p_gate.add_argument("targets", nargs="*", default=["all"], help="Gate targets or 'all'")
    p_gate.add_argument("--no-cache", action="store_true", help="Bypass SQLite step cache")
    p_gate.add_argument("--verify-receipt", default=None, help="Verify an existing receipt file")
    p_gate.set_defaults(func=_cmd_gate)

    p_hyg = sub.add_parser("hygiene", help="Run public hygiene and anti-slop checks.")
    p_hyg.set_defaults(func=_cmd_hygiene)

    p_vac = sub.add_parser("vacuity", help="Run anti-vacuity checks on specs and commands.")
    p_vac.set_defaults(func=_cmd_vacuity)

    p_drift = sub.add_parser("drift", help="Check formal specs for code drift.")
    p_drift.add_argument(
        "--print-digests",
        action="store_true",
        help="Print current covered_files SHA-256 digests for all specs",
    )
    p_drift.add_argument(
        "--pr-range",
        default=None,
        metavar="BASE..HEAD",
        help="Check spec drift over a git range <base>..<head>",
    )
    drift_sub = p_drift.add_subparsers(dest="drift_cmd", required=False)
    p_remap = drift_sub.add_parser(
        "remap",
        help="Suggest base-branch squash commits for an orphaned spec anchor (report-only).",
    )
    p_remap.add_argument("spec")
    p_remap.add_argument("--base", default=None)
    p_drift.set_defaults(func=_cmd_drift)

    p_rep = sub.add_parser("replay", help="Run ITF trace replay adapters and log-trace checkers.")
    p_rep.add_argument("--skip-mutant", action="store_true", help="Skip REPLAY_MUTANT check")
    p_rep.set_defaults(func=_cmd_replay)

    p_pg = sub.add_parser(
        "patch-guard",
        help="Reject traversal, symlink escapes, binary diffs, and frozen-path edits.",
    )
    p_pg.add_argument(
        "--base",
        default=None,
        help="Compare the working tree against the tree at <ref> instead of HEAD",
    )
    p_pg.add_argument(
        "--diff-file",
        default=None,
        help="Inspect a unified diff file instead of the git working tree ('-' for stdin)",
    )
    p_pg.add_argument(
        "--allow-frozen",
        action="append",
        default=[],
        metavar="GLOB",
        help="Explicitly allow edits to a frozen path glob for this run (repeatable)",
    )
    p_pg.add_argument(
        "--policy-config",
        help="Load policy from this trusted config instead of the candidate config",
    )
    p_pg.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_pg.set_defaults(func=_cmd_patch_guard)

    p_loop = sub.add_parser("loop", help="Anti-doom-loop state machine and reviewer rotation.")
    loop_sub = p_loop.add_subparsers(dest="loop_cmd", required=True)

    p_rec = loop_sub.add_parser("record", help="Record an attempt and evaluate circuit breakers.")
    p_rec.add_argument("--task", default="default", help="Task identifier")
    p_rec.add_argument("--receipt", default=None, help="Path to gate receipt JSON")
    p_rec.add_argument("--diff-file", default=None, help="Path to diff file (default: git diff)")
    p_rec.add_argument("--author-family", default=None, help="Model family that authored the patch")
    p_rec.add_argument("--reviewer-family", default=None, help="Model family that reviewed")
    p_rec.set_defaults(func=_cmd_loop)

    p_stat = loop_sub.add_parser("status", help="Inspect doom-loop state for a task.")
    p_stat.add_argument("--task", default="default")
    p_stat.set_defaults(func=_cmd_loop)

    p_rev = loop_sub.add_parser("next-reviewer", help="Print next distinct reviewer model family.")
    p_rev.add_argument("--task", default="default")
    p_rev.add_argument("--author-family", default=None)
    p_rev.set_defaults(func=_cmd_loop)

    p_rst = loop_sub.add_parser("reset", help="Reset doom-loop state for a task.")
    p_rst.add_argument("--task", default="default")
    p_rst.set_defaults(func=_cmd_loop)

    plan = sub.add_parser("plan", help="Preview gate execution without running commands.")
    plan.add_argument("--target", default="all")
    plan.add_argument("--json", action="store_true")
    plan.add_argument(
        "--explain-cache", action="store_true", help="Explain cache hit/miss reasons for each gate"
    )
    plan.set_defaults(func=_cmd_plan)
    for name, spec in sorted(registry.get_commands().items()):
        if name in sub.choices:
            raise ValueError(f"Duplicate command: {name}")
        before = dict(sub.choices)
        handlers = {k: v.get_default("func") for k, v in before.items()}
        spec.register(sub)
        if any(
            sub.choices.get(k) is not v or v.get_default("func") is not handlers[k]
            for k, v in before.items()
        ):
            raise ValueError(f"Command {name} replaced an existing parser or handler")
        added = set(sub.choices) - set(before)
        if any(sub.choices[k] is old for k in added for old in before.values()):
            raise ValueError(f"Command {name} aliased an existing parser")
        if name not in added or any(sub.choices[k] is not sub.choices[name] for k in added):
            raise ValueError(f"Expected only command {name} and its aliases")
        if spec.handler is not None:
            sub.choices[name].set_defaults(func=spec.handler, pass_root=True)
        if not callable(sub.choices[name].get_default("func")):
            raise ValueError(f"Command {name} has no callable handler")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
        if getattr(args, "pass_root", False):
            return int(args.func(args, Path(args.root).resolve()))
        return int(args.func(args))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
