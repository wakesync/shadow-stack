"""Trusted installed manifests only. Never import repository-provided code."""

import tomllib
from pathlib import Path
from typing import Any

PACKS = Path(__file__).parent / "packs"


def catalog() -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for path in sorted(PACKS.glob("*/pack.toml")):
        data = tomllib.loads(path.read_text())
        if data["name"] != path.parent.name or set(data["expected_kills"].values()) != {
            i["val"] for i in data["invariants"]
        }:
            raise ValueError(f"Invalid manifest: {path.name}")
        entries[data["name"]] = data
    return entries


def contained(root: Path, rel: str) -> Path:
    path = Path(rel)
    if not path.parts or path.is_absolute() or ".." in path.parts or "\\" in rel or ":" in rel:
        raise ValueError("Expected a repository-relative directory")
    target = root.resolve()
    for part in path.parts:
        target /= part
        if target.is_symlink():
            raise ValueError("Symlink in destination")
    return target


def scaffold(root: Path, name: str, rel: str, force: bool = False) -> None:
    data = catalog()[name]
    dest = contained(root, rel)
    files = [dest / f for f in ("spec.qnt", "pack.toml", data["template"])]
    for file in files:
        if file.is_symlink() or (
            file.exists() and (not force or not file.is_file() or file.stat().st_nlink != 1)
        ):
            raise ValueError(f"Unsafe or existing file: {file.name}")
    dest.mkdir(parents=True, exist_ok=True)
    for file in files:
        with file.open("wb" if force else "xb") as out:
            out.write((PACKS / name / file.name).read_bytes())
