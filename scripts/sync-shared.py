#!/usr/bin/env python3
"""Sync shared/macos_app_kit/ and schemas/ into both standalone skills without symlinks."""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_PKG = ROOT / "shared" / "macos_app_kit"
SRC_SCHEMA = ROOT / "schemas" / "macos-app.v1.schema.json"
SKILL_ROOTS = (
    ROOT / "skills" / "macos-app-dev",
    ROOT / "skills" / "macos-app-release",
)
IGNORED_NAMES = {"__pycache__", ".DS_Store"}


def digest_and_mode(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    mode = stat.S_IMODE(path.stat().st_mode)
    return h.hexdigest(), mode


def collect_tree(base: Path) -> dict[str, tuple[str, int]]:
    if not base.exists():
        return {}
    result: dict[str, tuple[str, int]] = {}
    for root, dirs, files in os.walk(base, followlinks=False):
        rp = Path(root)
        dirs[:] = [d for d in sorted(dirs) if d not in IGNORED_NAMES]
        for d in dirs:
            if (rp / d).is_symlink():
                raise SystemExit(f"error: symlink forbidden in repo: {rp / d}")
        for f in sorted(files):
            if f in IGNORED_NAMES or f.endswith(".pyc"):
                continue
            full = rp / f
            if full.is_symlink():
                raise SystemExit(f"error: symlink forbidden in repo: {full}")
            result[full.relative_to(base).as_posix()] = digest_and_mode(full)
    return result


def check_no_symlinks(path: Path) -> None:
    if path.is_symlink():
        raise SystemExit(f"error: symlink forbidden in repo: {path}")
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, followlinks=False):
        rp = Path(root)
        for name in dirs + files:
            candidate = rp / name
            if candidate.is_symlink():
                raise SystemExit(f"error: symlink forbidden in repo: {candidate}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if any target drifts or contains symlinks")
    args = parser.parse_args()

    check_no_symlinks(ROOT / "skills")
    check_no_symlinks(ROOT / "shared")
    check_no_symlinks(ROOT / "schemas")
    if not SRC_PKG.is_dir():
        raise SystemExit(f"error: missing shared directory: {SRC_PKG}")
    if not SRC_SCHEMA.is_file():
        raise SystemExit(f"error: missing schema file: {SRC_SCHEMA}")

    src_map = collect_tree(SRC_PKG)
    if not src_map:
        raise SystemExit(f"error: no source files found in {SRC_PKG}")
    schema_meta = digest_and_mode(SRC_SCHEMA)

    if args.check:
        mismatches: list[str] = []
        for skill in SKILL_ROOTS:
            target_pkg = skill / "scripts" / "_lib" / "macos_app_kit"
            tgt_map = collect_tree(target_pkg)
            if tgt_map != src_map:
                missing = sorted(set(src_map) - set(tgt_map))
                extra = sorted(set(tgt_map) - set(src_map))
                diff = sorted(k for k in (set(src_map) & set(tgt_map)) if src_map[k] != tgt_map[k])
                mismatches.append(f"{target_pkg.relative_to(ROOT)}: missing={missing} extra={extra} diff={diff}")
            target_schema = skill / "scripts" / "_lib" / "macos-app.v1.schema.json"
            if not target_schema.is_file() or digest_and_mode(target_schema) != schema_meta:
                mismatches.append(f"{target_schema.relative_to(ROOT)}: schema mismatch or missing")
        if mismatches:
            for m in mismatches:
                print(f"drift: {m}", file=sys.stderr)
            print("Run `python3 scripts/sync-shared.py` to synchronize standalone skill copies.", file=sys.stderr)
            return 1
        print(f"OK: {len(src_map)} shared files + schema match across {len(SKILL_ROOTS)} standalone skills (0 symlinks).")
        return 0

    for skill in SKILL_ROOTS:
        target_pkg = skill / "scripts" / "_lib" / "macos_app_kit"
        if target_pkg.exists():
            shutil.rmtree(target_pkg)
        target_pkg.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            SRC_PKG,
            target_pkg,
            symlinks=False,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"),
        )
        target_schema = skill / "scripts" / "_lib" / "macos-app.v1.schema.json"
        shutil.copy2(SRC_SCHEMA, target_schema)
        print(f"Synced {len(src_map)} files + schema -> {(skill / 'scripts' / '_lib').relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
