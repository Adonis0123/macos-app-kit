"""Isolated Launch Services `.preview` bundle runner and Light/Dark scene snapshots."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .bundle import build_bundle
from .config import SCENE_RE


class PreviewError(RuntimeError):
    """Raised when isolated preview rendering or snapshot capture fails."""


def _validate_scene_name(scene: str, declared_scenes: list[str]) -> str:
    if not isinstance(scene, str) or not SCENE_RE.fullmatch(scene):
        raise PreviewError(f"Invalid preview scene name {scene!r}; must match {SCENE_RE.pattern}")
    if declared_scenes and scene not in declared_scenes:
        raise PreviewError(f"Unknown preview scene {scene!r}; declared scenes: {declared_scenes}")
    return scene


def _lsregister_path() -> str:
    return (
        "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/"
        "LaunchServices.framework/Versions/A/Support/lsregister"
    )


def register_preview_bundle(preview_app: Path, *, unregister: bool = False) -> None:
    lsreg = _lsregister_path()
    if not Path(lsreg).is_file():
        return
    flags = ["-u"] if unregister else ["-f"]
    subprocess.run([lsreg, *flags, str(preview_app)], capture_output=True, check=False)


def render_snapshot(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    scene: str,
    dark: bool,
    output_prefix: Path,
    build_dir: Path | None = None,
    timeout_s: float = 30.0,
) -> Path:
    """Build isolated `.preview` app and render a single non-activating scene PNG."""
    prev_cfg = cfg["preview"]
    if not prev_cfg["enabled"]:
        raise PreviewError("preview.enabled is false in .agents/macos-app.json")
    _validate_scene_name(scene, prev_cfg["scenes"])
    if not output_prefix.is_absolute():
        raise PreviewError("--snapshot output prefix must be an absolute path")

    base_build = build_dir if build_dir is not None else repo_root / "build"
    if base_build.is_symlink():
        raise PreviewError(f"Refusing symlinked build directory: {base_build}")
    if output_prefix.parent.is_symlink():
        raise PreviewError(f"Refusing symlinked snapshot parent directory: {output_prefix.parent}")
    cache_build = base_build / ".preview-cache.noindex"
    preview_id = f"{cfg['app']['bundleId']}{prev_cfg['bundleIdSuffix']}"
    host_arch = [os.uname().machine]

    app_path = build_bundle(
        cfg,
        repo_root,
        build_dir=cache_build,
        archs_override=host_arch,
        bundle_id_override=preview_id,
    )
    register_preview_bundle(app_path, unregister=False)

    env_args: list[str] = []
    merged_env: dict[str, str] = {
        **prev_cfg["stubEnv"],
        prev_cfg["sceneEnvVar"]: scene,
        prev_cfg["darkEnvVar"]: "1" if dark else "0",
        prev_cfg["outputEnvVar"]: str(output_prefix),
    }
    for key, val in merged_env.items():
        env_args.extend(["--env", f"{key}={val}"])

    if output_prefix.parent.is_symlink():
        raise PreviewError(f"Refusing symlinked snapshot parent directory: {output_prefix.parent}")
    output_prefix.parent.mkdir(parents=True, exist_ok=True)
    expected_png = Path(f"{output_prefix}.png")
    if expected_png.is_symlink():
        raise PreviewError(f"Refusing symlinked snapshot destination: {expected_png}")
    if expected_png.exists():
        expected_png.unlink()

    res = subprocess.run(
        ["/usr/bin/open", "-n", "-g", "-W", *env_args, str(app_path)],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if res.returncode != 0:
        raise PreviewError(f"Preview launch failed ({res.returncode}): {res.stderr.strip()}")
    if not expected_png.is_file() or expected_png.stat().st_size == 0:
        raise PreviewError(f"Preview exited without writing expected snapshot: {expected_png}")
    return expected_png


def capture_scene_matrix(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    scenes: list[str] | None = None,
    before_ref: str | None = None,
    build_dir: Path | None = None,
) -> list[Path]:
    """Render Light and Dark snapshots for requested scenes (and optional `--before <ref>`)."""
    selected = scenes or list(cfg["preview"]["scenes"])
    if not selected:
        raise PreviewError("No scenes supplied and preview.scenes is empty.")
    for sc in selected:
        _validate_scene_name(sc, cfg["preview"]["scenes"])

    base_build = build_dir if build_dir is not None else repo_root / "build"
    if base_build.is_symlink():
        raise PreviewError(f"Refusing symlinked build directory: {base_build}")
    raw_out_dir = base_build / "screenshots"
    if raw_out_dir.is_symlink():
        raise PreviewError(f"Refusing symlinked screenshots directory: {raw_out_dir}")
    out_dir = raw_out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    produced: list[Path] = []

    if before_ref:
        commit = subprocess.run(
            ["git", "rev-parse", "--verify", "--end-of-options", f"{before_ref}^{{commit}}"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if commit.returncode != 0:
            raise PreviewError(f"Invalid --before git ref {before_ref!r}: {commit.stderr.strip()}")
        with tempfile.TemporaryDirectory(prefix="macos-app-before-") as tmp:
            ref_repo = Path(tmp) / "ref"
            ref_repo.mkdir()
            archive = subprocess.Popen(["git", "archive", commit.stdout.strip()], cwd=repo_root, stdout=subprocess.PIPE)
            subprocess.run(["tar", "-x", "-C", str(ref_repo)], stdin=archive.stdout, check=True)
            if archive.wait() != 0:
                raise PreviewError(f"git archive failed for {before_ref}")
            for sc in selected:
                for dark in (False, True):
                    suffix = "dark" if dark else "light"
                    prefix = out_dir / f"{sc}.{suffix}.before"
                    produced.append(
                        render_snapshot(
                            cfg,
                            ref_repo,
                            scene=sc,
                            dark=dark,
                            output_prefix=prefix,
                            build_dir=Path(tmp) / "build",
                        )
                    )

    for sc in selected:
        for dark in (False, True):
            suffix = "dark" if dark else "light"
            prefix = out_dir / f"{sc}.{suffix}.after"
            produced.append(
                render_snapshot(
                    cfg,
                    repo_root,
                    scene=sc,
                    dark=dark,
                    output_prefix=prefix,
                    build_dir=base_build,
                )
            )
    return produced


def watch_live_preview(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    scene: str,
    dark: bool,
    build_dir: Path | None = None,
) -> None:
    """Launch isolated preview via Launch Services with a heartbeat lease file until interrupted."""
    prev_cfg = cfg["preview"]
    if not prev_cfg["enabled"]:
        raise PreviewError("preview.enabled is false in .agents/macos-app.json")
    _validate_scene_name(scene, prev_cfg["scenes"])
    base_build = build_dir if build_dir is not None else repo_root / "build"
    cache_build = base_build / ".preview-cache.noindex"
    preview_id = f"{cfg['app']['bundleId']}{prev_cfg['bundleIdSuffix']}"
    app_path = build_bundle(
        cfg,
        repo_root,
        build_dir=cache_build,
        archs_override=[os.uname().machine],
        bundle_id_override=preview_id,
    )
    register_preview_bundle(app_path)

    with tempfile.TemporaryDirectory(prefix="macos-app-lease-") as tmp:
        lease = Path(tmp) / "lease"
        lease.write_text("active", encoding="utf-8")
        env_args: list[str] = []
        merged_env = {
            **prev_cfg["stubEnv"],
            prev_cfg["sceneEnvVar"]: scene,
            prev_cfg["darkEnvVar"]: "1" if dark else "0",
            prev_cfg["leaseEnvVar"]: str(lease),
        }
        for key, val in merged_env.items():
            env_args.extend(["--env", f"{key}={val}"])
        subprocess.run(["/usr/bin/open", "-n", *env_args, str(app_path)], check=True)
        print(f"Live preview active ({scene}, dark={dark}). Press Ctrl-C to end lease.")
        try:
            while True:
                os.utime(lease, None)
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
