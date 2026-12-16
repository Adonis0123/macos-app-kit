"""Isolated Launch Services `.preview` bundle runner and Light/Dark scene snapshots."""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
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


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _pid_command(pid: int) -> str:
    proc = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _exact_exe_pids(exe_path: Path) -> list[int]:
    target = str(exe_path)
    proc = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True, check=False)
    pids: list[int] = []
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[1].strip() == target:
            try:
                pids.append(int(parts[0]))
            except ValueError:
                pass
    return pids


def _stop_pid(pid: int, *, my_pid: int, timeout_s: float = 2.0) -> None:
    if pid <= 1 or pid == my_pid or not _pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and _pid_alive(pid):
        time.sleep(0.05)


def _is_safe_lease_path(raw: str) -> bool:
    if not raw or not os.path.isabs(raw):
        return False
    path = Path(raw)
    if path.is_symlink():
        return False
    parent_real = os.path.realpath(str(path.parent))
    tmp_roots = {os.path.realpath(p) for p in (tempfile.gettempdir(), "/tmp", "/private/tmp") if p}
    return any(parent_real == r or parent_real.startswith(r + os.sep) for r in tmp_roots)


def _claim_live_slot(
    slot_dir: Path,
    *,
    token: str,
    lease_path: Path | None,
    app_exe: Path,
    watcher_markers: tuple[str, ...] = ("macos-dev.py", "preview.sh"),
) -> None:
    """Enforce at most one active live preview per project by revoking and stopping any prior owner."""
    slot_dir.mkdir(parents=True, exist_ok=True)
    lock_path = slot_dir / "live.lock"
    slot_path = slot_dir / "live.slot.json"
    my_pid = os.getpid()
    with lock_path.open("a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        prev: dict[str, Any] | None = None
        if slot_path.is_file() and not slot_path.is_symlink():
            try:
                parsed = json.loads(slot_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    prev = parsed
            except (OSError, json.JSONDecodeError):
                prev = None
        if prev is not None and prev.get("token") != token:
            old_lease = str(prev.get("leasePath") or "")
            if _is_safe_lease_path(old_lease):
                for suffix in ("", ".closed"):
                    target = Path(old_lease + suffix)
                    if not target.is_symlink():
                        try:
                            target.unlink()
                        except OSError:
                            pass
            old_watcher = prev.get("watcherPid")
            if isinstance(old_watcher, int) and old_watcher != my_pid and _pid_alive(old_watcher):
                cmd = _pid_command(old_watcher)
                if any(m in cmd for m in watcher_markers):
                    _stop_pid(old_watcher, my_pid=my_pid, timeout_s=2.0)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and _exact_exe_pids(app_exe):
            time.sleep(0.1)
        for app_pid in _exact_exe_pids(app_exe):
            _stop_pid(app_pid, my_pid=my_pid, timeout_s=1.0)
        payload = {
            "token": token,
            "watcherPid": my_pid,
            "leasePath": str(lease_path) if lease_path is not None else "",
            "appExecutable": str(app_exe),
        }
        tmp_slot = slot_path.with_name(f".slot-{my_pid}.tmp")
        tmp_slot.write_text(json.dumps(payload) + "\n", encoding="utf-8")
        os.replace(tmp_slot, slot_path)


def _slot_is_ours(slot_dir: Path, token: str) -> bool:
    slot_path = slot_dir / "live.slot.json"
    if not slot_path.is_file() or slot_path.is_symlink():
        return False
    try:
        data = json.loads(slot_path.read_text(encoding="utf-8"))
        return isinstance(data, dict) and data.get("token") == token
    except (OSError, json.JSONDecodeError):
        return False


def _release_live_slot(slot_dir: Path, token: str) -> None:
    lock_path = slot_dir / "live.lock"
    slot_path = slot_dir / "live.slot.json"
    if not slot_dir.is_dir():
        return
    with lock_path.open("a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if slot_path.is_file() and not slot_path.is_symlink():
            try:
                data = json.loads(slot_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {}
            if isinstance(data, dict) and data.get("token") == token:
                try:
                    slot_path.unlink()
                except OSError:
                    pass


def watch_live_preview(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    scene: str,
    dark: bool,
    build_dir: Path | None = None,
    poll_interval_s: float = 0.5,
) -> None:
    """Launch a single project-scoped live preview via Launch Services and exit when closed or replaced (F-20)."""
    prev_cfg = cfg["preview"]
    if not prev_cfg["enabled"]:
        raise PreviewError("preview.enabled is false in .agents/macos-app.json")
    _validate_scene_name(scene, prev_cfg["scenes"])
    base_build = build_dir if build_dir is not None else repo_root / "build"
    if base_build.is_symlink():
        raise PreviewError(f"Refusing symlinked build directory: {base_build}")
    cache_build = base_build / ".preview-cache.noindex"
    slot_dir = cache_build / "live"
    preview_id = f"{cfg['app']['bundleId']}{prev_cfg['bundleIdSuffix']}"
    expected_app_exe = cache_build / "app.noindex" / f"{cfg['app']['name']}.app" / "Contents" / "MacOS" / cfg["build"]["mainExecutable"]["name"]
    token = uuid.uuid4().hex

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        _claim_live_slot(slot_dir, token=token, lease_path=None, app_exe=expected_app_exe)
        app_path = build_bundle(
            cfg,
            repo_root,
            build_dir=cache_build,
            archs_override=[os.uname().machine],
            bundle_id_override=preview_id,
        )
        register_preview_bundle(app_path)
        app_exe = app_path / "Contents" / "MacOS" / cfg["build"]["mainExecutable"]["name"]

        with tempfile.TemporaryDirectory(prefix="macos-app-lease-") as tmp:
            lease = Path(tmp) / "lease"
            closed_marker = Path(f"{lease}.closed")
            lease.write_text("active\n", encoding="utf-8")
            _claim_live_slot(slot_dir, token=token, lease_path=lease, app_exe=app_exe)
            try:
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
                print(f"Live preview active ({scene}, dark={dark}, single-instance). Close the window or press Ctrl-C to stop.")
                while True:
                    if closed_marker.exists():
                        print("Preview window closed by user; stopping watcher.")
                        break
                    if not _slot_is_ours(slot_dir, token):
                        print("Preview slot claimed by a newer preview; stopping watcher.")
                        break
                    if not lease.exists():
                        break
                    os.utime(lease, None)
                    time.sleep(poll_interval_s)
            except (KeyboardInterrupt, SystemExit):
                pass
            finally:
                for p in (lease, closed_marker):
                    try:
                        p.unlink()
                    except OSError:
                        pass
    finally:
        _release_live_slot(slot_dir, token)
        signal.signal(signal.SIGTERM, prev_sigterm)
