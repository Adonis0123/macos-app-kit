"""Transactional local installation with Designated Requirement & multi-process safety."""
from __future__ import annotations

import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .bundle import app_output_path, resolve_inside_repo
from .config import BUNDLE_ID_RE, TCC_RE, resolve_env
from .macho_signing import codesign_details

TCC_DB = Path("/Library/Application Support/com.apple.TCC/TCC.db")


class InstallError(RuntimeError):
    """Raised when preflight or atomic installation fails."""


class PermissionNeededError(RuntimeError):
    """Raised with exit status 2 when required TCC permissions need user action."""


def designated_requirement(app_path: Path) -> str | None:
    proc = subprocess.run(
        ["codesign", "-d", "-r-", str(app_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("designated => "):
            return line[len("designated => ") :].strip()
    return None


def _read_bundle_id(app_path: Path) -> str | None:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    try:
        data = plistlib.loads(plist_path.read_bytes())
        val = data.get("CFBundleIdentifier")
        return str(val) if isinstance(val, str) else None
    except Exception:
        return None


_GH_FEED_RE = re.compile(r"^https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9._-]*)/releases/")


def read_installed_sparkle_config(app_path: Path) -> tuple[str | None, str | None]:
    """Read (SUPublicEDKey, SUFeedURL) from an existing .app bundle's Info.plist."""
    plist_path = app_path / "Contents" / "Info.plist"
    if app_path.is_symlink() or not plist_path.is_file() or plist_path.is_symlink():
        return None, None
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return None, None
    key = data.get("SUPublicEDKey")
    feed = data.get("SUFeedURL")
    key_s = key.strip() if isinstance(key, str) and key.strip() else None
    feed_s = feed.strip() if isinstance(feed, str) and feed.strip() else None
    return key_s, feed_s


def extract_github_repository(feed_url: str | None) -> str | None:
    if not feed_url:
        return None
    match = _GH_FEED_RE.match(feed_url.strip())
    return match.group(1) if match else None


def _verify_sparkle_continuity(
    *,
    installed_key: str | None,
    candidate_app: Path,
    dest: Path,
    new_cert: bool,
    allow_disable_updates: bool,
) -> None:
    if not installed_key or allow_disable_updates:
        return
    built_key, built_feed = read_installed_sparkle_config(candidate_app)
    if not built_key or not built_feed:
        raise InstallError(
            f"Candidate bundle omits Sparkle update config (SUPublicEDKey/SUFeedURL) currently active on {dest}.\n"
            "Set SPARKLE_PUBLIC_KEY and RELEASE_REPOSITORY (or pass --allow-disable-updates). Nothing was installed."
        )
    if built_key != installed_key and not new_cert:
        raise InstallError(
            f"SUPublicEDKey changed relative to {dest}. Pass --new-cert only when rotating update keys intentionally. "
            "Nothing was installed."
        )


def _bundle_executables(cfg: dict[str, Any], bundle_root: Path) -> list[dict[str, str]]:
    """Return every executable descriptor inside the bundle (main, extras, nestedApps)."""
    entries: list[dict[str, str]] = [
        {
            "role": "main",
            "lifecycle": "resident",
            "path": str(bundle_root / "Contents" / "MacOS" / cfg["build"]["mainExecutable"]["name"]),
            "name": cfg["build"]["mainExecutable"]["name"],
        }
    ]
    for extra in cfg["build"]["extraExecutables"]:
        entries.append({
            "role": "extra",
            "lifecycle": extra["lifecycle"],
            "path": str(bundle_root / "Contents" / extra["bundleSubdir"] / extra["name"]),
            "name": extra["name"],
        })
    for nested in cfg["build"]["nestedApps"]:
        exe_name = nested["executable"]["name"]
        entries.append({
            "role": "nested",
            "lifecycle": nested["lifecycle"],
            "path": str(
                bundle_root / "Contents" / nested["bundleSubdir"] / f"{nested['name']}.app" / "Contents" / "MacOS" / exe_name
            ),
            "name": exe_name,
        })
    return entries


def _list_processes() -> list[tuple[int, int, int, str]]:
    """Return [(pid, ppid, uid, executable_path)] using ps(1)."""
    proc = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,uid=,comm="],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise InstallError("Failed to inspect running processes via ps")
    rows: list[tuple[int, int, int, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 4:
            continue
        try:
            pid, ppid, uid = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        rows.append((pid, ppid, uid, parts[3]))
    return rows


def _discover_existing_bundle_executables(dest_app: Path) -> list[dict[str, str]]:
    """Discover executables inside an already-installed bundle (catches renamed/removed legacy helpers)."""
    if dest_app.is_symlink() or not dest_app.is_dir():
        return []
    contents = dest_app / "Contents"
    if contents.is_symlink():
        raise InstallError(f"Refusing symlinked Contents directory in {dest_app}")
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for subdir in ("MacOS", "Helpers"):
        folder = contents / subdir
        if folder.is_symlink():
            raise InstallError(f"Refusing symlinked {subdir} directory in {dest_app}")
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink():
                continue
            if entry.is_file():
                p = str(entry)
                if p not in seen:
                    seen.add(p)
                    found.append({"role": "legacy", "lifecycle": "onDemand", "path": p, "name": entry.name})
            elif entry.is_dir() and entry.name.endswith(".app"):
                nested_contents = entry / "Contents"
                if nested_contents.is_symlink():
                    raise InstallError(f"Refusing symlinked Contents directory in {entry}")
                nested_macos = nested_contents / "MacOS"
                if nested_macos.is_dir() and not nested_macos.is_symlink():
                    for sub_entry in sorted(nested_macos.iterdir()):
                        if sub_entry.is_file() and not sub_entry.is_symlink():
                            p = str(sub_entry)
                            if p not in seen:
                                seen.add(p)
                                found.append({"role": "legacy", "lifecycle": "onDemand", "path": p, "name": sub_entry.name})
    return found


def _snapshot_bundle_processes(
    cfg: dict[str, Any],
    dest_app: Path,
    *,
    allow_non_launchd_main: bool = False,
    allow_multiple_main: bool = False,
    check_external_copies: bool = True,
) -> dict[str, list[tuple[int, int, int, str]]]:
    """Verify no external copy is running and return PIDs grouped by bundle executable path."""
    my_uid = os.getuid()
    tracked = _bundle_executables(cfg, dest_app)
    tracked_by_path: dict[str, dict[str, str]] = {entry["path"]: entry for entry in tracked}
    for legacy in _discover_existing_bundle_executables(dest_app):
        tracked_by_path.setdefault(legacy["path"], legacy)
    tracked_names = {entry["name"] for entry in tracked_by_path.values()}
    if dest_app.exists() and (dest_app / "Contents").is_symlink():
        raise InstallError(f"Refusing symlinked Contents directory in {dest_app}")
    dest_contents_prefixes = {str(dest_app / "Contents") + "/"}
    if dest_app.exists() and not dest_app.is_symlink():
        dest_contents_prefixes.add(str(dest_app.resolve() / "Contents") + "/")
    procs = _list_processes()

    def _is_inside_dest(exe_path: str) -> bool:
        return exe_path in tracked_by_path or any(exe_path.startswith(pref) for pref in dest_contents_prefixes)

    # Check for running copies outside dest_app (e.g. from build/ or Downloads/).
    if check_external_copies:
        for pid, _ppid, uid, exe in procs:
            if uid != my_uid or _is_inside_dest(exe):
                continue
            base = os.path.basename(exe)
            if base in tracked_names:
                raise InstallError(
                    f"Another copy of {base} is running outside {dest_app} (pid {pid}: {exe}). "
                    "Quit it first; nothing was stopped."
                )

    grouped: dict[str, list[tuple[int, int, int, str]]] = {p: [] for p in tracked_by_path}
    for pid, ppid, uid, exe in procs:
        if _is_inside_dest(exe):
            if uid != my_uid:
                raise InstallError(f"Installed executable {exe} is running under another uid {uid} (pid {pid}).")
            entry = tracked_by_path.get(exe)
            if entry is not None and entry["role"] == "main" and not allow_non_launchd_main and ppid != 1:
                raise InstallError(
                    f"Main executable {exe} (pid {pid}) has ppid={ppid} (expected 1 / Launch Services). Nothing stopped."
                )
            grouped.setdefault(exe, []).append((pid, ppid, uid, exe))

    main_path = tracked[0]["path"]
    if not allow_multiple_main and len(grouped[main_path]) > 1:
        raise InstallError(f"Expected at most one running {main_path}, found {len(grouped[main_path])}. Nothing stopped.")
    return grouped


def _stop_pids(pids: list[int], expected_exe: str, timeout_s: float = 5.0) -> None:
    if not pids:
        return
    for pid in pids:
        # Re-verify PID identity right before signaling.
        live = [row for row in _list_processes() if row[0] == pid and row[3] == expected_exe]
        if not live:
            continue
        os.kill(pid, 15)  # SIGTERM

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        remaining = [row for row in _list_processes() if row[0] in pids and row[3] == expected_exe]
        if not remaining:
            return
        time.sleep(0.1)
    raise InstallError(f"Timed out waiting for {expected_exe} (pids={pids}) to terminate.")


def _stop_all_bundle_processes(
    cfg: dict[str, Any],
    dest_app: Path,
    snapshot: dict[str, list[tuple[int, int, int, str]]],
    *,
    rollback: bool = False,
) -> None:
    # Stop main & resident processes FIRST so they do not respawn onDemand helper panels (F-18 / TypePilot core.m).
    tracked = _bundle_executables(cfg, dest_app)
    handled_paths: set[str] = set()
    for role_filter in ("resident", "onDemand"):
        for entry in tracked:
            if entry["lifecycle"] != role_filter:
                continue
            handled_paths.add(entry["path"])
            pids = [row[0] for row in snapshot.get(entry["path"], [])]
            _stop_pids(pids, entry["path"])

    # Also stop any legacy or prefix-matched executables discovered inside the existing bundle.
    for exe_path, rows in snapshot.items():
        if exe_path in handled_paths:
            continue
        _stop_pids([row[0] for row in rows], exe_path)

    # Sweep once more for any newly spawned helper/main/legacy PIDs before moving the bundle.
    residual = _snapshot_bundle_processes(
        cfg,
        dest_app,
        allow_non_launchd_main=True,
        allow_multiple_main=True,
        check_external_copies=not rollback,
    )
    for exe_path, rows in residual.items():
        _stop_pids([row[0] for row in rows], exe_path)

    # Confirm no process respawned after the second sweep before proceeding to file replacement.
    after = _snapshot_bundle_processes(
        cfg,
        dest_app,
        allow_non_launchd_main=True,
        allow_multiple_main=True,
        check_external_copies=not rollback,
    )
    still_running = {p: [r[0] for r in rows] for p, rows in after.items() if rows}
    if still_running:
        raise InstallError(f"Processes inside {dest_app} continued respawning after stop: {still_running}")


def _check_tcc_permissions(cfg: dict[str, Any], dest_app: Path) -> list[str]:
    perms = cfg.get("permissions", [])
    if not perms:
        return []
    print("==> Permissions")
    missing_required: list[str] = []
    for perm in perms:
        name = perm["name"]
        service = perm["tccService"]
        optional = perm.get("optional", False)
        applies_to = perm.get("appliesTo", "main")
        target_app = (
            dest_app
            if applies_to == "main"
            else next(
                (
                    dest_app / "Contents" / n["bundleSubdir"] / f"{n['name']}.app"
                    for n in cfg["build"]["nestedApps"]
                    if n["name"] == applies_to
                ),
                dest_app,
            )
        )
        bundle_id = _read_bundle_id(target_app) or cfg["app"]["bundleId"]
        if not BUNDLE_ID_RE.fullmatch(bundle_id):
            raise InstallError(f"Invalid bundle identifier {bundle_id!r} for TCC check")
        if not TCC_RE.fullmatch(service):
            raise InstallError(f"Invalid TCC service name {service!r}")
        if not TCC_DB.exists():
            print(f"    {name}: unknown (TCC.db unreadable; verify in Setup Guide / System Settings)")
            continue
        query = (
            f"select auth_value, hex(csreq) from access "
            f"where service = '{service}' and client = '{bundle_id}' and client_type = 0;"
        )
        proc = subprocess.run(["sqlite3", "-readonly", str(TCC_DB), query], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            # Never report unreadable TCC.db as granted.
            print(f"    {name}: unknown (check System Settings -> Privacy & Security)")
            continue
        row = proc.stdout.strip().splitlines()
        if not row:
            state = "not granted yet (optional)" if optional else "not granted yet"
            print(f"    {name}: {state}")
            if not optional:
                missing_required.append(name)
            continue
        parts = row[0].split("|", 1)
        auth_val = parts[0]
        csreq_hex = parts[1].strip() if len(parts) > 1 else ""
        req_state = "unknown"  # "match" | "mismatch" | "unknown"
        if csreq_hex:
            try:
                csreq_bytes = bytes.fromhex(csreq_hex)
            except ValueError:
                csreq_bytes = b""
            if csreq_bytes:
                csreq_proc = subprocess.run(
                    ["csreq", "-r", "-", "-t"],
                    input=csreq_bytes,
                    capture_output=True,
                    check=False,
                )
                req_text = csreq_proc.stdout.decode("utf-8", errors="ignore").strip()
                if csreq_proc.returncode == 0 and req_text:
                    ver = subprocess.run(
                        ["codesign", "--verify", f"-R={req_text}", str(target_app)],
                        capture_output=True,
                        check=False,
                    )
                    req_state = "match" if ver.returncode == 0 else "mismatch"
        if req_state == "mismatch":
            print(f"    {name}: signature mismatch with existing TCC grant")
            if not optional:
                missing_required.append(name)
        elif auth_val != "2":
            print(f"    {name}: turned off in System Settings")
            if not optional:
                missing_required.append(name)
        elif req_state == "unknown":
            print(f"    {name}: unknown (could not decode TCC csreq; check System Settings -> Privacy & Security)")
        else:
            print(f"    {name}: granted")
    return missing_required


def install_dev(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    built_app: Path,
    install_dir: Path | None = None,
    build_dir: Path | None = None,
    new_cert: bool = False,
    allow_disable_updates: bool = False,
    launch: bool = True,
) -> Path:
    """Install a built .app atomically, preserving Designated Requirement & rolling back on launch failure."""
    repo_real = repo_root.resolve()
    out_build_dir = build_dir if build_dir is not None else repo_real / "build"
    raw_install = install_dir or Path(resolve_env(cfg, "INSTALL_DIR") or "/Applications")
    raw_install.mkdir(parents=True, exist_ok=True)
    target_dir = raw_install.resolve()

    app_name = cfg["app"]["name"]
    dest = target_dir / f"{app_name}.app"
    expected_bundle_id = cfg["app"]["bundleId"]

    if not built_app.is_dir() or built_app.is_symlink():
        raise InstallError(f"Built bundle missing or symlinked: {built_app}")
    if _read_bundle_id(built_app) != expected_bundle_id:
        raise InstallError(f"Built bundle identifier does not match {expected_bundle_id}")

    sig_text, sig_lines = codesign_details(built_app)
    if not any(line.startswith("Authority=") for line in sig_lines) or "Signature=adhoc" in sig_text:
        raise InstallError(
            f"{built_app} is signed ad-hoc. Set a real or self-signed certificate; nothing was installed."
        )

    if dest.is_symlink():
        raise InstallError(f"Refusing symlinked installation destination: {dest}")
    if dest.exists() and (dest / "Contents").is_symlink():
        raise InstallError(f"Refusing symlinked Contents directory in {dest}")
    if dest.exists() and _read_bundle_id(dest) != expected_bundle_id:
        raise InstallError(f"Unexpected bundle identifier at {dest}; nothing was modified.")

    # Check Designated Requirement compatibility BEFORE stopping anything (F-03).
    installed_req: str | None = None
    installed_sparkle_key: str | None = None
    if dest.is_dir():
        installed_sparkle_key, _ = read_installed_sparkle_config(dest)
        _verify_sparkle_continuity(
            installed_key=installed_sparkle_key,
            candidate_app=built_app,
            dest=dest,
            new_cert=new_cert,
            allow_disable_updates=allow_disable_updates,
        )
    if dest.is_dir() and not new_cert:
        installed_req = designated_requirement(dest)
        if not installed_req:
            raise InstallError(f"Could not read Designated Requirement of existing {dest}; nothing modified.")
        compat = subprocess.run(
            ["codesign", "--verify", f"-R={installed_req}", str(built_app)],
            capture_output=True,
            text=True,
            check=False,
        )
        if compat.returncode != 0:
            raise InstallError(
                f"Signing certificate changed relative to {dest}. Installing it invalidates TCC grants.\n"
                "Re-run with --new-cert only if switching certificates intentionally. Nothing was installed."
            )

    initial_procs = _snapshot_bundle_processes(cfg, dest)
    main_exe_path = str(dest / "Contents" / "MacOS" / cfg["build"]["mainExecutable"]["name"])
    had_running_main = bool(initial_procs.get(main_exe_path))
    slug = re.sub(r"[^a-z0-9-]+", "-", app_name.lower()).strip("-") or "app"
    stage_dir = Path(tempfile.mkdtemp(prefix=f".{slug}-", dir=target_dir))
    next_stage = stage_dir / "next.noindex"
    prev_stage = stage_dir / "previous.noindex"
    next_stage.mkdir()
    prev_stage.mkdir()
    staged_app = next_stage / f"{app_name}.app"
    previous_app = prev_stage / f"{app_name}.app"
    rollback_dir = out_build_dir / "rollback.noindex" / stage_dir.name

    stopped_previous_procs = False
    moved_previous_out = False
    swapped_new_in = False
    committed = False
    try:
        subprocess.run(["ditto", str(built_app), str(staged_app)], check=True)
        if _read_bundle_id(staged_app) != expected_bundle_id:
            raise InstallError(f"Staged bundle identifier changed; expected {expected_bundle_id}")
        staged_sig_text, staged_sig_lines = codesign_details(staged_app)
        if not any(line.startswith("Authority=") for line in staged_sig_lines) or "Signature=adhoc" in staged_sig_text:
            raise InstallError("Staged app is signed ad-hoc; aborting before replacing installed bundle.")
        staged_req = designated_requirement(staged_app)
        if not staged_req:
            raise InstallError("Staged app has no Designated Requirement")
        verify_cmd = ["codesign", "--verify", "--deep", "--strict", f"-R={staged_req}", str(staged_app)]
        if subprocess.run(verify_cmd, capture_output=True, check=False).returncode != 0:
            raise InstallError("Staged bundle signature verification failed")
        if installed_req is not None:
            staged_compat = subprocess.run(
                ["codesign", "--verify", "--deep", "--strict", f"-R={installed_req}", str(staged_app)],
                capture_output=True,
                text=True,
                check=False,
            )
            if staged_compat.returncode != 0:
                raise InstallError(
                    "Staged bundle no longer matches the installed app's Designated Requirement "
                    "(source bundle changed during staging). Nothing was installed."
                )
        _verify_sparkle_continuity(
            installed_key=installed_sparkle_key,
            candidate_app=staged_app,
            dest=dest,
            new_cert=new_cert,
            allow_disable_updates=allow_disable_updates,
        )

        current_procs = _snapshot_bundle_processes(cfg, dest)
        if current_procs != initial_procs:
            raise InstallError("Running bundle processes changed during staging; aborting before stopping.")

        _stop_all_bundle_processes(cfg, dest, initial_procs)
        stopped_previous_procs = True

        print(f"==> Installing {dest}")
        if dest.exists():
            os.replace(dest, previous_app)
            moved_previous_out = True
        os.replace(staged_app, dest)
        swapped_new_in = True

        if launch:
            _launch_and_verify(cfg, dest)

        # Transaction commit point: new app is installed and verified; post-commit archival/logging must never roll back.
        committed = True

        if moved_previous_out and previous_app.exists():
            rollback_dir.mkdir(parents=True, exist_ok=True)
            shutil.move(str(previous_app), str(rollback_dir / f"{app_name}.app"))
            print(f"==> Previous app saved in {rollback_dir}")

    except BaseException as exc:
        if committed:
            raise
        # Roll back cleanly on ANY pre-commit failure or interruption (including KeyboardInterrupt):
        # detect new bundle in dest even on a fresh install interrupted right after os.replace(staged_app, dest).
        new_bundle_in_dest = swapped_new_in or (dest.exists() and not staged_app.exists())
        if new_bundle_in_dest or moved_previous_out or previous_app.exists():
            try:
                if new_bundle_in_dest or (dest.exists() and previous_app.exists()):
                    post_procs = _snapshot_bundle_processes(
                        cfg,
                        dest,
                        allow_non_launchd_main=True,
                        allow_multiple_main=True,
                        check_external_copies=False,
                    )
                    _stop_all_bundle_processes(cfg, dest, post_procs, rollback=True)
                    if dest.exists():
                        failed_dest = stage_dir / "failed-next.noindex"
                        failed_dest.mkdir(exist_ok=True)
                        os.replace(dest, failed_dest / f"{app_name}.app")
                if previous_app.exists() and not dest.exists():
                    os.replace(previous_app, dest)
                    if launch and had_running_main:
                        subprocess.run(["/usr/bin/open", "-n", "-g", str(dest)], check=False)
            except BaseException as rb_exc:
                preserved_loc = stage_dir
                try:
                    rollback_dir.mkdir(parents=True, exist_ok=True)
                    if stage_dir.exists():
                        target_staging = rollback_dir / "staging.noindex"
                        shutil.move(str(stage_dir), str(target_staging))
                        preserved_loc = target_staging
                except OSError:
                    # Keep stage_dir intact in place so previous_app is never lost.
                    preserved_loc = stage_dir
                raise InstallError(
                    f"Install failed ({exc}) AND automatic rollback encountered an issue ({rb_exc}). "
                    f"Recovery bundle kept at {preserved_loc}."
                ) from exc
        elif stopped_previous_procs and dest.exists() and launch and had_running_main:
            # Stopped the old main app, then failed before moving dest: relaunch only if main is not already running.
            still_up = _snapshot_bundle_processes(
                cfg,
                dest,
                allow_non_launchd_main=True,
                allow_multiple_main=True,
                check_external_copies=False,
            )
            if not still_up.get(main_exe_path):
                subprocess.run(["/usr/bin/open", "-n", "-g", str(dest)], check=False)
        if stage_dir.exists() and not previous_app.exists():
            try:
                rollback_dir.mkdir(parents=True, exist_ok=True)
                shutil.move(str(stage_dir), str(rollback_dir / "staging.noindex"))
            except OSError:
                pass
        if not isinstance(exc, Exception) or isinstance(exc, InstallError):
            raise
        raise InstallError(str(exc)) from exc
    finally:
        # Never delete stage_dir if it still holds the sole copy of previous_app.
        if stage_dir.exists() and not previous_app.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    missing_tcc = _check_tcc_permissions(cfg, dest)
    if missing_tcc:
        joined = ", ".join(missing_tcc)
        print(f"ACTION NEEDED: Grant {joined} permission(s) to {app_name} in System Settings -> Privacy & Security.")
        raise PermissionNeededError(joined)

    return dest


def _launch_and_verify(cfg: dict[str, Any], dest_app: Path) -> None:
    open_res = subprocess.run(["/usr/bin/open", "-n", "-g", str(dest_app)], capture_output=True, text=True, check=False)
    if open_res.returncode != 0:
        raise InstallError(f"/usr/bin/open failed: {open_res.stderr.strip()}")
    main_path = str(dest_app / "Contents" / "MacOS" / cfg["build"]["mainExecutable"]["name"])
    started: list[tuple[int, int, int, str]] = []
    for _ in range(50):
        rows = _snapshot_bundle_processes(cfg, dest_app)
        started = rows[main_path]
        if started:
            break
        time.sleep(0.1)
    if len(started) != 1 or started[0][1] != 1:
        raise InstallError("Could not verify a single independently launched main process (ppid == 1).")
    # A crashing launch can survive the first poll; wait 2 seconds before declaring success.
    time.sleep(2.0)
    after = _snapshot_bundle_processes(cfg, dest_app)
    if after[main_path] != started:
        raise InstallError("Newly launched application exited or restarted during 2-second stability check.")
