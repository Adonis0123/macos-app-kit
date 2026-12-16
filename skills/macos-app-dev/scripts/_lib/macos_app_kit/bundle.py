"""Build, bundle assembly, Info.plist sealing, RPATH scrubbing, and signing."""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .config import ConfigError, resolve_env, resolve_inside_repo, validate_rel_path
from .macho_signing import (
    SigningError,
    is_developer_id_identity,
    is_macho_executable,
    scan_bundle_leaked_paths,
    scrub_rpaths_and_symbols,
    sign_single_bundle,
    verify_identity_available,
)


class BundleError(RuntimeError):
    """Raised when compiling or assembling a .app bundle fails."""


def app_output_path(cfg: dict[str, Any], build_dir: Path) -> Path:
    return build_dir / "app.noindex" / f"{cfg['app']['name']}.app"


def _git_commit_count(repo_root: Path) -> int:
    proc = subprocess.run(
        ["git", "rev-list", "--count", "HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # Gracefully handle unborn HEAD in brand-new repositories.
        return 1
    try:
        return max(1, int(proc.stdout.strip()))
    except ValueError:
        return 1


def _resolve_version_and_build(cfg: dict[str, Any], repo_root: Path, version_override: str | None) -> tuple[str, str]:
    ver = version_override or resolve_env(cfg, "VERSION")
    if not ver:
        desc = subprocess.run(
            ["git", "describe", "--tags", "--abbrev=0"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        ver = desc.stdout.strip() if desc.returncode == 0 else "0.0.0"
    ver = ver.lstrip("v") or "0.0.0"
    if not re.fullmatch(r"[0-9]+(\.[0-9]+){0,2}", ver):
        raise BundleError(f"Version {ver!r} must match X.Y.Z")

    build_str = resolve_env(cfg, "BUILD")
    if build_str is None:
        build_num = cfg["build"]["buildNumberOffset"] + _git_commit_count(repo_root)
        build_str = str(build_num)
    elif not re.fullmatch(r"[0-9]+", build_str):
        raise BundleError(f"Build number {build_str!r} must be an integer")
    return ver, build_str


def _validate_sparkle_config(cfg: dict[str, Any], sign_identity: str, sparkle_key: str | None, release_repo: str | None) -> tuple[str | None, str | None]:
    if not sparkle_key:
        return None, release_repo
    if sign_identity == "-":
        raise BundleError("Ad-hoc builds cannot subscribe to Sparkle updates")
    repo = release_repo or cfg["app"]["repository"]
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9._-]*", repo):
        raise BundleError(f"Invalid release repository {repo!r}")
    import base64

    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", sparkle_key):
        raise BundleError("Expected a 32-byte base64 Sparkle public key")
    try:
        decoded = base64.b64decode(sparkle_key, validate=True)
    except Exception as exc:
        raise BundleError("Malformed base64 Sparkle public key") from exc
    if len(decoded) != 32 or decoded == b"\x00" * 32:
        raise BundleError("Sparkle public key must decode to non-zero 32 bytes")
    return sparkle_key, repo


def _run_pre_build_commands(cfg: dict[str, Any], pkg_dir: Path) -> None:
    for cmd in cfg["build"].get("preBuildCommands", []):
        res = subprocess.run(cmd, cwd=pkg_dir, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise BundleError(f"Pre-build command {cmd!r} failed: {res.stderr.strip() or res.stdout.strip()}")


def _swiftpm_build(pkg_dir: Path, archs: list[str], require_universal: bool) -> Path:
    def _run(selected_archs: list[str]) -> Path | None:
        flags: list[str] = []
        for a in selected_archs:
            flags.extend(["--arch", a])
        build_proc = subprocess.run(
            ["swift", "build", "-j", "4", "-c", "release", *flags],
            cwd=pkg_dir,
            stdout=sys.stderr,
            check=False,
        )
        if build_proc.returncode != 0:
            return None
        show_proc = subprocess.run(
            ["swift", "build", "-c", "release", *flags, "--show-bin-path"],
            cwd=pkg_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if show_proc.returncode != 0:
            return None
        return Path(show_proc.stdout.strip())

    bin_dir = _run(archs)
    if bin_dir is not None:
        return bin_dir
    if len(archs) > 1 and not require_universal:
        host_arch = os.uname().machine
        print(f"note: multi-arch swift build ({' '.join(archs)}) failed; falling back to host arch {host_arch}.", file=sys.stderr)
        fallback = _run([host_arch])
        if fallback is not None:
            return fallback
    raise BundleError(f"swift build failed for archs={archs}")


CARGO_TARGET_TRIPLES = {
    "arm64": "aarch64-apple-darwin",
    "x86_64": "x86_64-apple-darwin",
}


def _cargo_build_env(cfg: dict[str, Any], repo_root: Path) -> dict[str, str]:
    cargo_cfg = cfg["build"]["cargo"]
    env = os.environ.copy()
    if cargo_cfg["remapPathPrefixes"]:
        # Strip repo, Cargo cache, and home path prefixes via CARGO_ENCODED_RUSTFLAGS (handles spaces, F-17).
        cargo_home = env.get("CARGO_HOME") or str(Path.home() / ".cargo")
        remaps = [
            f"--remap-path-prefix={repo_root.resolve()}=/src",
            f"--remap-path-prefix={cargo_home}=/cargo",
            f"--remap-path-prefix={Path.home()}=/home",
        ]
        if env.get("CARGO_ENCODED_RUSTFLAGS"):
            existing_flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
        elif env.get("RUSTFLAGS", "").strip():
            # Cargo splits RUSTFLAGS strictly on ASCII whitespace (preserving embedded quotes).
            existing_flags = env["RUSTFLAGS"].split()
        else:
            existing_flags = []
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([*existing_flags, *remaps])
        env.pop("RUSTFLAGS", None)
    return env


def _run_cargo_once(cfg: dict[str, Any], pkg_dir: Path, env: dict[str, str], *, target: str | None) -> tuple[Path, dict[str, Path]]:
    cargo_cfg = cfg["build"]["cargo"]
    cmd = ["cargo", "build", "--message-format=json-render-diagnostics"]
    if cargo_cfg["profile"] == "release":
        cmd.append("--release")
    else:
        cmd.extend(["--profile", cargo_cfg["profile"]])
    if target is not None:
        cmd.extend(["--target", target])
    if cargo_cfg["locked"]:
        cmd.append("--locked")
    if cargo_cfg["workspace"]:
        cmd.append("--workspace")
    elif cargo_cfg.get("package"):
        cmd.extend(["--package", cargo_cfg["package"]])
    for bin_name in cargo_cfg["bins"]:
        cmd.extend(["--bin", bin_name])

    proc = subprocess.run(cmd, cwd=pkg_dir, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise BundleError(f"cargo build ({target or 'host'}) failed:\n{proc.stderr.strip()}")
    target_bin_dir: Path | None = None
    executables: dict[str, Path] = {}
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") == "compiler-artifact" and isinstance(msg.get("executable"), str):
            exe_p = Path(msg["executable"])
            target_bin_dir = exe_p.parent
            executables[exe_p.name] = exe_p
    if target_bin_dir is None:
        profile_dir = "release" if cargo_cfg["profile"] == "release" else cargo_cfg["profile"]
        target_bin_dir = (pkg_dir / "target" / target / profile_dir) if target else (pkg_dir / "target" / profile_dir)
    return target_bin_dir, executables


def _cargo_build(
    cfg: dict[str, Any],
    repo_root: Path,
    pkg_dir: Path,
    archs: list[str],
    require_universal: bool,
    *,
    universal_out_dir: Path | None = None,
) -> tuple[Path, dict[str, Path], Path]:
    env = _cargo_build_env(cfg, repo_root)
    host_arch = os.uname().machine
    default_target_root = Path(env["CARGO_TARGET_DIR"]).resolve() if env.get("CARGO_TARGET_DIR") else (pkg_dir / "target").resolve()
    if len(archs) == 1:
        target = None if archs[0] == host_arch else CARGO_TARGET_TRIPLES[archs[0]]
        bin_dir, produced = _run_cargo_once(cfg, pkg_dir, env, target=target)
        target_root = bin_dir.parent.parent if target else bin_dir.parent
        return bin_dir, produced, target_root.resolve()

    # Multi-arch Cargo build: compile each target triple and combine executables via lipo into a fresh staging dir.
    per_arch_bins: list[tuple[Path, dict[str, Path]]] = []
    try:
        for arch in archs:
            triple = CARGO_TARGET_TRIPLES[arch]
            per_arch_bins.append(_run_cargo_once(cfg, pkg_dir, env, target=triple))
    except BundleError:
        if require_universal:
            raise
        print(f"note: multi-arch cargo build ({' '.join(archs)}) failed; falling back to host arch {host_arch}.", file=sys.stderr)
        bin_dir, produced = _run_cargo_once(cfg, pkg_dir, env, target=None)
        return bin_dir, produced, bin_dir.parent.resolve()

    common_names = sorted(set.intersection(*(set(exes.keys()) for _, exes in per_arch_bins))) if per_arch_bins else []
    if not common_names:
        raise BundleError("Multi-arch cargo build produced no common executables to combine with lipo.")

    profile_dir = "release" if cfg["build"]["cargo"]["profile"] == "release" else cfg["build"]["cargo"]["profile"]
    first_bin_dir = per_arch_bins[0][0]
    target_root = first_bin_dir.parent.parent if len(first_bin_dir.parts) >= 2 else default_target_root
    if universal_out_dir is not None:
        if universal_out_dir.is_symlink():
            raise BundleError(f"Refusing symlinked universal output directory: {universal_out_dir}")
        universal_dir = universal_out_dir
        universal_dir.mkdir(parents=True, exist_ok=True)
    else:
        if target_root.is_symlink():
            raise BundleError(f"Refusing symlinked Cargo target root: {target_root}")
        target_root.mkdir(parents=True, exist_ok=True)
        # Use a dedicated per-invocation directory; never delete files inside shared directories.
        universal_dir = Path(tempfile.mkdtemp(prefix=f".universal-{profile_dir}-", dir=target_root))

    produced: dict[str, Path] = {}
    for exe_name in common_names:
        inputs = [str(exes[exe_name]) for _, exes in per_arch_bins]
        out_exe = universal_dir / exe_name
        lipo_res = subprocess.run(["lipo", "-create", *inputs, "-output", str(out_exe)], capture_output=True, text=True, check=False)
        if lipo_res.returncode != 0:
            raise BundleError(f"lipo -create failed for {exe_name}: {lipo_res.stderr.strip()}")
        os.chmod(out_exe, 0o755)
        produced[exe_name] = out_exe
    return universal_dir, produced, target_root.resolve()


def _copy_tree_safe(src: Path, dest: Path) -> None:
    if src.is_symlink():
        raise BundleError(f"Refusing symlinked source path: {src}")
    subprocess.run(["ditto", str(src), str(dest)], check=True)


def _trash_or_remove_staging(path: Path) -> None:
    if not path.exists():
        return
    if Path("/usr/bin/trash").is_file() and os.access("/usr/bin/trash", os.X_OK):
        subprocess.run(["/usr/bin/trash", str(path)], check=True)
    else:
        raise BundleError(f"Refusing to remove {path} without /usr/bin/trash")


def _write_or_update_plist(
    dest_plist: Path,
    *,
    template_plist: Path | None,
    bundle_id: str,
    executable_name: str,
    version: str,
    build: str,
    app_name: str,
    min_macos: str | None = None,
    icon_name: str | None = None,
    lsui_element: bool | None = None,
    is_adhoc: bool = False,
    sparkle_key: str | None = None,
    release_repo: str | None = None,
    feed_tpl: str | None = None,
) -> None:
    if template_plist is not None:
        plist = plistlib.loads(template_plist.read_bytes())
        if not isinstance(plist, dict):
            raise BundleError(f"Info.plist template must be a dict: {template_plist}")
    else:
        plist = {
            "CFBundlePackageType": "APPL",
            "NSHighResolutionCapable": True,
        }

    plist["CFBundleIdentifier"] = f"{bundle_id}.adhoc" if is_adhoc else bundle_id
    plist["CFBundleExecutable"] = executable_name
    plist["CFBundleShortVersionString"] = version
    plist["CFBundleVersion"] = build
    if template_plist is None or is_adhoc:
        display = f"{app_name} (ad-hoc)" if is_adhoc else app_name
        plist["CFBundleName"] = display
        plist["CFBundleDisplayName"] = display
    if min_macos is not None:
        plist["LSMinimumSystemVersion"] = min_macos
    if icon_name is not None:
        plist.setdefault("CFBundleIconFile", icon_name)
    if lsui_element is not None:
        plist["LSUIElement"] = lsui_element

    if sparkle_key and release_repo and feed_tpl:
        plist["SUPublicEDKey"] = sparkle_key
        plist["SUFeedURL"] = feed_tpl.replace("{repository}", release_repo)
    elif template_plist is not None:
        plist.pop("SUPublicEDKey", None)
        plist.pop("SUFeedURL", None)

    dest_plist.write_bytes(plistlib.dumps(plist, fmt=plistlib.FMT_XML))
    lint = subprocess.run(["plutil", "-lint", str(dest_plist)], capture_output=True, text=True, check=False)
    if lint.returncode != 0:
        raise BundleError(f"plutil -lint failed on {dest_plist}: {lint.stderr.strip()}")


def _resolve_compiled_executable(
    repo_root: Path,
    bin_dir: Path,
    exe_cfg: dict[str, Any],
    *,
    built_cargo_exes: dict[str, Path] | None = None,
    cargo_target_roots: tuple[Path, ...] = (),
) -> Path:
    if built_cargo_exes is not None:
        if exe_cfg["name"] in built_cargo_exes:
            path = built_cargo_exes[exe_cfg["name"]]
        elif exe_cfg.get("source"):
            src_rel = exe_cfg["source"]
            candidate = resolve_inside_repo(repo_root, src_rel, f"executable.source ({exe_cfg['name']})")
            in_cargo_target = Path(src_rel).parts[:1] == ("target",) or any(
                _is_under_lexical(candidate, tr.resolve()) for tr in cargo_target_roots
            )
            if in_cargo_target:
                raise BundleError(
                    f"Cargo build did not produce executable {exe_cfg['name']!r}; "
                    f"refusing potentially stale Cargo artifact at {src_rel}"
                )
            path = candidate
        else:
            raise BundleError(
                f"Cargo build did not produce expected executable {exe_cfg['name']!r} "
                f"(produced: {sorted(built_cargo_exes)})"
            )
    elif exe_cfg.get("source"):
        path = resolve_inside_repo(repo_root, exe_cfg["source"], f"executable.source ({exe_cfg['name']})")
    else:
        path = bin_dir / exe_cfg["name"]
    if not path.is_file() or path.is_symlink():
        raise BundleError(f"Compiled executable missing or symlinked: {path}")
    return path


def _copy_resources_and_icon(
    repo_root: Path,
    resources_rel: str | None,
    info_plist_rel: str | None,
    icon_rel: str | None,
    dest_resources: Path,
) -> str | None:
    dest_resources.mkdir(parents=True, exist_ok=True)
    if resources_rel:
        res_dir = resolve_inside_repo(repo_root, resources_rel, "resourcesDir")
        if res_dir.is_dir():
            info_plist_path = resolve_inside_repo(repo_root, info_plist_rel, "infoPlist") if info_plist_rel else None
            for child in sorted(res_dir.iterdir()):
                if child.name.startswith("."):
                    continue
                if info_plist_path is not None and child.resolve() == info_plist_path.resolve():
                    continue
                _copy_tree_safe(child, dest_resources / child.name)
    if icon_rel:
        icon_src = resolve_inside_repo(repo_root, icon_rel, "icon")
        if not icon_src.is_file() or icon_src.is_symlink():
            raise BundleError(f"Missing or symlinked icon file: {icon_src}")
        target_icon = dest_resources / icon_src.name
        if not target_icon.exists():
            shutil.copy2(icon_src, target_icon)
        return icon_src.name
    return None


def _validate_framework_source(
    candidate: Path,
    allowed_roots: tuple[Path, ...],
    label: str,
    *,
    lexical_root: Path | None = None,
) -> Path:
    if candidate.is_symlink():
        raise BundleError(f"Refusing symlinked framework source ({label}): {candidate}")
    # Check ancestor symlinks from the lexical search root BEFORE resolving, even if symlink points to another root.
    check_bases = [lexical_root.resolve()] if lexical_root is not None else [r.resolve() for r in allowed_roots]
    for base in check_bases:
        cur = candidate
        chain: list[Path] = []
        reached_base = False
        while True:
            if cur.resolve() == base:
                reached_base = True
                break
            chain.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        if reached_base:
            for seg in reversed(chain):
                if seg.is_symlink():
                    raise BundleError(f"Refusing symlinked ancestor in framework path ({label}): {seg}")
    resolved = candidate.resolve()
    matched_root: Path | None = None
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            matched_root = root
            break
        except ValueError:
            continue
    if matched_root is None:
        raise BundleError(f"Framework source escapes repository/build roots ({label}): {candidate}")
    # Preserve valid internal relative symlinks (e.g. Sparkle.framework), but forbid absolute or escaping symlinks.
    if resolved.is_dir():
        for walk_root, dirs, files in os.walk(resolved, followlinks=False):
            wr = Path(walk_root)
            for name in dirs + files:
                p = wr / name
                if p.is_symlink():
                    raw_target = os.readlink(p)
                    if os.path.isabs(raw_target):
                        raise BundleError(
                            f"Framework {label} contains forbidden absolute symlink: {p} -> {raw_target}"
                        )
                    target_real = p.resolve()
                    try:
                        target_real.relative_to(resolved)
                    except ValueError as exc:
                        raise BundleError(
                            f"Framework {label} contains symlink escaping bundle boundary: {p} -> {target_real}"
                        ) from exc
    return resolved


def _is_under_lexical(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _copy_frameworks(
    repo_root: Path,
    bin_dir: Path,
    framework_names: list[str],
    dest_frameworks: Path,
    *,
    auto_discover: bool,
) -> None:
    copied_names: set[str] = set()
    repo_real = repo_root.resolve()
    bin_real = bin_dir.resolve()
    allowed_roots = (repo_real, bin_real)
    # Collect explicit frameworks declared in config
    for fw_rel in framework_names:
        clean_fw = validate_rel_path(fw_rel, "frameworks")
        fw_name = Path(clean_fw).name
        candidates: list[tuple[Path, Path]] = [
            (bin_real, bin_real / clean_fw),
            (bin_real, bin_real / "PackageFrameworks" / clean_fw),
            (repo_real, repo_real / clean_fw),
        ]
        found_pair = next(((root_b, c) for root_b, c in candidates if c.exists() or c.is_symlink()), None)
        if found_pair is None:
            raise BundleError(f"Declared framework not found: {fw_rel}")
        lex_root, found = found_pair
        safe_src = _validate_framework_source(found, allowed_roots, fw_rel, lexical_root=lex_root)
        dest_frameworks.mkdir(parents=True, exist_ok=True)
        dest_fw = dest_frameworks / fw_name
        # Preserve internal framework symlinks (Sparkle.framework contains 9 valid internal symlinks)
        subprocess.run(["ditto", str(safe_src), str(dest_fw)], check=True)
        _validate_framework_source(dest_fw, (dest_frameworks.resolve(),), fw_name, lexical_root=dest_frameworks.resolve())
        copied_names.add(fw_name.lower())

    if not auto_discover:
        return

    # Auto-copy SwiftPM `.framework` artifacts from bin_dir / PackageFrameworks for the main app only
    for search_dir in (bin_real, bin_real / "PackageFrameworks"):
        if search_dir.is_symlink() or not search_dir.is_dir():
            continue
        for item in sorted(search_dir.iterdir()):
            if item.suffix == ".framework" and item.name.lower() not in copied_names:
                safe_item = _validate_framework_source(item, allowed_roots, item.name, lexical_root=bin_real)
                dest_frameworks.mkdir(parents=True, exist_ok=True)
                dest_fw = dest_frameworks / item.name
                subprocess.run(["ditto", str(safe_item), str(dest_fw)], check=True)
                _validate_framework_source(dest_fw, (dest_frameworks.resolve(),), item.name, lexical_root=dest_frameworks.resolve())
                copied_names.add(item.name.lower())


def build_bundle(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    build_dir: Path | None = None,
    sign_identity_override: str | None = None,
    version_override: str | None = None,
    archs_override: list[str] | None = None,
    require_universal: bool = False,
    bundle_id_override: str | None = None,
    sparkle_public_key_override: str | None = None,
    release_repository_override: str | None = None,
) -> Path:
    """Compile, assemble, scrub RPATHs/paths, and sign the macOS `.app` bundle."""
    repo_real = repo_root.resolve()
    out_build_dir = build_dir if build_dir is not None else repo_real / "build"
    if out_build_dir.is_symlink() or (out_build_dir / "app.noindex").is_symlink():
        raise BundleError(f"Refusing symlinked build directory: {out_build_dir}")

    identity = sign_identity_override or resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"]
    verify_identity_available(identity)

    version, build_num = _resolve_version_and_build(cfg, repo_real, version_override)
    sparkle_key = (
        (sparkle_public_key_override or resolve_env(cfg, "SPARKLE_PUBLIC_KEY"))
        if cfg["updates"]["enabled"]
        else None
    )
    release_repo = release_repository_override or resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"].get("repository")
    sparkle_key, release_repo = _validate_sparkle_config(cfg, identity, sparkle_key, release_repo)

    archs_env = resolve_env(cfg, "ARCHS")
    archs = archs_override or (archs_env.split() if archs_env else list(cfg["app"]["archs"]))
    pkg_dir = resolve_inside_repo(repo_real, cfg["build"]["packageDir"], "build.packageDir", allow_dot=True)

    _run_pre_build_commands(cfg, pkg_dir)
    adapter = cfg["build"]["adapter"]
    built_cargo_exes: dict[str, Path] | None = None
    cargo_target_roots: tuple[Path, ...] = ()
    cargo_uni_tmp: tempfile.TemporaryDirectory[str] | None = None
    if cfg["build"].get("command"):
        res = subprocess.run(cfg["build"]["command"], cwd=pkg_dir, stdout=sys.stderr, check=False)
        if res.returncode != 0:
            raise BundleError(f"Build command failed with exit code {res.returncode}")
        bin_dir = pkg_dir
    elif adapter == "swiftpm":
        bin_dir = _swiftpm_build(pkg_dir, archs, require_universal=require_universal)
    elif adapter == "cargo":
        out_build_dir.mkdir(parents=True, exist_ok=True)
        cargo_uni_tmp = tempfile.TemporaryDirectory(prefix=".cargo-universal-", dir=out_build_dir)
        bin_dir, built_cargo_exes, actual_target_root = _cargo_build(
            cfg,
            repo_real,
            pkg_dir,
            archs,
            require_universal=require_universal,
            universal_out_dir=Path(cargo_uni_tmp.name),
        )
        cargo_target_roots = (actual_target_root, (pkg_dir / "target").resolve())
    else:
        raise BundleError(f"Unsupported adapter without command: {adapter}")

    try:
        return _assemble_and_sign_bundle(
            cfg,
            repo_real=repo_real,
            out_build_dir=out_build_dir,
            bin_dir=bin_dir,
            identity=identity,
            version=version,
            build_num=build_num,
            sparkle_key=sparkle_key,
            release_repo=release_repo,
            archs=archs,
            require_universal=require_universal,
            bundle_id_override=bundle_id_override,
            built_cargo_exes=built_cargo_exes,
            cargo_target_roots=cargo_target_roots,
        )
    finally:
        if cargo_uni_tmp is not None:
            cargo_uni_tmp.cleanup()


def _assemble_and_sign_bundle(
    cfg: dict[str, Any],
    *,
    repo_real: Path,
    out_build_dir: Path,
    bin_dir: Path,
    identity: str,
    version: str,
    build_num: str,
    sparkle_key: str | None,
    release_repo: str | None,
    archs: list[str],
    require_universal: bool,
    bundle_id_override: str | None,
    built_cargo_exes: dict[str, Path] | None,
    cargo_target_roots: tuple[Path, ...],
) -> Path:

    app_dir = app_output_path(cfg, out_build_dir)
    if app_dir.is_symlink():
        raise BundleError(f"Refusing symlinked app destination: {app_dir}")
    out_build_dir.mkdir(parents=True, exist_ok=True)
    (out_build_dir / "app.noindex").mkdir(parents=True, exist_ok=True)
    _trash_or_remove_staging(app_dir)

    contents = app_dir / "Contents"
    macos_dir = contents / "MacOS"
    resources_dir = contents / "Resources"
    frameworks_dir = contents / "Frameworks"
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    # Main executable
    main_cfg = cfg["build"]["mainExecutable"]
    main_src = _resolve_compiled_executable(
        repo_real, bin_dir, main_cfg, built_cargo_exes=built_cargo_exes, cargo_target_roots=cargo_target_roots
    )
    main_dest = macos_dir / main_cfg["name"]
    shutil.copy2(main_src, main_dest)
    os.chmod(main_dest, 0o755)

    # Extra bare executables
    helper_entitlements: dict[str, Path | None] = {}
    helper_disable_lib_val: dict[str, bool] = {}
    extra_rpaths: dict[str, list[str]] = {}
    default_ent = (
        resolve_inside_repo(repo_real, cfg["signing"]["entitlements"], "signing.entitlements")
        if cfg["signing"].get("entitlements")
        else None
    )
    main_ent = (
        resolve_inside_repo(repo_real, main_cfg["entitlements"], "build.mainExecutable.entitlements")
        if main_cfg.get("entitlements")
        else default_ent
    )
    extra_rpaths[f"MacOS/{main_cfg['name']}"] = list(main_cfg.get("rpaths", []))

    for extra in cfg["build"]["extraExecutables"]:
        esrc = _resolve_compiled_executable(
            repo_real, bin_dir, extra, built_cargo_exes=built_cargo_exes, cargo_target_roots=cargo_target_roots
        )
        edir = contents / extra["bundleSubdir"]
        edir.mkdir(parents=True, exist_ok=True)
        edest = edir / extra["name"]
        shutil.copy2(esrc, edest)
        os.chmod(edest, 0o755)
        rel_key = f"{extra['bundleSubdir']}/{extra['name']}"
        helper_entitlements[rel_key] = (
            resolve_inside_repo(repo_real, extra["entitlements"], f"extraExecutables[{extra['name']}].entitlements")
            if extra.get("entitlements")
            else default_ent
        )
        helper_disable_lib_val[rel_key] = (
            extra["communityDisableLibraryValidation"]
            if extra.get("communityDisableLibraryValidation") is not None
            else cfg["signing"]["communityDisableLibraryValidation"]
        )
        extra_rpaths[rel_key] = list(extra.get("rpaths", []))

    # Licenses & Resources & Frameworks
    if cfg["build"]["licenses"]:
        lic_dir = resources_dir / "Licenses"
        lic_dir.mkdir(parents=True, exist_ok=True)
        for lic in cfg["build"]["licenses"]:
            lsrc = resolve_inside_repo(repo_real, lic["source"], f"licenses[{lic['dest']}].source")
            if not lsrc.is_file() or lsrc.is_symlink() or lsrc.stat().st_size == 0:
                raise BundleError(f"Missing, symlinked, or empty license file: {lsrc}")
            shutil.copy2(lsrc, lic_dir / lic["dest"])

    icon_name = _copy_resources_and_icon(
        repo_real,
        cfg["app"]["resourcesDir"],
        cfg["app"]["infoPlist"],
        cfg["app"]["icon"],
        resources_dir,
    )
    # SwiftPM resource `.bundle` targets inside bin_dir go into Contents/Resources/
    if bin_dir.is_dir():
        for bundle_item in sorted(bin_dir.iterdir()):
            if bundle_item.suffix == ".bundle" and bundle_item.is_dir():
                _copy_tree_safe(bundle_item, resources_dir / bundle_item.name)

    _copy_frameworks(repo_real, bin_dir, cfg["build"]["frameworks"], frameworks_dir, auto_discover=True)
    if frameworks_dir.exists() and not any(frameworks_dir.iterdir()):
        frameworks_dir.rmdir()

    # Main Info.plist & PkgInfo
    info_template = resolve_inside_repo(repo_real, cfg["app"]["infoPlist"], "app.infoPlist")
    if not info_template.is_file():
        raise BundleError(f"Info.plist not found: {info_template}")
    effective_bundle_id = bundle_id_override or cfg["app"]["bundleId"]
    _write_or_update_plist(
        contents / "Info.plist",
        template_plist=info_template,
        bundle_id=effective_bundle_id,
        executable_name=main_cfg["name"],
        version=version,
        build=build_num,
        app_name=cfg["app"]["name"],
        min_macos=cfg["app"]["minMacOS"],
        icon_name=icon_name,
        is_adhoc=(identity == "-"),
        sparkle_key=sparkle_key,
        release_repo=release_repo,
        feed_tpl=cfg["updates"]["feedUrlTemplate"],
    )
    (contents / "PkgInfo").write_text("APPL????", encoding="ascii")

    # Nested .app bundles
    nested_configs: dict[str, dict[str, object]] = {}
    for nested in cfg["build"]["nestedApps"]:
        ndir = contents / nested["bundleSubdir"] / f"{nested['name']}.app"
        ncontents = ndir / "Contents"
        nmacos = ncontents / "MacOS"
        nres = ncontents / "Resources"
        nfw = ncontents / "Frameworks"
        nmacos.mkdir(parents=True, exist_ok=True)
        nres.mkdir(parents=True, exist_ok=True)

        nexe = nested["executable"]
        nexe_src = _resolve_compiled_executable(
            repo_real, bin_dir, nexe, built_cargo_exes=built_cargo_exes, cargo_target_roots=cargo_target_roots
        )
        nexe_dest = nmacos / nexe["name"]
        shutil.copy2(nexe_src, nexe_dest)
        os.chmod(nexe_dest, 0o755)

        n_icon = _copy_resources_and_icon(
            repo_real,
            nested.get("resourcesDir"),
            nested.get("infoPlist"),
            nested.get("icon"),
            nres,
        )
        n_plist_tpl = (
            resolve_inside_repo(repo_real, nested["infoPlist"], f"nestedApps[{nested['name']}].infoPlist")
            if nested.get("infoPlist")
            else None
        )
        _write_or_update_plist(
            ncontents / "Info.plist",
            template_plist=n_plist_tpl,
            bundle_id=nested["bundleId"],
            executable_name=nexe["name"],
            version=version,
            build=build_num,
            app_name=nested["displayName"],
            min_macos=cfg["app"]["minMacOS"],
            icon_name=n_icon,
            lsui_element=nested["lsuiElement"],
            is_adhoc=(identity == "-"),
        )
        (ncontents / "PkgInfo").write_text("APPL????", encoding="ascii")
        _copy_frameworks(repo_real, bin_dir, nested["frameworks"], nfw, auto_discover=False)
        if nfw.exists() and not any(nfw.iterdir()):
            nfw.rmdir()

        nested_rel_key = f"{nested['bundleSubdir']}/{nested['name']}.app"
        nested_configs[nested_rel_key] = {
            "entitlements": (
                resolve_inside_repo(repo_real, nexe["entitlements"], f"nestedApps[{nested['name']}].entitlements")
                if nexe.get("entitlements")
                else default_ent
            ),
            "disable_lib_val": (
                nexe["communityDisableLibraryValidation"]
                if nexe.get("communityDisableLibraryValidation") is not None
                else cfg["signing"]["communityDisableLibraryValidation"]
            ),
            "rpaths": list(nexe.get("rpaths", [])),
            "exe_rel": f"MacOS/{nexe['name']}",
        }

    # Verify architecture requirements when `--require-universal` is set
    if require_universal and len(archs) > 1:
        _verify_universal_architectures(app_dir, cfg, archs)

    # Scrub machine RPATHs and strip debug symbols across owned executables only (never mutate 3rd-party frameworks)
    has_outer_fw = frameworks_dir.is_dir()
    for exe_path in _iter_owned_executables(app_dir, cfg):
        req_rpaths: list[str] = []
        if exe_path.parent == macos_dir or exe_path.parent == contents / "Helpers":
            if has_outer_fw:
                req_rpaths.append("@executable_path/../Frameworks")
            rel_key = exe_path.relative_to(contents).as_posix()
            req_rpaths.extend(extra_rpaths.get(rel_key, []))
        else:
            # Nested app executable
            nested_parent = exe_path.parent.parent.parent
            if (nested_parent / "Contents" / "Frameworks").is_dir():
                req_rpaths.append("@executable_path/../Frameworks")
            if has_outer_fw:
                # e.g. Contents/Helpers/Panel.app/Contents/MacOS/panel -> ../../../../Frameworks
                depth = len(exe_path.parent.relative_to(contents).parts)
                req_rpaths.append("@executable_path/" + "/".join([".."] * depth) + "/Frameworks")
            nested_rel_key = nested_parent.relative_to(contents).as_posix()
            ncfg = nested_configs.get(nested_rel_key, {})
            req_rpaths.extend(ncfg.get("rpaths", []))  # type: ignore[arg-type]
        scrub_rpaths_and_symbols(exe_path, required_rpaths=dict.fromkeys(req_rpaths), strip_symbols=True)

    # Scan for leaked source/cargo/home paths before signing (F-09, F-17)
    if cfg["signing"]["rejectLeakedPaths"]:
        forbidden = [
            str(repo_real),
            str(Path.home()),
            os.environ.get("CARGO_HOME", ""),
            os.environ.get("RUSTUP_HOME", ""),
        ]
        leaks = scan_bundle_leaked_paths(app_dir, forbidden)
        if leaks:
            detail = "; ".join(f"{k}: {v}" for k, v in leaks.items())
            raise BundleError(f"Staged bundle leaks local build paths ({detail}). Use --remap-path-prefix or strip.")

    main_disable_lv = (
        main_cfg["communityDisableLibraryValidation"]
        if main_cfg.get("communityDisableLibraryValidation") is not None
        else cfg["signing"]["communityDisableLibraryValidation"]
    )
    with tempfile.TemporaryDirectory(prefix="macos-app-sign-") as sign_tmp:
        sign_single_bundle(
            app_dir,
            identity=identity,
            outer_app_root=app_dir,
            main_entitlements=main_ent,
            helper_entitlements=helper_entitlements,
            helper_disable_lib_val=helper_disable_lib_val,
            main_disable_lib_val=main_disable_lv,
            extra_rpaths=extra_rpaths,
            nested_configs=nested_configs,
            tmp_dir=Path(sign_tmp),
        )

    if is_developer_id_identity(identity) and sparkle_key is None and cfg["updates"]["enabled"]:
        print("note: Developer ID build signed without SPARKLE_PUBLIC_KEY; in-app updates disabled.", file=sys.stderr)

    return app_dir


def _iter_owned_executables(app_root: Path, cfg: dict[str, Any]) -> list[Path]:
    contents = app_root / "Contents"
    owned: list[Path] = [contents / "MacOS" / cfg["build"]["mainExecutable"]["name"]]
    for extra in cfg["build"]["extraExecutables"]:
        owned.append(contents / extra["bundleSubdir"] / extra["name"])
    for nested in cfg["build"]["nestedApps"]:
        owned.append(
            contents / nested["bundleSubdir"] / f"{nested['name']}.app" / "Contents" / "MacOS" / nested["executable"]["name"]
        )
    return [p for p in owned if is_macho_executable(p)]


def _verify_universal_architectures(app_root: Path, cfg: dict[str, Any], expected_archs: list[str]) -> None:
    owned = _iter_owned_executables(app_root, cfg)
    if not owned:
        raise BundleError(f"No Mach-O executables found inside {app_root} for universal architecture check")
    for exe in owned:
        proc = subprocess.run(["lipo", "-archs", str(exe)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise BundleError(f"lipo -archs failed on {exe}")
        present = set(proc.stdout.split())
        missing = sorted(set(expected_archs) - present)
        if missing:
            raise BundleError(f"Executable {exe.relative_to(app_root)} lacks required arch(s): {missing}")
