#!/usr/bin/env python3
"""Standalone CLI entrypoint for the macos-app-dev skill."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
LIB_DIR = Path(__file__).resolve().parent / "_lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from macos_app_kit.bundle import BundleError, app_output_path, build_bundle
from macos_app_kit.config import ConfigError, infer_config, load_config, resolve_env
from macos_app_kit.install_dev import (
    InstallError,
    PermissionNeededError,
    extract_github_repository,
    install_dev,
    read_installed_sparkle_config,
)
from macos_app_kit.macho_signing import SigningError, verify_identity_available
from macos_app_kit.preview import PreviewError, audit_app_boundaries, capture_scene_matrix, render_snapshot, watch_live_preview


def _cmd_diagnose(repo: Path, config_path: Path | None, strict: bool = False) -> int:
    result: dict[str, object] = {"repo": str(repo)}
    ok = True
    try:
        cfg, loaded_path = load_config(repo, config_path)
        result["configStatus"] = "valid"
        result["configPath"] = str(loaded_path)
        result["app"] = cfg["app"]["name"]
        result["adapter"] = cfg["build"]["adapter"]
        result["nestedApps"] = [n["name"] for n in cfg["build"]["nestedApps"]]
        identity = resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"]
        result["signIdentity"] = identity
        try:
            verify_identity_available(identity)
            result["identityAvailable"] = True
        except SigningError as exc:
            result["identityAvailable"] = False
            result["identityError"] = str(exc)
        boundary = audit_app_boundaries(cfg, repo)
        result["boundaryAudit"] = boundary
        if not boundary["ok"]:
            ok = False
    except ConfigError as exc:
        ok = False
        result["configStatus"] = "missing_or_invalid"
        result["error"] = str(exc)
        result["suggestedConfig"] = infer_config(repo)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if (not strict or ok) else 1


def _cmd_init_config(repo: Path, write: bool) -> int:
    suggested = infer_config(repo)
    dest = repo / ".agents" / "macos-app.json"
    if write:
        if dest.is_symlink():
            raise ConfigError(f"Refusing symlinked destination: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(suggested, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote inferred config to {dest}. Review and confirm fields before building.")
    else:
        print(json.dumps(suggested, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Consumer repository root (default: cwd)")
    parser.add_argument("--config", help="Optional explicit path to macos-app.json")
    sub = parser.add_subparsers(dest="command", required=True)

    p_diag = sub.add_parser("diagnose", help="Inspect repository config, signing identity, and F-20/F-21 boundaries")
    p_diag.add_argument("--strict", action="store_true", help="Exit 1 if config is invalid or boundary audit fails")

    p_init = sub.add_parser("init-config", help="Infer a draft .agents/macos-app.json")
    p_init.add_argument("--write", action="store_true", help="Write draft to .agents/macos-app.json")

    p_bundle = sub.add_parser("bundle", help="Build, scrub, and sign .app inside build/app.noindex")
    p_bundle.add_argument("--build-dir", help="Override build directory")
    p_bundle.add_argument("--sign-identity", help="Override signing identity (use '-' for ad-hoc)")
    p_bundle.add_argument("--version", help="Override CFBundleShortVersionString")
    p_bundle.add_argument("--arch", action="append", dest="archs", help="Build only specific arch(s)")
    p_bundle.add_argument("--require-universal", action="store_true", help="Fail instead of falling back to host arch")

    p_print = sub.add_parser("print-app-path", help="Print staged .app path")
    p_print.add_argument("--build-dir")

    p_inst = sub.add_parser("install-dev", help="Transactionally replace installed .app and check TCC csreq")
    p_inst.add_argument("--build-dir", help="Override build directory")
    p_inst.add_argument("--install-dir", help="Override install dir (default: /Applications)")
    p_inst.add_argument("--new-cert", action="store_true", help="Allow certificate change (resets TCC grants)")
    p_inst.add_argument(
        "--allow-disable-updates",
        action="store_true",
        help="Allow replacing a Sparkle-enabled installed app with a build that omits SUPublicEDKey/SUFeedURL",
    )
    p_inst.add_argument("--no-launch", action="store_true", help="Skip /usr/bin/open verification (headless tests only)")
    p_inst.add_argument("--skip-build", action="store_true", help="Install existing build/app.noindex bundle without rebuilding")

    p_prev = sub.add_parser("preview", help="Run isolated .preview bundle via Launch Services")
    p_prev.add_argument("--scene", default="onboarding")
    p_prev.add_argument("--dark", action="store_true")
    p_prev.add_argument("--snapshot", help="Absolute output prefix (renders single PNG without stealing focus)")
    p_prev.add_argument("--build-dir")

    p_shots = sub.add_parser("screenshots", help="Render Light & Dark scene matrix (with optional --before ref)")
    p_shots.add_argument("--before", help="Git ref to render before images from")
    p_shots.add_argument("--build-dir")
    p_shots.add_argument("scenes", nargs="*")

    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    cfg_path = Path(args.config).resolve() if args.config else None

    try:
        if args.command == "diagnose":
            return _cmd_diagnose(repo, cfg_path, strict=args.strict)
        if args.command == "init-config":
            return _cmd_init_config(repo, args.write)

        cfg, _ = load_config(repo, cfg_path)
        build_dir = Path(args.build_dir).resolve() if getattr(args, "build_dir", None) else None

        if args.command == "print-app-path":
            print(app_output_path(cfg, build_dir or (repo / "build")))
            return 0
        if args.command == "bundle":
            app = build_bundle(
                cfg,
                repo,
                build_dir=build_dir,
                sign_identity_override=args.sign_identity,
                version_override=args.version,
                archs_override=args.archs,
                require_universal=args.require_universal,
            )
            print(app)
            return 0
        if args.command == "install-dev":
            install_dir = Path(args.install_dir).resolve() if args.install_dir else None
            if args.skip_build:
                built_app = app_output_path(cfg, build_dir or (repo / "build"))
            else:
                host_arch = [os.uname().machine]
                sparkle_key_override: str | None = None
                release_repo_override: str | None = None
                if cfg["updates"]["enabled"] and not args.allow_disable_updates and not resolve_env(cfg, "SPARKLE_PUBLIC_KEY"):
                    target_root = install_dir or Path(resolve_env(cfg, "INSTALL_DIR") or "/Applications")
                    existing_dest = target_root / f"{cfg['app']['name']}.app"
                    installed_key, installed_feed = read_installed_sparkle_config(existing_dest)
                    if installed_key:
                        sparkle_key_override = installed_key
                        release_repo_override = (
                            resolve_env(cfg, "RELEASE_REPOSITORY")
                            or extract_github_repository(installed_feed)
                            or cfg["app"].get("repository")
                        )
                        print(f"==> Inheriting Sparkle update config from {existing_dest}")
                built_app = build_bundle(
                    cfg,
                    repo,
                    build_dir=build_dir,
                    archs_override=host_arch,
                    sparkle_public_key_override=sparkle_key_override,
                    release_repository_override=release_repo_override,
                )
            dest = install_dev(
                cfg,
                repo,
                built_app=built_app,
                install_dir=install_dir,
                build_dir=build_dir,
                new_cert=args.new_cert,
                allow_disable_updates=args.allow_disable_updates,
                launch=not args.no_launch,
            )
            print(f"Installed {dest}")
            return 0
        if args.command == "preview":
            if args.snapshot:
                out = render_snapshot(
                    cfg,
                    repo,
                    scene=args.scene,
                    dark=args.dark,
                    output_prefix=Path(args.snapshot),
                    build_dir=build_dir,
                )
                print(out)
            else:
                watch_live_preview(cfg, repo, scene=args.scene, dark=args.dark, build_dir=build_dir)
            return 0
        if args.command == "screenshots":
            files = capture_scene_matrix(
                cfg,
                repo,
                scenes=args.scenes or None,
                before_ref=args.before,
                build_dir=build_dir,
            )
            for f in files:
                print(f)
            return 0
    except PermissionNeededError as exc:
        print(f"Permission action needed: {exc}", file=sys.stderr)
        return 2
    except (ConfigError, BundleError, SigningError, InstallError, PreviewError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
