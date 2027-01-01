#!/usr/bin/env python3
"""Standalone CLI entrypoint for the macos-app-release skill."""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import shlex
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
LIB_DIR = Path(__file__).resolve().parent / "_lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from macos_app_kit.bundle import app_output_path
from macos_app_kit.config import ConfigError, load_config, resolve_env
from macos_app_kit.distribution_check import DistributionError, SignedCommunityDMGError, check_dmg_distribution
from macos_app_kit.dmg_packager import PackagingError, create_zip_archive, package_dmg_and_zip
from macos_app_kit.macho_signing import SigningError, is_developer_id_identity, verify_identity_available
from macos_app_kit.release_prep import (
    ReleaseError,
    _anchor_raw_path_no_symlink,
    make_appcast,
    notarize_item,
    prepare_release,
    publish_community_release,
    render_homebrew_cask,
)


def _cmd_diagnose(repo: Path, cfg_path: Path | None) -> int:
    try:
        cfg, loaded = load_config(repo, cfg_path)
    except ConfigError as exc:
        print(json.dumps({"repo": str(repo), "configStatus": "missing_or_invalid", "error": str(exc)}, ensure_ascii=False, indent=2))
        return 0
    notarized = resolve_env(cfg, "NOTARIZE") == "1"
    identity = resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"]
    id_ok = True
    id_err = None
    try:
        verify_identity_available(identity)
    except SigningError as exc:
        id_ok = False
        id_err = str(exc)

    summary = {
        "repo": str(repo),
        "configStatus": "valid",
        "configPath": str(loaded),
        "app": cfg["app"]["name"],
        "repository": resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"],
        "track": "developer-id" if notarized else "community",
        "signIdentity": identity,
        "isDeveloperIDIdentity": is_developer_id_identity(identity),
        "identityAvailable": id_ok,
        "identityError": id_err,
        "updatesEnabled": cfg["updates"]["enabled"],
        "homebrewCaskEnabled": cfg["packaging"]["homebrewCask"]["enabled"],
        "notaryEnvConfigured": all(os.environ.get(k) for k in ("NOTARY_KEY_BASE64", "NOTARY_KEY_ID", "NOTARY_ISSUER")),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Consumer repository root (default: cwd)")
    parser.add_argument("--config", help="Optional explicit path to macos-app.json")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("diagnose", help="Inspect release track, keys, and config readiness")

    p_dmg = sub.add_parser("package-dmg", help="Build Finder-free DMG (signed only with Developer ID) and round-trip verified ZIP")
    p_dmg.add_argument("--build-dir")

    p_vdmg = sub.add_parser("print-versioned-dmg", help="Print path to versioned DMG based on built Info.plist")
    p_vdmg.add_argument("--build-dir")

    p_zip = sub.add_parser("create-zip", help="Create ditto ZIP archive of staged .app without DMG")
    p_zip.add_argument("--build-dir")

    p_chk = sub.add_parser("check-distribution", help="Run syspolicy_check + spctl + cert/library validation on DMG")
    p_chk.add_argument("dmg")
    p_chk.add_argument("--community", action="store_true", help="Evaluate under Community Track rules")
    p_chk.add_argument("--notarized", action="store_true", help="Evaluate under Developer ID Track rules")
    p_chk.add_argument("--expected-app")
    p_chk.add_argument("--evidence")

    p_not = sub.add_parser("notarize", help="Submit .app or .dmg via notarytool and staple ticket")
    p_not.add_argument("item")

    p_appcast = sub.add_parser("make-appcast", help="Sign Sparkle appcast.xml and verify via Curve25519")
    p_appcast.add_argument("--build-dir")
    p_appcast.add_argument("--account")
    p_appcast.add_argument("--stage-dir")

    p_cask = sub.add_parser("render-cask", help="Render Homebrew Cask formula for a versioned DMG")
    p_cask.add_argument("dmg")

    p_prep = sub.add_parser("prepare-release", help="Check channel continuity and stage final release outputs")
    p_prep.add_argument("tag")
    p_prep.add_argument("--build-dir")
    p_prep.add_argument("--community-account")
    p_prep.add_argument("--evidence")
    p_prep.add_argument("--allow-cert-migration", action="store_true")
    p_prep.add_argument("--skip-github-checks", action="store_true", help="Skip live gh repo/release checks (dry-run)")

    p_pub = sub.add_parser(
        "publish-community",
        help="Verify staged Community Track assets, upload draft, verify GitHub SHA-256 digests, and publish as latest",
    )
    p_pub.add_argument("tag")
    p_pub.add_argument("--notes-file", required=True, help="Non-empty Markdown file with changelog notes (keep outside repo)")
    p_pub.add_argument("--title", help="Optional release title suffix (defaults to 'Community Edition / 社区版')")
    p_pub.add_argument("--build-dir")
    p_pub.add_argument("--extra-asset", action="append", default=[], help="Additional asset file to upload (repeatable)")
    p_pub.add_argument("--dry-run", action="store_true", help="Run all local checks and print publish plan without remote writes")

    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    cfg_path = Path(args.config).resolve() if args.config else None
    templates_dir = SKILL_DIR / "templates"
    verify_swift = SKILL_DIR / "scripts" / "verify-update.swift"

    try:
        if args.command == "diagnose":
            return _cmd_diagnose(repo, cfg_path)

        cfg, _ = load_config(repo, cfg_path)
        # Inspect raw path components before resolving so `symlink/..` cannot bypass symlink rejection.
        build_dir = (
            _anchor_raw_path_no_symlink(args.build_dir, "build directory")
            if getattr(args, "build_dir", None)
            else (repo / "build")
        )

        if args.command == "package-dmg":
            dmg_out, zip_out = package_dmg_and_zip(cfg, repo, templates_dir=templates_dir, build_dir=build_dir)
            print(dmg_out)
            print(zip_out)
            return 0
        if args.command == "print-versioned-dmg":
            app = app_output_path(cfg, build_dir)
            plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            ver = plist["CFBundleShortVersionString"]
            print(build_dir / f"{cfg['app']['name']}-{ver}.dmg")
            return 0
        if args.command == "create-zip":
            app = app_output_path(cfg, build_dir)
            plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            ver = plist["CFBundleShortVersionString"]
            out = create_zip_archive(app, build_dir / f"{cfg['app']['name']}-{ver}.zip")
            print(out)
            return 0
        if args.command == "check-distribution":
            if args.notarized:
                community = False
            elif args.community:
                community = True
            else:
                community = resolve_env(cfg, "NOTARIZE") != "1"
            expected = Path(args.expected_app).resolve() if args.expected_app else None
            ev_env = resolve_env(cfg, "DISTRIBUTION_EVIDENCE")
            ev = Path(args.evidence).resolve() if args.evidence else (Path(ev_env).resolve() if ev_env else None)
            check_dmg_distribution(
                Path(args.dmg),
                app_name=cfg["app"]["name"],
                community=community,
                sign_identity=resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"],
                expected_app=expected,
                evidence_path=ev,
                main_exe_name=cfg["build"]["mainExecutable"]["name"],
            )
            return 0
        if args.command == "notarize":
            notarize_item(Path(args.item))
            return 0
        if args.command == "make-appcast":
            stdin_key = None if sys.stdin.isatty() else sys.stdin.read()
            stage_dir = Path(args.stage_dir).resolve() if args.stage_dir else None
            out = make_appcast(
                cfg,
                repo,
                verify_swift_path=verify_swift,
                build_dir=build_dir,
                stage_dir=stage_dir,
                account=args.account,
                private_key_stdin=stdin_key,
            )
            print(out)
            return 0
        if args.command == "render-cask":
            notarized = resolve_env(cfg, "NOTARIZE") == "1"
            print(
                render_homebrew_cask(
                    cfg,
                    repo,
                    dmg_path=Path(args.dmg),
                    templates_dir=templates_dir,
                    notarized=notarized,
                ),
                end="",
            )
            return 0
        if args.command == "prepare-release":
            ev_path = Path(args.evidence).resolve() if args.evidence else None
            out = prepare_release(
                cfg,
                repo,
                tag=args.tag,
                templates_dir=templates_dir,
                verify_swift_path=verify_swift,
                build_dir=build_dir,
                community_account=args.community_account,
                evidence_path=ev_path,
                allow_cert_migration=args.allow_cert_migration,
                skip_github_checks=args.skip_github_checks,
            )
            print(f"Prepared {args.tag} assets under {out}. Nothing was published.")
            if cfg["updates"].get("deltaUpdates") and cfg["updates"]["enabled"]:
                for line in (out / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
                    if line.endswith(".delta"):
                        print(f"Include the signed update patch in the release: {line.split('  ', 1)[1]}")
            return 0
        if args.command == "publish-community":
            # Reject raw/intermediate symlinks before resolving caller-relative paths.
            notes_file = _anchor_raw_path_no_symlink(args.notes_file, "release notes file")
            extra_assets = [_anchor_raw_path_no_symlink(p, "extra asset") for p in args.extra_asset]
            summary = publish_community_release(
                cfg,
                repo,
                tag=args.tag,
                notes_file=notes_file,
                title=args.title,
                build_dir=build_dir,
                extra_assets=extra_assets,
                dry_run=args.dry_run,
            )
            if args.dry_run:
                print(f"Dry run for {summary['tag']} ({summary['repository']} @ {summary['commit'][:12]}). Nothing was uploaded or published.")
                print(f"Merged notes: {summary['notesFile']}")
                print(f"Assets ({len(summary['assets'])}):")
                for asset in summary["assets"]:
                    print(f"  - {asset}")
                print("Planned draft command:")
                print(f"  {shlex.join(summary['createCommand'])}")
            else:
                print(f"Published {summary['tag']} to {summary['repository']} (latest: {summary['latestTag']}).")
            return 0
    except (ConfigError, PackagingError, DistributionError, ReleaseError, SigningError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        if isinstance(exc, SignedCommunityDMGError):
            fix = ["python3", str(Path(__file__).resolve()), "--repo", str(repo)]
            if cfg_path:
                fix += ["--config", str(cfg_path)]
            fix.append("package-dmg")
            if args.command == "check-distribution":
                # An explicit --expected-app names the build to repackage; a downloaded DMG has no app beside it, so say it is unknown.
                known = [Path(args.dmg).resolve().parent]
                if args.expected_app:
                    known.insert(0, Path(args.expected_app).resolve().parent.parent)
                build_dir = next((d for d in known if app_output_path(cfg, d).is_dir()), "<your build dir>")
            if build_dir != repo / "build":
                fix += ["--build-dir", str(build_dir)]
            print(f"fix: {shlex.join(fix)}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
