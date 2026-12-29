"""Deterministic unit tests for publish-community release workflow (mocked git/gh, no network)."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from macos_app_kit.config import validate_config  # noqa: E402
from macos_app_kit.dmg_packager import _write_offline_install_guide  # noqa: E402
from macos_app_kit.release_prep import (  # noqa: E402
    STAGING_PROVENANCE_FILENAME,
    ReleaseError,
    _is_gh_api_404,
    _is_gh_release_not_found,
    merge_community_release_notes,
    prepare_release,
    publish_community_release,
    render_release_notes,
)

RELEASE_TEMPLATES = ROOT / "skills" / "macos-app-release" / "templates"
VERIFY_SWIFT = ROOT / "skills" / "macos-app-release" / "scripts" / "verify-update.swift"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _raw_cfg(*, cask_enabled: bool = True, updates_enabled: bool = True, guide_name: str = "Help 安装帮助.html") -> dict:
    return {
        "version": 1,
        "app": {
            "name": "SampleApp",
            "bundleId": "io.example.sampleapp",
            "minMacOS": "15.0",
            "archs": ["arm64", "x86_64"],
            "repository": "example-owner/sampleapp",
        },
        "build": {
            "adapter": "custom",
            "command": ["true"],
            "mainExecutable": {"name": "SampleApp", "source": "bin/SampleApp"},
        },
        "signing": {"defaultIdentity": "-"},
        "updates": {"enabled": updates_enabled, "account": "sample-sparkle"},
        "packaging": {
            "dmg": {"guideName": guide_name},
            "homebrewCask": {
                "enabled": cask_enabled,
                "token": "sampleapp",
                "desc": "Sample macOS app",
                "homepage": "https://example.com/sampleapp",
                "dependsOnMacOS": ":sequoia",
            },
        },
    }


def _make_cfg(*, cask_enabled: bool = True, updates_enabled: bool = True, guide_name: str = "Help 安装帮助.html") -> dict:
    return validate_config(_raw_cfg(cask_enabled=cask_enabled, updates_enabled=updates_enabled, guide_name=guide_name))


def _render_appcast(repo: str, tag: str, zip_name: str, deltas: list[str]) -> str:
    base = f"https://github.com/{repo}/releases/download/{tag}"
    delta_xml = ""
    if deltas:
        items = "\n".join(f'      <enclosure url="{base}/{d}" length="16" sparkle:deltaFrom="11"/>' for d in deltas)
        delta_xml = f"\n    <sparkle:deltas>\n{items}\n    </sparkle:deltas>"
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">\n'
        "  <channel>\n"
        "    <item>\n"
        f'      <enclosure url="{base}/{zip_name}" length="16" type="application/octet-stream"/>'
        f"{delta_xml}\n"
        "    </item>\n"
        "  </channel>\n"
        "</rss>\n"
    )


def _stage_build(
    build_dir: Path,
    cfg: dict,
    *,
    tag: str = "v1.2.3",
    commit: str = "a" * 40,
    include_delta: bool = False,
    github_checks_passed: bool = True,
    working_tree_clean: bool = True,
    previous_latest_tag: str | None = "v1.2.2",
    write_provenance: bool = True,
    notarized: bool = False,
) -> dict[str, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    version = tag[1:]
    repo = cfg["app"]["repository"]
    app_name = cfg["app"]["name"]
    dmg = build_dir / f"{app_name}.dmg"
    zip_name = f"{app_name}-{version}.zip"
    zip_file = build_dir / zip_name
    dmg.write_bytes(b"fake-dmg-payload")
    zip_file.write_bytes(b"fake-zip-payload")

    files: list[Path] = [dmg, zip_file]
    result: dict[str, Path] = {"dmg": dmg, "zip": zip_file}
    deltas: list[str] = []

    if include_delta:
        delta_name = f"{app_name}12-11.delta"
        delta = build_dir / delta_name
        delta.write_bytes(b"fake-delta-patch")
        deltas.append(delta_name)
        result["delta"] = delta

    if cfg["updates"]["enabled"]:
        appcast = build_dir / "appcast.xml"
        appcast.write_text(_render_appcast(repo, tag, zip_name, deltas), encoding="utf-8")
        files.append(appcast)
        result["appcast"] = appcast
        if include_delta:
            files.append(result["delta"])

    if cfg["packaging"]["homebrewCask"]["enabled"]:
        cask = build_dir / f"{cfg['packaging']['homebrewCask']['token']}.rb"
        cask.write_text('cask "sampleapp" do\nend\n', encoding="utf-8")
        files.append(cask)
        result["cask"] = cask

    sums = build_dir / "SHA256SUMS.txt"
    sums.write_text("".join(f"{_sha256(p)}  {p.name}\n" for p in files), encoding="utf-8")
    result["sums"] = sums

    notes = build_dir / "release-notes.md"
    notes.write_text(
        render_release_notes(
            cfg,
            repo,
            tag,
            dmg.stat().st_size,
            notarized=notarized,
            built_min_os="15.0",
            built_archs=["arm64", "x86_64"],
            dmg_sha256=_sha256(dmg),
        ),
        encoding="utf-8",
    )
    result["notes"] = notes

    if write_provenance:
        prov_files = [*files, sums, notes]
        prov = {
            "schemaVersion": 1,
            "tag": tag,
            "commit": commit,
            "workingTreeClean": working_tree_clean,
            "repository": repo,
            "notarized": notarized,
            "githubChecksPassed": github_checks_passed,
            "previousLatestTag": previous_latest_tag,
            "artifacts": {p.name: _sha256(p) for p in prov_files},
        }
        prov_path = build_dir / STAGING_PROVENANCE_FILENAME
        prov_path.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        result["provenance"] = prov_path

    return result


def _load_cli_module():
    cli_path = ROOT / "skills" / "macos-app-release" / "scripts" / "macos-release.py"
    spec = importlib.util.spec_from_file_location("macos_release_cli_test", cli_path)
    assert spec and spec.loader
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)
    return cli_mod


def _make_gh_handler(
    *,
    head_sha: str,
    repo: str = "example-owner/sampleapp",
    default_branch: str = "main",
    remote_head_sha: str | None = None,
    tag: str = "v1.2.3",
    tag_exists: bool = False,
    tag_appears_after_upload: bool = False,
    tag_check_error: str | None = None,
    release_exists: bool = False,
    release_check_error: str | None = None,
    uploaded_payload: str = "",
    pre_publish_latest: str | None = "v1.2.2",
    post_publish_latest: str | None = None,
    on_create=None,
    status_stdout: str = "",
    seen_cmds: list[list[str]] | None = None,
):
    effective_remote_head = head_sha if remote_head_sha is None else remote_head_sha
    effective_post_latest = tag if post_publish_latest is None else post_publish_latest
    state = {"created": False, "published": False}

    def handler(cmd, **kw):
        if seen_cmds is not None:
            seen_cmds.append(list(cmd))
        if cmd[-3:] == ["status", "--porcelain", "--untracked-files=normal"]:
            return subprocess.CompletedProcess(cmd, 0, status_stdout, "")
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
        if cmd[:3] == ["gh", "api", f"repos/{repo}"]:
            return subprocess.CompletedProcess(cmd, 0, f"{default_branch}\n", "")
        if cmd[:3] == ["gh", "api", f"repos/{repo}/commits/{default_branch}"]:
            return subprocess.CompletedProcess(cmd, 0, f"{effective_remote_head}\n", "")
        if cmd[:3] == ["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"]:
            if tag_check_error is not None:
                return subprocess.CompletedProcess(cmd, 1, "", tag_check_error)
            if tag_exists or (tag_appears_after_upload and state["created"]):
                return subprocess.CompletedProcess(cmd, 0, '{"ref":"refs/tags/' + tag + '"}', "")
            return subprocess.CompletedProcess(cmd, 1, "", "gh: Not Found (HTTP 404)\n")
        if cmd[:3] == ["gh", "release", "view"] and "--json" not in cmd:
            if release_check_error is not None:
                return subprocess.CompletedProcess(cmd, 1, "", release_check_error)
            if release_exists:
                return subprocess.CompletedProcess(cmd, 0, f"{tag}\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "release not found\n")
        if cmd[:3] == ["gh", "release", "create"]:
            state["created"] = True
            if on_create is not None:
                on_create(cmd)
            return subprocess.CompletedProcess(cmd, 0, f"https://github.com/{repo}/releases/tag/{tag}\n", "")
        if cmd[:3] == ["gh", "release", "view"] and "--json" in cmd:
            payload = uploaded_payload() if callable(uploaded_payload) else uploaded_payload
            return subprocess.CompletedProcess(cmd, 0, payload, "")
        if cmd[:3] == ["gh", "release", "edit"]:
            state["published"] = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:3] == ["gh", "api", f"repos/{repo}/releases/latest"]:
            if not state["published"]:
                if pre_publish_latest is None:
                    return subprocess.CompletedProcess(cmd, 1, "", "gh: Not Found (HTTP 404)\n")
                return subprocess.CompletedProcess(cmd, 0, f"{pre_publish_latest}\n", "")
            return subprocess.CompletedProcess(cmd, 0, f"{effective_post_latest}\n", "")
        if cmd[:2] == ["codesign", "-dvv"]:
            return subprocess.CompletedProcess(cmd, 1, "", f"{cmd[2]}: code object is not signed at all\n")
        raise AssertionError(f"Unexpected command: {cmd}")

    return handler


class TestPublishCommunity(unittest.TestCase):
    def test_community_install_guidance_covers_first_launch_approval_and_browser_downloads(self) -> None:
        cfg = _make_cfg()
        repo = cfg["app"]["repository"]
        notes = render_release_notes(cfg, repo, "v1.2.3", 123456, notarized=False)
        en, zh = notes.split("\n---\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Help.html"
            _write_offline_install_guide(path, "SampleApp", repo)
            guide = path.read_text(encoding="utf-8")
            _write_offline_install_guide(path, "SampleApp", repo, notarized=True)
            self.assertNotIn("Feishu", path.read_text(encoding="utf-8"))

        for lang, body, warning, action, chat in (
            ("en", en, "first launch", "Open Anyway", "Feishu"),
            ("zh", zh, "首次启动", "仍要打开", "飞书"),
        ):
            localized = "\n".join(line for line in guide.splitlines() if f'data-lang="{lang}"' in line)
            for source, text in (("notes", body), ("guide", localized)):
                with self.subTest(lang=lang, source=source):
                    self.assertNotRegex(text, r"只需(?:操作)?一次|only do this once|no extra prompts|不会再弹窗")
                    for term in (warning, "SampleApp.dmg", "SampleApp.app", action, "Safari", "Chrome", chat, "SHA-256"):
                        self.assertIn(term, text)
            self.assertRegex(body, r"\n1\. .*SampleApp\.dmg.*\n2\. .*SampleApp\.app")
            for term in ("0x0004", "-10810", "Operation not permitted", "shasum -a 256", "SHA256SUMS.txt"):
                self.assertIn(term, body)

    def test_dry_run_merges_notes_collects_assets_and_makes_no_remote_calls(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, commit=head_sha, include_delta=True, github_checks_passed=False)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Faster startup\n- Fix menu bar focus\n", encoding="utf-8")
            extra_a = root / "extra-readme.txt"
            extra_a.write_text("extra info\n", encoding="utf-8")

            seen_cmds: list[list[str]] = []
            handler = _make_gh_handler(head_sha=head_sha, seen_cmds=seen_cmds)

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                summary = publish_community_release(
                    cfg,
                    repo,
                    tag="v1.2.3",
                    notes_file=notes_in,
                    title="Faster startup",
                    extra_assets=[extra_a, extra_a, staged["dmg"]],
                    dry_run=True,
                )

            self.assertTrue(summary["dryRun"])
            self.assertFalse(summary["published"])
            self.assertEqual(summary["title"], "SampleApp 1.2.3 · Faster startup")
            self.assertEqual([cmd[0] for cmd in seen_cmds], ["git", "git", "codesign"])
            self.assertEqual(seen_cmds[0][-3:],["status", "--porcelain", "--untracked-files=normal"])
            self.assertFalse(any(cmd[0] == "gh" for cmd in seen_cmds))

            final_notes = Path(summary["notesFile"])
            self.assertEqual(final_notes, (repo / "build" / "release-notes-final.md").resolve())
            merged = final_notes.read_text(encoding="utf-8")
            self.assertIn(
                "- Faster startup\n- Fix menu bar focus\n\n### Installation · 安装\n\n**Free Community build.**",
                merged,
            )

            asset_names = [Path(p).name for p in summary["assets"]]
            self.assertEqual(
                asset_names,
                [
                    "SampleApp.dmg",
                    "SampleApp-1.2.3.zip",
                    "appcast.xml",
                    "SampleApp12-11.delta",
                    "sampleapp.rb",
                    "SHA256SUMS.txt",
                    "extra-readme.txt",
                ],
            )
            self.assertNotIn(STAGING_PROVENANCE_FILENAME, asset_names)

    def test_cli_resolves_relative_paths_and_rejects_raw_and_dotdot_symlinks(self) -> None:
        cfg = _make_cfg(cask_enabled=False)
        head_sha = "b" * 40
        cli_mod = _load_cli_module()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "consumer-repo"
            caller_cwd = root / "caller-dir"
            (repo / ".agents").mkdir(parents=True)
            caller_cwd.mkdir(parents=True)
            (repo / ".agents" / "macos-app.json").write_text(json.dumps(_raw_cfg(cask_enabled=False)), encoding="utf-8")
            _stage_build(repo / "build", cfg, commit=head_sha)
            (caller_cwd / "whats-new.md").write_text("- Relative path notes\n", encoding="utf-8")
            (caller_cwd / "bonus.txt").write_text("bonus\n", encoding="utf-8")

            handler = _make_gh_handler(head_sha=head_sha)
            old_cwd = Path.cwd()
            stdout_buf = io.StringIO()
            try:
                os.chdir(caller_cwd)
                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "macos-release.py",
                        "--repo",
                        str(repo),
                        "publish-community",
                        "v1.2.3",
                        "--notes-file",
                        "whats-new.md",
                        "--extra-asset",
                        "./bonus.txt",
                        "--dry-run",
                    ],
                ), mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler), redirect_stdout(stdout_buf):
                    rc = cli_mod.main()
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc, 0)
            self.assertIn("Dry run for v1.2.3", stdout_buf.getvalue())
            self.assertIn("bonus.txt", stdout_buf.getvalue())
            self.assertIn("- Relative path notes", (repo / "build" / "release-notes-final.md").read_text(encoding="utf-8"))

            # Reject direct leaf symlinks AND `symlink/..` traversal paths (which os.path.abspath would collapse)
            symlink_build = caller_cwd / "symlink-build"
            symlink_build.symlink_to(repo / "build")
            symlink_dir = caller_cwd / "symlink-dir"
            symlink_dir.symlink_to(repo)
            symlink_notes = caller_cwd / "symlink-notes.md"
            symlink_notes.symlink_to(caller_cwd / "whats-new.md")
            symlink_extra = caller_cwd / "symlink-extra.txt"
            symlink_extra.symlink_to(caller_cwd / "bonus.txt")

            symlink_cases = [
                ("leaf_build", ["--build-dir", "symlink-build", "--notes-file", "whats-new.md"], "Refusing symlinked build directory"),
                (
                    "dotdot_build",
                    ["--build-dir", f"symlink-dir/../{repo.name}/build", "--notes-file", "whats-new.md"],
                    "Refusing symlinked build directory",
                ),
                ("leaf_notes", ["--notes-file", "symlink-notes.md"], "Refusing symlinked release notes file"),
                ("dotdot_notes", ["--notes-file", "symlink-dir/../caller-dir/whats-new.md"], "Refusing symlinked release notes file"),
                ("leaf_extra", ["--notes-file", "whats-new.md", "--extra-asset", "symlink-extra.txt"], "Refusing symlinked extra asset"),
                (
                    "dotdot_extra",
                    ["--notes-file", "whats-new.md", "--extra-asset", "symlink-dir/../caller-dir/bonus.txt"],
                    "Refusing symlinked extra asset",
                ),
                (
                    "missing_intermediate_to_symlink_build",
                    ["--build-dir", f"{caller_cwd}/missing-dir/../symlink-build", "--notes-file", "whats-new.md"],
                    "Missing or non-directory intermediate path in build directory",
                ),
                (
                    "missing_intermediate_to_symlink_notes",
                    ["--notes-file", "missing-dir/../symlink-notes.md"],
                    "Missing or non-directory intermediate path in release notes file",
                ),
                (
                    "file_intermediate_to_symlink_extra",
                    ["--notes-file", "whats-new.md", "--extra-asset", "bonus.txt/../symlink-extra.txt"],
                    "Missing or non-directory intermediate path in extra asset",
                ),
            ]
            for label, extra_cli, expected_err in symlink_cases:
                with self.subTest(case=label):
                    stderr_buf = io.StringIO()
                    try:
                        os.chdir(caller_cwd)
                        with mock.patch.object(
                            sys,
                            "argv",
                            ["macos-release.py", "--repo", str(repo), "publish-community", "v1.2.3", *extra_cli, "--dry-run"],
                        ), mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler), redirect_stderr(stderr_buf):
                            rc_sym = cli_mod.main()
                    finally:
                        os.chdir(old_cwd)
                    self.assertEqual(rc_sym, 1)
                    self.assertIn(expected_err, stderr_buf.getvalue())

    def test_prepare_release_aborts_if_head_moves_mid_preparation(self) -> None:
        cfg = _make_cfg(cask_enabled=False, updates_enabled=False)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            out_build = root / "build"
            app_dir = out_build / "app.noindex" / "SampleApp.app"
            (app_dir / "Contents" / "MacOS").mkdir(parents=True)
            repo.mkdir()
            (app_dir / "Contents" / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "io.example.sampleapp",
                        "CFBundleExecutable": "SampleApp",
                        "CFBundleName": "SampleApp",
                        "CFBundlePackageType": "APPL",
                        "CFBundleShortVersionString": "1.2.3",
                        "CFBundleVersion": "12",
                        "LSMinimumSystemVersion": "15.0",
                    }
                )
            )
            (app_dir / "Contents" / "MacOS" / "SampleApp").write_bytes(b"stub")
            (out_build / "SampleApp-1.2.3.dmg").write_bytes(b"dmg")
            (out_build / "SampleApp-1.2.3.zip").write_bytes(b"zip")

            head_calls = {"n": 0}

            def moving_head_run(cmd, **kw):
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    head_calls["n"] += 1
                    sha = ("1" * 40) if head_calls["n"] == 1 else ("2" * 40)
                    return subprocess.CompletedProcess(cmd, 0, f"{sha}\n", "")
                if cmd[-3:] == ["status", "--porcelain", "--untracked-files=normal"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["codesign", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["lipo", "-archs"]:
                    return subprocess.CompletedProcess(cmd, 0, "arm64 x86_64\n", "")
                raise AssertionError(f"Unexpected command: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=moving_head_run), \
                 mock.patch("macos_app_kit.release_prep._verify_release_zip", return_value=None), \
                 mock.patch("macos_app_kit.release_prep.check_dmg_distribution", return_value=None):
                with self.assertRaises(ReleaseError) as ctx:
                    prepare_release(
                        cfg,
                        repo,
                        tag="v1.2.3",
                        templates_dir=RELEASE_TEMPLATES,
                        verify_swift_path=VERIFY_SWIFT,
                        build_dir=out_build,
                        skip_github_checks=True,
                    )
            self.assertIn("Git HEAD changed during prepare-release", str(ctx.exception))
            self.assertFalse((out_build / STAGING_PROVENANCE_FILENAME).exists())

    def test_exact_manifest_artifact_and_notes_sha_validation(self) -> None:
        cfg = _make_cfg(cask_enabled=True, updates_enabled=True)
        head_sha = "c" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Changes\n", encoding="utf-8")
            handler = _make_gh_handler(head_sha=head_sha)

            # 1. Missing required artifact (cask omitted from SHA256SUMS.txt)
            b1 = root / "b1"
            s1 = _stage_build(b1, cfg, commit=head_sha)
            lines = [ln for ln in s1["sums"].read_text(encoding="utf-8").splitlines() if not ln.endswith("sampleapp.rb")]
            s1["sums"].write_text("\n".join(lines) + "\n", encoding="utf-8")
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b1, dry_run=True)
            self.assertIn("missing=['sampleapp.rb']", str(ctx.exception))

            # 2. Stale delta in SHA256SUMS.txt
            b2 = root / "b2"
            s2 = _stage_build(b2, cfg, commit=head_sha, include_delta=False)
            stale_delta = b2 / "SampleApp11-10.delta"
            stale_delta.write_bytes(b"stale-delta")
            s2["sums"].write_text(
                s2["sums"].read_text(encoding="utf-8") + f"{_sha256(stale_delta)}  {stale_delta.name}\n",
                encoding="utf-8",
            )
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b2, dry_run=True)
            self.assertIn("unexpected=['SampleApp11-10.delta']", str(ctx.exception))

            # 3. Wrong-version ZIP in SHA256SUMS.txt
            b2b = root / "b2b"
            s2b = _stage_build(b2b, cfg, commit=head_sha)
            old_zip = b2b / "SampleApp-1.2.2.zip"
            old_zip.write_bytes(b"old-zip")
            s2b["sums"].write_text(
                s2b["sums"].read_text(encoding="utf-8").replace(
                    f"{_sha256(s2b['zip'])}  SampleApp-1.2.3.zip",
                    f"{_sha256(old_zip)}  SampleApp-1.2.2.zip",
                ),
                encoding="utf-8",
            )
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b2b, dry_run=True)
            self.assertIn("missing=['SampleApp-1.2.3.zip']", str(ctx.exception))
            self.assertIn("unexpected=['SampleApp-1.2.2.zip']", str(ctx.exception))

            # 4. Mismatched DMG SHA-256 in release-notes.md
            b3 = root / "b3"
            s3 = _stage_build(b3, cfg, commit=head_sha)
            real_dmg_sha = _sha256(s3["dmg"])
            s3["notes"].write_text(s3["notes"].read_text(encoding="utf-8").replace(real_dmg_sha, "f" * 64), encoding="utf-8")
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b3, dry_run=True)
            self.assertIn("DMG SHA-256 does not match", str(ctx.exception))

    def test_provenance_rejects_missing_stale_dirty_and_skip_github_checks(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "d" * 40
        older_sha = "e" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Changes\n", encoding="utf-8")
            handler = _make_gh_handler(head_sha=head_sha)

            # 1. Missing provenance
            b1 = root / "b1"
            _stage_build(b1, cfg, commit=head_sha, write_provenance=False)
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b1, dry_run=True)
            self.assertIn("Missing staging provenance", str(ctx.exception))

            # 2. Stale commit provenance
            b2 = root / "b2"
            _stage_build(b2, cfg, commit=older_sha, github_checks_passed=True)
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b2, dry_run=True)
            self.assertIn("not current HEAD", str(ctx.exception))

            # 3. Dirty working tree during prepare-release rejected
            b2d = root / "b2d"
            _stage_build(b2d, cfg, commit=head_sha, working_tree_clean=False)
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b2d, dry_run=True)
            self.assertIn("dirty working tree", str(ctx.exception))

            # 4. --skip-github-checks provenance blocked on real publish (allowed on dry-run)
            b3 = root / "b3"
            _stage_build(b3, cfg, commit=head_sha, github_checks_passed=False)
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, build_dir=b3, dry_run=False)
            self.assertIn("--skip-github-checks", str(ctx.exception))

    def test_http_404_and_release_not_found_parsers_are_strict(self) -> None:
        # Exact HTTP 404 matches; 4048, HTTP/2 503, or mixed HTTP/2 503 + JSON 404 must NOT match
        self.assertTrue(_is_gh_api_404(subprocess.CompletedProcess([], 1, "", "gh: Not Found (HTTP 404)\n")))
        self.assertTrue(_is_gh_api_404(subprocess.CompletedProcess([], 1, "", "HTTP/2 404 Not Found\n")))
        self.assertTrue(_is_gh_api_404(subprocess.CompletedProcess([], 1, '{"message":"Not Found","status":"404"}', "")))
        self.assertFalse(_is_gh_api_404(subprocess.CompletedProcess([], 1, "", "error 4048: resource Not Found\n")))
        self.assertFalse(_is_gh_api_404(subprocess.CompletedProcess([], 1, "", "gh: Service Unavailable (HTTP 503): Not Found\n")))
        self.assertFalse(
            _is_gh_api_404(
                subprocess.CompletedProcess([], 1, '{"message":"Not Found","status":"404"}', "HTTP/2 503 Service Unavailable\n")
            )
        )
        self.assertFalse(
            _is_gh_api_404(
                subprocess.CompletedProcess([], 1, '{"message":"Not Found","status":503}', "gh: Not Found (HTTP 404)\n")
            )
        )
        self.assertFalse(_is_gh_api_404(subprocess.CompletedProcess([], 1, "", "")))

        # Exact single-line gh CLI release-not-found with exit 1 matches; multi-line or HTTP/2 503 mixed must NOT match
        self.assertTrue(_is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "release not found\n")))
        self.assertTrue(_is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "gh: release not found\n")))
        self.assertFalse(_is_gh_release_not_found(subprocess.CompletedProcess([], 2, "", "release not found\n")))
        self.assertFalse(
            _is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "HTTP/2 503 Service Unavailable\nrelease not found\n"))
        )
        self.assertFalse(
            _is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "HTTP 503 Service Unavailable\nrelease not found\n"))
        )
        self.assertFalse(
            _is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "proxy error: release not found upstream\n"))
        )
        self.assertFalse(_is_gh_release_not_found(subprocess.CompletedProcess([], 1, "", "")))

    def test_remote_preflight_blocks_dirty_unpushed_existing_tag_and_non_404_gh_errors(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "1" * 40
        other_sha = "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _stage_build(repo / "build", cfg, commit=head_sha)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Fix bug\n", encoding="utf-8")

            # 1. Dirty worktree blocks even in --dry-run (uses --untracked-files=normal)
            seen_dirty: list[list[str]] = []
            with mock.patch(
                "macos_app_kit.release_prep.subprocess.run",
                side_effect=_make_gh_handler(head_sha=head_sha, status_stdout="?? whats-new.md\n", seen_cmds=seen_dirty),
            ):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=True)
            self.assertIn("Working tree has local changes", str(ctx.exception))
            self.assertEqual(seen_dirty[0][-3:], ["status", "--porcelain", "--untracked-files=normal"])

            # 2. Target release_repo default branch HEAD mismatch blocks publish
            with mock.patch(
                "macos_app_kit.release_prep.subprocess.run",
                side_effect=_make_gh_handler(head_sha=head_sha, remote_head_sha=other_sha),
            ):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("Push this commit to the default branch first", str(ctx.exception))

            # 3. Pre-existing git tag on target release_repo blocks publish
            with mock.patch(
                "macos_app_kit.release_prep.subprocess.run",
                side_effect=_make_gh_handler(head_sha=head_sha, tag_exists=True),
            ):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("Git tag v1.2.3 already exists", str(ctx.exception))

            # 4. Non-404 gh errors (including HTTP 503 with 'Not Found' or '4048') fail closed
            for tag_err in (
                "HTTP 403: API rate limit exceeded\n",
                "gh: Service Unavailable (HTTP 503): backend Not Found\n",
                "error 4048: Not Found\n",
            ):
                with self.subTest(tag_err=tag_err):
                    with mock.patch(
                        "macos_app_kit.release_prep.subprocess.run",
                        side_effect=_make_gh_handler(head_sha=head_sha, tag_check_error=tag_err),
                    ):
                        with self.assertRaises(ReleaseError) as ctx:
                            publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
                    self.assertIn("Could not verify whether tag v1.2.3 exists", str(ctx.exception))

            for err_text in (
                "To get started with GitHub CLI, please run: gh auth login\n",
                "HTTP 503: upstream said release not found\n",
                "",
            ):
                with self.subTest(release_err=err_text):
                    with mock.patch(
                        "macos_app_kit.release_prep.subprocess.run",
                        side_effect=_make_gh_handler(head_sha=head_sha, release_check_error=err_text),
                    ):
                        with self.assertRaises(ReleaseError) as ctx:
                            publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
                    self.assertIn("Could not check whether release v1.2.3 already exists", str(ctx.exception))

            # 5. Existing release/draft blocks non-dry-run
            with mock.patch(
                "macos_app_kit.release_prep.subprocess.run",
                side_effect=_make_gh_handler(head_sha=head_sha, release_exists=True),
            ):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("already exists", str(ctx.exception))

    def test_multiline_guide_name_marker_collision_does_not_break_notes_merge(self) -> None:
        cfg = _make_cfg(guide_name="Help\n\n**Free Community build.**\nGuide.html")
        template = render_release_notes(
            cfg,
            "example-owner/sampleapp",
            "v1.2.3",
            123456,
            notarized=False,
            built_min_os="15.0",
            built_archs=["arm64", "x86_64"],
            dmg_sha256="a" * 64,
        )
        # Even with multiline guideName injecting `\n\n**Free Community build.**`, boundary matches once!
        self.assertEqual(template.count("\n\n**Free Community build.**"), 3)
        merged = merge_community_release_notes(template, "- Fixed multiline guide boundary")
        self.assertIn(
            "[SHA-256](https://github.com/example-owner/sampleapp/releases/download/v1.2.3/SHA256SUMS.txt)\n\n"
            "- Fixed multiline guide boundary\n\n### Installation · 安装\n\n**Free Community build.**",
            merged,
        )

        with self.assertRaises(ReleaseError):
            merge_community_release_notes("No boundary here", "- note")

    def test_blocks_local_sha256_mismatch_before_remote_create(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "3" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, commit=head_sha)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Security fix\n", encoding="utf-8")

            staged["dmg"].write_bytes(b"corrupted-dmg-payload")
            seen_cmds: list[list[str]] = []
            handler = _make_gh_handler(head_sha=head_sha, seen_cmds=seen_cmds)

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("Local SHA-256 mismatch for SampleApp.dmg", str(ctx.exception))
            self.assertFalse(any(cmd[0] == "gh" for cmd in seen_cmds))

    def test_publish_succeeds_when_remote_digests_match_and_latest_confirmed(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "4" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, commit=head_sha, include_delta=True, previous_latest_tag="v1.2.2")
            notes_in = root / "whats-new.md"
            notes_in.write_text("- One-command publish\n", encoding="utf-8")
            extra_a = root / "extra.txt"
            extra_a.write_text("extra\n", encoding="utf-8")

            all_uploaded = [
                staged["dmg"],
                staged["zip"],
                staged["appcast"],
                staged["delta"],
                staged["cask"],
                staged["sums"],
                extra_a,
            ]
            remote_payload = json.dumps(
                {
                    "isDraft": True,
                    "targetCommitish": head_sha,
                    "assets": [{"name": p.name, "digest": f"sha256:{_sha256(p)}"} for p in all_uploaded],
                }
            )

            seen_cmds: list[list[str]] = []
            handler = _make_gh_handler(
                head_sha=head_sha,
                uploaded_payload=remote_payload,
                pre_publish_latest="v1.2.2",
                seen_cmds=seen_cmds,
            )

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                summary = publish_community_release(
                    cfg, repo, tag="v1.2.3", notes_file=notes_in, extra_assets=[extra_a], dry_run=False
                )

            self.assertTrue(summary["published"])
            self.assertEqual(summary["latestTag"], "v1.2.3")
            self.assertEqual(summary["title"], "SampleApp 1.2.3 · Community Edition / 社区版")

            gh_steps = [cmd[:3] for cmd in seen_cmds if cmd[0] == "gh"]
            self.assertEqual(
                gh_steps,
                [
                    ["gh", "api", "repos/example-owner/sampleapp"],
                    ["gh", "api", "repos/example-owner/sampleapp/commits/main"],
                    ["gh", "api", "repos/example-owner/sampleapp/git/ref/tags/v1.2.3"],
                    ["gh", "release", "view"],
                    ["gh", "release", "create"],
                    ["gh", "release", "view"],
                    ["gh", "api", "repos/example-owner/sampleapp/git/ref/tags/v1.2.3"],
                    ["gh", "api", "repos/example-owner/sampleapp/releases/latest"],
                    ["gh", "release", "edit"],
                    ["gh", "api", "repos/example-owner/sampleapp/releases/latest"],
                ],
            )
            edit_cmd = [cmd for cmd in seen_cmds if cmd[:3] == ["gh", "release", "edit"]][0]
            self.assertIn("--draft=false", edit_cmd)
            self.assertIn("--latest", edit_cmd)

            # Verify mismatch on post-publish releases/latest returns clear recovery hint
            stale_handler = _make_gh_handler(
                head_sha=head_sha,
                uploaded_payload=remote_payload,
                pre_publish_latest="v1.2.2",
                post_publish_latest="v1.2.2",
            )
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=stale_handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(
                        cfg, repo, tag="v1.2.3", notes_file=notes_in, extra_assets=[extra_a], dry_run=False
                    )
            self.assertIn("releases/latest still points to v1.2.2", str(ctx.exception))
            self.assertIn("gh release edit v1.2.3 --repo example-owner/sampleapp --latest", str(ctx.exception))

    def test_remote_draft_target_tag_latest_drift_and_tampered_sums_never_call_edit(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "5" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, commit=head_sha, previous_latest_tag="v1.2.2")
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Release notes\n", encoding="utf-8")

            all_uploaded = [staged["dmg"], staged["zip"], staged["appcast"], staged["cask"], staged["sums"]]
            good_assets = [{"name": p.name, "digest": f"sha256:{_sha256(p)}"} for p in all_uploaded]

            cases = [
                (
                    "digest_mismatch",
                    json.dumps(
                        {
                            "isDraft": True,
                            "targetCommitish": head_sha,
                            "assets": [
                                {"name": p.name, "digest": f"sha256:{'0' * 64}" if p.name == "SampleApp.dmg" else f"sha256:{_sha256(p)}"}
                                for p in all_uploaded
                            ],
                        }
                    ),
                    {},
                    "differs from the local build",
                ),
                (
                    "null_digest",
                    json.dumps(
                        {
                            "isDraft": True,
                            "targetCommitish": head_sha,
                            "assets": [
                                {"name": p.name, "digest": None if p.name == "SHA256SUMS.txt" else f"sha256:{_sha256(p)}"}
                                for p in all_uploaded
                            ],
                        }
                    ),
                    {},
                    "null or empty GitHub SHA-256 digest",
                ),
                (
                    "missing_asset",
                    json.dumps(
                        {
                            "isDraft": True,
                            "targetCommitish": head_sha,
                            "assets": [a for a in good_assets if a["name"] != "appcast.xml"],
                        }
                    ),
                    {},
                    "missing=['appcast.xml']",
                ),
                (
                    "extra_unexpected_remote_asset",
                    json.dumps(
                        {
                            "isDraft": True,
                            "targetCommitish": head_sha,
                            "assets": [*good_assets, {"name": "rogue.zip", "digest": f"sha256:{'9' * 64}"}],
                        }
                    ),
                    {},
                    "unexpected=['rogue.zip']",
                ),
                (
                    "not_a_draft",
                    json.dumps({"isDraft": False, "targetCommitish": head_sha, "assets": good_assets}),
                    {},
                    "is not a draft",
                ),
                (
                    "wrong_target_commitish",
                    json.dumps({"isDraft": True, "targetCommitish": "9" * 40, "assets": good_assets}),
                    {},
                    "targets commit",
                ),
                (
                    "tag_appeared_during_upload",
                    json.dumps({"isDraft": True, "targetCommitish": head_sha, "assets": good_assets}),
                    {"tag_appears_after_upload": True},
                    "appeared on example-owner/sampleapp during upload",
                ),
                (
                    "latest_changed_since_staging",
                    json.dumps({"isDraft": True, "targetCommitish": head_sha, "assets": good_assets}),
                    {"pre_publish_latest": "v1.2.2-hotfix"},
                    "Latest release on example-owner/sampleapp changed since prepare-release",
                ),
            ]

            for label, payload, extra_kw, expected_msg in cases:
                with self.subTest(case=label):
                    seen_cmds: list[list[str]] = []
                    handler = _make_gh_handler(
                        head_sha=head_sha,
                        uploaded_payload=payload,
                        pre_publish_latest=extra_kw.get("pre_publish_latest", "v1.2.2"),
                        tag_appears_after_upload=extra_kw.get("tag_appears_after_upload", False),
                        seen_cmds=seen_cmds,
                    )
                    with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=handler):
                        with self.assertRaises(ReleaseError) as ctx:
                            publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
                    self.assertIn(expected_msg, str(ctx.exception))
                    self.assertFalse(any(cmd[:3] == ["gh", "release", "edit"] for cmd in seen_cmds))

            # Tampering SHA256SUMS.txt on disk right before upload fails against provenance-bound digest
            def tamper_sums_on_create(_cmd):
                staged["sums"].write_text(staged["sums"].read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")

            def dynamic_uploaded_payload():
                return json.dumps(
                    {
                        "isDraft": True,
                        "targetCommitish": head_sha,
                        "assets": [{"name": p.name, "digest": f"sha256:{_sha256(p)}"} for p in all_uploaded],
                    }
                )

            seen_tamper: list[list[str]] = []
            tamper_handler = _make_gh_handler(
                head_sha=head_sha,
                uploaded_payload=dynamic_uploaded_payload,
                on_create=tamper_sums_on_create,
                seen_cmds=seen_tamper,
            )
            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=tamper_handler):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("SHA256SUMS.txt", str(ctx.exception))
            self.assertIn("differs from the local build", str(ctx.exception))
            self.assertFalse(any(cmd[:3] == ["gh", "release", "edit"] for cmd in seen_tamper))


if __name__ == "__main__":
    unittest.main()
