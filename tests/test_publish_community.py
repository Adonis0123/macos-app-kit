"""Deterministic unit tests for publish-community release workflow (mocked git/gh, no network)."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from macos_app_kit.config import validate_config  # noqa: E402
from macos_app_kit.release_prep import (  # noqa: E402
    ReleaseError,
    merge_community_release_notes,
    publish_community_release,
    render_release_notes,
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _raw_cfg(*, cask_enabled: bool = True) -> dict:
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
        "updates": {"enabled": True, "account": "sample-sparkle"},
        "packaging": {
            "homebrewCask": {
                "enabled": cask_enabled,
                "token": "sampleapp",
                "desc": "Sample macOS app",
                "homepage": "https://example.com/sampleapp",
                "dependsOnMacOS": ":sequoia",
            }
        },
    }


def _make_cfg(*, cask_enabled: bool = True) -> dict:
    return validate_config(_raw_cfg(cask_enabled=cask_enabled))


def _stage_build(
    build_dir: Path,
    cfg: dict,
    *,
    tag: str = "v1.2.3",
    include_delta: bool = False,
    cask_in_sums: bool = True,
    write_cask: bool = True,
) -> dict[str, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    version = tag[1:]
    repo = cfg["app"]["repository"]
    dmg = build_dir / "SampleApp.dmg"
    zip_file = build_dir / f"SampleApp-{version}.zip"
    appcast = build_dir / "appcast.xml"
    dmg.write_bytes(b"fake-dmg-payload")
    zip_file.write_bytes(b"fake-zip-payload")
    appcast.write_text("<rss version='2.0'/>", encoding="utf-8")

    files: list[Path] = [dmg, zip_file, appcast]
    result: dict[str, Path] = {
        "dmg": dmg,
        "zip": zip_file,
        "appcast": appcast,
    }
    if include_delta:
        delta = build_dir / "SampleApp12-11.delta"
        delta.write_bytes(b"fake-delta-patch")
        files.append(delta)
        result["delta"] = delta
    if write_cask:
        cask = build_dir / "sampleapp.rb"
        cask.write_text('cask "sampleapp" do\nend\n', encoding="utf-8")
        result["cask"] = cask
        if cask_in_sums:
            files.append(cask)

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
            notarized=False,
            built_min_os="15.0",
            built_archs=["arm64", "x86_64"],
            dmg_sha256=_sha256(dmg),
        ),
        encoding="utf-8",
    )
    result["notes"] = notes
    return result


class TestPublishCommunity(unittest.TestCase):
    def test_dry_run_merges_notes_collects_assets_and_makes_no_remote_calls(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, include_delta=True, cask_in_sums=False, write_cask=True)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Faster startup\n- Fix menu bar focus\n", encoding="utf-8")
            extra_a = root / "extra-readme.txt"
            extra_a.write_text("extra info\n", encoding="utf-8")

            seen_cmds: list[list[str]] = []

            def fake_run(cmd, **kw):
                seen_cmds.append(list(cmd))
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                raise AssertionError(f"Unexpected remote/external command in dry-run: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run):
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
            self.assertEqual(len(seen_cmds), 2)
            self.assertFalse(any(cmd[0] == "gh" for cmd in seen_cmds))

            final_notes = Path(summary["notesFile"])
            self.assertEqual(final_notes, (repo / "build" / "release-notes-final.md").resolve())
            merged = final_notes.read_text(encoding="utf-8")
            self.assertIn("- Faster startup\n- Fix menu bar focus\n\n### Installation · 安装\n\n**Free Community build.**", merged)
            self.assertEqual(merged.count("**Free Community build.**"), 1)

            asset_names = [Path(p).name for p in summary["assets"]]
            self.assertEqual(
                asset_names,
                [
                    "SampleApp.dmg",
                    "SampleApp-1.2.3.zip",
                    "appcast.xml",
                    "SampleApp12-11.delta",
                    "SHA256SUMS.txt",
                    "sampleapp.rb",
                    "extra-readme.txt",
                ],
            )

    def test_cli_resolves_relative_notes_and_extra_asset_across_cwd(self) -> None:
        cfg = _make_cfg(cask_enabled=False)
        head_sha = "b" * 40
        cli_path = ROOT / "skills" / "macos-app-release" / "scripts" / "macos-release.py"
        spec = importlib.util.spec_from_file_location("macos_release_cli_test", cli_path)
        assert spec and spec.loader
        cli_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli_mod)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "consumer-repo"
            caller_cwd = root / "caller-dir"
            (repo / ".agents").mkdir(parents=True)
            caller_cwd.mkdir(parents=True)
            (repo / ".agents" / "macos-app.json").write_text(json.dumps(_raw_cfg(cask_enabled=False)), encoding="utf-8")
            _stage_build(repo / "build", cfg, write_cask=False, cask_in_sums=False)
            (caller_cwd / "whats-new.md").write_text("- Relative path notes\n", encoding="utf-8")
            (caller_cwd / "bonus.txt").write_text("bonus\n", encoding="utf-8")

            def fake_run(cmd, **kw):
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                raise AssertionError(f"Unexpected command: {cmd}")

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
                ), mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run), redirect_stdout(stdout_buf):
                    rc = cli_mod.main()
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc, 0)
            out = stdout_buf.getvalue()
            self.assertIn("Dry run for v1.2.3", out)
            self.assertIn("bonus.txt", out)
            self.assertIn("- Relative path notes", (repo / "build" / "release-notes-final.md").read_text(encoding="utf-8"))

    def test_blocks_dirty_worktree_unpushed_head_existing_release_and_bad_notes(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "c" * 40
        other_sha = "d" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            _stage_build(repo / "build", cfg)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Fix bug\n", encoding="utf-8")

            # 1. Dirty worktree blocks even in --dry-run
            def dirty_run(cmd, **kw):
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "?? whats-new.md\n", "")
                raise AssertionError(f"Should stop at dirty status, got: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=dirty_run):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=True)
            self.assertIn("Working tree has local changes", str(ctx.exception))

            # 2. Unpushed HEAD blocks non-dry-run before gh release create
            def unpushed_run(cmd, **kw):
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                if cmd[-3:] == ["ls-remote", "origin", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{other_sha}\tHEAD\n", "")
                raise AssertionError(f"Should stop at unpushed HEAD, got: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=unpushed_run):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("Push this commit to the default branch first", str(ctx.exception))

            # 3. Existing release/draft blocks non-dry-run
            def existing_release_run(cmd, **kw):
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                if cmd[-3:] == ["ls-remote", "origin", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\tHEAD\n", "")
                if cmd[:3] == ["gh", "release", "view"]:
                    return subprocess.CompletedProcess(cmd, 0, "v1.2.3\n", "")
                raise AssertionError(f"Should stop at existing release, got: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=existing_release_run):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("already exists", str(ctx.exception))

            # 4. Anchor checks for merge_community_release_notes
            with self.assertRaises(ReleaseError):
                merge_community_release_notes("No marker here", "- note")
            with self.assertRaises(ReleaseError):
                merge_community_release_notes("**Free Community build.** and **Free Community build.**", "- note")
            with self.assertRaises(ReleaseError):
                merge_community_release_notes("**Free Community build.**", "   \n")

    def test_blocks_local_sha256_mismatch_before_remote_create(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "e" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Security fix\n", encoding="utf-8")

            # Tamper with SampleApp.dmg after SHA256SUMS.txt was written
            staged["dmg"].write_bytes(b"corrupted-dmg-payload")

            seen_cmds: list[list[str]] = []

            def fake_run(cmd, **kw):
                seen_cmds.append(list(cmd))
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                if cmd[-3:] == ["ls-remote", "origin", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\tHEAD\n", "")
                if cmd[:3] == ["gh", "release", "view"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "release not found\n")
                raise AssertionError(f"Should never upload after local SHA mismatch: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("Local SHA-256 mismatch for SampleApp.dmg", str(ctx.exception))
            self.assertFalse(any(cmd[:3] == ["gh", "release", "create"] for cmd in seen_cmds))

    def test_publish_succeeds_when_remote_digests_match_and_latest_confirmed(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "1" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg, include_delta=True)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- One-command publish\n", encoding="utf-8")

            all_uploaded = [staged["dmg"], staged["zip"], staged["appcast"], staged["delta"], staged["cask"], staged["sums"]]
            remote_assets_json = json.dumps(
                {"assets": [{"name": p.name, "digest": f"sha256:{_sha256(p)}"} for p in all_uploaded]}
            )

            seen_cmds: list[list[str]] = []

            def fake_run(cmd, **kw):
                seen_cmds.append(list(cmd))
                if cmd[-2:] == ["status", "--porcelain"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                if cmd[-3:] == ["ls-remote", "origin", "HEAD"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\tHEAD\n", "")
                if cmd[:3] == ["gh", "release", "view"] and "--json" not in cmd:
                    return subprocess.CompletedProcess(cmd, 1, "", "release not found\n")
                if cmd[:3] == ["gh", "release", "create"]:
                    return subprocess.CompletedProcess(cmd, 0, "https://github.com/example-owner/sampleapp/releases/tag/v1.2.3\n", "")
                if cmd[:3] == ["gh", "release", "view"] and "--json" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, remote_assets_json, "")
                if cmd[:3] == ["gh", "release", "edit"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["gh", "api"]:
                    return subprocess.CompletedProcess(cmd, 0, "v1.2.3\n", "")
                raise AssertionError(f"Unexpected command: {cmd}")

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run):
                summary = publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)

            self.assertTrue(summary["published"])
            self.assertEqual(summary["latestTag"], "v1.2.3")
            self.assertEqual(summary["title"], "SampleApp 1.2.3 · Community Edition / 社区版")

            gh_steps = [cmd[:3] for cmd in seen_cmds if cmd[0] == "gh"]
            self.assertEqual(
                gh_steps,
                [
                    ["gh", "release", "view"],
                    ["gh", "release", "create"],
                    ["gh", "release", "view"],
                    ["gh", "release", "edit"],
                    ["gh", "api", "repos/example-owner/sampleapp/releases/latest"],
                ],
            )
            edit_cmd = [cmd for cmd in seen_cmds if cmd[:3] == ["gh", "release", "edit"]][0]
            self.assertIn("--draft=false", edit_cmd)
            self.assertIn("--latest", edit_cmd)

            # Also verify mismatch on releases/latest returns clear recovery hint
            def stale_latest_run(cmd, **kw):
                if cmd[:2] == ["gh", "api"]:
                    return subprocess.CompletedProcess(cmd, 0, "v1.2.2\n", "")
                return fake_run(cmd, **kw)

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=stale_latest_run):
                with self.assertRaises(ReleaseError) as ctx:
                    publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)
            self.assertIn("releases/latest still points to v1.2.2", str(ctx.exception))
            self.assertIn("gh release edit v1.2.3 --repo example-owner/sampleapp --latest", str(ctx.exception))

    def test_remote_digest_mismatch_or_missing_keeps_draft_and_never_calls_edit(self) -> None:
        cfg = _make_cfg(cask_enabled=True)
        head_sha = "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            staged = _stage_build(repo / "build", cfg)
            notes_in = root / "whats-new.md"
            notes_in.write_text("- Release notes\n", encoding="utf-8")

            all_uploaded = [staged["dmg"], staged["zip"], staged["appcast"], staged["cask"], staged["sums"]]

            # Case 1: One asset's remote digest differs
            bad_assets_json = json.dumps(
                {
                    "assets": [
                        {
                            "name": p.name,
                            "digest": f"sha256:{'0' * 64}" if p.name == "SampleApp.dmg" else f"sha256:{_sha256(p)}",
                        }
                        for p in all_uploaded
                    ]
                }
            )
            # Case 2: One asset missing from GitHub response
            missing_assets_json = json.dumps(
                {
                    "assets": [
                        {"name": p.name, "digest": f"sha256:{_sha256(p)}"}
                        for p in all_uploaded
                        if p.name != "appcast.xml"
                    ]
                }
            )

            for label, payload, expected_msg in (
                ("mismatch", bad_assets_json, "differs from the local build"),
                ("missing", missing_assets_json, "missing or has no GitHub SHA-256 digest"),
            ):
                with self.subTest(case=label):
                    seen_cmds: list[list[str]] = []

                    def fake_run(cmd, **kw):
                        seen_cmds.append(list(cmd))
                        if cmd[-2:] == ["status", "--porcelain"]:
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        if cmd[-2:] == ["rev-parse", "HEAD"]:
                            return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\n", "")
                        if cmd[-3:] == ["ls-remote", "origin", "HEAD"]:
                            return subprocess.CompletedProcess(cmd, 0, f"{head_sha}\tHEAD\n", "")
                        if cmd[:3] == ["gh", "release", "view"] and "--json" not in cmd:
                            return subprocess.CompletedProcess(cmd, 1, "", "release not found\n")
                        if cmd[:3] == ["gh", "release", "create"]:
                            return subprocess.CompletedProcess(cmd, 0, "", "")
                        if cmd[:3] == ["gh", "release", "view"] and "--json" in cmd:
                            return subprocess.CompletedProcess(cmd, 0, payload, "")
                        if cmd[:3] == ["gh", "release", "edit"]:
                            raise AssertionError("gh release edit MUST NOT be called when digest check fails")
                        raise AssertionError(f"Unexpected command: {cmd}")

                    with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run):
                        with self.assertRaises(ReleaseError) as ctx:
                            publish_community_release(cfg, repo, tag="v1.2.3", notes_file=notes_in, dry_run=False)

                    self.assertIn(expected_msg, str(ctx.exception))
                    self.assertIn("draft remains private", str(ctx.exception))
                    self.assertFalse(any(cmd[:3] == ["gh", "release", "edit"] for cmd in seen_cmds))
                    self.assertFalse(any(cmd[:2] == ["gh", "api"] for cmd in seen_cmds))


if __name__ == "__main__":
    unittest.main()
