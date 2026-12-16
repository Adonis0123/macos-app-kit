"""Config schema validation, repository layout, standalone skill checks."""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from macos_app_kit.config import ConfigError, infer_config, validate_config  # noqa: E402
from macos_app_kit.preview import PreviewError, capture_scene_matrix, render_snapshot  # noqa: E402


class TestConfigAndLayout(unittest.TestCase):
    def test_examples_validate(self) -> None:
        for name in ("swiftpm-sparkle.macos-app.json", "rust-multi-binary.macos-app.json"):
            raw = json.loads((ROOT / "docs" / "examples" / name).read_text(encoding="utf-8"))
            cfg = validate_config(raw)
            self.assertEqual(cfg["version"], 1)

    def test_rejects_bad_cross_fields(self) -> None:
        base = json.loads((ROOT / "docs" / "examples" / "swiftpm-sparkle.macos-app.json").read_text(encoding="utf-8"))

        # Main executable in Helpers
        bad = copy.deepcopy(base)
        bad["build"]["mainExecutable"]["bundleSubdir"] = "Helpers"
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Custom adapter missing command
        bad = copy.deepcopy(base)
        bad["build"]["adapter"] = "custom"
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Frameworks with .. or absolute path
        for fw in ("../Sparkle.framework", "/Library/Frameworks/Foo.framework", "."):
            bad = copy.deepcopy(base)
            bad["build"]["frameworks"] = [fw]
            with self.assertRaises(ConfigError):
                validate_config(bad)

        # guideName traversal
        bad = copy.deepcopy(base)
        bad["packaging"]["dmg"]["guideName"] = "../evil.html"
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # HTTP feed URL
        bad = copy.deepcopy(base)
        bad["updates"]["feedUrlTemplate"] = "http://example.com/appcast.xml"
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Destination collision between main and extraExecutable
        bad = copy.deepcopy(base)
        bad["build"]["extraExecutables"] = [
            {"name": base["build"]["mainExecutable"]["name"], "source": "bin/dup", "bundleSubdir": "MacOS"}
        ]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Unknown appliesTo in permissions
        bad = copy.deepcopy(base)
        bad["permissions"][0]["appliesTo"] = "NonExistentNested"
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Boolean version=true rejected
        bad = copy.deepcopy(base)
        bad["version"] = True
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # rpaths=null and machine-specific rpaths rejected
        bad = copy.deepcopy(base)
        bad["build"]["mainExecutable"]["rpaths"] = None
        with self.assertRaises(ConfigError):
            validate_config(bad)

        bad = copy.deepcopy(base)
        bad["build"]["mainExecutable"]["rpaths"] = ["/Library/Developer/SDKs/new"]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Normalized machine-specific rpaths rejected (including POSIX leading '//')
        for sneaky_rp in ("/Library//Developer/Test", "//Library/Developer/Test", "/Applications/./Xcode.app/Contents/Developer"):
            bad = copy.deepcopy(base)
            bad["build"]["mainExecutable"]["rpaths"] = [sneaky_rp]
            with self.assertRaises(ConfigError):
                validate_config(bad)

        # Non-string unhashable adapter / bundleSubdir / lifecycle / appliesTo raise ConfigError (not TypeError)
        bad = copy.deepcopy(base)
        bad["build"]["adapter"] = ["swiftpm"]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        bad = copy.deepcopy(base)
        bad["build"]["extraExecutables"] = [{"name": "h", "source": "bin/h", "lifecycle": {"k": 1}}]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        bad = copy.deepcopy(base)
        bad["permissions"][0]["appliesTo"] = ["main"]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Unhashable arch item raises ConfigError (not TypeError)
        bad = copy.deepcopy(base)
        bad["app"]["archs"] = [{"x": 1}]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Duplicate slashes, backslashes, and NUL rejected consistently by runtime and JSON Schema
        schema = json.loads((ROOT / "schemas" / "macos-app.v1.schema.json").read_text(encoding="utf-8"))
        rel_pat = re.compile(schema["$defs"]["relativePath"]["pattern"])
        non_dot_pat = re.compile(schema["$defs"]["nonDotRelativePath"]["pattern"])
        nested_rpath_pat = re.compile(schema["$defs"]["nestedApp"]["properties"]["executable"]["properties"]["rpaths"]["items"]["pattern"])
        for bad_rp in ("/Library/Developer/Test", "//Library/Developer/Test", "/Library//Developer/Test", "foo\x00bar"):
            self.assertIsNone(nested_rpath_pat.fullmatch(bad_rp), f"schema rpath should reject {bad_rp!r}")
        for bad_path in ("a//b", "a\\b", "a/b/", "/abs", "a/../b", "a/./b", "a\x00b"):
            self.assertIsNone(rel_pat.fullmatch(bad_path), f"relativePath schema should reject {bad_path!r}")
            self.assertIsNone(non_dot_pat.fullmatch(bad_path), f"nonDotRelativePath schema should reject {bad_path!r}")
            bad = copy.deepcopy(base)
            bad["app"]["infoPlist"] = bad_path
            with self.assertRaises(ConfigError):
                validate_config(bad)
        self.assertIsNotNone(rel_pat.fullmatch("."))
        self.assertIsNone(non_dot_pat.fullmatch("."))
        self.assertIsNotNone(non_dot_pat.fullmatch(".build/artifacts/sparkle/Sparkle/bin"))

        # Duplicate nested app names across different subdirs rejected
        bad = copy.deepcopy(base)
        bad["build"]["nestedApps"] = [
            {"name": "Panel", "bundleId": "io.example.panel1", "bundleSubdir": "Helpers", "executable": {"name": "panel1"}},
            {"name": "Panel", "bundleId": "io.example.panel2", "bundleSubdir": "MacOS", "executable": {"name": "panel2"}},
        ]
        with self.assertRaises(ConfigError):
            validate_config(bad)

        # Duplicate framework basename inside nestedApp rejected
        bad = copy.deepcopy(base)
        bad["build"]["nestedApps"] = [
            {
                "name": "Panel",
                "bundleId": "io.example.panel1",
                "executable": {"name": "panel1"},
                "frameworks": ["a/Foo.framework", "b/Foo.framework"],
            }
        ]
        with self.assertRaises(ConfigError):
            validate_config(bad)

    def test_sync_and_no_symlinks_and_no_plugin_json(self) -> None:
        self.assertFalse((ROOT / ".claude-plugin" / "plugin.json").exists())
        marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertFalse(marketplace["plugins"][0]["strict"])
        res = subprocess.run([sys.executable, str(ROOT / "scripts" / "sync-shared.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)

    def test_standalone_single_skill_installation_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for skill_name, cli_name in (("macos-app-dev", "macos-dev.py"), ("macos-app-release", "macos-release.py")):
                isolated_skill = Path(tmp) / skill_name
                shutil.copytree(ROOT / "skills" / skill_name, isolated_skill)
                sample_repo = Path(tmp) / f"repo-{skill_name}"
                sample_repo.mkdir()
                (sample_repo / "Package.swift").write_text("// swift-tools-version:6.0\n", encoding="utf-8")
                (sample_repo / ".agents").mkdir()
                example = json.loads((ROOT / "docs" / "examples" / "swiftpm-sparkle.macos-app.json").read_text(encoding="utf-8"))
                (sample_repo / ".agents" / "macos-app.json").write_text(json.dumps(example), encoding="utf-8")

                proc = subprocess.run(
                    [sys.executable, str(isolated_skill / "scripts" / cli_name), "--repo", str(sample_repo), "diagnose"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["configStatus"], "valid")

    def test_infer_config_detects_cargo_and_swiftpm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            swift_repo = Path(tmp) / "SwiftSample"
            swift_repo.mkdir()
            (swift_repo / "Package.swift").write_text(".package(url: \"https://github.com/sparkle-project/Sparkle\", from: \"2.0.0\")", encoding="utf-8")
            cfg = infer_config(swift_repo)
            self.assertEqual(cfg["build"]["adapter"], "swiftpm")
            self.assertTrue(cfg["updates"]["enabled"])

            rust_repo = Path(tmp) / "RustSample"
            rust_repo.mkdir()
            (rust_repo / "Cargo.toml").write_text("[package]\nname = \"rust-sample\"\n", encoding="utf-8")
            cfg_r = infer_config(rust_repo)
            self.assertEqual(cfg_r["build"]["adapter"], "cargo")
            self.assertFalse(cfg_r["updates"]["enabled"])

            custom_repo = Path(tmp) / "CustomSample"
            custom_repo.mkdir()
            cfg_c = infer_config(custom_repo)
            self.assertEqual(cfg_c["build"]["adapter"], "custom")

            # SwiftPM app with space in display name and separate CFBundleExecutable
            import plistlib

            spaced_repo = Path(tmp) / "Sample Editor"
            (spaced_repo / "Resources").mkdir(parents=True)
            (spaced_repo / "Package.swift").write_text("// swift-tools-version:6.0\n", encoding="utf-8")
            (spaced_repo / "Resources" / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleName": "Sample Editor", "CFBundleExecutable": "SampleEditor"})
            )
            cfg_sp = infer_config(spaced_repo)
            self.assertEqual(cfg_sp["app"]["name"], "Sample Editor")
            self.assertEqual(cfg_sp["build"]["mainExecutable"]["name"], "SampleEditor")

            # Every inferred proposal must serialize to JSON and pass validate_config on reload
            for proposal in (cfg, cfg_r, cfg_c, cfg_sp):
                roundtripped = json.loads(json.dumps(proposal))
                validated = validate_config(roundtripped)
                self.assertEqual(validated["version"], 1)

    def test_preview_rejects_scene_traversal_and_symlinked_screenshots_dir(self) -> None:
        base = json.loads((ROOT / "docs" / "examples" / "swiftpm-sparkle.macos-app.json").read_text(encoding="utf-8"))
        base["preview"] = {"enabled": True, "scenes": []}
        cfg = validate_config(base)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            victim = t / "victim.light.after.png"
            victim.write_bytes(b"keep-me")
            with self.assertRaises(PreviewError):
                render_snapshot(cfg, t, scene="../../victim", dark=False, output_prefix=t / "out")
            with self.assertRaises(PreviewError):
                capture_scene_matrix(cfg, t, scenes=["../victim"], build_dir=t / "build")
            self.assertEqual(victim.read_bytes(), b"keep-me")

            # Symlinked build/screenshots AND direct render_snapshot with symlinked build dir must be refused
            ext_dir = t / "external"
            ext_dir.mkdir()
            ext_png = ext_dir / "main.light.after.png"
            ext_png.write_bytes(b"precious")
            bdir = t / "build2"
            bdir.mkdir()
            (bdir / "screenshots").symlink_to(ext_dir)
            with self.assertRaises(PreviewError):
                capture_scene_matrix(cfg, t, scenes=["main"], build_dir=bdir)
            self.assertEqual(ext_png.read_bytes(), b"precious")

            sym_build = t / "build_link"
            sym_build.symlink_to(ext_dir)
            with self.assertRaises(PreviewError):
                render_snapshot(cfg, t, scene="main", dark=False, output_prefix=ext_dir / "main.light.after", build_dir=sym_build)
            self.assertEqual(ext_png.read_bytes(), b"precious")

    def test_sync_shared_rejects_symlinked_root_directory(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("sync_shared", ROOT / "scripts" / "sync-shared.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "skills"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(SystemExit):
                mod.check_no_symlinks(link_dir)

    def test_live_preview_single_instance_slot_and_user_close_exit(self) -> None:
        from unittest import mock

        from macos_app_kit.preview import (
            _claim_live_slot,
            _is_safe_lease_path,
            _release_live_slot,
            _slot_is_ours,
            watch_live_preview,
        )

        self.assertFalse(_is_safe_lease_path("/etc/hosts"))
        self.assertFalse(_is_safe_lease_path("relative/lease"))
        self.assertFalse(_is_safe_lease_path(str(ROOT / "README.md")))

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            slot_dir = t / "live"
            lease1 = t / "lease-1"
            lease2 = t / "lease-2"
            lease1.write_text("active\n", encoding="utf-8")
            lease2.write_text("active\n", encoding="utf-8")
            fake_exe = t / "FakePreview.app" / "Contents" / "MacOS" / "FakePreview"

            # Spawn a harmless dummy watcher whose argv carries our test marker so _claim_live_slot stops it by exact PID.
            dummy = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "macos-dev.py"])
            try:
                slot_dir.mkdir(parents=True, exist_ok=True)
                (slot_dir / "live.slot.json").write_text(
                    json.dumps({
                        "token": "tok-old",
                        "watcherPid": dummy.pid,
                        "leasePath": str(lease1),
                        "appExecutable": str(fake_exe),
                    }) + "\n",
                    encoding="utf-8",
                )
                _claim_live_slot(slot_dir, token="tok-new", lease_path=lease2, app_exe=fake_exe)
                self.assertIsNotNone(dummy.wait(timeout=3))
                self.assertFalse(lease1.exists())
                self.assertTrue(_slot_is_ours(slot_dir, "tok-new"))
                self.assertFalse(_slot_is_ours(slot_dir, "tok-old"))

                # Old owner releasing its slot must NOT delete the newer owner's slot.
                _release_live_slot(slot_dir, "tok-old")
                self.assertTrue(_slot_is_ours(slot_dir, "tok-new"))

                # Newer owner releasing its own slot clears live.slot.json cleanly.
                _release_live_slot(slot_dir, "tok-new")
                self.assertFalse((slot_dir / "live.slot.json").exists())
            finally:
                if dummy.poll() is None:
                    dummy.terminate()
                    dummy.wait(timeout=3)

            # watch_live_preview must exit cleanly as soon as the app writes <lease>.closed (user closed preview window).
            base = json.loads((ROOT / "docs" / "examples" / "swiftpm-sparkle.macos-app.json").read_text(encoding="utf-8"))
            base["preview"] = {
                "enabled": True,
                "bundleIdSuffix": ".preview",
                "stubEnv": {"SAMPLE_STUBS": "1"},
                "sceneEnvVar": "SAMPLE_SCENE",
                "darkEnvVar": "SAMPLE_DARK",
                "outputEnvVar": "SAMPLE_OUTPUT",
                "leaseEnvVar": "SAMPLE_LEASE",
                "scenes": ["main"],
            }
            cfg = validate_config(base)
            fake_app = t / "build" / ".preview-cache.noindex" / "app.noindex" / "SampleApp.app"
            (fake_app / "Contents" / "MacOS").mkdir(parents=True)

            def fake_open(cmd, **kw):
                for idx, arg in enumerate(cmd):
                    if arg == "--env" and idx + 1 < len(cmd) and cmd[idx + 1].startswith("SAMPLE_LEASE="):
                        lpath = Path(cmd[idx + 1].split("=", 1)[1])
                        Path(f"{lpath}.closed").write_text("closed\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("macos_app_kit.preview.build_bundle", return_value=fake_app), \
                 mock.patch("macos_app_kit.preview.register_preview_bundle"), \
                 mock.patch("macos_app_kit.preview.subprocess.run", side_effect=fake_open):
                watch_live_preview(
                    cfg,
                    t,
                    scene="main",
                    dark=False,
                    build_dir=t / "build",
                    slot_dir=t / "shared-slot",
                    poll_interval_s=0.02,
                )
            self.assertFalse((t / "shared-slot" / "live.slot.json").exists())

    def test_audit_app_boundaries_flags_and_accepts_menubar_guards(self) -> None:
        from macos_app_kit.preview import audit_app_boundaries

        base = json.loads((ROOT / "docs" / "examples" / "swiftpm-sparkle.macos-app.json").read_text(encoding="utf-8"))
        base["app"]["infoPlist"] = "Resources/Info.plist"
        base["preview"] = {"enabled": True, "scenes": ["main"]}
        cfg = validate_config(base)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Resources").mkdir()
            (repo / "Sources").mkdir()
            (repo / "scripts").mkdir()
            (repo / "Resources" / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<plist version="1.0"><dict><key>LSUIElement</key><true/></dict></plist>\n',
                encoding="utf-8",
            )
            (repo / "Sources" / "App.swift").write_text("final class App {}\n", encoding="utf-8")
            (repo / "scripts" / "preview.sh").write_text("#!/usr/bin/env bash\nopen -n App.app\n", encoding="utf-8")

            bad = audit_app_boundaries(cfg, repo, check_processes=False)
            self.assertTrue(bad["isMenuBarApp"])
            self.assertFalse(bad["ok"])
            codes = {f["code"] for f in bad["findings"]}
            self.assertEqual(
                codes,
                {
                    "missing_production_single_instance_guard",
                    "missing_preview_menubar_guard",
                    "missing_preview_close_to_exit",
                    "custom_preview_script_missing_single_instance_slot",
                },
            )

            # Adding F-20 and F-21 guards plus live.slot.json clears every boundary finding.
            (repo / "Sources" / "App.swift").write_text(
                "let _ = SingleInstanceGuard.ensureUniqueOrExit\n"
                "let _ = PreviewSessionGuard.shouldShowMenuBarIcon\n"
                "let _ = PreviewSessionGuard.markClosedByUserIfLeased\n",
                encoding="utf-8",
            )
            (repo / "scripts" / "preview.sh").write_text("#!/usr/bin/env bash\n# live.slot.json\n", encoding="utf-8")
            good = audit_app_boundaries(cfg, repo, check_processes=False)
            self.assertTrue(good["ok"], msg=f"unexpected findings: {good['findings']}")


if __name__ == "__main__":
    unittest.main()
