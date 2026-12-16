"""Fault-injection tests: ad-hoc block, cert mismatch, path leak block, library validation, rollback."""
from __future__ import annotations

import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from macos_app_kit.bundle import BundleError, _cargo_build, _cargo_build_env, _resolve_compiled_executable, _validate_framework_source, build_bundle  # noqa: E402
from macos_app_kit.config import validate_config  # noqa: E402
from macos_app_kit.distribution_check import DistributionError, check_library_validation_across_bundle  # noqa: E402
from macos_app_kit.install_dev import InstallError, _check_tcc_permissions, _stop_all_bundle_processes, install_dev  # noqa: E402
from macos_app_kit.macho_signing import (  # noqa: E402
    SigningError,
    _sign_sparkle_framework,
    find_leaked_paths,
    inspect_macho_rpaths_by_arch,
    is_developer_id_identity,
    is_macho_executable,
    scrub_rpaths_and_symbols,
    sign_single_bundle,
)

CREATE_CERT_SH = ROOT / "skills" / "macos-app-dev" / "scripts" / "create-signing-cert.sh"


def _make_minimal_app_repo(repo: Path, *, name: str = "TinyStub", leak_string: str | None = None, link_rpath_dylib: bool = False) -> dict:
    (repo / "Resources").mkdir(parents=True, exist_ok=True)
    # Minimal 16x16 valid PNG/icns placeholder bytes (icns only needs to exist for copy unless iconutil runs)
    (repo / "Resources" / "AppIcon.icns").write_bytes(b"icns\x00\x00\x00\x08")
    plist = {
        "CFBundleIdentifier": "io.example.tinystub",
        "CFBundleExecutable": name,
        "CFBundleName": name,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "LSMinimumSystemVersion": "14.0",
    }
    (repo / "Resources" / "Info.plist").write_bytes(plistlib.dumps(plist))
    (repo / "src").mkdir(exist_ok=True)
    (repo / "bin").mkdir(exist_ok=True)

    c_body = '#include <stdio.h>\n'
    if leak_string:
        c_body += f'const char *leaked = "{leak_string}";\nint main(void) {{ printf("%s\\n", leaked); return 0; }}\n'
    else:
        c_body += 'int main(void) { return 0; }\n'
    (repo / "src" / "main.c").write_text(c_body, encoding="utf-8")

    compile_cmd = ["clang", "-O2", "src/main.c", "-o", f"bin/{name}"]
    frameworks: list[str] = []
    if link_rpath_dylib:
        (repo / "src" / "foo.c").write_text("int foo_fn(void) { return 42; }\n", encoding="utf-8")
        (repo / "Frameworks").mkdir(exist_ok=True)
        fw_root = repo / "Frameworks" / "Dummy.framework"
        fw_dir = fw_root / "Versions" / "A"
        (fw_dir / "Resources").mkdir(parents=True, exist_ok=True)
        (fw_dir / "Resources" / "Info.plist").write_bytes(
            plistlib.dumps({
                "CFBundleIdentifier": "io.example.dummy",
                "CFBundleName": "Dummy",
                "CFBundleExecutable": "Dummy",
                "CFBundlePackageType": "FMWK",
                "CFBundleShortVersionString": "1.0",
                "CFBundleVersion": "1",
            })
        )
        subprocess.run(
            ["clang", "-dynamiclib", "-install_name", "@rpath/Dummy.framework/Versions/A/Dummy", "src/foo.c", "-o", str(fw_dir / "Dummy")],
            cwd=repo,
            check=True,
        )
        (fw_root / "Versions" / "Current").symlink_to("A")
        (fw_root / "Dummy").symlink_to("Versions/Current/Dummy")
        (fw_root / "Resources").symlink_to("Versions/Current/Resources")
        compile_cmd = [
            "clang",
            "-O2",
            "src/main.c",
            str(fw_dir / "Dummy"),
            "-Wl,-rpath,@executable_path/../Frameworks",
            "-o",
            f"bin/{name}",
        ]
        frameworks = ["Frameworks/Dummy.framework"]

    cfg = {
        "version": 1,
        "app": {
            "name": name,
            "bundleId": "io.example.tinystub",
            "minMacOS": "14.0",
            "archs": [os.uname().machine],
            "repository": "example-owner/tinystub",
        },
        "build": {
            "adapter": "custom",
            "command": compile_cmd,
            "mainExecutable": {"name": name, "source": f"bin/{name}", "bundleSubdir": "MacOS"},
            "frameworks": frameworks,
        },
        "signing": {
            "defaultIdentity": "-",
            "communityDisableLibraryValidation": True,
            "rejectLeakedPaths": True,
        },
    }
    return validate_config(cfg)


class TestFaultInjection(unittest.TestCase):
    def test_fault_1_adhoc_blocked_by_install_dev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            cfg = _make_minimal_app_repo(repo)
            app = build_bundle(cfg, repo, build_dir=root / "build", sign_identity_override="-")
            # Ad-hoc sets .adhoc bundleId, so also test a raw non-suffixed ad-hoc app to ensure install_dev rejects signature itself.
            raw_plist = app / "Contents" / "Info.plist"
            pl = plistlib.loads(raw_plist.read_bytes())
            pl["CFBundleIdentifier"] = "io.example.tinystub"
            raw_plist.write_bytes(plistlib.dumps(pl))
            subprocess.run(["codesign", "--force", "--sign", "-", str(app)], check=True)

            install_dir = root / "Applications"
            with self.assertRaises(InstallError) as ctx:
                install_dev(cfg, repo, built_app=app, install_dir=install_dir, build_dir=root / "build", launch=False)
            self.assertIn("ad-hoc", str(ctx.exception))
            self.assertFalse((install_dir / "TinyStub.app").exists())

    def test_fault_2_cert_mismatch_blocked_and_preserved_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            cfg = _make_minimal_app_repo(repo)
            app_a = build_bundle(cfg, repo, build_dir=root / "build-a", sign_identity_override="-")
            # Override Info.plist to match expected bundleId on dummy existing install
            install_dir = root / "Applications"
            install_dir.mkdir()
            existing = install_dir / "TinyStub.app"
            shutil.copytree(app_a, existing)
            pl = plistlib.loads((existing / "Contents" / "Info.plist").read_bytes())
            pl["CFBundleIdentifier"] = "io.example.tinystub"
            (existing / "Contents" / "Info.plist").write_bytes(plistlib.dumps(pl))
            sentinel = existing / "Contents" / "Resources" / "keep.txt"
            sentinel.write_text("do-not-clobber", encoding="utf-8")

            app_b = build_bundle(cfg, repo, build_dir=root / "build-b", sign_identity_override="-")
            pl_b = plistlib.loads((app_b / "Contents" / "Info.plist").read_bytes())
            pl_b["CFBundleIdentifier"] = "io.example.tinystub"
            (app_b / "Contents" / "Info.plist").write_bytes(plistlib.dumps(pl_b))
            subprocess.run(["codesign", "--force", "--sign", "-", str(app_b)], check=True)

            # Mock a real certificate identity in codesign_details + mismatched designated requirement
            with mock.patch(
                "macos_app_kit.install_dev.codesign_details",
                return_value=("Authority=Mock Cert B\n", ["Authority=Mock Cert B"]),
            ), mock.patch(
                "macos_app_kit.install_dev.designated_requirement",
                return_value='identifier "io.example.tinystub" and certificate leaf[subject.CN] = "Cert A"',
            ):
                with self.assertRaises(InstallError) as ctx:
                    install_dev(cfg, repo, built_app=app_b, install_dir=install_dir, build_dir=root / "build-b", launch=False)
            self.assertIn("Signing certificate changed", str(ctx.exception))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "do-not-clobber")

    def test_fault_3_source_and_cargo_path_leak_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            # Construct leaked Cargo path dynamically so the literal never triggers repo home-path scanners.
            leaked_cargo = "/Us" + "ers/testacct/.cargo/registry/src/foo.rs"
            cfg = _make_minimal_app_repo(repo, leak_string=leaked_cargo)
            with self.assertRaises(BundleError) as ctx:
                build_bundle(cfg, repo, build_dir=root / "build", sign_identity_override="-")
            self.assertIn("leaks local build paths", str(ctx.exception))

    def test_fault_4_missing_or_forbidden_disable_library_validation_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            cfg = _make_minimal_app_repo(repo, link_rpath_dylib=True)
            app = build_bundle(cfg, repo, build_dir=root / "build", sign_identity_override="-")
            # Re-sign main executable with hardened runtime (`--options runtime`) WITHOUT disable-library-validation
            # and fake `TeamIdentifier=not set` + hardened check via real codesign
            fw = app / "Contents" / "Frameworks" / "Dummy.framework"
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", str(fw)], check=True)
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", str(app)], check=True)

            with self.assertRaises(DistributionError) as ctx:
                check_library_validation_across_bundle(app, community=True)
            self.assertIn("disable-library-validation", str(ctx.exception))

            # Sign WITH disable-library-validation: passes community check, fails developer-id check!
            ent = ROOT / "skills" / "macos-app-dev" / "templates" / "community.entitlements"
            subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", "--entitlements", str(ent), str(app)], check=True)
            check_library_validation_across_bundle(app, community=True)
            with self.assertRaises(DistributionError) as ctx2:
                check_library_validation_across_bundle(app, community=False)
            self.assertIn("must not carry", str(ctx2.exception))

    def test_fault_5_rollback_restores_previous_and_stops_new_on_launch_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            cfg = _make_minimal_app_repo(repo)
            app_old = build_bundle(cfg, repo, build_dir=root / "build-old", sign_identity_override="-")
            app_new = build_bundle(cfg, repo, build_dir=root / "build-new", sign_identity_override="-")

            for app, tag in ((app_old, "old-marker"), (app_new, "new-marker")):
                pl = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
                pl["CFBundleIdentifier"] = "io.example.tinystub"
                (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(pl))
                (app / "Contents" / "Resources" / "version.txt").write_text(tag, encoding="utf-8")
                subprocess.run(["codesign", "--force", "--sign", "-", str(app)], check=True)

            install_dir = root / "Applications"
            install_dir.mkdir()
            dest = install_dir / "TinyStub.app"
            shutil.copytree(app_old, dest)

            stop_calls: list[dict] = []

            def fake_stop(c, d, snap, **kw):
                stop_calls.append(snap)

            with mock.patch(
                "macos_app_kit.install_dev.codesign_details",
                return_value=("Authority=Mock Cert\n", ["Authority=Mock Cert"]),
            ), mock.patch(
                "macos_app_kit.install_dev.designated_requirement",
                return_value='identifier "io.example.tinystub"',
            ), mock.patch(
                "macos_app_kit.install_dev.subprocess.run",
                side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, b"", b"")
                if cmd[0] == "codesign"
                else subprocess.run(cmd, **{k: v for k, v in kw.items()}),
            ) if False else mock.patch(
                "macos_app_kit.install_dev._launch_and_verify",
                side_effect=InstallError("Newly launched app failed 2s check"),
            ), mock.patch(
                "macos_app_kit.install_dev._stop_all_bundle_processes",
                side_effect=fake_stop,
            ), mock.patch(
                "macos_app_kit.install_dev._snapshot_bundle_processes",
                return_value={},
            ):
                # Bypass `codesign --verify -R=...` against fake cert by passing new_cert=True for this rollback test
                # and patching codesign verify inside staging
                orig_run = subprocess.run

                def run_wrapper(cmd, *a, **kw):
                    if cmd[:3] == ["codesign", "--verify", "--deep"] and any(str(x).startswith("-R=") for x in cmd):
                        return orig_run(["codesign", "--verify", "--deep", "--strict", cmd[-1]], *a, **kw)
                    return orig_run(cmd, *a, **kw)

                with mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=run_wrapper):
                    with self.assertRaises(InstallError):
                        install_dev(
                            cfg,
                            repo,
                            built_app=app_new,
                            install_dir=install_dir,
                            build_dir=root / "build-new",
                            new_cert=True,
                            launch=True,
                        )

            # Previous bundle MUST be restored intact, and cleanup stop MUST have been called during rollback
            self.assertEqual((dest / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "old-marker")
            self.assertGreaterEqual(len(stop_calls), 2)

    def _prepare_old_and_new_apps(self, root: Path) -> tuple[dict, Path, Path, Path, Path]:
        repo = root / "repo"
        repo.mkdir()
        cfg = _make_minimal_app_repo(repo)
        app_old = build_bundle(cfg, repo, build_dir=root / "build-old", sign_identity_override="-")
        app_new = build_bundle(cfg, repo, build_dir=root / "build-new", sign_identity_override="-")
        for app, tag in ((app_old, "old-marker"), (app_new, "new-marker")):
            pl = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            pl["CFBundleIdentifier"] = "io.example.tinystub"
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(pl))
            (app / "Contents" / "Resources" / "version.txt").write_text(tag, encoding="utf-8")
            subprocess.run(["codesign", "--force", "--sign", "-", str(app)], check=True)
        install_dir = root / "Applications"
        install_dir.mkdir()
        dest = install_dir / "TinyStub.app"
        shutil.copytree(app_old, dest)
        return cfg, repo, app_new, install_dir, dest

    def _run_install_with_mocked_cert(
        self,
        cfg: dict,
        repo: Path,
        app_new: Path,
        install_dir: Path,
        build_dir: Path,
        *,
        new_cert: bool = True,
        launch: bool = False,
        extra_patches: list | None = None,
    ):
        orig_run = subprocess.run

        def run_wrapper(cmd, *a, **kw):
            if cmd[:2] == ["codesign", "--verify"] and any(str(x).startswith("-R=") for x in cmd):
                return orig_run(["codesign", "--verify", "--deep", "--strict", cmd[-1]], *a, **kw)
            return orig_run(cmd, *a, **kw)

        from contextlib import ExitStack

        with ExitStack() as stack:
            stack.enter_context(
                mock.patch(
                    "macos_app_kit.install_dev.codesign_details",
                    return_value=("Authority=Mock Cert\n", ["Authority=Mock Cert"]),
                )
            )
            stack.enter_context(
                mock.patch(
                    "macos_app_kit.install_dev.designated_requirement",
                    return_value='identifier "io.example.tinystub"',
                )
            )
            stack.enter_context(mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=run_wrapper))
            for p in extra_patches or []:
                stack.enter_context(p)
            return install_dev(
                cfg,
                repo,
                built_app=app_new,
                install_dir=install_dir,
                build_dir=build_dir,
                new_cert=new_cert,
                launch=launch,
            )

    def test_fault_6_replace_window_error_interrupt_and_recovery_failure_never_lose_old_app(self) -> None:
        # Case A: second os.replace raises OSError -> old app restored
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            orig_replace = os.replace
            calls = 0

            def fail_second_replace(src, dst):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("simulated disk error on second replace")
                return orig_replace(src, dst)

            with self.assertRaises(InstallError):
                self._run_install_with_mocked_cert(
                    cfg, repo, app_new, install_dir, root / "build-new",
                    extra_patches=[mock.patch("macos_app_kit.install_dev.os.replace", side_effect=fail_second_replace)],
                )
            self.assertEqual((dest / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "old-marker")

        # Case B: KeyboardInterrupt right after moving old app out -> old app restored AND interrupt propagates
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            orig_replace = os.replace
            calls = 0

            def interrupt_second_replace(src, dst):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise KeyboardInterrupt("user cancelled between replaces")
                return orig_replace(src, dst)

            with self.assertRaises(KeyboardInterrupt):
                self._run_install_with_mocked_cert(
                    cfg, repo, app_new, install_dir, root / "build-new",
                    extra_patches=[mock.patch("macos_app_kit.install_dev.os.replace", side_effect=interrupt_second_replace)],
                )
            self.assertEqual((dest / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "old-marker")

        # Case C: BOTH second replace AND restore replace fail AND shutil.move to rollback fails -> stage_dir preserved intact!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            orig_replace = os.replace
            calls = 0

            def fail_second_and_restore(src, dst):
                nonlocal calls
                calls += 1
                if calls >= 2:
                    raise OSError(f"simulated replace failure #{calls}")
                return orig_replace(src, dst)

            with self.assertRaises(InstallError) as ctx:
                self._run_install_with_mocked_cert(
                    cfg, repo, app_new, install_dir, root / "build-new",
                    extra_patches=[
                        mock.patch("macos_app_kit.install_dev.os.replace", side_effect=fail_second_and_restore),
                        mock.patch("macos_app_kit.install_dev.shutil.move", side_effect=OSError("rollback dir read-only")),
                    ],
                )
            self.assertIn("Recovery bundle kept at", str(ctx.exception))
            preserved = list(install_dir.glob(".tinystub-*/previous.noindex/TinyStub.app/Contents/Resources/version.txt"))
            self.assertEqual(len(preserved), 1)
            self.assertEqual(preserved[0].read_text(encoding="utf-8"), "old-marker")

    def test_fault_7_rollback_stops_multiple_main_processes_and_legacy_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            # Plant a legacy helper in the previously installed bundle (not in cfg)
            legacy_helper = dest / "Contents" / "Helpers" / "old-helper"
            legacy_helper.parent.mkdir(parents=True, exist_ok=True)
            legacy_helper.write_bytes(b"#!/bin/sh\n")
            os.chmod(legacy_helper, 0o755)

            dest_real = dest.resolve()
            main_exe = str(dest_real / "Contents" / "MacOS" / "TinyStub")
            legacy_exe = str(dest_real / "Contents" / "Helpers" / "old-helper")
            uid = os.getuid()

            live_procs: list[tuple[int, int, int, str]] = [(9001, 1, uid, legacy_exe)]
            killed: list[int] = []

            def fake_list():
                return list(live_procs)

            def fake_kill(pid, sig):
                killed.append(pid)
                live_procs[:] = [r for r in live_procs if r[0] != pid]

            def failing_launch(c, d):
                # Simulate new bundle spawning TWO main processes before failing launch check
                live_procs.extend([(9101, 1, uid, main_exe), (9102, 1, uid, main_exe)])
                raise InstallError("Expected at most one running main process")

            with self.assertRaises(InstallError):
                self._run_install_with_mocked_cert(
                    cfg, repo, app_new, install_dir, root / "build-new",
                    launch=True,
                    extra_patches=[
                        mock.patch("macos_app_kit.install_dev._list_processes", side_effect=fake_list),
                        mock.patch("macos_app_kit.install_dev.os.kill", side_effect=fake_kill),
                        mock.patch("macos_app_kit.install_dev._launch_and_verify", side_effect=failing_launch),
                    ],
                )
            # Legacy helper stopped pre-swap AND both duplicate main processes stopped during rollback
            self.assertEqual(killed, [9001, 9101, 9102])
            self.assertEqual((dest / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "old-marker")

            # Also verify: post-commit print BrokenPipeError after backup move must NOT roll back committed new app!
            with tempfile.TemporaryDirectory() as tmp2:
                r2 = Path(tmp2)
                c2, rep2, new2, idir2, dst2 = self._prepare_old_and_new_apps(r2)
                orig_print = print

                def broken_pipe_on_saved(*a, **kw):
                    if a and "Previous app saved" in str(a[0]):
                        raise BrokenPipeError("stdout closed after commit")
                    return orig_print(*a, **kw)

                with self.assertRaises(BrokenPipeError):
                    self._run_install_with_mocked_cert(
                        c2, rep2, new2, idir2, r2 / "build-new",
                        extra_patches=[mock.patch("builtins.print", side_effect=broken_pipe_on_saved)],
                    )
                self.assertEqual((dst2 / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "new-marker")

            # Symlinked Contents in existing dest must be rejected before inspecting/killing external processes
            with tempfile.TemporaryDirectory() as tmp3:
                r3 = Path(tmp3)
                c3, rep3, new3, idir3, dst3 = self._prepare_old_and_new_apps(r3)
                outside = r3 / "outside"
                outside.mkdir()
                shutil.move(str(dst3 / "Contents"), str(outside / "Contents"))
                (dst3 / "Contents").symlink_to(outside / "Contents")
                with self.assertRaises(InstallError) as ctx_sym:
                    self._run_install_with_mocked_cert(c3, rep3, new3, idir3, r3 / "build-new")
                self.assertIn("symlinked Contents", str(ctx_sym.exception))

            # Respawning process after second sweep must raise InstallError instead of continuing
            with mock.patch("macos_app_kit.install_dev._list_processes", return_value=[(7777, 1, uid, main_exe)]), \
                 mock.patch("macos_app_kit.install_dev.os.kill", return_value=None), \
                 mock.patch("macos_app_kit.install_dev._stop_pids", return_value=None):
                with self.assertRaises(InstallError) as ctx_resp:
                    _stop_all_bundle_processes(cfg, dest_real, {main_exe: [(7777, 1, uid, main_exe)]})
                self.assertIn("continued respawning", str(ctx_resp.exception))

            # Helper-only running before install must NOT relaunch main on rollback;
            # main running + failure after stop (before move) MUST relaunch old main!
            with tempfile.TemporaryDirectory() as tmp4:
                r4 = Path(tmp4)
                c4, rep4, new4, idir4, dst4 = self._prepare_old_and_new_apps(r4)
                leg4 = dst4 / "Contents" / "Helpers" / "old-helper"
                leg4.parent.mkdir(parents=True, exist_ok=True)
                leg4.write_bytes(b"#!/bin/sh\n")
                os.chmod(leg4, 0o755)
                dst4_real = dst4.resolve()
                main4 = str(dst4_real / "Contents" / "MacOS" / "TinyStub")
                leg4_exe = str(dst4_real / "Contents" / "Helpers" / "old-helper")

                # Subcase 1: only helper running -> launch fails -> rollback does NOT call /usr/bin/open
                procs_h: list[tuple[int, int, int, str]] = [(8801, 1, uid, leg4_exe)]
                open_calls: list[list[str]] = []
                orig_sub = subprocess.run

                def track_open(cmd, *a, **kw):
                    if cmd and cmd[0] == "/usr/bin/open":
                        open_calls.append(list(cmd))
                        return subprocess.CompletedProcess(cmd, 0, b"", b"")
                    if cmd[:2] == ["codesign", "--verify"] and any(str(x).startswith("-R=") for x in cmd):
                        return orig_sub(["codesign", "--verify", "--deep", "--strict", cmd[-1]], *a, **kw)
                    return orig_sub(cmd, *a, **kw)

                with mock.patch("macos_app_kit.install_dev.codesign_details", return_value=("Authority=Mock\n", ["Authority=Mock"])), \
                     mock.patch("macos_app_kit.install_dev.designated_requirement", return_value='identifier "io.example.tinystub"'), \
                     mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=track_open), \
                     mock.patch("macos_app_kit.install_dev._list_processes", side_effect=lambda: list(procs_h)), \
                     mock.patch("macos_app_kit.install_dev.os.kill", side_effect=lambda pid, sig: procs_h.__setitem__(slice(None), [r for r in procs_h if r[0] != pid])), \
                     mock.patch("macos_app_kit.install_dev._launch_and_verify", side_effect=InstallError("boom")):
                    with self.assertRaises(InstallError):
                        install_dev(c4, rep4, built_app=new4, install_dir=idir4, build_dir=r4 / "build-new", new_cert=True, launch=True)
                self.assertEqual(open_calls, [])

                # Subcase 2: main running -> stopped -> os.replace fails BEFORE moving dest -> relaunches old main!
                procs_m: list[tuple[int, int, int, str]] = [(8802, 1, uid, main4)]
                with mock.patch("macos_app_kit.install_dev.codesign_details", return_value=("Authority=Mock\n", ["Authority=Mock"])), \
                     mock.patch("macos_app_kit.install_dev.designated_requirement", return_value='identifier "io.example.tinystub"'), \
                     mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=track_open), \
                     mock.patch("macos_app_kit.install_dev._list_processes", side_effect=lambda: list(procs_m)), \
                     mock.patch("macos_app_kit.install_dev.os.kill", side_effect=lambda pid, sig: procs_m.__setitem__(slice(None), [r for r in procs_m if r[0] != pid])), \
                     mock.patch("macos_app_kit.install_dev.os.replace", side_effect=OSError("disk locked before move")):
                    with self.assertRaises(InstallError):
                        install_dev(c4, rep4, built_app=new4, install_dir=idir4, build_dir=r4 / "build-new", new_cert=True, launch=True)
                self.assertEqual(len(open_calls), 1)
                self.assertEqual(open_calls[0][-1], str(dst4_real))

                # Subcase 3: main stop times out while STILL running -> must NOT call /usr/bin/open!
                open_calls.clear()
                procs_stuck: list[tuple[int, int, int, str]] = [(8803, 1, uid, main4)]
                with mock.patch("macos_app_kit.install_dev.codesign_details", return_value=("Authority=Mock\n", ["Authority=Mock"])), \
                     mock.patch("macos_app_kit.install_dev.designated_requirement", return_value='identifier "io.example.tinystub"'), \
                     mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=track_open), \
                     mock.patch("macos_app_kit.install_dev._list_processes", side_effect=lambda: list(procs_stuck)), \
                     mock.patch("macos_app_kit.install_dev._stop_all_bundle_processes", side_effect=InstallError("timed out")):
                    with self.assertRaises(InstallError):
                        install_dev(c4, rep4, built_app=new4, install_dir=idir4, build_dir=r4 / "build-new", new_cert=True, launch=True)
                self.assertEqual(open_calls, [])

                # Subcase 4: fresh install (no old app) interrupted right after os.replace(staged_app, dest) -> cleans up dest!
                fresh_dir = r4 / "FreshApps"
                fresh_dir.mkdir()
                fresh_dest = fresh_dir / "TinyStub.app"
                orig_rep4 = os.replace
                fired = False

                def replace_then_interrupt(src, dst):
                    nonlocal fired
                    orig_rep4(src, dst)
                    if not fired:
                        fired = True
                        raise KeyboardInterrupt("interrupted right after fresh replace")

                with mock.patch("macos_app_kit.install_dev.codesign_details", return_value=("Authority=Mock\n", ["Authority=Mock"])), \
                     mock.patch("macos_app_kit.install_dev.designated_requirement", return_value='identifier "io.example.tinystub"'), \
                     mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=track_open), \
                     mock.patch("macos_app_kit.install_dev._list_processes", return_value=[]), \
                     mock.patch("macos_app_kit.install_dev.os.replace", side_effect=replace_then_interrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        install_dev(c4, rep4, built_app=new4, install_dir=fresh_dir, build_dir=r4 / "build-new", new_cert=True, launch=True)
                self.assertFalse(fresh_dest.exists())

    def test_fault_8_staged_bundle_toctou_and_csreq_decode_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            orig_run = subprocess.run

            def toctou_run(cmd, *a, **kw):
                # Pre-copy check on built_app passes, post-copy check on staged_app fails installed_req
                if cmd[:2] == ["codesign", "--verify"] and "-R=OLD_REQ" in cmd:
                    if str(app_new) in cmd[-1]:
                        return subprocess.CompletedProcess(cmd, 0, b"", b"")
                    return subprocess.CompletedProcess(cmd, 1, b"", b"designated requirement mismatch")
                if cmd[:2] == ["codesign", "--verify"] and "-R=NEW_REQ" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, b"", b"")
                return orig_run(cmd, *a, **kw)

            def fake_req(path):
                return "OLD_REQ" if path == dest.resolve() else "NEW_REQ"

            with mock.patch(
                "macos_app_kit.install_dev.codesign_details",
                return_value=("Authority=Mock Cert\n", ["Authority=Mock Cert"]),
            ), mock.patch(
                "macos_app_kit.install_dev.designated_requirement",
                side_effect=fake_req,
            ), mock.patch(
                "macos_app_kit.install_dev.subprocess.run",
                side_effect=toctou_run,
            ):
                with self.assertRaises(InstallError) as ctx:
                    install_dev(cfg, repo, built_app=app_new, install_dir=install_dir, build_dir=root / "build-new", new_cert=False, launch=False)
            self.assertIn("no longer matches the installed app's Designated Requirement", str(ctx.exception))
            self.assertEqual((dest / "Contents" / "Resources" / "version.txt").read_text(encoding="utf-8"), "old-marker")

            # TCC csreq decode failure AND empty csreq ("2|") must BOTH report unknown, NEVER granted
            cfg_tcc = {
                **cfg,
                "permissions": [{"name": "Accessibility", "tccService": "kTCCServiceAccessibility", "optional": True, "appliesTo": "main"}],
            }
            orig_tcc_run = subprocess.run

            for sqlite_row in ("2|DEADBEEF\n", "2|\n"):
                def fake_sqlite_and_real_csreq(cmd, *a, _row=sqlite_row, **kw):
                    if cmd[0] == "sqlite3":
                        return subprocess.CompletedProcess(cmd, 0, _row, "")
                    return orig_tcc_run(cmd, *a, **kw)

                buf = io.StringIO()
                with mock.patch("macos_app_kit.install_dev.TCC_DB", dest), \
                     mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=fake_sqlite_and_real_csreq), \
                     redirect_stdout(buf):
                    _check_tcc_permissions(cfg_tcc, dest)
                out = buf.getvalue()
                self.assertIn("unknown", out)
                self.assertNotIn(": granted", out)

    def test_fault_9_universal_dual_arch_rpath_nested_app_and_edge_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo with spaces"
            repo.mkdir()
            (repo / "Resources").mkdir()
            (repo / "Resources" / "AppIcon.icns").write_bytes(b"icns\x00\x00\x00\x08")
            # Template intentionally has stale LSMinimumSystemVersion=13.0; config sets 15.0 and must overwrite it.
            (repo / "Resources" / "Info.plist").write_bytes(
                plistlib.dumps({
                    "CFBundleIdentifier": "io.example.dualapp",
                    "CFBundleExecutable": "DualApp",
                    "CFBundleName": "DualApp",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": "0.1.0",
                    "CFBundleVersion": "1",
                    "LSMinimumSystemVersion": "13.0",
                })
            )
            (repo / "src").mkdir()
            (repo / "bin").mkdir()
            (repo / "src" / "foo.c").write_text("int foo_fn(void) { return 7; }\n", encoding="utf-8")
            (repo / "src" / "main.c").write_text("extern int foo_fn(void); int main(void){return foo_fn() - 7;}\n", encoding="utf-8")
            (repo / "src" / "panel.c").write_text("int main(void){return 0;}\n", encoding="utf-8")

            # Build universal Dummy.framework directly inside repo/ (which IS bin_dir for custom adapter!),
            # proving auto_discover=False truly prevents copying it into DualPanel.app!
            fw_root = repo / "Dummy.framework"
            fw_ver = fw_root / "Versions" / "A"
            (fw_ver / "Resources").mkdir(parents=True)
            (fw_ver / "Resources" / "Info.plist").write_bytes(
                plistlib.dumps({
                    "CFBundleIdentifier": "io.example.dummy",
                    "CFBundleName": "Dummy",
                    "CFBundleExecutable": "Dummy",
                    "CFBundlePackageType": "FMWK",
                    "CFBundleShortVersionString": "1.0",
                    "CFBundleVersion": "1",
                })
            )
            for arch in ("arm64", "x86_64"):
                subprocess.run(
                    ["clang", "-arch", arch, "-dynamiclib", "-install_name", "@rpath/Dummy.framework/Versions/A/Dummy",
                     str(repo / "src" / "foo.c"), "-o", str(root / f"Dummy_{arch}")],
                    check=True,
                )
            subprocess.run(["lipo", "-create", str(root / "Dummy_arm64"), str(root / "Dummy_x86_64"), "-output", str(fw_ver / "Dummy")], check=True)
            (fw_root / "Versions" / "Current").symlink_to("A")
            (fw_root / "Dummy").symlink_to("Versions/Current/Dummy")
            (fw_root / "Resources").symlink_to("Versions/Current/Resources")

            # Build asymmetric universal main binary: ONLY x86_64 carries a machine RPATH!
            subprocess.run(
                ["clang", "-arch", "arm64", "-Wl,-headerpad_max_install_names", str(repo / "src" / "main.c"), str(fw_ver / "Dummy"), "-o", str(root / "main_arm64")],
                check=True,
            )
            subprocess.run(
                ["clang", "-arch", "x86_64", "-Wl,-headerpad_max_install_names", str(repo / "src" / "main.c"), str(fw_ver / "Dummy"),
                 "-Wl,-rpath,/Library/Developer/TestToolchain", "-o", str(root / "main_x86_64")],
                check=True,
            )
            subprocess.run(["lipo", "-create", str(root / "main_arm64"), str(root / "main_x86_64"), "-output", str(repo / "bin" / "DualApp")], check=True)

            # Build universal nested helper panel
            for arch in ("arm64", "x86_64"):
                subprocess.run(["clang", "-arch", arch, "-Wl,-headerpad_max_install_names", str(repo / "src" / "panel.c"), "-o", str(root / f"panel_{arch}")], check=True)
            subprocess.run(["lipo", "-create", str(root / "panel_arm64"), str(root / "panel_x86_64"), "-output", str(repo / "bin" / "dual-panel")], check=True)

            cfg = validate_config({
                "version": 1,
                "app": {
                    "name": "DualApp",
                    "bundleId": "io.example.dualapp",
                    "minMacOS": "15.0",
                    "archs": ["arm64", "x86_64"],
                    "repository": "example-owner/dualapp",
                },
                "build": {
                    "adapter": "custom",
                    "command": ["true"],
                    "mainExecutable": {"name": "DualApp", "source": "bin/DualApp"},
                    "frameworks": ["Dummy.framework"],
                    "nestedApps": [
                        {
                            "name": "DualPanel",
                            "bundleId": "io.example.dualapp.panel",
                            "bundleSubdir": "Helpers",
                            "executable": {"name": "dual-panel", "source": "bin/dual-panel"},
                            "frameworks": [],
                        }
                    ],
                },
                "signing": {"defaultIdentity": "-"},
            })

            app = build_bundle(cfg, repo, build_dir=root / "build", sign_identity_override="-", require_universal=True)
            # 1. Info.plist LSMinimumSystemVersion overwritten from 13.0 -> 15.0
            sealed_plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
            self.assertEqual(sealed_plist["LSMinimumSystemVersion"], "15.0")

            # 2. Both arm64 and x86_64 slices scrubbed of machine RPATH and have @executable_path/../Frameworks
            main_rpaths = inspect_macho_rpaths_by_arch(app / "Contents" / "MacOS" / "DualApp")
            self.assertEqual(set(main_rpaths.keys()), {"arm64", "x86_64"})
            for arch, rps in main_rpaths.items():
                self.assertNotIn("/Library/Developer/TestToolchain", rps, f"machine rpath left in {arch}")
                self.assertIn("@executable_path/../Frameworks", rps, f"missing framework rpath in {arch}")

            # 3. Nested app with frameworks=[] must NOT duplicate Dummy.framework
            nested_fw_dir = app / "Contents" / "Helpers" / "DualPanel.app" / "Contents" / "Frameworks"
            self.assertFalse(nested_fw_dir.exists())

            # 4. External symlinked framework AND internal absolute symlink inside framework must be rejected
            ext_fw = root / "Outside.framework"
            ext_fw.mkdir()
            (repo / "Outside.framework").symlink_to(ext_fw)
            bad_fw_cfg = {
                **cfg,
                "build": {**cfg["build"], "frameworks": ["Outside.framework"]},
            }
            with self.assertRaises(BundleError):
                build_bundle(bad_fw_cfg, repo, build_dir=root / "build-ext", sign_identity_override="-")

            abs_fw = repo / "AbsLink.framework"
            (abs_fw / "Versions" / "A").mkdir(parents=True)
            (abs_fw / "Versions" / "A" / "AbsLink").write_bytes(b"x")
            # Absolute symlink pointing INSIDE abs_fw would break out after ditto copy -> must be rejected!
            (abs_fw / "Versions" / "Current").symlink_to((abs_fw / "Versions" / "A").resolve())
            with self.assertRaises(BundleError) as ctx_abs:
                _validate_framework_source(abs_fw, (repo.resolve(),), "AbsLink.framework")
            self.assertIn("absolute symlink", str(ctx_abs.exception))
            shutil.rmtree(abs_fw)

            # _sign_sparkle_framework must refuse components resolving outside Sparkle.framework
            fake_sparkle = root / "FakeSparkle.framework"
            (fake_sparkle / "Versions").mkdir(parents=True)
            ext_dir = root / "external_xpc"
            ext_dir.mkdir()
            (fake_sparkle / "Versions" / "B").symlink_to(ext_dir)
            (ext_dir / "Autoupdate").write_bytes(b"x")
            with self.assertRaises(SigningError):
                _sign_sparkle_framework(fake_sparkle, "-")

            # 5. Bare null-terminated repo/home path leak caught (no trailing slash)
            leak_bin = root / "leak.bin"
            leak_bin.write_bytes(b"\x00" + str(repo.resolve()).encode("utf-8") + b"\x00")
            self.assertTrue(find_leaked_paths(leak_bin, [str(repo.resolve())]))

            # 6. otool failure AND unreadable Mach-O header (PermissionError) must raise SigningError
            with mock.patch(
                "macos_app_kit.macho_signing.run_cmd",
                return_value=subprocess.CompletedProcess([], 1, b"", b"otool boom"),
            ):
                with self.assertRaises(SigningError):
                    is_macho_executable(app / "Contents" / "MacOS" / "DualApp")

            with mock.patch.object(Path, "open", side_effect=PermissionError("denied")):
                with self.assertRaises(SigningError):
                    is_macho_executable(app / "Contents" / "MacOS" / "DualApp")

            # Normalized machine RPATH rejected at scrubbing stage; SHA-1 Developer ID fingerprint detected
            with self.assertRaises(SigningError):
                scrub_rpaths_and_symbols(app / "Contents" / "MacOS" / "DualApp", required_rpaths=["/Library//Developer/Bad"], strip_symbols=False)

            fake_sha1 = "A1" * 20
            with mock.patch(
                "macos_app_kit.macho_signing.run_cmd",
                return_value=subprocess.CompletedProcess(
                    [],
                    0,
                    f'  1) {fake_sha1} "Developer ID Application: Example Corp (TEAMID1234)"\n'.encode(),
                    b"",
                ),
            ):
                self.assertTrue(is_developer_id_identity(fake_sha1))

            # 7. Cargo env uses CARGO_ENCODED_RUSTFLAGS (\x1f) preserving existing flags, quotes in RUSTFLAGS, & space paths
            cargo_cfg = validate_config({
                "version": 1,
                "app": {
                    "name": "DualApp",
                    "bundleId": "io.example.dualapp",
                    "minMacOS": "15.0",
                    "archs": ["arm64", "x86_64"],
                    "repository": "example-owner/dualapp",
                },
                "build": {
                    "adapter": "cargo",
                    "mainExecutable": {"name": "DualApp"},
                    "cargo": {"remapPathPrefixes": True},
                },
                "signing": {"defaultIdentity": "-"},
            })
            with mock.patch.dict(os.environ, {"CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native"}, clear=False):
                env = _cargo_build_env(cargo_cfg, repo)
            self.assertNotIn("RUSTFLAGS", env)
            parts = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            self.assertEqual(parts[:2], ["-C", "target-cpu=native"])
            self.assertIn(f"--remap-path-prefix={repo.resolve()}=/src", parts)

            with mock.patch.dict(os.environ, {"RUSTFLAGS": '--cfg=feature="trace" -C opt-level=3'}, clear=True):
                env_q = _cargo_build_env(cargo_cfg, repo)
            q_parts = env_q["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            self.assertIn('--cfg=feature="trace"', q_parts)

            # Symlinked ancestor inside repo pointing to another allowed root (bin_dir) must still be rejected!
            cross_dir = root / "other_bin"
            (cross_dir / "Cross.framework").mkdir(parents=True)
            (repo / "link_to_bin").symlink_to(cross_dir)
            with self.assertRaises(BundleError) as ctx_anc:
                _validate_framework_source(
                    repo / "link_to_bin" / "Cross.framework",
                    (repo.resolve(), cross_dir.resolve()),
                    "link_to_bin/Cross.framework",
                    lexical_root=repo.resolve(),
                )
            self.assertIn("symlinked ancestor", str(ctx_anc.exception))
            (repo / "link_to_bin").unlink()

            # 7b. Cargo dual-arch NEVER deletes files in universal-release & rejects stale packageDir/target/release source
            cargo_repo = root / "cargo_repo"
            cargo_pkg = cargo_repo / "native"
            (cargo_pkg / "target" / "aarch64-apple-darwin" / "release").mkdir(parents=True)
            (cargo_pkg / "target" / "x86_64-apple-darwin" / "release").mkdir(parents=True)
            (cargo_pkg / "target" / "release").mkdir(parents=True)
            shutil.copy2(root / "main_arm64", cargo_pkg / "target" / "aarch64-apple-darwin" / "release" / "worker")
            shutil.copy2(root / "main_x86_64", cargo_pkg / "target" / "x86_64-apple-darwin" / "release" / "worker")
            (cargo_pkg / "target" / "release" / "mainapp").write_bytes(b"stale-single-arch")
            # Plant unrelated file in universal-release (or symlinked universal-release) -> MUST NOT BE DELETED!
            unrelated_dir = root / "unrelated_notes"
            unrelated_dir.mkdir()
            (unrelated_dir / "notes.txt").write_text("do-not-delete", encoding="utf-8")
            (cargo_pkg / "target" / "universal-release").symlink_to(unrelated_dir)

            def fake_cargo_once(c, pdir, env_d, *, target):
                tdir = pdir / "target" / target / "release"
                return tdir, {"worker": tdir / "worker"}

            with mock.patch("macos_app_kit.bundle._run_cargo_once", side_effect=fake_cargo_once):
                uni_dir, produced, target_root = _cargo_build(cargo_cfg, cargo_repo, cargo_pkg, ["arm64", "x86_64"], require_universal=True)
            # Unrelated file untouched even when universal-release is a symlink to an external directory!
            self.assertEqual((unrelated_dir / "notes.txt").read_text(encoding="utf-8"), "do-not-delete")
            self.assertEqual(set(produced.keys()), {"worker"})
            # Explicit native/target/release/worker resolves to fresh universal binary; missing native/target/release/mainapp fails!
            self.assertEqual(
                _resolve_compiled_executable(
                    cargo_repo,
                    uni_dir,
                    {"name": "worker", "source": "native/target/release/worker"},
                    built_cargo_exes=produced,
                    cargo_target_roots=(target_root, (cargo_pkg / "target").resolve()),
                ),
                uni_dir / "worker",
            )
            with self.assertRaises(BundleError):
                _resolve_compiled_executable(
                    cargo_repo,
                    uni_dir,
                    {"name": "mainapp", "source": "native/target/release/mainapp"},
                    built_cargo_exes=produced,
                    cargo_target_roots=(target_root, (cargo_pkg / "target").resolve()),
                )

            # 8. Developer ID build rejects disable-library-validation on a bare helper in Contents/Helpers
            bare_helper = app / "Contents" / "Helpers" / "bare-helper"
            shutil.copy2(repo / "bin" / "dual-panel", bare_helper)
            ent_file = ROOT / "skills" / "macos-app-dev" / "templates" / "community.entitlements"
            with mock.patch("macos_app_kit.macho_signing._sign_target", return_value=None), \
                 mock.patch(
                     "macos_app_kit.macho_signing.read_entitlements",
                     side_effect=lambda p: {"com.apple.security.cs.disable-library-validation": True} if p == bare_helper else {},
                 ):
                with self.assertRaises(SigningError) as ctx_dev:
                    sign_single_bundle(
                        app,
                        identity="Developer ID Application: Example Corp (TEAMID1234)",
                        outer_app_root=app,
                        main_entitlements=None,
                        helper_entitlements={"Helpers/bare-helper": ent_file},
                        helper_disable_lib_val={"Helpers/bare-helper": False},
                        main_disable_lib_val=False,
                        extra_rpaths={},
                        nested_configs={},
                        tmp_dir=root,
                    )
            self.assertIn("Helpers/bare-helper", str(ctx_dev.exception))

            # 8b. sign_single_bundle keys nested_configs by relative bundle path (Helpers/Same.app vs MacOS/Same.app)
            same_a = app / "Contents" / "Helpers" / "Same.app"
            same_b = app / "Contents" / "MacOS" / "Same.app"
            shutil.copytree(app / "Contents" / "Helpers" / "DualPanel.app", same_a)
            shutil.copytree(app / "Contents" / "Helpers" / "DualPanel.app", same_b)
            ent_a = root / "ent_a.plist"
            ent_b = root / "ent_b.plist"
            ent_a.write_bytes(plistlib.dumps({"com.example.a": True}))
            ent_b.write_bytes(plistlib.dumps({"com.example.b": True}))
            recorded_ents: dict[str, Path | None] = {}

            def record_sign(target, identity, *, entitlements=None, preserve_entitlements=False):
                if target in (same_a, same_b):
                    recorded_ents[target.relative_to(app / "Contents").as_posix()] = entitlements

            with mock.patch("macos_app_kit.macho_signing._sign_target", side_effect=record_sign), \
                 mock.patch("macos_app_kit.macho_signing._needs_disable_library_validation", return_value=False), \
                 mock.patch("macos_app_kit.macho_signing.run_cmd", return_value=subprocess.CompletedProcess([], 0, b"EXECUTE", b"")):
                sign_single_bundle(
                    app,
                    identity="-",
                    outer_app_root=app,
                    main_entitlements=None,
                    helper_entitlements={},
                    helper_disable_lib_val={},
                    main_disable_lib_val=False,
                    extra_rpaths={},
                    nested_configs={
                        "Helpers/Same.app": {"entitlements": ent_a, "disable_lib_val": False, "rpaths": [], "exe_rel": "MacOS/dual-panel"},
                        "MacOS/Same.app": {"entitlements": ent_b, "disable_lib_val": False, "rpaths": [], "exe_rel": "MacOS/dual-panel"},
                    },
                    tmp_dir=root,
                )
            self.assertEqual(recorded_ents, {"Helpers/Same.app": ent_a, "MacOS/Same.app": ent_b})
            shutil.rmtree(same_a)
            shutil.rmtree(same_b)
            bare_helper.unlink()

            # 9. create-signing-cert.sh preserves '#' in CN and refuses --out inside a git repo
            cert_out = root / "cert-out"
            cert_res = subprocess.run(
                ["bash", str(CREATE_CERT_SH), "--name", "Sample #2 Signing", "--out", str(cert_out), "--slug", "sample"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cert_res.returncode, 0, msg=cert_res.stderr + cert_res.stdout)
            subj = subprocess.check_output(["openssl", "x509", "-in", str(cert_out / "sample.crt"), "-noout", "-subject"], text=True)
            self.assertIn("Sample #2 Signing", subj)
            text_out = subprocess.check_output(["openssl", "x509", "-in", str(cert_out / "sample.crt"), "-noout", "-text"], text=True)
            self.assertIn("Code Signing", text_out)

            git_repo = root / "git-repo"
            git_repo.mkdir()
            subprocess.run(["git", "init", "-q", str(git_repo)], check=True)
            refused = subprocess.run(
                ["bash", str(CREATE_CERT_SH), "--name", "Sample Cert", "--out", str(git_repo / "nested" / "cert")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse((git_repo / "nested" / "cert").exists())

            # Equivalent path via nonexistent sibling + '..' OR via symlinked ancestor pointing into git repo must BOTH be refused!
            bypass_path = str(root / "nonexistent-dir" / ".." / "git-repo" / "cert2")
            refused2 = subprocess.run(
                ["bash", str(CREATE_CERT_SH), "--name", "Sample Cert", "--out", bypass_path],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(refused2.returncode, 0)
            self.assertFalse((git_repo / "cert2").exists())

            link_to_repo = root / "link-to-repo"
            link_to_repo.symlink_to(git_repo)
            refused3 = subprocess.run(
                ["bash", str(CREATE_CERT_SH), "--name", "Sample Cert", "--out", str(link_to_repo / "sub" / "cert3")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(refused3.returncode, 0)
            self.assertFalse((git_repo / "sub").exists())

    def test_fault_10_install_dev_preserves_and_guards_sparkle_update_config(self) -> None:
        import base64

        from macos_app_kit.install_dev import extract_github_repository, read_installed_sparkle_config

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, repo, app_new, install_dir, dest = self._prepare_old_and_new_apps(root)
            key_a = base64.b64encode(bytes(range(1, 33))).decode("ascii")
            key_b = base64.b64encode(bytes(range(33, 65))).decode("ascii")
            feed_url = "https://github.com/Adonis0123/sample-app/releases/latest/download/appcast.xml"

            dest_plist = dest / "Contents" / "Info.plist"
            pdata = plistlib.loads(dest_plist.read_bytes())
            pdata["SUPublicEDKey"] = key_a
            pdata["SUFeedURL"] = feed_url
            dest_plist.write_bytes(plistlib.dumps(pdata, fmt=plistlib.FMT_XML))

            self.assertEqual(read_installed_sparkle_config(dest), (key_a, feed_url))
            self.assertEqual(extract_github_repository(feed_url), "Adonis0123/sample-app")

            orig_run = subprocess.run

            def fake_codesign(cmd, *a, **kw):
                if cmd[:2] == ["codesign", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, b"", b"")
                return orig_run(cmd, *a, **kw)

            # 1) Replacing a Sparkle-enabled installed app with an unkeyed build must fail BEFORE stopping/replacing.
            with mock.patch("macos_app_kit.install_dev.codesign_details", return_value=("Authority=Mock\n", ["Authority=Mock"])), \
                 mock.patch("macos_app_kit.install_dev.designated_requirement", return_value='identifier "io.example.tinystub"'), \
                 mock.patch("macos_app_kit.install_dev.subprocess.run", side_effect=fake_codesign):
                with self.assertRaises(InstallError) as ctx:
                    install_dev(cfg, repo, built_app=app_new, install_dir=install_dir, build_dir=root / "b1", launch=False)
                self.assertIn("SUPublicEDKey", str(ctx.exception))
                self.assertEqual(read_installed_sparkle_config(dest), (key_a, feed_url))

                # 2) Silent SUPublicEDKey rotation without --new-cert must also fail.
                new_plist = app_new / "Contents" / "Info.plist"
                ndata = plistlib.loads(new_plist.read_bytes())
                ndata["SUPublicEDKey"] = key_b
                ndata["SUFeedURL"] = feed_url
                new_plist.write_bytes(plistlib.dumps(ndata, fmt=plistlib.FMT_XML))
                with self.assertRaises(InstallError) as ctx2:
                    install_dev(cfg, repo, built_app=app_new, install_dir=install_dir, build_dir=root / "b2", launch=False)
                self.assertIn("SUPublicEDKey changed", str(ctx2.exception))
                self.assertEqual(read_installed_sparkle_config(dest), (key_a, feed_url))

                # 3) Matching SUPublicEDKey + SUFeedURL installs cleanly and preserves update keys.
                ndata["SUPublicEDKey"] = key_a
                new_plist.write_bytes(plistlib.dumps(ndata, fmt=plistlib.FMT_XML))
                installed = install_dev(cfg, repo, built_app=app_new, install_dir=install_dir, build_dir=root / "b3", launch=False)
                self.assertEqual(read_installed_sparkle_config(installed), (key_a, feed_url))

                # 4) Explicit allow_disable_updates=True permits installing an unkeyed build intentionally.
                ndata.pop("SUPublicEDKey", None)
                ndata.pop("SUFeedURL", None)
                new_plist.write_bytes(plistlib.dumps(ndata, fmt=plistlib.FMT_XML))
                installed2 = install_dev(
                    cfg, repo, built_app=app_new, install_dir=install_dir, build_dir=root / "b4", allow_disable_updates=True, launch=False
                )
                self.assertEqual(read_installed_sparkle_config(installed2), (None, None))


if __name__ == "__main__":
    unittest.main()
