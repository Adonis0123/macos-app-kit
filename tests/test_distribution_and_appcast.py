"""Policy matrix tests for distribution_check and Curve25519 verification via verify-update.swift."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from macos_app_kit.config import ConfigError, validate_config  # noqa: E402
from macos_app_kit.distribution_check import (  # noqa: E402
    DistributionError,
    _reports_unsigned,
    _require_configured_certificate,
    assess_policy_and_gatekeeper,
    check_dmg_distribution,
    load_attestation_evidence,
)
from macos_app_kit.macho_signing import matching_identities  # noqa: E402
from macos_app_kit.dmg_packager import (  # noqa: E402
    PackagingError,
    _write_offline_install_guide,
    dmg_sign_command,
    package_dmg_and_zip,
    promote_files_atomically,
)
from macos_app_kit.release_prep import (  # noqa: E402
    ReleaseError,
    _check_previous_release_continuity,
    _verify_release_zip,
    make_appcast,
    prepare_release,
    render_homebrew_cask,
    render_release_notes,
)

VERIFY_SWIFT = ROOT / "skills" / "macos-app-release" / "scripts" / "verify-update.swift"
COLLECT_EVIDENCE_SH = ROOT / "skills" / "macos-app-release" / "scripts" / "collect-distribution-evidence.sh"
RELEASE_TEMPLATES = ROOT / "skills" / "macos-app-release" / "templates"


class TestDistributionAndAppcast(unittest.TestCase):
    def test_delta_updates_are_opt_in(self) -> None:
        raw = json.loads((ROOT / "docs/examples/swiftpm-sparkle.macos-app.json").read_text())
        self.assertFalse(validate_config(raw)["updates"]["deltaUpdates"])
        raw["updates"]["deltaUpdates"] = True
        self.assertTrue(validate_config(raw)["updates"]["deltaUpdates"])
        raw["updates"]["deltaUpdates"] = "false"
        with self.assertRaises(ConfigError):
            validate_config(raw)

    def _proc(self, code: int, data: bytes) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess([], code, data, b"")

    def test_community_and_developer_id_policy_matrix(self) -> None:
        missing_ticket = json.dumps(
            {"output": [{"SyspolicyCheckErrorLevel": "Fatal", "SyspolicyCheckShortError": "Notary Ticket Missing"}]}
        ).encode()
        generic_deny = plistlib.dumps(
            {"assessment:verdict": False, "assessment:authority": {"assessment:authority:flags": 0}, "assessment:remote": False}
        )
        ok_policy = json.dumps({"output": []}).encode()
        ok_gate = plistlib.dumps(
            {"assessment:verdict": True, "assessment:authority": {"assessment:authority:flags": 2}, "assessment:remote": False}
        )

        # Community allows missing notary ticket + generic spctl denial
        gate_ok, is_comm_deny = assess_policy_and_gatekeeper(
            self._proc(70, missing_ticket), self._proc(3, generic_deny), community=True
        )
        self.assertFalse(gate_ok)
        self.assertTrue(is_comm_deny)

        # Developer ID rejects missing notary ticket
        with self.assertRaises(DistributionError):
            assess_policy_and_gatekeeper(self._proc(70, missing_ticket), self._proc(3, generic_deny), community=False)

        # XProtect error always blocks even in community mode
        xprotect_err = json.dumps(
            {"output": [{"SyspolicyCheckErrorLevel": "Fatal", "SyspolicyCheckShortError": "Internal Xprotect Error"}]}
        ).encode()
        with self.assertRaises(DistributionError) as ctx:
            assess_policy_and_gatekeeper(self._proc(70, xprotect_err), self._proc(3, generic_deny), community=True)
        self.assertIn("collect-distribution-evidence.sh", str(ctx.exception))

        # Local override blocks even when verdict is true
        override_gate = plistlib.dumps(
            {
                "assessment:verdict": True,
                "assessment:authority": {"assessment:authority:flags": 0, "assessment:authority:override": "local"},
            }
        )
        with self.assertRaises(DistributionError):
            assess_policy_and_gatekeeper(self._proc(0, ok_policy), self._proc(0, override_gate), community=False)

        # Clean Developer ID pass
        gate_ok, is_comm_deny = assess_policy_and_gatekeeper(
            self._proc(0, ok_policy), self._proc(0, ok_gate), community=False
        )
        self.assertTrue(gate_ok)
        self.assertFalse(is_comm_deny)

        # Duplicate JSON keys in syspolicy_check output must be rejected
        dup_json = b'{"output": [{"SyspolicyCheckErrorLevel": "Fatal", "SyspolicyCheckShortError": "Bad"}], "output": []}'
        with self.assertRaises(DistributionError):
            assess_policy_and_gatekeeper(self._proc(0, dup_json), self._proc(0, ok_gate), community=False)

        # Duplicate plist keys in spctl output must be rejected across UTF-8, BOM UTF-8, and UTF-16
        dup_plist_str = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<plist version="1.0"><dict>'
            '<key>assessment:verdict</key><false/>'
            '<key>assessment:verdict</key><true/>'
            '<key>assessment:authority</key><dict><key>assessment:authority:flags</key><integer>2</integer></dict>'
            '</dict></plist>'
        )
        for encoded in (
            dup_plist_str.encode("utf-8"),
            b"\xef\xbb\xbf" + dup_plist_str.encode("utf-8"),
            dup_plist_str.replace('encoding="UTF-8"', 'encoding="UTF-16"').encode("utf-16"),
        ):
            with self.assertRaises(DistributionError):
                assess_policy_and_gatekeeper(self._proc(0, ok_policy), self._proc(0, encoded), community=False)

    def test_evidence_plist_digest_and_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evidence.plist"
            good = {
                "sha256": "abc123",
                "appName": "AppA.app",
                "bundleId": "io.example.appa",
                "appCodeResourcesSha256": "deadbeef",
                "sip": "System Integrity Protection status: enabled.",
                "gatekeeper": "assessments enabled",
                "system": "26.0 (25A000)",
                "policy": b"{}",
                "policyStatus": 0,
                "gate": b"<plist/>",
                "gateStatus": 0,
            }
            ev.write_bytes(plistlib.dumps(good))
            p, g, os_ver = load_attestation_evidence(
                ev,
                "abc123",
                expected_app_name="AppA.app",
                expected_bundle_id="io.example.appa",
                expected_code_resources_sha256="deadbeef",
            )
            self.assertEqual(os_ver, "26.0 (25A000)")
            self.assertEqual(p.returncode, 0)
            self.assertEqual(g.returncode, 0)

            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "wrong_sha")

            # Cross-app reuse inside same DMG must be rejected on appName, bundleId, and CodeResources hash
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123", expected_app_name="AppB.app")
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123", expected_bundle_id="io.example.appb")
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123", expected_code_resources_sha256="cafebabe")

            # Legacy evidence missing app binding fields must be rejected
            legacy = {k: v for k, v in good.items() if k not in {"appName", "bundleId", "appCodeResourcesSha256"}}
            ev.write_bytes(plistlib.dumps(legacy))
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123")

            bad_sip = {**good, "sip": "System Integrity Protection status: disabled."}
            ev.write_bytes(plistlib.dumps(bad_sip))
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123")

            # Duplicate XML plist key in evidence.plist must be rejected
            dup_ev = (
                b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
                b'<key>sha256</key><string>abc123</string>'
                b'<key>appName</key><string>AppA.app</string>'
                b'<key>bundleId</key><string>io.example.wrong</string>'
                b'<key>bundleId</key><string>io.example.appa</string>'
                b'<key>appCodeResourcesSha256</key><string>deadbeef</string>'
                b'<key>sip</key><string>System Integrity Protection status: enabled.</string>'
                b'<key>gatekeeper</key><string>assessments enabled</string>'
                b'<key>system</key><string>26.0</string>'
                b'<key>policy</key><data>e30=</data><key>policyStatus</key><integer>0</integer>'
                b'<key>gate</key><data>PHBsaXN0Lz4=</data><key>gateStatus</key><integer>0</integer>'
                b'</dict></plist>'
            )
            ev.write_bytes(dup_ev)
            with self.assertRaises(DistributionError):
                load_attestation_evidence(ev, "abc123", expected_app_name="AppA.app", expected_bundle_id="io.example.appa")

    def test_dmg_is_signed_only_with_developer_id(self) -> None:
        dmg = Path("App.dmg")
        self.assertIsNone(dmg_sign_command("SampleApp Self-Signed Code Signing", dmg, notarized=False))
        dev_id = "Developer ID Application: Acme Software (ABCDE12345)"
        dev_row, local_row = f'  1) {"A" * 40} "{dev_id}"\n', f'  2) {"B" * 40} "ACME SOFTWARE Local Signing"\n'

        def sign(identity: str, listing: str) -> list[str] | None:
            found = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listing if "encoding" in kw else listing.encode(), "")
            with mock.patch("macos_app_kit.dmg_packager.subprocess.run", side_effect=found):
                return dmg_sign_command(identity, dmg, notarized=True)

        for identity in (dev_id, "A" * 40):
            self.assertEqual(sign(identity, dev_row), ["codesign", "--force", "--sign", identity, "--timestamp", "App.dmg"])
        # codesign, not this preflight, decides whether a name that also matches a local certificate is ambiguous.
        for listing in (dev_row, dev_row + local_row):
            self.assertEqual(sign("Acme Software", listing), ["codesign", "--force", "--sign", "Acme Software", "App.dmg"])
        for identity, listing in ((dev_id, local_row), ("Acme Software", local_row), ("Acme Software", ""), ("-", dev_row)):
            with self.subTest(identity=identity, listing=listing), self.assertRaisesRegex(PackagingError, "needs a Developer ID"):
                sign(identity, listing)

    def test_unsigned_dmg_report_must_match_exactly(self) -> None:
        phrase = "code object is not signed at all"
        dmg = Path(f"/tmp/{phrase}/App.dmg")
        exact = f"{dmg}: {phrase}\n"
        self.assertTrue(_reports_unsigned(dmg, 1, exact))
        for code, stderr in (
            (1, f"{dmg}: No such file or directory\n"),
            (3, exact),
            (1, exact + "Authority=Someone\n"),
            (1, f"/tmp/Other.dmg: {phrase}\n"),
            (1, ""),
        ):
            with self.subTest(code=code, stderr=stderr):
                self.assertFalse(_reports_unsigned(dmg, code, stderr))

    def test_community_app_certificate_is_pinned_to_configured_identity(self) -> None:
        leaf, other = b"configured-leaf", b"other-leaf"
        sha, other_sha = (hashlib.sha1(c).hexdigest().upper() for c in (leaf, other))
        listing = f'  1) {sha} "App Signing" (CSSMERR_TP_NOT_TRUSTED)\n  2) {other_sha} "App Signing Old"\n'
        self.assertEqual(set(matching_identities("App Signing", listing)), {sha.lower()})
        self.assertEqual(set(matching_identities("app signing", listing)), {sha.lower()})
        self.assertEqual(set(matching_identities("SIGNING OLD", listing)), {other_sha.lower()})
        self.assertEqual(set(matching_identities(other_sha, listing)), {other_sha.lower()})
        self.assertEqual(matching_identities("-", listing), {})
        found = subprocess.CompletedProcess([], 0, stdout=listing, stderr="")
        with mock.patch("macos_app_kit.distribution_check.subprocess.run", return_value=found):
            _require_configured_certificate(Path("App.app"), leaf, "App Signing")
            with self.assertRaisesRegex(DistributionError, "not signed by the configured identity"):
                _require_configured_certificate(Path("App.app"), other, "App Signing")
            with self.assertRaisesRegex(DistributionError, "unavailable in the keychain"):
                _require_configured_certificate(Path("App.app"), leaf, "Missing Identity")
        # Two certificates sharing a name: neither leaf may pass, but listing one certificate twice is not ambiguous.
        same_name = f'  1) {sha} "App Signing"\n  2) {other_sha} "App Signing"\n'
        for listed, ambiguous in ((same_name, True), (listing.replace('"App Signing"', '"App Signing New"'), True), (listing + listing, False)):
            found = subprocess.CompletedProcess([], 0, stdout=listed, stderr="")
            with self.subTest(listed=listed), mock.patch("macos_app_kit.distribution_check.subprocess.run", return_value=found):
                if ambiguous:
                    with self.assertRaisesRegex(DistributionError, "matches 2 different certificates.*SHA-1"):
                        _require_configured_certificate(Path("App.app"), leaf, "App Signing")
                else:
                    _require_configured_certificate(Path("App.app"), leaf, "App Signing")

    def test_dmg_distribution_checks_signature_per_track_and_blocks_evidence_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_dmg = Path(tmp) / "Unsigned-1.0.0.dmg"
            fake_dmg.write_bytes(b"not-a-signed-dmg")
            with self.assertRaises(DistributionError) as ctx:
                check_dmg_distribution(fake_dmg, app_name="Unsigned", community=False)
            self.assertIn("DMG codesign --verify failed", str(ctx.exception))
            with self.assertRaisesRegex(DistributionError, "hdiutil verify failed"):
                check_dmg_distribution(fake_dmg, app_name="Unsigned", community=True)

            signed_dmg = Path(tmp) / "Signed-1.0.0.dmg"
            signed_dmg.write_bytes(b"not-a-signed-dmg")
            subprocess.run(["codesign", "--sign", "-", str(signed_dmg)], capture_output=True, check=True)
            with self.assertRaisesRegex(DistributionError, "must be unsigned"):
                check_dmg_distribution(signed_dmg, app_name="Signed", community=True)

            # collect-distribution-evidence.sh must refuse overwriting input DMG with output plist
            res = subprocess.run(
                ["bash", str(COLLECT_EVIDENCE_SH), "Unsigned.app", str(fake_dmg), str(fake_dmg)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(fake_dmg.read_bytes(), b"not-a-signed-dmg")

    def test_release_zip_and_reused_appcast_validation_and_continuity_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "Resources").mkdir()
            (repo / "Resources" / "AppIcon.icns").write_bytes(b"icns\x00\x00\x00\x08")
            (repo / "Resources" / "Info.plist").write_bytes(
                plistlib.dumps({
                    "CFBundleIdentifier": "io.example.relstub",
                    "CFBundleExecutable": "RelStub",
                    "CFBundleName": "RelStub",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": "1.0.0",
                    "CFBundleVersion": "10",
                    "LSMinimumSystemVersion": "15.0",
                    "SURequireSignedFeed": True,
                    "SUVerifyUpdateBeforeExtraction": True,
                    "SUPublicEDKey": base64.b64encode(b"\x01" * 32).decode(),
                    "SUFeedURL": "https://github.com/example-owner/relstub/releases/latest/download/appcast.xml",
                })
            )
            (repo / "src").mkdir()
            (repo / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
            (repo / "bin").mkdir()
            subprocess.run(["clang", "-O2", str(repo / "src" / "main.c"), "-o", str(repo / "bin" / "RelStub")], check=True)

            cfg = validate_config({
                "version": 1,
                "app": {
                    "name": "RelStub",
                    "bundleId": "io.example.relstub",
                    "minMacOS": "15.0",
                    "archs": [os.uname().machine],
                    "repository": "example-owner/relstub",
                },
                "build": {
                    "adapter": "custom",
                    "command": ["true"],
                    "mainExecutable": {"name": "RelStub", "source": "bin/RelStub"},
                },
                "signing": {"defaultIdentity": "-"},
                "updates": {"enabled": True, "account": "relstub-default"},
                "packaging": {"homebrewCask": {"enabled": False}},
            })

            out_build = root / "build"
            app_dir = out_build / "app.noindex" / "RelStub.app"
            (app_dir / "Contents" / "MacOS").mkdir(parents=True)
            (app_dir / "Contents" / "MacOS" / "RelStub").write_bytes((repo / "bin" / "RelStub").read_bytes())
            os.chmod(app_dir / "Contents" / "MacOS" / "RelStub", 0o755)
            (app_dir / "Contents" / "Info.plist").write_bytes((repo / "Resources" / "Info.plist").read_bytes())
            subprocess.run(["codesign", "--force", "--sign", "-", str(app_dir)], check=True)

            # 1. ZIP without RelStub.app must be rejected
            wrong_zip = out_build / "RelStub-1.0.0.zip"
            with zipfile.ZipFile(wrong_zip, "w") as zf:
                zf.writestr("Other.txt", b"wrong archive")
            with self.assertRaises(ReleaseError) as ctx_zip:
                _verify_release_zip(cfg, repo, wrong_zip, app_dir)
            self.assertIn("does not contain expected bundle", str(ctx_zip.exception))

            # 2. Valid ZIP + invalid/non-XML reused appcast.xml must be rejected by prepare_release
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app_dir), str(wrong_zip)], check=True)
            fake_dmg = out_build / "RelStub-1.0.0.dmg"
            fake_dmg.write_bytes(b"dmg-placeholder")
            (out_build / "appcast.xml").write_text("not xml at all", encoding="utf-8")

            with mock.patch("macos_app_kit.release_prep.check_dmg_distribution", return_value=None):
                with self.assertRaises(ReleaseError) as ctx_feed:
                    prepare_release(
                        cfg,
                        repo,
                        tag="v1.0.0",
                        templates_dir=RELEASE_TEMPLATES,
                        verify_swift_path=VERIFY_SWIFT,
                        build_dir=out_build,
                        skip_github_checks=True,
                    )
            self.assertIn("appcast.xml failed consistency/signature verification", str(ctx_feed.exception))
            self.assertFalse((out_build / "SHA256SUMS.txt").exists())

            # 3. Continuity check must fail when both designated requirements return None (no None == None bypass)
            with tempfile.TemporaryDirectory() as prev_tmp:
                prev_zip_path = Path(prev_tmp) / "RelStub-0.9.0.zip"
                with zipfile.ZipFile(prev_zip_path, "w") as zf:
                    old_pl = plistlib.loads((app_dir / "Contents" / "Info.plist").read_bytes())
                    old_pl["CFBundleShortVersionString"] = "0.9.0"
                    old_pl["CFBundleVersion"] = "9"
                    zf.writestr("RelStub.app/Contents/Info.plist", plistlib.dumps(old_pl))
                    zf.writestr("RelStub.app/Contents/MacOS/RelStub", b"fake-bin")

                def fake_gh_check_output(cmd, **kw):
                    if "list" in cmd:
                        return "1\n"
                    return "v0.9.0\n"

                def fake_gh_download(cmd, **kw):
                    dest_dir = Path(cmd[cmd.index("--dir") + 1])
                    (dest_dir / "RelStub-0.9.0.zip").write_bytes(prev_zip_path.read_bytes())
                    return subprocess.CompletedProcess(cmd, 0)

                with mock.patch("macos_app_kit.release_prep.subprocess.check_output", side_effect=fake_gh_check_output), \
                     mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_gh_download), \
                     mock.patch("macos_app_kit.release_prep.designated_requirement", return_value=None):
                    with self.assertRaises(ReleaseError) as ctx_cont:
                        _check_previous_release_continuity(
                            cfg,
                            repo="example-owner/relstub",
                            tag="v1.0.0",
                            current_info=plistlib.loads((app_dir / "Contents" / "Info.plist").read_bytes()),
                            current_app=app_dir,
                            allow_cert_migration=False,
                        )
                self.assertIn("Could not read Designated Requirement", str(ctx_cont.exception))

            # 4. make_appcast must prefer explicit private_key_stdin over cfg['updates']['account']
            sparkle_bin = repo / ".build" / "artifacts" / "sparkle" / "Sparkle" / "bin"
            sparkle_bin.mkdir(parents=True)
            (sparkle_bin / "generate_appcast").write_text("#!/bin/sh\n", encoding="utf-8")
            (sparkle_bin / "sign_update").write_text("#!/bin/sh\n", encoding="utf-8")
            seen_cmds: list[tuple[list[str], bytes | None]] = []

            def fake_run(cmd, **kw):
                seen_cmds.append((list(cmd), kw.get("input")))
                if cmd[0].endswith("generate_appcast"):
                    out_xml = Path(cmd[cmd.index("-o") + 1])
                    out_xml.write_text("<rss/>", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=fake_run):
                make_appcast(
                    cfg,
                    repo,
                    verify_swift_path=VERIFY_SWIFT,
                    build_dir=out_build,
                    private_key_stdin="secret-ed-key\n",
                )
            gen_calls = [c for c in seen_cmds if c[0][0].endswith("generate_appcast")]
            self.assertEqual(len(gen_calls), 1)
            command = gen_calls[0][0]
            self.assertEqual(command[command.index("--maximum-deltas") + 1], "0")
            self.assertNotIn("--versions", command)
            self.assertIn("--ed-key-file", gen_calls[0][0])
            self.assertNotIn("--account", gen_calls[0][0])
            self.assertEqual(gen_calls[0][1], b"secret-ed-key")

            # 5. package_dmg_and_zip must not replace existing DMG when ZIP creation fails
            old_dmg = out_build / "RelStub-1.0.0.dmg"
            old_zip = out_build / "RelStub-1.0.0.zip"
            old_dmg.write_bytes(b"old-dmg-v1")
            old_zip.write_bytes(b"old-zip-v1")
            orig_subproc_run = subprocess.run

            def fake_dmg_run(cmd, **kw):
                if cmd and str(cmd[0]).endswith("dmgbuild"):
                    Path(cmd[-1]).write_bytes(b"new-dmg-v2")
                    return subprocess.CompletedProcess(cmd, 0)
                if cmd[:2] == ["diskutil", "image"]:
                    mnt = Path(cmd[cmd.index("--mountPoint") + 1])
                    orig_subproc_run(["ditto", str(app_dir), str(mnt / "RelStub.app")], check=True)
                    (mnt / "Applications").symlink_to("/Applications")
                    (mnt / ".DS_Store").write_bytes(b"ds")
                    (mnt / "Help 安装帮助.html").write_text((mnt.parent / "Help 安装帮助.html").read_text(encoding="utf-8"), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0)
                if cmd[:2] in (["hdiutil", "verify"], ["diskutil", "eject"]):
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_subproc_run(cmd, **{k: v for k, v in kw.items()})

            with mock.patch("macos_app_kit.dmg_packager._ensure_dmgbuild_venv", return_value=Path("/fake/dmgbuild")), \
                 mock.patch("macos_app_kit.dmg_packager.subprocess.run", side_effect=fake_dmg_run), \
                 mock.patch("macos_app_kit.dmg_packager._build_and_verify_zip", side_effect=PackagingError("zip boom")):
                with self.assertRaises(PackagingError):
                    package_dmg_and_zip(cfg, repo, templates_dir=RELEASE_TEMPLATES, build_dir=out_build)
            self.assertEqual(old_dmg.read_bytes(), b"old-dmg-v1")
            self.assertEqual(old_zip.read_bytes(), b"old-zip-v1")

            # 6. promote_files_atomically rolls back BOTH files on KeyboardInterrupt between first and second replace
            stage_a = root / "stage_a"
            stage_b = root / "stage_b"
            stage_a.write_bytes(b"new-a")
            stage_b.write_bytes(b"new-b")
            tgt_a = root / "tgt_a"
            tgt_b = root / "tgt_b"
            tgt_a.write_bytes(b"old-a")
            tgt_b.write_bytes(b"old-b")
            orig_rep = os.replace
            rep_calls = 0

            def interrupt_on_second(src, dst):
                nonlocal rep_calls
                rep_calls += 1
                if rep_calls == 2:
                    raise KeyboardInterrupt("interrupted between pair replaces")
                return orig_rep(src, dst)

            with mock.patch("macos_app_kit.dmg_packager.os.replace", side_effect=interrupt_on_second):
                with self.assertRaises(KeyboardInterrupt):
                    promote_files_atomically([(stage_a, tgt_a), (stage_b, tgt_b)])
            self.assertEqual(tgt_a.read_bytes(), b"old-a")
            self.assertEqual(tgt_b.read_bytes(), b"old-b")

            # 6b. If rollback os.replace itself fails with OSError, recovery backup MUST survive in recovery.noindex!
            stage_c = root / "stage_c"
            stage_d = root / "stage_d"
            stage_c.write_bytes(b"new-c")
            stage_d.write_bytes(b"new-d")
            tgt_c = root / "tgt_c"
            tgt_d = root / "tgt_d"
            tgt_c.write_bytes(b"old-c")
            tgt_d.write_bytes(b"old-d")
            rc_calls = 0

            def fail_second_and_restore_first(src, dst):
                nonlocal rc_calls
                rc_calls += 1
                if rc_calls == 2:
                    raise KeyboardInterrupt("interrupted at second replace")
                if dst == tgt_c and str(src).endswith(".previous"):
                    raise OSError("restore replace failed")
                return orig_rep(src, dst)

            with mock.patch("macos_app_kit.dmg_packager.os.replace", side_effect=fail_second_and_restore_first):
                with self.assertRaises(KeyboardInterrupt):
                    promote_files_atomically([(stage_c, tgt_c), (stage_d, tgt_d)])
            rec_files = list((root / "recovery.noindex").glob("tgt_c.*.previous"))
            self.assertEqual(len(rec_files), 1)
            self.assertEqual(rec_files[0].read_bytes(), b"old-c")

            # 6c. package_dmg_and_zip freezes ONE .app snapshot so mid-packaging edits to app_path cannot split DMG & ZIP
            snap_build = root / "snap-build"
            snap_app = snap_build / "app.noindex" / "RelStub.app"
            subprocess.run(["ditto", str(app_dir), str(snap_app)], check=True)
            (snap_app / "Contents" / "Resources").mkdir(exist_ok=True)
            (snap_app / "Contents" / "Resources" / "build-id.txt").write_text("version-A", encoding="utf-8")
            subprocess.run(["codesign", "--force", "--sign", "-", str(snap_app)], check=True)
            orig_snap_run = subprocess.run

            def mutate_app_after_dmg_verify(cmd, **kw):
                if cmd and str(cmd[0]).endswith("dmgbuild"):
                    Path(cmd[-1]).write_bytes(b"snap-dmg-A")
                    return subprocess.CompletedProcess(cmd, 0)
                if cmd[:2] == ["diskutil", "image"]:
                    mnt = Path(cmd[cmd.index("--mountPoint") + 1])
                    stage_app_dir = mnt.parent / "app-snapshot.noindex" / "RelStub.app"
                    orig_snap_run(["ditto", str(stage_app_dir), str(mnt / "RelStub.app")], check=True)
                    (mnt / "Applications").symlink_to("/Applications")
                    (mnt / ".DS_Store").write_bytes(b"ds")
                    (mnt / "Help 安装帮助.html").write_text((mnt.parent / "Help 安装帮助.html").read_text(encoding="utf-8"), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0)
                if cmd[:2] == ["diskutil", "eject"]:
                    # Simulate a concurrent build overwriting build/app.noindex/RelStub.app BEFORE ZIP creation!
                    (snap_app / "Contents" / "Resources" / "build-id.txt").write_text("version-B", encoding="utf-8")
                    orig_snap_run(["codesign", "--force", "--sign", "-", str(snap_app)], check=True)
                    return subprocess.CompletedProcess(cmd, 0)
                if cmd[:2] == ["hdiutil", "verify"]:
                    return subprocess.CompletedProcess(cmd, 0)
                return orig_snap_run(cmd, **{k: v for k, v in kw.items()})

            with mock.patch("macos_app_kit.dmg_packager._ensure_dmgbuild_venv", return_value=Path("/fake/dmgbuild")), \
                 mock.patch("macos_app_kit.dmg_packager.subprocess.run", side_effect=mutate_app_after_dmg_verify):
                _, snap_zip = package_dmg_and_zip(cfg, repo, templates_dir=RELEASE_TEMPLATES, build_dir=snap_build)
            with zipfile.ZipFile(snap_zip) as zf:
                self.assertEqual(zf.read("RelStub.app/Contents/Resources/build-id.txt"), b"version-A")

            # 7. prepare_release binds ONE staged ZIP copy across verify-update, SHA256SUMS, and atomic promotion
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app_dir), str(old_zip)], check=True)
            verified_zip_bytes = old_zip.read_bytes()
            verified_zip_sha = hashlib.sha256(verified_zip_bytes).hexdigest()
            old_dmg.write_bytes(b"dmg-payload-for-binding")
            (out_build / "appcast.xml").write_text("<rss/>", encoding="utf-8")

            orig_rp_run = subprocess.run

            def tamper_outer_zip_after_swift(cmd, *a, **kw):
                if cmd and cmd[0] == "swift":
                    # Simulate external tampering of out_build/RelStub-1.0.0.zip right after verify-update.swift!
                    old_zip.write_bytes(b"TAMPERED-ZIP-CONTENT")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return orig_rp_run(cmd, *a, **kw)

            with mock.patch("macos_app_kit.release_prep.check_dmg_distribution", return_value=None), \
                 mock.patch("macos_app_kit.release_prep.subprocess.run", side_effect=tamper_outer_zip_after_swift):
                prepare_release(
                    cfg,
                    repo,
                    tag="v1.0.0",
                    templates_dir=RELEASE_TEMPLATES,
                    verify_swift_path=VERIFY_SWIFT,
                    build_dir=out_build,
                    skip_github_checks=True,
                )
            sums_text = (out_build / "SHA256SUMS.txt").read_text(encoding="utf-8")
            self.assertIn(f"{verified_zip_sha}  RelStub-1.0.0.zip", sums_text)
            self.assertEqual(old_zip.read_bytes(), verified_zip_bytes)
            prov = json.loads((out_build / ".release-staging.json").read_text(encoding="utf-8"))
            self.assertEqual(prov["tag"], "v1.0.0")
            self.assertEqual(prov["repository"], "example-owner/relstub")
            self.assertFalse(prov["githubChecksPassed"])
            self.assertEqual(prov["artifacts"]["RelStub-1.0.0.zip"], verified_zip_sha)
            self.assertIn("SHA256SUMS.txt", prov["artifacts"])
            self.assertIn("release-notes.md", prov["artifacts"])

            # 8. Upgraded free Community guide & release notes: offline verifier async race, mode switch, quoting, includeOfflineGuide
            guide_html = root / "Help.html"
            _write_offline_install_guide(guide_html, "Rel Stub", "custom-owner/relstub", notarized=False)
            guide_text = guide_html.read_text(encoding="utf-8")
            self.assertIn("crypto.subtle.digest", guide_text)
            self.assertIn("x-apple.systempreferences:com.apple.preference.security?General", guide_text)
            self.assertIn('shasum -a 256 &quot;$HOME/Downloads/Rel Stub.dmg&quot;', guide_text)
            self.assertIn("https://github.com/custom-owner/relstub/releases", guide_text)
            self.assertIn("Apple Developer Program", guide_text)
            self.assertNotIn("xattr", guide_text)
            # No legacy purple/indigo accents; uses Living Teal theme & authentic macOS visual mockups
            for banned_hex in ("#2f5bea", "#6c8eff", "#eef2ff", "#1e2845"):
                self.assertNotIn(banned_hex, guide_text.lower())
            self.assertIn("#007d79", guide_text.lower())
            self.assertIn('class="mac-finder"', guide_text)
            self.assertIn('class="mac-alert"', guide_text)
            self.assertIn('class="mac-settings"', guide_text)
            self.assertIn("data-trouble=", guide_text)

            # Notarized mode omits self-signed Community warning and Gatekeeper steps
            dev_guide = root / "HelpDev.html"
            _write_offline_install_guide(dev_guide, "Rel Stub", "custom-owner/relstub", notarized=True)
            dev_text = dev_guide.read_text(encoding="utf-8")
            self.assertNotIn("免费社区版", dev_text)
            self.assertNotIn('class="mac-alert"', dev_text)
            self.assertNotIn('class="mac-settings"', dev_text)
            self.assertIn('class="mac-finder"', dev_text)
            self.assertIn('class="app-squircle', dev_text)

            # Valid icon embeds an offline PNG data URI; unreadable stub or symlinked icon falls back cleanly
            from macos_app_kit.dmg_packager import _write_solid_png

            real_icon = root / "AppIcon.png"
            _write_solid_png(real_icon, 64, 64, (13, 148, 136))
            icon_guide = root / "HelpWithIcon.html"
            _write_offline_install_guide(icon_guide, "Rel Stub", "custom-owner/relstub", notarized=False, icon_path=real_icon)
            icon_text = icon_guide.read_text(encoding="utf-8")
            self.assertIn('src="data:image/png;base64,', icon_text)
            self.assertNotIn('<div class="app-squircle', icon_text)

            bad_icon = root / "BadIcon.icns"
            bad_icon.write_bytes(b"not-a-valid-icon")
            fallback_guide = root / "HelpFallback.html"
            _write_offline_install_guide(fallback_guide, "Rel Stub", "custom-owner/relstub", notarized=False, icon_path=bad_icon)
            fallback_text = fallback_guide.read_text(encoding="utf-8")
            self.assertNotIn("data:image/png;base64,", fallback_text)
            self.assertIn('<div class="app-squircle', fallback_text)

            link_icon = root / "LinkIcon.png"
            link_icon.symlink_to(real_icon)
            symlink_guide = root / "HelpSymlink.html"
            _write_offline_install_guide(symlink_guide, "Rel Stub", "custom-owner/relstub", notarized=False, icon_path=link_icon)
            self.assertNotIn("data:image/png;base64,", symlink_guide.read_text(encoding="utf-8"))

            # Execute embedded JS in Node to verify out-of-order async completion + read failure + language switch + smart paste
            import re as _re

            js_body = _re.search(r"<script>(.*?)</script>", guide_text, _re.S).group(1)
            node_test = root / "test_guide.mjs"
            node_test.write_text(
                f"""import crypto from "node:crypto";
let activeLang = "zh";
const elems = {{
  expected: {{ value: "", placeholder: "", addEventListener() {{}} }},
  "sha-hint": {{ className: "", textContent: "" }},
  verdict: {{ className: "", textContent: "", innerHTML: "" }},
  dropzone: {{ classList: {{ add(){{}}, remove(){{}} }}, addEventListener() {{}} }},
  picker: {{ addEventListener() {{}} }},
  "btn-zh": {{ classList: {{ toggle(){{}} }}, setAttribute() {{}} }},
  "btn-en": {{ classList: {{ toggle(){{}} }}, setAttribute() {{}} }},
}};
Object.defineProperty(globalThis, "navigator", {{ value: {{ language: "zh-CN" }}, configurable: true }});
globalThis.document = {{
  documentElement: {{
    lang: "zh-CN",
    setAttribute(k, v) {{ if (k === "data-active-lang") activeLang = v; }},
    getAttribute() {{ return activeLang; }},
  }},
  getElementById(id) {{ return elems[id]; }},
  querySelectorAll() {{ return []; }},
}};
if (!globalThis.crypto) globalThis.crypto = crypto.webcrypto;
{js_body}

// 1. Smart paste extraction from full Release Notes line + mismatch side-by-side diff
const goodBuf = new TextEncoder().encode("good-dmg").buffer;
const badBuf = new TextEncoder().encode("bad-dmg").buffer;
const goodHex = crypto.createHash("sha256").update("good-dmg").digest("hex");
elems.expected.value = "SHA256: " + goodHex.toUpperCase() + "  Rel Stub-1.0.0.dmg";
updateShaHint();
if (!elems["sha-hint"].className.includes("visible")) throw new Error("expected smart paste hint to show");

// 2. Out-of-order async race: file1 (valid) finishes AFTER file2 (bad) -> must keep bad verdict + show diff!
let resolveSlow;
const slowGood = {{ name: "App.dmg", arrayBuffer: () => new Promise(r => {{ resolveSlow = () => r(goodBuf); }}) }};
const fastBad = {{ name: "App.dmg", arrayBuffer: async () => badBuf }};
const p1 = hashFile(slowGood);
const p2 = hashFile(fastBad);
await p2;
resolveSlow();
await p1;
if (elems.verdict.className !== "verdict bad") throw new Error("async race overwrote bad with " + elems.verdict.className);
if (!elems.verdict.innerHTML.includes("hash-diff")) throw new Error("mismatch verdict missing expected/actual diff");

// 3. Read failure after a previous success, followed by language switch -> must STAY error (never resurrect old success!)
await hashFile({{ name: "App.dmg", arrayBuffer: async () => goodBuf }});
if (elems.verdict.className !== "verdict ok") throw new Error("expected ok before error test");
await hashFile({{ name: "App.dmg", arrayBuffer: async () => {{ throw new Error("read denied"); }} }});
if (elems.verdict.className !== "verdict bad") throw new Error("expected error class");
setLang("en");
if (elems.verdict.className !== "verdict bad" || !elems.verdict.textContent.includes("could not read")) {{
  throw new Error("language switch resurrected old state: " + elems.verdict.className + " / " + elems.verdict.textContent);
}}
if (!elems.expected.placeholder.includes("Paste")) {{
  throw new Error("expected placeholder did not switch to English");
}}
console.log("GUIDE_JS_RACE_AND_ERROR_OK");
""",
                encoding="utf-8",
            )
            node_res = subprocess.run(["node", str(node_test)], capture_output=True, text=True, check=False)
            self.assertEqual(node_res.returncode, 0, msg=node_res.stderr + node_res.stdout)
            self.assertIn("GUIDE_JS_RACE_AND_ERROR_OK", node_res.stdout)

            notes_text = (out_build / "release-notes.md").read_text(encoding="utf-8")
            self.assertIn(hashlib.sha256(b"dmg-payload-for-binding").hexdigest(), notes_text)
            self.assertIn("Help 安装帮助.html", notes_text)
            # When includeOfflineGuide is false, release notes must NOT reference guideName
            no_guide_cfg = {**cfg, "packaging": {**cfg["packaging"], "dmg": {**cfg["packaging"]["dmg"], "includeOfflineGuide": False}}}
            no_guide_notes = render_release_notes(no_guide_cfg, "example-owner/relstub", "v1.0.0", 12345, False)
            self.assertNotIn("Help 安装帮助.html", no_guide_notes)

            # 9. Custom HTTPS feedUrlTemplate is used consistently in Homebrew Cask livecheck
            custom_cfg = validate_config({
                "version": 1,
                "app": {
                    "name": "RelStub",
                    "bundleId": "io.example.relstub",
                    "minMacOS": "15.0",
                    "archs": [os.uname().machine],
                    "repository": "example-owner/relstub",
                },
                "build": {"adapter": "custom", "command": ["true"], "mainExecutable": {"name": "RelStub"}},
                "signing": {"defaultIdentity": "-"},
                "updates": {"enabled": True, "feedUrlTemplate": "https://updates.example.com/{repository}/feed.xml"},
            })
            cask_rb = render_homebrew_cask(custom_cfg, repo, dmg_path=old_dmg, templates_dir=RELEASE_TEMPLATES, notarized=False)
            self.assertIn('url "https://updates.example.com/example-owner/relstub/feed.xml"', cask_rb)
            self.assertIn('uninstall quit: "io.example.relstub"', cask_rb)
            self.assertNotIn("__BUNDLE_ID__", cask_rb)

    def test_verify_update_swift_curve25519(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            zip_path = tdir / "SampleApp-1.2.3.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("SampleApp.app/Contents/Info.plist", b"hello")
            zip_bytes = zip_path.read_bytes()

            custom_feed_url = "https://updates.example.com/example-owner/sample/appcast.xml"
            feed_path = tdir / "appcast.xml"
            patch_path = tdir / "SampleApp42-41.delta"
            patch_feed = tdir / "delta.xml"
            unsigned_feed_path = tdir / "unsigned.xml"

            # Generate Curve25519 keypair, sign ZIP, and embed Sparkle signed-feed trailer in XML
            sign_swift = tdir / "gen_sig.swift"
            sign_swift.write_text(
                f"""import CryptoKit
import Foundation
let priv = Curve25519.Signing.PrivateKey()
let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
let zipData = try Data(contentsOf: URL(fileURLWithPath: "{zip_path}"))
let zipSigB64 = try priv.signature(for: zipData).base64EncodedString()
let xmlBody = \"\"\"
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <item>
      <sparkle:version>42</sparkle:version>
      <sparkle:shortVersionString>1.2.3</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>15.0</sparkle:minimumSystemVersion>
      <enclosure url="https://github.com/example-owner/sample/releases/download/v1.2.3/SampleApp-1.2.3.zip"
                 length="\\(zipData.count)"
                 sparkle:edSignature="\\(zipSigB64)"
                 type="application/octet-stream"/>
    </item>
  </channel>
</rss>
\"\"\"
let bodyData = Data(xmlBody.utf8)
try bodyData.write(to: URL(fileURLWithPath: "{unsigned_feed_path}"))
let feedSigB64 = try priv.signature(for: bodyData).base64EncodedString()
let signedXml = xmlBody + "<!-- sparkle-signatures:\\nedSignature: \\(feedSigB64)\\nlength: \\(bodyData.count)\\n-->\\n"
try Data(signedXml.utf8).write(to: URL(fileURLWithPath: "{feed_path}"))
let patch = Data("small patch".utf8)
try patch.write(to: URL(fileURLWithPath: "{patch_path}"))
let sig = try priv.signature(for: patch).base64EncodedString()
let deltas = \"\"\"
<sparkle:deltas>
  <enclosure url="https://github.com/example-owner/sample/releases/download/v1.2.3/SampleApp42-41.delta"
             length="\\(patch.count)" sparkle:deltaFrom="41" sparkle:edSignature="\\(sig)"/>
</sparkle:deltas>
\"\"\"
var xml = xmlBody.replacingOccurrences(of: "</item>", with: deltas + "</item>")
let xmlSignature = try priv.signature(for: Data(xml.utf8)).base64EncodedString()
xml += "<!-- sparkle-signatures:\\nedSignature: \\(xmlSignature)\\nlength: \\(xml.utf8.count)\\n-->\\n"
try Data(xml.utf8).write(to: URL(fileURLWithPath: "{patch_feed}"))
print(pubB64)
""",
                encoding="utf-8",
            )
            pub_b64 = subprocess.check_output(["swift", str(sign_swift)], text=True).strip()

            info_path = tdir / "Info.plist"
            info_path.write_bytes(
                plistlib.dumps({
                    "CFBundleVersion": "42",
                    "CFBundleShortVersionString": "1.2.3",
                    "LSMinimumSystemVersion": "15.0",
                    "SUPublicEDKey": pub_b64,
                    "SURequireSignedFeed": True,
                    "SUVerifyUpdateBeforeExtraction": True,
                    "SUFeedURL": custom_feed_url,
                })
            )

            # 1. Signed feed + signed ZIP + custom feedUrlTemplate -> PASS
            ok = subprocess.run(
                ["swift", str(VERIFY_SWIFT), "SampleApp", str(info_path), str(feed_path), str(zip_path), "example-owner/sample", custom_feed_url],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr + ok.stdout)

            def verify_patch(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["swift", str(VERIFY_SWIFT), "SampleApp", str(info_path), str(patch_feed), str(zip_path),
                     "example-owner/sample", custom_feed_url, *args], capture_output=True, text=True,
                )

            valid = verify_patch("41")
            self.assertEqual(valid.returncode, 0, msg=valid.stderr)
            self.assertNotEqual(verify_patch("40").returncode, 0)
            self.assertNotEqual(verify_patch().returncode, 0)
            patch_path.write_bytes(b"small PATCH")
            self.assertNotEqual(verify_patch("41").returncode, 0)
            patch_path.unlink()
            self.assertNotEqual(verify_patch("41").returncode, 0)
            self.assertEqual(verify_patch("--archive-only").returncode, 0)

            # 2. Unsigned XML feed (even with valid ZIP signature) -> MUST REJECT
            unsigned = subprocess.run(
                ["swift", str(VERIFY_SWIFT), "SampleApp", str(info_path), str(unsigned_feed_path), str(zip_path), "example-owner/sample", custom_feed_url],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(unsigned.returncode, 0)

            # 3. Tamper 1 character in signed XML body -> MUST REJECT
            tampered_feed = tdir / "tampered.xml"
            tampered_feed.write_text(feed_path.read_text(encoding="utf-8").replace("<channel>", "<channel >", 1), encoding="utf-8")
            bad_xml = subprocess.run(
                ["swift", str(VERIFY_SWIFT), "SampleApp", str(info_path), str(tampered_feed), str(zip_path), "example-owner/sample", custom_feed_url],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_xml.returncode, 0)

            # 4. Tamper 1 byte in ZIP -> MUST REJECT
            zip_path.write_bytes(zip_bytes + b"\x00")
            bad = subprocess.run(
                ["swift", str(VERIFY_SWIFT), "SampleApp", str(info_path), str(feed_path), str(zip_path), "example-owner/sample", custom_feed_url],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)

            # 5. App name with space -> Sparkle percent-encodes URL as Sample%20Editor-1.2.3.zip -> MUST PASS
            spaced_zip = tdir / "Sample Editor-1.2.3.zip"
            with zipfile.ZipFile(spaced_zip, "w") as zf:
                zf.writestr("Sample Editor.app/Contents/Info.plist", b"hello")
            spaced_feed = tdir / "spaced_appcast.xml"
            spaced_swift = tdir / "gen_spaced.swift"
            spaced_swift.write_text(
                f"""import CryptoKit
import Foundation
let priv = Curve25519.Signing.PrivateKey()
let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
let zipData = try Data(contentsOf: URL(fileURLWithPath: "{spaced_zip}"))
let zipSigB64 = try priv.signature(for: zipData).base64EncodedString()
let xmlBody = \"\"\"
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel><item>
    <sparkle:version>42</sparkle:version>
    <sparkle:shortVersionString>1.2.3</sparkle:shortVersionString>
    <sparkle:minimumSystemVersion>15.0</sparkle:minimumSystemVersion>
    <enclosure url="https://github.com/example-owner/sample/releases/download/v1.2.3/Sample%20Editor-1.2.3.zip"
               length="\\(zipData.count)" sparkle:edSignature="\\(zipSigB64)" type="application/octet-stream"/>
  </item></channel>
</rss>
\"\"\"
let bodyData = Data(xmlBody.utf8)
let feedSigB64 = try priv.signature(for: bodyData).base64EncodedString()
let signedXml = xmlBody + "<!-- sparkle-signatures:\\nedSignature: \\(feedSigB64)\\nlength: \\(bodyData.count)\\n-->\\n"
try Data(signedXml.utf8).write(to: URL(fileURLWithPath: "{spaced_feed}"))
print(pubB64)
""",
                encoding="utf-8",
            )
            spaced_pub = subprocess.check_output(["swift", str(spaced_swift)], text=True).strip()
            spaced_info = tdir / "SpacedInfo.plist"
            spaced_info.write_bytes(
                plistlib.dumps({
                    "CFBundleVersion": "42",
                    "CFBundleShortVersionString": "1.2.3",
                    "LSMinimumSystemVersion": "15.0",
                    "SUPublicEDKey": spaced_pub,
                    "SURequireSignedFeed": True,
                    "SUVerifyUpdateBeforeExtraction": True,
                    "SUFeedURL": custom_feed_url,
                })
            )
            ok_sp = subprocess.run(
                ["swift", str(VERIFY_SWIFT), "Sample Editor", str(spaced_info), str(spaced_feed), str(spaced_zip), "example-owner/sample", custom_feed_url],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_sp.returncode, 0, msg=ok_sp.stderr + ok_sp.stdout)


if __name__ == "__main__":
    unittest.main()
