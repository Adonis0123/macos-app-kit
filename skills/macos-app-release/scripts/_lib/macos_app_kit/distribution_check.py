"""Fail-closed Gatekeeper / syspolicy_check assessment and digest-bound evidence verifier."""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from xml.parsers.expat import ExpatError

from .macho_signing import (
    DISABLE_LIBRARY_VALIDATION_KEY,
    SigningError,
    codesign_details,
    is_macho_executable,
    matching_identities,
    read_entitlements,
    resolve_bundled_dylib_links,
)


class DistributionError(RuntimeError):
    """Raised when DMG/app signing, policy assessment, or clean-Mac attestation blocks release."""


class SignedCommunityDMGError(DistributionError):
    """Raised for a self-signed Community Track DMG, which package-dmg must rebuild unsigned (F-23)."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _loads_plist_strict(raw: bytes) -> Any:
    # Check duplicate <key> elements for all XML encodings (UTF-8, BOM UTF-8, UTF-16LE/BE).
    if not raw.startswith(b"bplist"):
        root = ET.fromstring(raw)
        for dict_elem in root.iter("dict"):
            seen: set[str] = set()
            for child in list(dict_elem):
                if child.tag == "key":
                    key_text = child.text or ""
                    if key_text in seen:
                        raise ValueError(f"duplicate plist key: {key_text!r}")
                    seen.add(key_text)
    return plistlib.loads(raw)


def assess_policy_and_gatekeeper(
    policy_proc: subprocess.CompletedProcess[bytes],
    gate_proc: subprocess.CompletedProcess[bytes],
    *,
    community: bool,
) -> tuple[bool, bool]:
    """Evaluate syspolicy_check JSON and spctl plist outputs fail-closed (F-12).

    Returns (gatekeeper_passed, is_community_expected_rejection).
    """
    try:
        report = json.loads(
            policy_proc.stdout.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        if not isinstance(report, dict):
            raise ValueError("expected JSON object")
        issues = report["output"]
        if set(report) != {"output"} or not isinstance(issues, list):
            raise ValueError("unexpected JSON keys")
        errors = [(issue["SyspolicyCheckErrorLevel"], issue["SyspolicyCheckShortError"]) for issue in issues]
        if any(not isinstance(field, str) or not field for pair in errors for field in pair):
            raise ValueError("malformed error entry")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise DistributionError(
            f"Release blocked. Unreadable syspolicy_check result (exit {policy_proc.returncode})."
        ) from exc

    missing_ticket = community and policy_proc.returncode == 70 and errors == [("Fatal", "Notary Ticket Missing")]
    if not missing_ticket and (policy_proc.returncode != 0 or errors):
        detail = ", ".join(message for _, message in errors) or "no findings returned"
        advice = ""
        if any("xprotect" in msg.lower() for _, msg in errors):
            advice = (
                " XProtect did not clear this build. Hold the release and check this same DMG "
                "on a clean Mac using `collect-distribution-evidence.sh`."
            )
        raise DistributionError(
            f"Release blocked. syspolicy_check exited {policy_proc.returncode}: {detail}.{advice}"
        )

    try:
        result = _loads_plist_strict(gate_proc.stdout)
        if not isinstance(result, dict):
            raise ValueError("expected plist dict")
        verdict = result["assessment:verdict"]
        authority = result["assessment:authority"]
        if (
            not isinstance(authority, dict)
            or not isinstance(verdict, bool)
            or type(authority.get("assessment:authority:flags")) is not int
            or not isinstance(result.get("assessment:remote", False), bool)
        ):
            raise ValueError("invalid spctl plist fields")
    except (KeyError, TypeError, ValueError, ET.ParseError, ExpatError, plistlib.InvalidFileException) as exc:
        raise DistributionError(
            f"Release blocked. Unreadable Gatekeeper assessment (exit {gate_proc.returncode})."
        ) from exc

    if "assessment:authority:override" in authority or "assessment:override" in result:
        raise DistributionError("Release blocked. Gatekeeper reported a local override.")

    if gate_proc.returncode == 0 and verdict:
        return True, False

    generic_denial = (
        authority == {"assessment:authority:flags": 0}
        and result.keys() <= {"assessment:verdict", "assessment:authority", "assessment:remote"}
    )
    if missing_ticket and gate_proc.returncode == 3 and not verdict and generic_denial:
        return False, True

    raise DistributionError(f"Release blocked. Gatekeeper did not approve the app (spctl exit {gate_proc.returncode}).")


def load_attestation_evidence(
    path: Path,
    expected_dmg_sha256: str,
    *,
    expected_app_name: str | None = None,
    expected_bundle_id: str | None = None,
    expected_code_resources_sha256: str | None = None,
) -> tuple[subprocess.CompletedProcess[bytes], subprocess.CompletedProcess[bytes], str]:
    """Validate digest- and app-bound evidence.plist captured on a clean Mac (F-13)."""
    if path.is_symlink() or not path.is_file():
        raise DistributionError(f"Release blocked. Distribution evidence not found: {path}")
    try:
        record = _loads_plist_strict(path.read_bytes())
        if not isinstance(record, dict):
            raise ValueError("expected plist dict")
        sha = record["sha256"]
        app_name = record["appName"]
        bundle_id = record["bundleId"]
        cr_sha = record["appCodeResourcesSha256"]
        sip = record["sip"]
        gatekeeper = record["gatekeeper"]
        system = record["system"]
        policy_code = record["policyStatus"]
        policy_raw = record["policy"]
        gate_code = record["gateStatus"]
        gate_raw = record["gate"]
        if (
            not all(isinstance(x, str) and x for x in (sha, app_name, bundle_id, cr_sha, sip, gatekeeper, system))
            or type(policy_code) is not int
            or type(gate_code) is not int
            or not isinstance(policy_raw, bytes)
            or not isinstance(gate_raw, bytes)
        ):
            raise ValueError("type mismatch in evidence plist")
    except (OSError, KeyError, TypeError, ValueError, ET.ParseError, ExpatError, plistlib.InvalidFileException) as exc:
        raise DistributionError("Release blocked. Unreadable distribution evidence.") from exc

    if sha != expected_dmg_sha256:
        raise DistributionError(
            "Release blocked. Evidence SHA-256 does not match this DMG. Re-collect on the clean Mac."
        )
    if expected_app_name is not None and app_name != expected_app_name:
        raise DistributionError(
            f"Release blocked. Evidence appName ({app_name!r}) does not match inspected app ({expected_app_name!r})."
        )
    if expected_bundle_id is not None and bundle_id != expected_bundle_id:
        raise DistributionError(
            f"Release blocked. Evidence bundleId ({bundle_id!r}) does not match inspected app ({expected_bundle_id!r})."
        )
    if expected_code_resources_sha256 is not None and cr_sha != expected_code_resources_sha256:
        raise DistributionError(
            "Release blocked. Evidence app CodeResources SHA-256 does not match the inspected app."
        )
    if sip != "System Integrity Protection status: enabled." or gatekeeper != "assessments enabled":
        raise DistributionError("Release blocked. Evidence was not collected with default SIP and Gatekeeper enabled.")

    return (
        subprocess.CompletedProcess([], policy_code, policy_raw),
        subprocess.CompletedProcess([], gate_code, gate_raw),
        system,
    )


def extract_leaf_certificate(path: Path, *, community: bool) -> bytes:
    with tempfile.TemporaryDirectory(prefix="macos-app-signer-") as folder:
        prefix = Path(folder) / "signer"
        proc = subprocess.run(
            ["codesign", "-dvv", f"--extract-certificates={prefix}", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise DistributionError(f"Release blocked. codesign -dvv failed on {path}: {proc.stderr.strip()}")
        signing = proc.stderr.splitlines()
        leaf = Path(folder) / "signer0"
        if not leaf.is_file() or leaf.stat().st_size == 0:
            raise DistributionError(f"Release blocked. A signing certificate is required for {path.name}.")
        if community and "TeamIdentifier=not set" not in signing:
            raise DistributionError("Release blocked. Expected a self-signed Community Track build. For Developer ID, set MACOS_APP_NOTARIZE=1.")
        if not community and not any(line.startswith("Authority=Developer ID Application:") for line in signing):
            raise DistributionError("Release blocked. Expected a Developer ID Application signature.")
        return leaf.read_bytes()


def check_library_validation_across_bundle(app_root: Path, *, community: bool) -> None:
    """Verify every EXECUTE binary inside .app respects Team ID & library validation invariants (F-05)."""
    for root, dirs, files in os.walk(app_root, followlinks=False):
        rp = Path(root)
        dirs[:] = sorted(d for d in dirs if not (rp / d).is_symlink())
        for name in sorted(files):
            exe = rp / name
            if exe.is_symlink() or not is_macho_executable(exe):
                continue
            _, signing_lines = codesign_details(exe)
            ents = read_entitlements(exe)
            if not community and ents.get(DISABLE_LIBRARY_VALIDATION_KEY) is True:
                raise DistributionError(
                    f"Release blocked. Developer ID binary {exe.relative_to(app_root)} must not carry {DISABLE_LIBRARY_VALIDATION_KEY}."
                )
            hardened = any(line.startswith("CodeDirectory ") and "runtime" in line for line in signing_lines)
            no_team = "TeamIdentifier=not set" in signing_lines
            bundled = resolve_bundled_dylib_links(exe, app_root)
            if bundled and hardened and no_team and ents.get(DISABLE_LIBRARY_VALIDATION_KEY) is not True:
                raise DistributionError(
                    f"Release blocked. {exe.relative_to(app_root)} links bundled libraries {bundled} without Team ID "
                    f"and lacks {DISABLE_LIBRARY_VALIDATION_KEY}."
                )


def _app_identity_fingerprint(app_path: Path) -> tuple[str, str]:
    plist_path = app_path / "Contents" / "Info.plist"
    cr_path = app_path / "Contents" / "_CodeSignature" / "CodeResources"
    if plist_path.is_symlink() or not plist_path.is_file():
        raise DistributionError(f"Release blocked. Missing Info.plist in {app_path}")
    if cr_path.is_symlink() or not cr_path.is_file():
        raise DistributionError(f"Release blocked. Missing CodeResources in {app_path}")
    try:
        info = plistlib.loads(plist_path.read_bytes())
    except (OSError, ExpatError, plistlib.InvalidFileException) as exc:
        raise DistributionError(f"Release blocked. Unreadable Info.plist in {app_path}") from exc
    bundle_id = info.get("CFBundleIdentifier")
    if not isinstance(bundle_id, str) or not bundle_id:
        raise DistributionError(f"Release blocked. Missing CFBundleIdentifier in {app_path}")
    with cr_path.open("rb") as fh:
        cr_sha = hashlib.file_digest(fh, "sha256").hexdigest()
    return bundle_id, cr_sha


def check_app_bundle(
    app_path: Path,
    *,
    community: bool,
    installer_certificate: bytes | None,
    community_identity: str | None = None,
    expected_app: Path | None = None,
    evidence: tuple[subprocess.CompletedProcess[bytes], subprocess.CompletedProcess[bytes], str] | None = None,
    evidence_path: Path | None = None,
    dmg_sha256: str | None = None,
    main_exe_name: str | None = None,
) -> None:
    if app_path.is_symlink() or not app_path.is_dir():
        raise DistributionError(f"Release blocked. Expected a regular .app bundle at {app_path}")
    verify = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", str(app_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if verify.returncode != 0:
        raise DistributionError(f"Release blocked. codesign --verify failed: {verify.stderr.strip()}")
    leaf = extract_leaf_certificate(app_path, community=community)
    if community:
        _require_configured_certificate(app_path, leaf, community_identity)
    elif installer_certificate != leaf:
        raise DistributionError("Release blocked. Different certificates signed the DMG and the app.")
    check_library_validation_across_bundle(app_path, community=community)

    if expected_app is not None:
        compare_rels = ["Contents/Info.plist", "Contents/_CodeSignature/CodeResources"]
        if main_exe_name:
            compare_rels.append(f"Contents/MacOS/{main_exe_name}")
        for rel in compare_rels:
            if subprocess.run(["cmp", "-s", str(app_path / rel), str(expected_app / rel)], timeout=30).returncode != 0:
                raise DistributionError(f"Release blocked. Mounted DMG app differs from built app at {rel}.")

    resolved_evidence = evidence
    if evidence_path is not None:
        if not dmg_sha256:
            raise DistributionError("Release blocked. DMG SHA-256 is required to bind distribution evidence.")
        actual_bundle_id, actual_cr_sha = _app_identity_fingerprint(app_path)
        resolved_evidence = load_attestation_evidence(
            evidence_path,
            dmg_sha256,
            expected_app_name=app_path.name,
            expected_bundle_id=actual_bundle_id,
            expected_code_resources_sha256=actual_cr_sha,
        )

    if resolved_evidence is None:
        status = subprocess.run(["spctl", "--status"], capture_output=True, timeout=15, check=False)
        if status.returncode != 0 or status.stdout.strip() != b"assessments enabled":
            raise DistributionError("Release blocked. Check the installer on a Mac with Gatekeeper enabled.")
        policy_proc = subprocess.run(["syspolicy_check", "distribution", "-j", str(app_path)], capture_output=True, timeout=120)
        gate_proc = subprocess.run(["spctl", "--assess", "--type", "execute", "--raw", str(app_path)], capture_output=True, timeout=120)
    else:
        policy_proc, gate_proc, os_ver = resolved_evidence
        print(f"Using clean-Mac distribution evidence recorded on macOS {os_ver}.")

    gate_ok, _ = assess_policy_and_gatekeeper(policy_proc, gate_proc, community=community)
    if community:
        print("Community Track build only (not notarized by Apple). macOS may show a first-launch prompt.")
        if not gate_ok:
            print("Gatekeeper denied the self-signed build with generic flags=0 (expected for unnotarized builds).")


def _run_probe(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DistributionError(f"Release blocked. Could not run {cmd[0]}: {exc}") from exc


def _require_configured_certificate(app_path: Path, leaf: bytes, identity: str | None) -> None:
    """Pin the app's leaf certificate to the configured identity; the unsigned DMG carries none to compare (F-23)."""
    proc = _run_probe(["security", "find-identity", "-p", "codesigning"])
    expected = matching_identities(identity, proc.stdout) if identity and proc.returncode == 0 else {}
    if not expected:
        raise DistributionError(f"Release blocked. Signing identity {identity!r} is unavailable in the keychain, so the app certificate cannot be checked.")
    if len(expected) > 1:
        raise DistributionError(
            f"Release blocked. Signing identity {identity!r} matches {len(expected)} different certificates "
            f"({', '.join(sorted(expected))}). Set signing.defaultIdentity or MACOS_APP_SIGN_IDENTITY to the SHA-1 of the right one."
        )
    if hashlib.sha1(leaf, usedforsecurity=False).hexdigest() not in expected:
        raise DistributionError(
            f"Release blocked. {app_path.name} is not signed by the configured identity {identity!r}. "
            "Re-run macos-dev.py bundle, then package-dmg."
        )


def _reports_unsigned(path: Path, returncode: int, stderr: str) -> bool:
    """Accept only codesign's exact unsigned report; exit 1 also covers missing files and other errors."""
    return returncode == 1 and stderr.removesuffix("\n") == f"{path}: code object is not signed at all"


def require_unsigned_dmg(dmg: Path) -> None:
    """Block any signature on a Community Track DMG; Gatekeeper then blocks the image itself on open (F-23)."""
    probe = _run_probe(["codesign", "-dvv", str(dmg)])
    if probe.returncode == 0:
        if "Authority=Developer ID Application:" in probe.stderr:
            raise DistributionError(
                f"Release blocked. {dmg.name} is signed with Developer ID but was checked under Community Track rules. "
                "Set MACOS_APP_NOTARIZE=1 (or pass --notarized to check-distribution)."
            )
        raise SignedCommunityDMGError(
            f"Release blocked. {dmg.name} carries a non-Developer ID signature, so macOS blocks the disk image itself on open, "
            "before the app's own first-launch approval (F-23). A Community Track DMG must be unsigned. "
            "Rebuild it with package-dmg, then repeat make-appcast (if you run it separately) and prepare-release. "
            "The DMG SHA-256 changes, so collect clean-Mac evidence.plist again if you use it."
        )
    if not _reports_unsigned(dmg, probe.returncode, probe.stderr):
        raise DistributionError(
            f"Release blocked. Could not confirm the DMG is unsigned (codesign exit {probe.returncode}): {probe.stderr.strip()}"
        )


def check_dmg_distribution(
    dmg: Path,
    *,
    app_name: str,
    community: bool,
    sign_identity: str | None = None,
    expected_app: Path | None = None,
    evidence_path: Path | None = None,
    main_exe_name: str | None = None,
) -> None:
    if dmg.is_symlink() or not dmg.is_file() or dmg.suffix != ".dmg":
        raise DistributionError(f"Expected a regular .dmg file: {dmg}")
    dmg = dmg.resolve()
    dmg_digest: str | None = None
    if evidence_path is not None:
        with dmg.open("rb") as fh:
            dmg_digest = hashlib.file_digest(fh, "sha256").hexdigest()
        # Fail fast on DMG hash, appName, or host security settings before mounting.
        load_attestation_evidence(evidence_path, dmg_digest, expected_app_name=f"{app_name}.app")

    leaf: bytes | None = None
    if community:
        require_unsigned_dmg(dmg)
    else:
        dmg_verify = subprocess.run(
            ["codesign", "--verify", "--strict", "--verbose=2", str(dmg)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if dmg_verify.returncode != 0:
            raise DistributionError(f"Release blocked. DMG codesign --verify failed: {dmg_verify.stderr.strip()}")
        leaf = extract_leaf_certificate(dmg, community=community)
    hdi = subprocess.run(["hdiutil", "verify", str(dmg)], capture_output=True, text=True, check=False)
    if hdi.returncode != 0:
        raise DistributionError(f"Release blocked. hdiutil verify failed: {hdi.stderr.strip()}")

    with tempfile.TemporaryDirectory(prefix="macos-app-dmgcheck-") as mnt:
        mounted = False
        try:
            attach = subprocess.run(
                ["diskutil", "image", "attach", "--readOnly", "--mountOptions", "nobrowse", "--mountPoint", mnt, str(dmg)],
                capture_output=True,
                text=True,
                check=False,
            )
            if attach.returncode != 0:
                raise DistributionError(f"Release blocked. diskutil attach failed: {attach.stderr.strip()}")
            mounted = True
            app_in_dmg = Path(mnt) / f"{app_name}.app"
            check_app_bundle(
                app_in_dmg,
                community=community,
                installer_certificate=leaf,
                community_identity=sign_identity,
                expected_app=expected_app,
                evidence_path=evidence_path,
                dmg_sha256=dmg_digest,
                main_exe_name=main_exe_name,
            )
        finally:
            if mounted:
                subprocess.run(["diskutil", "eject", mnt], capture_output=True, check=False)
