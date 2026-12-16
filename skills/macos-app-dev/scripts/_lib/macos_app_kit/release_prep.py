"""Apple notarization wrapper, Sparkle EdDSA appcast signer, Cask renderer, and release prep."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Iterable, NamedTuple

from .bundle import app_output_path
from .config import resolve_env, resolve_inside_repo
from .distribution_check import check_dmg_distribution
from .dmg_packager import promote_files_atomically
from .install_dev import designated_requirement
from .macho_signing import codesign_details, is_developer_id_identity, scan_bundle_leaked_paths


class ReleaseError(RuntimeError):
    """Raised when notarization, appcast signing, continuity check, or staging fails."""


class _DeltaBase(NamedTuple):
    archive: Path
    build: str


def _parse_semver(tag: str) -> tuple[int, int, int]:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ReleaseError(f"Release tag {tag!r} must match vX.Y.Z")
    parts = tag[1:].split(".")
    return int(parts[0]), int(parts[1]), int(parts[2])


def _digest_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def notarize_item(item: Path) -> None:
    """Notarize and staple a Developer ID `.app` or `.dmg`."""
    if item.is_symlink() or not item.exists():
        raise ReleaseError(f"Missing item for notarization: {item}")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(item)], check=True)
    stderr, _ = codesign_details(item)
    if not any(line.startswith("Authority=Developer ID Application:") for line in stderr.splitlines()):
        raise ReleaseError("Apple notarization requires a Developer ID Application signature.")

    key_b64 = os.environ.get("NOTARY_KEY_BASE64")
    key_id = os.environ.get("NOTARY_KEY_ID")
    issuer = os.environ.get("NOTARY_ISSUER")
    if not (key_b64 and key_id and issuer):
        raise ReleaseError("Missing NOTARY_KEY_BASE64, NOTARY_KEY_ID, or NOTARY_ISSUER")

    with tempfile.TemporaryDirectory(prefix="macos-app-notary-") as tmp:
        tmp_dir = Path(tmp)
        key_file = tmp_dir / "AuthKey.p8"
        key_file.write_bytes(base64.b64decode(key_b64))
        os.chmod(key_file, 0o600)

        if item.suffix == ".app":
            payload = tmp_dir / f"{item.stem}.zip"
            subprocess.run(["ditto", "-c", "-k", "--keepParent", str(item), str(payload)], check=True)
        elif item.suffix == ".dmg":
            payload = item
        else:
            raise ReleaseError(f"Unsupported notarization artifact (expected .app or .dmg): {item}")

        result_json = subprocess.check_output(
            [
                "xcrun",
                "notarytool",
                "submit",
                str(payload),
                "--wait",
                "--timeout",
                "15m",
                "--output-format",
                "json",
                "--key",
                str(key_file),
                "--key-id",
                key_id,
                "--issuer",
                issuer,
            ],
            text=True,
        )
        status = json.loads(result_json).get("status")
        if status != "Accepted":
            raise ReleaseError(f"Apple notarization did not accept {item.name} (status={status!r}).")

    subprocess.run(["xcrun", "stapler", "staple", str(item)], check=True)
    subprocess.run(["xcrun", "stapler", "validate", str(item)], check=True)


def make_appcast(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    verify_swift_path: Path,
    build_dir: Path | None = None,
    stage_dir: Path | None = None,
    account: str | None = None,
    private_key_stdin: str | None = None,
    zip_path_override: Path | None = None,
    previous: _DeltaBase | None = None,
) -> Path:
    """Sign Sparkle appcast.xml via Keychain account or stdin and verify via Curve25519 (F-14)."""
    if not cfg["updates"]["enabled"]:
        raise ReleaseError("updates.enabled is false in .agents/macos-app.json")

    repo_real = repo_root.resolve()
    out_build = build_dir if build_dir is not None else repo_real / "build"
    app_path = app_output_path(cfg, out_build)
    plist_path = app_path / "Contents" / "Info.plist"
    info = plistlib.loads(plist_path.read_bytes())
    app_name = cfg["app"]["name"]
    version = str(info.get("CFBundleShortVersionString", ""))
    release_repo = resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"]
    expected_feed_url = cfg["updates"]["feedUrlTemplate"].replace("{repository}", release_repo)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ReleaseError(f"Three-part release version required for appcast (got {version!r})")

    zip_name = f"{app_name}-{version}.zip"
    zip_path = zip_path_override if zip_path_override is not None else (out_build / zip_name)
    sparkle_bin = resolve_inside_repo(repo_real, cfg["updates"]["sparkleBinDir"], "updates.sparkleBinDir")
    gen_appcast = sparkle_bin / "generate_appcast"
    sign_update = sparkle_bin / "sign_update"
    if not zip_path.is_file() or not gen_appcast.is_file() or not sign_update.is_file():
        raise ReleaseError(f"Missing {zip_path} or Sparkle CLI binaries under {sparkle_bin}")

    target_output = (stage_dir / "appcast.xml") if stage_dir is not None else (out_build / "appcast.xml")
    if target_output.is_symlink() or target_output.is_dir():
        raise ReleaseError(f"Invalid appcast destination: {target_output}")

    if account:
        sign_flags = ["--account", account]
        key_bytes = None
    elif private_key_stdin and private_key_stdin.strip():
        sign_flags = ["--ed-key-file", "-"]
        key_bytes = private_key_stdin.strip().encode("utf-8")
    elif cfg["updates"].get("account"):
        sign_flags = ["--account", cfg["updates"]["account"]]
        key_bytes = None
    else:
        raise ReleaseError("Supply Sparkle --account or pipe private key via stdin (F-14)")

    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_path)], check=True)
    main_exe = cfg["build"]["mainExecutable"]["name"]
    with zipfile.ZipFile(zip_path) as zf:
        for rel in ("Contents/Info.plist", f"Contents/MacOS/{main_exe}", "Contents/_CodeSignature/CodeResources"):
            arc = f"{app_name}.app/{rel}"
            if zf.read(arc) != (app_path / rel).read_bytes():
                raise ReleaseError(f"ZIP contents differ from current signed build at {rel}")

    with tempfile.TemporaryDirectory(prefix=".appcast-", dir=target_output.parent) as tmp:
        feed_tmp = Path(tmp)
        # prepare_release supplies an already checked base and a frozen candidate ZIP.
        if cfg["updates"].get("deltaUpdates") and zip_path_override is None:
            previous = _check_previous_release_continuity(
                cfg, repo=release_repo, tag=f"v{version}", current_info=info,
                current_app=app_path, allow_cert_migration=False,
                delta_dir=feed_tmp / "base", verify_swift_path=verify_swift_path,
            )
        delta_flags = ["--maximum-deltas", "0"]
        if previous is not None:
            shutil.copyfile(previous.archive, feed_tmp / previous.archive.name)
            delta_flags = ["--versions", str(info["CFBundleVersion"]), "--maximum-deltas", "1"]
        shutil.copy2(zip_path, feed_tmp / zip_name)
        subprocess.run(
            [
                str(gen_appcast),
                *sign_flags,
                *delta_flags,
                "--download-url-prefix",
                f"https://github.com/{release_repo}/releases/download/v{version}/",
                "--link",
                f"https://github.com/{release_repo}",
                "-o",
                str(feed_tmp / "appcast.xml"),
                str(feed_tmp),
            ],
            input=key_bytes,
            check=True,
        )
        subprocess.run(
            [str(sign_update), "--verify", *sign_flags, str(feed_tmp / "appcast.xml")],
            input=key_bytes,
            check=True,
        )
        subprocess.run(
            [
                "swift",
                str(verify_swift_path),
                app_name,
                str(plist_path),
                str(feed_tmp / "appcast.xml"),
                str(zip_path),
                release_repo,
                expected_feed_url,
                *([previous.build] if previous else []),
            ],
            check=True,
        )
        generated = feed_tmp / "appcast.xml"
        delta = _verified_delta(cfg, generated, previous, app_path, sparkle_bin)
        if delta:
            _promote_atomically([delta, generated], target_output.parent)
        else:
            generated.replace(target_output)

    return target_output


def _verified_delta(
    cfg: dict[str, Any], feed: Path, previous: _DeltaBase | None, app: Path, sparkle_bin: Path
) -> Path | None:
    """Use only the patch referenced by the verified feed, never a stale file from build/."""
    if previous is None or ET.parse(feed).find("./channel/item/{*}deltas/enclosure") is None:
        return None
    with tempfile.TemporaryDirectory(prefix="macos-app-apply-") as tmp:
        source = Path(tmp) / "source"
        restored = Path(tmp) / app.name
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        delta = feed.parent / f"{app.stem}{info['CFBundleVersion']}-{previous.build}.delta"
        subprocess.run(["ditto", "-x", "-k", previous.archive, source], check=True)
        subprocess.run([sparkle_bin / "BinaryDelta", "apply", source / app.name, restored, delta], check=True)
        _verify_app_copy(cfg, restored, app, delta)
    return delta


def render_homebrew_cask(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    dmg_path: Path,
    templates_dir: Path,
    notarized: bool,
) -> str:
    """Render Homebrew Cask formula with livecheck & Community Gatekeeper caveats when unnotarized."""
    app_name = cfg["app"]["name"]
    cask_cfg = cfg["packaging"]["homebrewCask"]
    repo = resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"]
    match = re.fullmatch(rf"{re.escape(app_name)}-(\d+\.\d+\.\d+)\.dmg", dmg_path.name)
    if not match:
        raise ReleaseError(f"Expected versioned DMG {app_name}-X.Y.Z.dmg (got {dmg_path.name})")
    version = match.group(1)
    sha256 = _digest_sha256(dmg_path)

    tmpl_path = (
        resolve_inside_repo(repo_root, cask_cfg["template"], "packaging.homebrewCask.template")
        if cask_cfg.get("template")
        else templates_dir / "homebrew-cask.rb.tmpl"
    )
    text = tmpl_path.read_text(encoding="utf-8")

    if cfg["updates"]["enabled"]:
        feed_url = cfg["updates"]["feedUrlTemplate"].replace("{repository}", repo)
        livecheck = (
            "  livecheck do\n"
            f'    url "{feed_url}"\n'
            "    strategy :sparkle, &:short_version\n"
            "  end\n\n"
            "  auto_updates true\n"
        )
    else:
        livecheck = ""

    if notarized:
        caveats = ""
    else:
        caveats = (
            "\n  caveats <<~EOS\n"
            f"    This community build uses {app_name}'s own signature and has no Apple notarization.\n"
            "    Verify the source and follow Apple's support guide only if you trust this copy:\n"
            "    https://support.apple.com/en-us/102445\n"
            "  EOS\n"
        )

    return (
        text.replace("__TOKEN__", cask_cfg["token"])
        .replace("__VERSION__", version)
        .replace("__SHA256__", sha256)
        .replace("__REPOSITORY__", repo)
        .replace("__APP_NAME__", app_name)
        .replace("__BUNDLE_ID__", cfg["app"]["bundleId"])
        .replace("__DESC__", cask_cfg["desc"])
        .replace("__HOMEPAGE__", cask_cfg["homepage"])
        .replace("__DEPENDS_ON_MACOS__", cask_cfg["dependsOnMacOS"])
        .replace("__LIVECHECK_BLOCK__", livecheck)
        .replace("__CAVEATS_BLOCK__", caveats)
    )


def render_release_notes(
    cfg: dict[str, Any],
    repo: str,
    tag: str,
    dmg_bytes: int,
    notarized: bool,
    *,
    built_min_os: str | None = None,
    built_archs: list[str] | None = None,
    dmg_sha256: str | None = None,
) -> str:
    app_name = cfg["app"]["name"]
    min_os = built_min_os or cfg["app"]["minMacOS"]
    archs_label = " & ".join(built_archs or cfg["app"]["archs"])
    size_mb = f"{dmg_bytes / 1_000_000:.1f} MB"
    assets = f"https://github.com/{repo}/releases/download/{tag}"
    guide_name = cfg["packaging"]["dmg"]["guideName"]
    sha_line_en = f"`{dmg_sha256}`\n\n" if dmg_sha256 else ""
    sha_line_zh = f"安装包 SHA-256：`{dmg_sha256}`\n\n" if dmg_sha256 else ""

    if notarized:
        en_body = (
            "Signed with Developer ID and notarized by Apple.\n\n"
            f"1. Open **{app_name}.dmg**, drag **{app_name}** into **Applications**, eject the disk image, and launch it from Applications.\n\n"
        )
        zh_body = (
            "已通过 Developer ID 签名与 Apple 公证。\n\n"
            f"1. 打开 **{app_name}.dmg**，把 **{app_name}** 拖进「应用程序」并推出磁盘映像后再打开。\n"
        )
    else:
        include_guide = cfg["packaging"]["dmg"]["includeOfflineGuide"]
        en_guide_hint = (
            f" (need help verifying without Terminal? Open **`{guide_name}`** inside the DMG to drag-and-drop verify SHA-256 offline)"
            if include_guide
            else ""
        )
        zh_guide_hint = (
            f"（不想开终端核对校验值？双击 DMG 里的 **`{guide_name}`**，把安装包拖进去即可离线校验）"
            if include_guide
            else ""
        )
        en_body = (
            f"**Free Community build.** {app_name} is self-signed without Apple Developer Program membership ($99/yr, which includes notarization). "
            "If macOS says it cannot verify the app, that only means Apple has not inspected it — not that malware was found.\n\n"
            + (f"DMG SHA-256: {sha_line_en}" if sha_line_en else "")
            + f"1. Open **{app_name}.dmg** and drag **{app_name}** into **Applications**{en_guide_hint}.\n"
            + f"2. When macOS prompts on first launch, click **Done** (do not click *Move to Trash*).\n"
            + f"3. Open **System Settings -> Privacy & Security**, scroll down to **Security**, and click **Open Anyway** next to **{app_name}** ([Apple official guide](https://support.apple.com/en-us/102445)).\n\n"
            + "Stop immediately and delete the file if macOS warns that the file is damaged or contains malware.\n\n"
        )
        zh_body = (
            f"**免费社区自签版**未加入 Apple Developer Program（每年 $99 会员费含公证能力）。首次打开若提示「无法验证」，仅表示 Apple 未检查过此文件，**不是**发现恶意软件。\n\n"
            + sha_line_zh
            + f"1. 打开 **{app_name}.dmg**，把 **{app_name}** 拖进「应用程序」并推出磁盘映像{zh_guide_hint}。\n"
            + "2. 首次打开弹窗点 **「完成」**（不要点「移到废纸篓」）。\n"
            + f"3. 打开 **「系统设置 → 隐私与安全性」**，滚到底部「安全性」，点 **{app_name}** 旁的 **「仍要打开」**（只需一次，详见 [Apple 官方说明](https://support.apple.com/en-us/102445)）。\n\n"
            + "如果系统提示文件已损坏、包含恶意软件或校验值不一致，请立即停止并删除文件。\n"
        )

    return (
        f"## [Download {app_name}.dmg · 下载 Mac 版]({assets}/{app_name}.dmg)\n\n"
        f"**macOS {min_os}+ · {archs_label} · {size_mb}** · [SHA-256]({assets}/SHA256SUMS.txt)\n\n"
        f"{en_body}"
        "---\n\n"
        f"**macOS {min_os}+ · {archs_label} · {size_mb}** · [安装包校验值]({assets}/SHA256SUMS.txt)\n\n"
        f"{zh_body}"
    )


def _check_previous_release_continuity(
    cfg: dict[str, Any],
    *,
    repo: str,
    tag: str,
    current_info: dict[str, Any],
    current_app: Path,
    allow_cert_migration: bool,
    delta_dir: Path | None = None,
    verify_swift_path: Path | None = None,
) -> _DeltaBase | None:
    count_raw = subprocess.check_output(
        ["gh", "release", "list", "--repo", repo, "--exclude-drafts", "--exclude-pre-releases", "--limit", "1", "--json", "tagName", "--jq", "length"],
        text=True,
    ).strip()
    if count_raw == "0":
        return

    previous_tag = subprocess.check_output(
        ["gh", "release", "view", "--repo", repo, "--json", "tagName", "--jq", ".tagName"],
        text=True,
    ).strip()
    if _parse_semver(previous_tag) >= _parse_semver(tag):
        raise ReleaseError(f"New tag {tag} must be strictly greater than latest release {previous_tag}")

    app_name = cfg["app"]["name"]
    main_exe = cfg["build"]["mainExecutable"]["name"]
    info_member = f"{app_name}.app/Contents/Info.plist"
    exe_member = f"{app_name}.app/Contents/MacOS/{main_exe}"

    with ExitStack() as stack:
        if delta_dir is None:
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="macos-app-prev-"))
        else:
            delta_dir.mkdir()
            tmp = str(delta_dir)
        zip_name = f"{app_name}-{previous_tag[1:]}.zip"
        subprocess.run(
            ["gh", "release", "download", previous_tag, "--repo", repo, "--pattern", zip_name,
             *(["--pattern", "appcast.xml"] if delta_dir else []), "--dir", tmp],
            check=True,
        )
        with zipfile.ZipFile(Path(tmp) / zip_name) as zf:
            if zf.getinfo(info_member).file_size >= 1024 * 1024:
                raise ReleaseError("Previous Info.plist exceeds 1 MiB safety bound")
            old_info = plistlib.loads(zf.read(info_member))
            if zf.getinfo(exe_member).file_size > 256 * 1024 * 1024:
                raise ReleaseError("Previous executable exceeds 256 MiB safety bound")
            prev_bin = Path(tmp) / "previous-bin"
            prev_bin.write_bytes(zf.read(exe_member))
            prev_req = designated_requirement(prev_bin)
            curr_req = designated_requirement(current_app / "Contents" / "MacOS" / main_exe)
            if not allow_cert_migration:
                if not prev_req or not curr_req:
                    raise ReleaseError(
                        "Could not read Designated Requirement from previous or current executable; "
                        "refusing signing continuity check."
                    )
                if prev_req != curr_req:
                    raise ReleaseError(
                        "App signing identity changed since previous release. Plan a certificate migration or pass --allow-cert-migration."
                    )

    if old_info.get("CFBundleShortVersionString") != previous_tag[1:]:
        raise ReleaseError("Previous archive version mismatch")
    if int(old_info["CFBundleVersion"]) >= int(current_info["CFBundleVersion"]):
        raise ReleaseError("CFBundleVersion must strictly increase relative to previous release")
    if old_info.get("CFBundleIdentifier") != current_info.get("CFBundleIdentifier"):
        raise ReleaseError("CFBundleIdentifier changed relative to previous release")
    if cfg["updates"]["enabled"]:
        for key in ("SUPublicEDKey", "SUFeedURL"):
            if old_info.get(key) != current_info.get(key):
                raise ReleaseError(f"{key} differs from latest release; update channel continuity broken.")
    if delta_dir is None:
        return None
    if not verify_swift_path or not all(re.fullmatch(r"[0-9]+", info["CFBundleVersion"]) for info in (old_info, current_info)):
        raise ReleaseError("Delta updates require a verifier and numeric build numbers")
    # Verify the previous ZIP against the same public key before an archiver opens its bundle.
    previous_plist = delta_dir / "Info.plist"
    previous_plist.write_bytes(plistlib.dumps(old_info))
    archive = delta_dir / zip_name
    subprocess.run([
        "swift", verify_swift_path, app_name, previous_plist, delta_dir / "appcast.xml", archive, repo,
        current_info["SUFeedURL"], "--archive-only",
    ], check=True)
    return _DeltaBase(archive, old_info["CFBundleVersion"])


def _verify_app_copy(cfg: dict[str, Any], extracted_app: Path, app_path: Path, archive: Path) -> None:
    kind = "Release ZIP" if archive.suffix == ".zip" else "Delta"
    if extracted_app.is_symlink() or not extracted_app.is_dir():
        raise ReleaseError(f"{kind} {archive.name} does not contain expected bundle {app_path.name}")
    ver = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", str(extracted_app)],
        capture_output=True, text=True, check=False,
    )
    if ver.returncode != 0:
        raise ReleaseError(f"{kind} bundle signature verification failed: {ver.stderr.strip()}")
    main_exe = cfg["build"]["mainExecutable"]["name"]
    for rel in ("Contents/Info.plist", f"Contents/MacOS/{main_exe}", "Contents/_CodeSignature/CodeResources"):
        ext_file = extracted_app / rel
        if ext_file.is_symlink() or not ext_file.is_file():
            raise ReleaseError(f"{kind} missing expected file: {extracted_app.name}/{rel}")
        if ext_file.read_bytes() != (app_path / rel).read_bytes():
            raise ReleaseError(f"{kind} differs from current signed build at {rel}")


def _verify_release_zip(cfg: dict[str, Any], repo_root: Path, zip_path: Path, app_path: Path) -> None:
    app_name = cfg["app"]["name"]
    with tempfile.TemporaryDirectory(prefix="macos-app-zipscan-") as tmp:
        ext = subprocess.run(["ditto", "-x", "-k", str(zip_path), tmp], capture_output=True, text=True, check=False)
        if ext.returncode != 0:
            raise ReleaseError(f"Failed to extract release ZIP {zip_path.name}: {ext.stderr.strip()}")
        extracted_app = Path(tmp) / f"{app_name}.app"
        _verify_app_copy(cfg, extracted_app, app_path, zip_path)
        if cfg["signing"]["rejectLeakedPaths"]:
            forbidden = [
                str(repo_root.resolve()),
                str(Path.home()),
                os.environ.get("CARGO_HOME", ""),
                os.environ.get("RUSTUP_HOME", ""),
            ]
            leaks = scan_bundle_leaked_paths(extracted_app, forbidden)
            if leaks:
                raise ReleaseError(f"Release ZIP leaks local paths: {leaks}")


def _built_binary_archs(app_path: Path, main_exe: str) -> list[str]:
    exe = app_path / "Contents" / "MacOS" / main_exe
    proc = subprocess.run(["lipo", "-archs", str(exe)], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ReleaseError(f"Could not determine architectures of built binary {exe}: {proc.stderr.strip()}")
    found = proc.stdout.split()
    ordered = [a for a in ("arm64", "x86_64") if a in found]
    for a in found:
        if a not in ordered:
            ordered.append(a)
    return ordered


def _promote_atomically(outputs: Iterable[Path], build_dir: Path) -> None:
    promote_files_atomically([(src, build_dir / src.name) for src in outputs])


def prepare_release(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    tag: str,
    templates_dir: Path,
    verify_swift_path: Path,
    build_dir: Path | None = None,
    community_account: str | None = None,
    evidence_path: Path | None = None,
    allow_cert_migration: bool = False,
    skip_github_checks: bool = False,
) -> Path:
    """Validate release continuity, check DMG & ZIP, render notes/cask/feed, and promote atomically."""
    _parse_semver(tag)
    repo_real = repo_root.resolve()
    out_build = build_dir if build_dir is not None else repo_real / "build"
    if out_build.is_symlink():
        raise ReleaseError("Refusing symlinked build directory")

    notarized = resolve_env(cfg, "NOTARIZE") == "1"
    if notarized and community_account is not None:
        raise ReleaseError("Developer ID releases cannot use a community signing account")

    release_repo = resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"]
    app_name = cfg["app"]["name"]
    app_path = app_output_path(cfg, out_build)
    info = plistlib.loads((app_path / "Contents" / "Info.plist").read_bytes())
    if info.get("CFBundleShortVersionString") != tag[1:]:
        raise ReleaseError(f"Tag {tag} does not match app Info.plist version {info.get('CFBundleShortVersionString')!r}")

    expected_feed = cfg["updates"]["feedUrlTemplate"].replace("{repository}", release_repo)
    if cfg["updates"]["enabled"]:
        if info.get("SUFeedURL") != expected_feed:
            raise ReleaseError(f"SUFeedURL {info.get('SUFeedURL')!r} does not match expected {expected_feed!r}")

    dmg = out_build / f"{app_name}-{tag[1:]}.dmg"
    archive = out_build / f"{app_name}-{tag[1:]}.zip"
    for p in (dmg, archive):
        if p.is_symlink() or not p.is_file():
            raise ReleaseError(f"Missing or invalid release artifact: {p}")

    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_path)], check=True)
    built_min_os = str(info.get("LSMinimumSystemVersion") or cfg["app"]["minMacOS"])
    built_archs = _built_binary_archs(app_path, cfg["build"]["mainExecutable"]["name"])

    with tempfile.TemporaryDirectory(dir=out_build, prefix=".release-") as folder:
        stage = Path(folder)
        candidate_dmg = stage / dmg.name
        candidate_zip = stage / archive.name
        shutil.copyfile(dmg, candidate_dmg)
        shutil.copyfile(archive, candidate_zip)
        # Bind verification, appcast signing/checking, SHA256SUMS, and atomic promotion to ONE staged ZIP copy.
        _verify_release_zip(cfg, repo_real, candidate_zip, app_path)
        ev_str = resolve_env(cfg, "DISTRIBUTION_EVIDENCE")
        ev = evidence_path or (Path(ev_str) if ev_str else None)
        check_dmg_distribution(
            candidate_dmg,
            app_name=app_name,
            community=not notarized,
            expected_app=app_path,
            evidence_path=ev,
            main_exe_name=cfg["build"]["mainExecutable"]["name"],
        )
        if notarized:
            for item in (app_path, candidate_dmg):
                subprocess.run(["xcrun", "stapler", "validate", str(item)], check=True)

        previous = None
        if not skip_github_checks:
            remote_raw = subprocess.check_output(
                ["gh", "repo", "view", release_repo, "--json", "nameWithOwner,visibility"],
                text=True,
            )
            remote = json.loads(remote_raw)
            if remote.get("visibility") != "PUBLIC":
                raise ReleaseError("Release feed requires a PUBLIC GitHub repository")
            if remote.get("nameWithOwner") != release_repo:
                raise ReleaseError(f"Use canonical GitHub casing {remote.get('nameWithOwner')!r}")
            use_delta = cfg["updates"]["enabled"] and cfg["updates"].get("deltaUpdates") and not allow_cert_migration
            previous = _check_previous_release_continuity(
                cfg,
                repo=release_repo,
                tag=tag,
                current_info=info,
                current_app=app_path,
                allow_cert_migration=allow_cert_migration,
                delta_dir=stage / "base" if use_delta else None,
                verify_swift_path=verify_swift_path,
            )

        staged_outputs: list[Path] = [candidate_zip]
        if cfg["packaging"]["homebrewCask"]["enabled"]:
            cask = stage / f"{cfg['packaging']['homebrewCask']['token']}.rb"
            cask.write_text(
                render_homebrew_cask(cfg, repo_real, dmg_path=candidate_dmg, templates_dir=templates_dir, notarized=notarized),
                encoding="utf-8",
            )
            subprocess.run(["ruby", "-c", str(cask)], capture_output=True, check=True)
            staged_outputs.append(cask)

        stable_dmg = candidate_dmg.rename(stage / f"{app_name}.dmg")
        staged_outputs.append(stable_dmg)
        stable_dmg_sha = _digest_sha256(stable_dmg)

        notes = stage / "release-notes.md"
        notes.write_text(
            render_release_notes(
                cfg,
                release_repo,
                tag,
                stable_dmg.stat().st_size,
                notarized,
                built_min_os=built_min_os,
                built_archs=built_archs,
                dmg_sha256=stable_dmg_sha,
            ),
            encoding="utf-8",
        )
        staged_outputs.append(notes)

        if cfg["updates"]["enabled"]:
            delta = None
            if community_account is not None:
                feed = make_appcast(
                    cfg,
                    repo_real,
                    verify_swift_path=verify_swift_path,
                    build_dir=out_build,
                    stage_dir=stage,
                    account=community_account,
                    zip_path_override=candidate_zip,
                    previous=previous,
                )
                if previous is not None:
                    generated = stage / f"{app_name}{info['CFBundleVersion']}-{previous.build}.delta"
                    if generated.is_file():
                        delta = generated
            else:
                existing_feed = out_build / "appcast.xml"
                if existing_feed.is_symlink() or not existing_feed.is_file() or existing_feed.stat().st_size == 0:
                    raise ReleaseError("Missing or invalid appcast.xml")
                feed = stage / "appcast.xml"
                shutil.copyfile(existing_feed, feed)
                if previous is not None:
                    patch = out_build / f"{app_name}{info['CFBundleVersion']}-{previous.build}.delta"
                    if patch.is_file() and not patch.is_symlink():
                        shutil.copyfile(patch, stage / patch.name)
                ver_feed = subprocess.run(
                    [
                        "swift",
                        str(verify_swift_path),
                        app_name,
                        str(app_path / "Contents" / "Info.plist"),
                        str(feed),
                        str(candidate_zip),
                        release_repo,
                        expected_feed,
                        *([previous.build] if previous else []),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if ver_feed.returncode != 0:
                    raise ReleaseError(
                        f"Existing appcast.xml failed consistency/signature verification: "
                        f"{ver_feed.stderr.strip() or ver_feed.stdout.strip()}"
                    )
                if previous is not None:
                    sparkle_bin = resolve_inside_repo(repo_real, cfg["updates"]["sparkleBinDir"], "updates.sparkleBinDir")
                    delta = _verified_delta(cfg, feed, previous, app_path, sparkle_bin)
            if feed.is_symlink() or not feed.is_file() or feed.stat().st_size == 0:
                raise ReleaseError("Missing or invalid appcast.xml")
            if delta is not None:
                staged_outputs.append(delta)
            staged_outputs.append(feed)

        checksums = stage / "SHA256SUMS.txt"
        checksum_targets = [stable_dmg, candidate_zip, *[p for p in staged_outputs if p.suffix in {".xml", ".rb", ".delta"}]]
        checksums.write_text("".join(f"{_digest_sha256(p)}  {p.name}\n" for p in checksum_targets), encoding="utf-8")
        staged_outputs.append(checksums)

        _promote_atomically([p for p in staged_outputs if p.parent == stage], out_build)

    return out_build
