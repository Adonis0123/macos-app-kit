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
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Iterable, NamedTuple

from .bundle import app_output_path
from .config import resolve_env, resolve_inside_repo
from .distribution_check import check_dmg_distribution, require_unsigned_dmg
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
        en_guide_hint = f" See **`{guide_name}`** inside the open disk image for offline help." if include_guide else ""
        zh_guide_hint = f"打开镜像后，可查看里面的 **`{guide_name}`** 获取离线帮助。" if include_guide else ""
        en_body = (
            f"**Free Community build.** {app_name} is self-signed and not notarized by Apple. "
            "On macOS 15 and later, you need to approve the app at first launch. Depending on the macOS version, the disk image may be blocked too.\n\n"
            "Download the DMG directly from this release page in **Safari or Chrome**. "
            "Avoid saving it in sandboxed Mac App Store versions of Feishu or WeChat. "
            "They may set quarantine flag `0x0004`, which can block opening even after **Open Anyway**. "
            "For `-10810` or `Operation not permitted`, download again in your browser.\n\n"
            f'Before opening, run `shasum -a 256 "$HOME/Downloads/{app_name}.dmg"` and compare the result with '
            "the DMG entry in `SHA256SUMS.txt`. **Stop and delete the file** if the checksum differs "
            "or macOS reports damage or malware.\n\n"
            + (f"DMG SHA-256: {sha_line_en}" if sha_line_en else "")
            + f"1. Open **{app_name}.dmg**, drag **{app_name}.app** to **Applications**, then eject the disk image.{en_guide_hint}\n"
            + f"2. Launch **{app_name}.app** from Applications. When macOS says it cannot verify the app, click **Done**. "
            "If you trust the source and the checksum matches, open **System Settings → Privacy & Security**, scroll to **Security**, "
            f"click **Open Anyway** next to **{app_name}** and confirm. If macOS blocks the disk image too, approve it the same way. "
            "[Apple’s guide](https://support.apple.com/en-us/102445)\n\n"
        )
        zh_body = (
            f"**免费社区自签版**。{app_name} 未经 Apple 公证。在 macOS 15 及以上版本，首次启动需要手动放行；视系统版本而定，安装包也可能被拦截。\n\n"
            "请用 **Safari 或 Chrome** 从本发布页直接下载 DMG。不要在 Mac App Store 版飞书、微信等沙盒聊天应用内保存安装包。"
            "如果沙盒给文件加了 `0x0004` 隔离标记，点「仍要打开」后仍可能报 `-10810` 或 `Operation not permitted`。"
            "遇到这种情况，请用浏览器重新下载。\n\n"
            f'打开前，在终端运行 `shasum -a 256 "$HOME/Downloads/{app_name}.dmg"`，'
            "将结果与 `SHA256SUMS.txt` 中该安装包的 SHA-256 逐位比对。校验值不符、系统提示文件已损坏或含恶意软件时，**请停止安装并删除文件**。\n\n"
            + sha_line_zh
            + f"1. 打开 **{app_name}.dmg**，把 **{app_name}.app** 拖进「应用程序」，再推出磁盘映像。{zh_guide_hint}\n"
            + f"2. 从「应用程序」启动 **{app_name}.app**。系统提示「无法验证」时，先点「完成」。确认来源可信且校验值一致后，"
            f"打开「系统设置 → 隐私与安全性」，向下滚动到「安全性」，点 **{app_name}** 旁的「仍要打开」并确认。"
            "若系统连安装包也拦截，用同样的方法放行。[Apple 官方说明](https://support.apple.com/zh-cn/102445)\n"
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
    previous_tag_out: list[str | None] | None = None,
) -> _DeltaBase | None:
    count_raw = subprocess.check_output(
        ["gh", "release", "list", "--repo", repo, "--exclude-drafts", "--exclude-pre-releases", "--limit", "1", "--json", "tagName", "--jq", "length"],
        text=True,
    ).strip()
    if count_raw == "0":
        if previous_tag_out is not None:
            previous_tag_out.append(None)
        return None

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
    if previous_tag_out is not None:
        previous_tag_out.append(previous_tag)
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


def _read_git_head_and_clean(repo_real: Path) -> tuple[str | None, bool]:
    """Return (HEAD sha or None if not a git repo, working tree clean flag)."""
    head_proc = subprocess.run(
        ["git", "-C", str(repo_real), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if head_proc.returncode != 0 or not head_proc.stdout.strip():
        return None, False
    head_sha = head_proc.stdout.strip()
    status_proc = subprocess.run(
        ["git", "-C", str(repo_real), "status", "--porcelain", "--untracked-files=normal"],
        capture_output=True,
        text=True,
        check=False,
    )
    is_clean = status_proc.returncode == 0 and not status_proc.stdout.strip()
    return head_sha, is_clean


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
    out_build = _anchor_raw_path_no_symlink(build_dir, "build directory") if build_dir is not None else (repo_real / "build")
    if out_build.is_symlink():
        raise ReleaseError("Refusing symlinked build directory")

    initial_commit, initial_clean = _read_git_head_and_clean(repo_real)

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
            sign_identity=resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"],
            expected_app=app_path,
            evidence_path=ev,
            main_exe_name=cfg["build"]["mainExecutable"]["name"],
        )
        if notarized:
            for item in (app_path, candidate_dmg):
                subprocess.run(["xcrun", "stapler", "validate", str(item)], check=True)

        previous = None
        previous_latest_tag: str | None = None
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
            prev_tag_box: list[str | None] = []
            previous = _check_previous_release_continuity(
                cfg,
                repo=release_repo,
                tag=tag,
                current_info=info,
                current_app=app_path,
                allow_cert_migration=allow_cert_migration,
                delta_dir=stage / "base" if use_delta else None,
                verify_swift_path=verify_swift_path,
                previous_tag_out=prev_tag_box,
            )
            previous_latest_tag = prev_tag_box[0] if prev_tag_box else None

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

        final_commit, final_clean = _read_git_head_and_clean(repo_real)
        if initial_commit is not None and final_commit != initial_commit:
            raise ReleaseError(
                f"Git HEAD changed during prepare-release ({initial_commit[:12]} -> "
                f"{final_commit[:12] if final_commit else 'missing'}). Re-run prepare-release on a stable commit."
            )
        provenance_path = stage / STAGING_PROVENANCE_FILENAME
        provenance = {
            "schemaVersion": 1,
            "tag": tag,
            "commit": initial_commit,
            "workingTreeClean": bool(initial_commit is not None and initial_clean and final_clean),
            "repository": release_repo,
            "notarized": notarized,
            "githubChecksPassed": not skip_github_checks,
            "previousLatestTag": previous_latest_tag,
            "artifacts": {p.name: _digest_sha256(p).lower() for p in staged_outputs if p.parent == stage},
        }
        provenance_path.write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        staged_outputs.append(provenance_path)

        _promote_atomically([p for p in staged_outputs if p.parent == stage], out_build)

    return out_build


STAGING_PROVENANCE_FILENAME = ".release-staging.json"
COMMUNITY_NOTES_MARKER = "**Free Community build.**"
_COMMUNITY_INSTALL_BOUNDARY_RE = re.compile(
    r"(\[SHA-256\]\(https://github\.com/[^\s)]+/releases/download/[^\s)]+/SHA256SUMS\.txt\)\n\n)"
    r"(\*\*Free Community build\.\*\*)"
)
_SHA256SUMS_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  (.+)$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_HTTP_STATUS_CODE_RE = re.compile(r"\bHTTP(?:/[0-9]+(?:\.[0-9]+)?)?\s+([1-5][0-9]{2})\b", re.IGNORECASE)
_JSON_STATUS_CODE_RE = re.compile(r'"status"\s*:\s*(?:"([1-5][0-9]{2})"|([1-5][0-9]{2})\b)')
_EXACT_GH_RELEASE_NOT_FOUND_RE = re.compile(r"^(?:gh:\s*)?release not found$", re.IGNORECASE)
_MACOS_SYSTEM_SYMLINK_ALIASES = frozenset({"/tmp", "/var", "/etc"})


def _anchor_raw_path_no_symlink(raw: str | Path, label: str) -> Path:
    """Strictly validate every path component without lexical '..' collapse and reject any symlink."""
    raw_path = Path(raw)
    if raw_path.is_absolute():
        cur = Path(raw_path.anchor)
        parts = raw_path.parts[1:]
        anchored = raw_path
    else:
        cur = Path.cwd()
        parts = raw_path.parts
        anchored = cur / raw_path

    for idx, part in enumerate(parts):
        cur = cur / part
        is_last = idx == len(parts) - 1
        if not (raw_path.is_absolute() and str(cur) in _MACOS_SYSTEM_SYMLINK_ALIASES):
            if cur.is_symlink():
                raise ReleaseError(f"Refusing symlinked {label}: {raw}")
        if not is_last and not cur.is_dir():
            raise ReleaseError(f"Missing or non-directory intermediate path in {label}: {raw}")

    if str(anchored) not in _MACOS_SYSTEM_SYMLINK_ALIASES and anchored.is_symlink():
        raise ReleaseError(f"Refusing symlinked {label}: {raw}")
    try:
        resolved = anchored.resolve(strict=True)
    except OSError as exc:
        raise ReleaseError(f"Missing or invalid {label}: {raw} ({exc})") from exc
    if resolved.is_symlink():
        raise ReleaseError(f"Refusing symlinked {label}: {raw}")
    return resolved


def _is_gh_api_404(proc: subprocess.CompletedProcess[str]) -> bool:
    """Return True only when `gh api` failed with authoritative HTTP 404 Not Found and no conflicting status."""
    if proc.returncode == 0:
        return False
    combined = f"{proc.stderr}\n{proc.stdout}".strip()
    if not combined or "not found" not in combined.lower():
        return False
    http_codes = set(_HTTP_STATUS_CODE_RE.findall(combined))
    json_codes = {code for pair in _JSON_STATUS_CODE_RE.findall(combined) for code in pair if code}
    all_codes = http_codes | json_codes
    return all_codes == {"404"}


def _is_gh_release_not_found(proc: subprocess.CompletedProcess[str]) -> bool:
    """Return True only when `gh release view` exits 1 with the sole single-line `release not found` diagnostic."""
    if proc.returncode != 1:
        return False
    combined = f"{proc.stderr}\n{proc.stdout}".strip()
    if not combined or "\n" in combined or "\r" in combined:
        return False
    return bool(_EXACT_GH_RELEASE_NOT_FOUND_RE.fullmatch(combined))


def merge_community_release_notes(template_text: str, notes_text: str) -> str:
    """Insert changelog notes right between the download header and the Community Track installation paragraph."""
    body = notes_text.strip()
    if not body:
        raise ReleaseError("Release notes file is empty; pass a non-empty Markdown file via --notes-file.")
    matches = list(_COMMUNITY_INSTALL_BOUNDARY_RE.finditer(template_text))
    if len(matches) != 1:
        raise ReleaseError(
            f"Expected Community Track download-to-installation boundary exactly once in release-notes.md "
            f"(found {len(matches)}). Re-run prepare-release for a Community Track build before publishing."
        )
    match = matches[0]
    replacement = f"{match.group(1)}{body}\n\n### Installation · 安装\n\n{match.group(2)}"
    return template_text[: match.start()] + replacement + template_text[match.end() :]


def _parse_and_verify_sha256sums(sums_path: Path, build_dir: Path) -> list[tuple[str, str, Path]]:
    """Parse SHA256SUMS.txt and verify every listed file's local SHA-256 digest."""
    if sums_path.is_symlink() or not sums_path.is_file():
        raise ReleaseError(f"Missing or invalid checksums file: {sums_path}")
    entries: list[tuple[str, str, Path]] = []
    seen_names: set[str] = set()
    for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _SHA256SUMS_LINE_RE.fullmatch(line)
        if not match:
            raise ReleaseError(f"Invalid SHA256SUMS.txt format at line {lineno}: {raw_line!r}")
        expected_hex = match.group(1).lower()
        name = match.group(2)
        if "/" in name or "\\" in name or name in {".", ".."} or Path(name).name != name:
            raise ReleaseError(f"Invalid asset name in SHA256SUMS.txt at line {lineno}: {name!r}")
        if name in seen_names:
            raise ReleaseError(f"Duplicate asset entry in SHA256SUMS.txt: {name!r}")
        seen_names.add(name)
        asset_path = build_dir / name
        if asset_path.is_symlink() or not asset_path.is_file():
            raise ReleaseError(f"Missing or invalid release asset listed in SHA256SUMS.txt: {asset_path}")
        actual_hex = _digest_sha256(asset_path).lower()
        if actual_hex != expected_hex:
            raise ReleaseError(
                f"Local SHA-256 mismatch for {name}: expected {expected_hex}, got {actual_hex}"
            )
        entries.append((name, expected_hex, asset_path))
    if not entries:
        raise ReleaseError(f"SHA256SUMS.txt contains no release assets: {sums_path}")
    return entries


def _extract_appcast_deltas(
    appcast_path: Path,
    *,
    expected_download_prefix: str,
    expected_zip_name: str,
) -> set[str]:
    """Parse appcast.xml, validate enclosure URLs for this tag, and return referenced .delta filenames."""
    if appcast_path.is_symlink() or not appcast_path.is_file():
        raise ReleaseError(f"Missing or invalid appcast.xml: {appcast_path}")
    try:
        root = ET.parse(appcast_path).getroot()
    except ET.ParseError as exc:
        raise ReleaseError(f"Invalid XML in {appcast_path}: {exc}") from exc

    main_enclosures = root.findall("./channel/item/enclosure")
    if not main_enclosures:
        raise ReleaseError(f"appcast.xml contains no item enclosure for {expected_zip_name}")
    for enclosure in main_enclosures:
        url = enclosure.attrib.get("url", "")
        if not url.startswith(expected_download_prefix):
            raise ReleaseError(
                f"appcast.xml enclosure URL {url!r} does not match expected prefix {expected_download_prefix!r}"
            )
        archive_name = urllib.parse.unquote(url.removeprefix(expected_download_prefix))
        if archive_name != expected_zip_name:
            raise ReleaseError(
                f"appcast.xml enclosure archive {archive_name!r} does not match expected {expected_zip_name!r}"
            )

    deltas: set[str] = set()
    for enclosure in root.findall("./channel/item/{*}deltas/enclosure"):
        url = enclosure.attrib.get("url", "")
        if not url.startswith(expected_download_prefix):
            raise ReleaseError(
                f"appcast.xml delta URL {url!r} does not match expected prefix {expected_download_prefix!r}"
            )
        delta_name = urllib.parse.unquote(url.removeprefix(expected_download_prefix))
        if (
            not delta_name.endswith(".delta")
            or "/" in delta_name
            or "\\" in delta_name
            or delta_name in {".", ".."}
            or Path(delta_name).name != delta_name
        ):
            raise ReleaseError(f"Invalid delta filename in appcast.xml: {delta_name!r}")
        deltas.add(delta_name)
    return deltas


def _expected_staged_sums_names(
    cfg: dict[str, Any],
    build_dir: Path,
    *,
    release_repo: str,
    tag: str,
) -> set[str]:
    """Return the exact set of asset filenames expected in SHA256SUMS.txt for this tag."""
    app_name = cfg["app"]["name"]
    version = tag[1:]
    zip_name = f"{app_name}-{version}.zip"
    expected: set[str] = {f"{app_name}.dmg", zip_name}
    if cfg["updates"]["enabled"]:
        expected.add("appcast.xml")
        expected_prefix = f"https://github.com/{release_repo}/releases/download/{tag}/"
        expected.update(
            _extract_appcast_deltas(
                build_dir / "appcast.xml",
                expected_download_prefix=expected_prefix,
                expected_zip_name=zip_name,
            )
        )
    if cfg["packaging"]["homebrewCask"]["enabled"]:
        expected.add(f"{cfg['packaging']['homebrewCask']['token']}.rb")
    return expected


def _validate_release_notes_template(
    template_text: str,
    *,
    release_repo: str,
    tag: str,
    app_name: str,
    dmg_sha256: str,
) -> None:
    """Verify release-notes.md matches the target repo, tag, and staged DMG SHA-256."""
    expected_prefix = f"https://github.com/{release_repo}/releases/download/{tag}/"
    if f"({expected_prefix}{app_name}.dmg)" not in template_text or f"({expected_prefix}SHA256SUMS.txt)" not in template_text:
        raise ReleaseError(
            f"build/release-notes.md does not match {release_repo} {tag}. Re-run prepare-release {tag} first."
        )
    expected_en_sha = f"DMG SHA-256: `{dmg_sha256}`"
    expected_zh_sha = f"安装包 SHA-256：`{dmg_sha256}`"
    if expected_en_sha not in template_text or expected_zh_sha not in template_text:
        raise ReleaseError(
            f"build/release-notes.md DMG SHA-256 does not match staged {app_name}.dmg ({dmg_sha256}). "
            f"Re-run prepare-release {tag} first."
        )


def _verify_staging_provenance(
    build_dir: Path,
    *,
    tag: str,
    commit: str,
    release_repo: str,
    expected_sums_names: set[str],
    dry_run: bool,
) -> tuple[dict[str, str], str | None]:
    """Verify build/.release-staging.json and return (verified artifact digests, previousLatestTag)."""
    prov_path = build_dir / STAGING_PROVENANCE_FILENAME
    if prov_path.is_symlink() or not prov_path.is_file():
        raise ReleaseError(
            f"Missing staging provenance ({prov_path}). Run `prepare-release {tag}` on this commit first."
        )
    try:
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReleaseError(f"Invalid staging provenance JSON in {prov_path}: {exc}") from exc
    if not isinstance(prov, dict) or prov.get("schemaVersion") != 1:
        raise ReleaseError(f"Unsupported staging provenance in {prov_path}. Re-run `prepare-release {tag}`.")
    if prov.get("tag") != tag:
        raise ReleaseError(
            f"Staged build/ is for tag {prov.get('tag')!r}, not {tag!r}. Re-run `prepare-release {tag}`."
        )
    if prov.get("repository") != release_repo:
        raise ReleaseError(
            f"Staged build/ is for repository {prov.get('repository')!r}, not {release_repo!r}. "
            f"Re-run `prepare-release {tag}`."
        )
    if prov.get("notarized") is not False:
        raise ReleaseError(
            f"Staged build/ is not a Community Track staging (notarized={prov.get('notarized')!r}). "
            f"Re-run `prepare-release {tag}` for Community Track."
        )
    if prov.get("commit") != commit:
        raise ReleaseError(
            f"Staged build/ was prepared for commit {prov.get('commit')!r}, not current HEAD {commit!r}. "
            f"Re-run `prepare-release {tag}` on current HEAD."
        )
    if prov.get("workingTreeClean") is not True:
        raise ReleaseError(
            "Staged build/ was prepared from a dirty working tree. "
            f"Re-run `prepare-release {tag}` on a clean commit."
        )
    if not dry_run and prov.get("githubChecksPassed") is not True:
        raise ReleaseError(
            "Staged build/ was prepared with --skip-github-checks and cannot be published. "
            f"Re-run `prepare-release {tag}` without --skip-github-checks first."
        )
    if "previousLatestTag" not in prov:
        raise ReleaseError(
            f"Staging provenance {prov_path} is missing previousLatestTag. Re-run `prepare-release {tag}`."
        )
    previous_latest_tag = prov["previousLatestTag"]
    if previous_latest_tag is not None and (not isinstance(previous_latest_tag, str) or not previous_latest_tag.strip()):
        raise ReleaseError(
            f"Malformed previousLatestTag in {prov_path}: {previous_latest_tag!r}. Re-run `prepare-release {tag}`."
        )

    prov_artifacts = prov.get("artifacts")
    if not isinstance(prov_artifacts, dict):
        raise ReleaseError(f"Malformed artifact map in {prov_path}. Re-run `prepare-release {tag}`.")
    expected_prov_names = expected_sums_names | {"SHA256SUMS.txt", "release-notes.md"}
    actual_prov_names = set(prov_artifacts.keys())
    if actual_prov_names != expected_prov_names:
        missing = sorted(expected_prov_names - actual_prov_names)
        extra = sorted(actual_prov_names - expected_prov_names)
        raise ReleaseError(
            f"Staging provenance artifact set mismatch (missing={missing}, extra={extra}). "
            f"Re-run `prepare-release {tag}`."
        )
    verified_digests: dict[str, str] = {}
    for name, recorded_hex in prov_artifacts.items():
        if not isinstance(recorded_hex, str) or not _SHA256_HEX_RE.fullmatch(recorded_hex.lower()):
            raise ReleaseError(f"Malformed digest for {name!r} in {prov_path}. Re-run `prepare-release {tag}`.")
        artifact_path = build_dir / name
        if artifact_path.is_symlink() or not artifact_path.is_file():
            raise ReleaseError(f"Missing staged artifact {artifact_path}. Re-run `prepare-release {tag}`.")
        actual_hex = _digest_sha256(artifact_path).lower()
        if actual_hex != recorded_hex.lower():
            raise ReleaseError(
                f"Staged artifact {name!r} changed after prepare-release "
                f"(expected {recorded_hex.lower()}, got {actual_hex}). Re-run `prepare-release {tag}`."
            )
        verified_digests[name] = recorded_hex.lower()
    return verified_digests, previous_latest_tag


def _collect_community_assets(
    cfg: dict[str, Any],
    build_dir: Path,
    sums_path: Path,
    sums_entries: list[tuple[str, str, Path]],
    provenance_digests: dict[str, str],
    extra_assets: Iterable[Path],
) -> tuple[list[Path], dict[str, str]]:
    """Collect deduplicated release assets bound to provenance-verified SHA-256 digests."""
    ordered_assets: list[Path] = []
    digests_by_name: dict[str, str] = {}
    seen_resolved: dict[str, Path] = {}

    def _add(path: Path, digest_hex: str | None = None) -> None:
        resolved = path.resolve()
        name = path.name
        if name in seen_resolved:
            if seen_resolved[name] == resolved:
                return
            raise ReleaseError(f"Duplicate asset filename {name!r}: {seen_resolved[name]} vs {resolved}")
        seen_resolved[name] = resolved
        ordered_assets.append(path)
        digests_by_name[name] = (digest_hex if digest_hex is not None else _digest_sha256(resolved)).lower()

    for name, expected_hex, asset_path in sums_entries:
        prov_hex = provenance_digests[name]
        if expected_hex != prov_hex:
            raise ReleaseError(f"Digest mismatch between SHA256SUMS.txt and staging provenance for {name!r}")
        _add(asset_path, prov_hex)

    # Reuse the provenance-verified SHA256SUMS.txt digest rather than re-hashing from disk.
    _add(sums_path, provenance_digests["SHA256SUMS.txt"])

    cask_cfg = cfg["packaging"]["homebrewCask"]
    if cask_cfg["enabled"]:
        cask_path = build_dir / f"{cask_cfg['token']}.rb"
        if cask_path.is_symlink():
            raise ReleaseError(f"Refusing symlinked Homebrew Cask file: {cask_path}")
        if cask_path.is_file():
            _add(cask_path, provenance_digests[cask_path.name])

    for raw_extra in extra_assets:
        extra_path = _anchor_raw_path_no_symlink(raw_extra, "extra asset")
        if not extra_path.is_file():
            raise ReleaseError(f"Missing extra asset: {raw_extra}")
        _add(extra_path)

    return ordered_assets, digests_by_name


def _run_checked_output(cmd: list[str], error_prefix: str) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise ReleaseError(f"{error_prefix}: {detail}")
    return proc.stdout


def publish_community_release(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    tag: str,
    notes_file: Path,
    title: str | None = None,
    build_dir: Path | None = None,
    extra_assets: Iterable[Path] = (),
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate staged Community Track artifacts, merge notes, upload draft, verify digests, and publish."""
    _parse_semver(tag)
    if resolve_env(cfg, "NOTARIZE") == "1":
        raise ReleaseError("publish-community is only for Community Track releases (NOTARIZE is enabled).")

    repo_real = repo_root.resolve()
    out_build = _anchor_raw_path_no_symlink(build_dir, "build directory") if build_dir is not None else (repo_real / "build")
    if out_build.is_symlink():
        raise ReleaseError(f"Refusing symlinked build directory: {out_build}")
    if not out_build.is_dir():
        raise ReleaseError(f"Missing build directory: {out_build}")

    notes_path = _anchor_raw_path_no_symlink(notes_file, "release notes file")
    if not notes_path.is_file():
        raise ReleaseError(f"Missing release notes file: {notes_file}")
    notes_text = notes_path.read_text(encoding="utf-8")
    if not notes_text.strip():
        raise ReleaseError("Release notes file is empty; pass a non-empty Markdown file via --notes-file.")

    # Fail closed if the working tree has local changes so the release always matches one commit.
    status_out = _run_checked_output(
        ["git", "-C", str(repo_real), "status", "--porcelain", "--untracked-files=normal"],
        f"git status failed in {repo_real}",
    )
    if status_out.strip():
        raise ReleaseError(
            "Working tree has local changes. Commit or remove them first so the release matches one commit "
            "(keep --notes-file outside the repository, e.g. /tmp/whats-new.md)."
        )

    commit = _run_checked_output(
        ["git", "-C", str(repo_real), "rev-parse", "HEAD"],
        f"Could not resolve git HEAD in {repo_real}",
    ).strip()
    if not commit:
        raise ReleaseError(f"Could not resolve git HEAD in {repo_real}")

    release_repo = resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"]
    app_name = cfg["app"]["name"]

    sums_path = out_build / "SHA256SUMS.txt"
    template_notes_path = out_build / "release-notes.md"
    if template_notes_path.is_symlink() or not template_notes_path.is_file():
        raise ReleaseError(f"Missing or invalid release notes template: {template_notes_path}")

    sums_entries = _parse_and_verify_sha256sums(sums_path, out_build)
    expected_sums_names = _expected_staged_sums_names(cfg, out_build, release_repo=release_repo, tag=tag)
    actual_sums_names = {name for name, _, _ in sums_entries}
    if actual_sums_names != expected_sums_names:
        missing = sorted(expected_sums_names - actual_sums_names)
        unexpected = sorted(actual_sums_names - expected_sums_names)
        parts: list[str] = []
        if missing:
            parts.append(f"missing={missing}")
        if unexpected:
            parts.append(f"unexpected={unexpected}")
        raise ReleaseError(
            f"SHA256SUMS.txt does not match expected artifacts for {tag} ({', '.join(parts)}). "
            f"Re-run prepare-release {tag} first."
        )

    sums_by_name = {name: digest for name, digest, _ in sums_entries}
    dmg_sha256 = sums_by_name[f"{app_name}.dmg"]
    template_text = template_notes_path.read_text(encoding="utf-8")
    _validate_release_notes_template(
        template_text,
        release_repo=release_repo,
        tag=tag,
        app_name=app_name,
        dmg_sha256=dmg_sha256,
    )

    provenance_digests, expected_prev_latest = _verify_staging_provenance(
        out_build,
        tag=tag,
        commit=commit,
        release_repo=release_repo,
        expected_sums_names=expected_sums_names,
        dry_run=dry_run,
    )
    # A staging record written before the unsigned-DMG rule still verifies, so probe the digest-checked file itself (F-23).
    require_unsigned_dmg(out_build / f"{app_name}.dmg")

    merged_notes = merge_community_release_notes(template_text, notes_text)
    assets, expected_digests = _collect_community_assets(
        cfg, out_build, sums_path, sums_entries, provenance_digests, extra_assets
    )

    if not dry_run:
        default_branch = _run_checked_output(
            ["gh", "api", f"repos/{release_repo}", "--jq", ".default_branch"],
            f"Could not query default branch for {release_repo}",
        ).strip()
        if not default_branch:
            raise ReleaseError(f"Could not determine default branch for {release_repo}")
        branch_ref = urllib.parse.quote(default_branch, safe="")
        remote_head = _run_checked_output(
            ["gh", "api", f"repos/{release_repo}/commits/{branch_ref}", "--jq", ".sha"],
            f"Could not query {release_repo} default branch '{default_branch}' HEAD",
        ).strip()
        if remote_head != commit:
            raise ReleaseError(
                f"Local HEAD ({commit[:12]}) does not match {release_repo} default branch '{default_branch}' HEAD "
                f"({remote_head[:12] or 'missing'}). Push this commit to the default branch first."
            )

        tag_ref = urllib.parse.quote(tag, safe="")
        existing_tag = subprocess.run(
            ["gh", "api", f"repos/{release_repo}/git/ref/tags/{tag_ref}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if existing_tag.returncode == 0:
            raise ReleaseError(
                f"Git tag {tag} already exists on {release_repo}. Delete the existing tag or bump the version first."
            )
        if not _is_gh_api_404(existing_tag):
            tag_err = f"{existing_tag.stderr}\n{existing_tag.stdout}".strip()
            raise ReleaseError(
                f"Could not verify whether tag {tag} exists on {release_repo}: {tag_err or f'exit {existing_tag.returncode}'}"
            )

        existing = subprocess.run(
            ["gh", "release", "view", tag, "--repo", release_repo],
            capture_output=True,
            text=True,
            check=False,
        )
        if existing.returncode == 0:
            raise ReleaseError(f"A release or draft for {tag} already exists in {release_repo}.")
        if not _is_gh_release_not_found(existing):
            existing_err = f"{existing.stderr}\n{existing.stdout}".strip()
            raise ReleaseError(
                f"Could not check whether release {tag} already exists in {release_repo}: "
                f"{existing_err or f'exit {existing.returncode}'}"
            )

    final_notes_path = out_build / "release-notes-final.md"
    if final_notes_path.is_symlink() or final_notes_path.is_dir():
        raise ReleaseError(f"Invalid final release notes destination: {final_notes_path}")
    with tempfile.TemporaryDirectory(dir=out_build, prefix=".release-notes-") as tmp:
        staged_notes = Path(tmp) / final_notes_path.name
        staged_notes.write_text(merged_notes, encoding="utf-8")
        promote_files_atomically([(staged_notes, final_notes_path)])

    version = tag[1:]
    title_suffix = title.strip() if title and title.strip() else "Community Edition / 社区版"
    release_title = f"{app_name} {version} · {title_suffix}"

    create_cmd = [
        "gh",
        "release",
        "create",
        tag,
        "--repo",
        release_repo,
        "--target",
        commit,
        "--draft",
        "--title",
        release_title,
        "--notes-file",
        str(final_notes_path),
        *(str(p) for p in assets),
    ]

    result: dict[str, Any] = {
        "tag": tag,
        "repository": release_repo,
        "commit": commit,
        "title": release_title,
        "notesFile": str(final_notes_path),
        "assets": [str(p) for p in assets],
        "createCommand": create_cmd,
        "dryRun": dry_run,
        "published": False,
        "latestTag": None,
    }
    if dry_run:
        return result

    _run_checked_output(create_cmd, f"Failed to create draft release {tag} in {release_repo}")

    # GitHub computes SHA-256 digests on upload; verify draft state, targetCommitish, exact asset set, and every digest.
    assets_json = _run_checked_output(
        ["gh", "release", "view", tag, "--repo", release_repo, "--json", "isDraft,targetCommitish,assets"],
        f"Failed to read uploaded assets for draft {tag}; draft remains private",
    )
    try:
        parsed_release = json.loads(assets_json)
    except json.JSONDecodeError as exc:
        raise ReleaseError(
            f"Invalid JSON from gh release view for draft {tag}; draft remains private: {exc}"
        ) from exc
    if not isinstance(parsed_release, dict):
        raise ReleaseError(
            f"Unexpected gh release view response for draft {tag}; draft remains private."
        )
    if parsed_release.get("isDraft") is not True:
        raise ReleaseError(
            f"Fetched release {tag} in {release_repo} is not a draft (isDraft={parsed_release.get('isDraft')!r}); "
            "refusing to edit."
        )
    if parsed_release.get("targetCommitish") != commit:
        raise ReleaseError(
            f"Draft release {tag} targets commit {parsed_release.get('targetCommitish')!r}, expected {commit!r}. "
            "The draft remains private. Delete the draft release and retry."
        )
    remote_assets_raw = parsed_release.get("assets")
    if not isinstance(remote_assets_raw, list):
        raise ReleaseError(
            f"Unexpected gh release view assets list for draft {tag}; draft remains private."
        )

    remote_digests: dict[str, str | None] = {}
    for item in remote_assets_raw:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ReleaseError(f"Malformed asset entry in gh release view for draft {tag}; draft remains private.")
        name = item["name"]
        if name in remote_digests:
            raise ReleaseError(f"Duplicate remote asset {name!r} on draft {tag}; draft remains private.")
        digest_val = item.get("digest")
        remote_digests[name] = digest_val if isinstance(digest_val, str) else None

    expected_names = set(expected_digests.keys())
    remote_names = set(remote_digests.keys())
    if remote_names != expected_names:
        missing_remote = sorted(expected_names - remote_names)
        extra_remote = sorted(remote_names - expected_names)
        parts = []
        if missing_remote:
            parts.append(f"missing={missing_remote}")
        if extra_remote:
            parts.append(f"unexpected={extra_remote}")
        raise ReleaseError(
            f"Remote asset set on draft {tag} does not match uploaded files ({', '.join(parts)}). "
            "The draft remains private. Inspect or delete the draft release and retry."
        )

    for name, expected_hex in expected_digests.items():
        expected_digest = f"sha256:{expected_hex}"
        actual_digest = remote_digests[name]
        if not actual_digest or not actual_digest.strip():
            raise ReleaseError(
                f"Uploaded asset {name!r} has a null or empty GitHub SHA-256 digest on draft {tag}. "
                "The draft remains private. Delete the draft release and retry."
            )
        if actual_digest.lower() != expected_digest:
            raise ReleaseError(
                f"Uploaded asset {name!r} on GitHub differs from the local build "
                f"(expected {expected_digest}, got {actual_digest}). "
                "The draft remains private. Delete the draft release and retry."
            )

    # Re-verify before publishing that no concurrent tag or release appeared since preflight/staging.
    post_upload_tag = subprocess.run(
        ["gh", "api", f"repos/{release_repo}/git/ref/tags/{tag_ref}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if post_upload_tag.returncode == 0:
        raise ReleaseError(
            f"Git tag {tag} appeared on {release_repo} during upload. "
            "The draft remains private. Delete the draft/tag and retry."
        )
    if not _is_gh_api_404(post_upload_tag):
        tag_err = f"{post_upload_tag.stderr}\n{post_upload_tag.stdout}".strip()
        raise ReleaseError(
            f"Could not re-verify tag {tag} on {release_repo} before publishing; draft remains private: "
            f"{tag_err or f'exit {post_upload_tag.returncode}'}"
        )

    pre_pub_latest = subprocess.run(
        ["gh", "api", f"repos/{release_repo}/releases/latest", "--jq", ".tag_name"],
        capture_output=True,
        text=True,
        check=False,
    )
    if pre_pub_latest.returncode == 0:
        current_latest: str | None = pre_pub_latest.stdout.strip() or None
    elif _is_gh_api_404(pre_pub_latest):
        current_latest = None
    else:
        lat_err = f"{pre_pub_latest.stderr}\n{pre_pub_latest.stdout}".strip()
        raise ReleaseError(
            f"Could not re-check repos/{release_repo}/releases/latest before publishing draft {tag}; "
            f"draft remains private: {lat_err or f'exit {pre_pub_latest.returncode}'}"
        )
    if current_latest != expected_prev_latest:
        raise ReleaseError(
            f"Latest release on {release_repo} changed since prepare-release "
            f"(expected {expected_prev_latest!r}, found {current_latest!r}). "
            f"The draft {tag} remains private. Delete the draft and re-run prepare-release {tag}."
        )

    _run_checked_output(
        ["gh", "release", "edit", tag, "--repo", release_repo, "--draft=false", "--latest"],
        f"Failed to publish draft release {tag} in {release_repo}",
    )

    latest_tag = _run_checked_output(
        ["gh", "api", f"repos/{release_repo}/releases/latest", "--jq", ".tag_name"],
        f"{tag} is public, but checking repos/{release_repo}/releases/latest failed; verify latest release on GitHub",
    ).strip()
    if latest_tag != tag:
        raise ReleaseError(
            f"{tag} is public, but releases/latest still points to {latest_tag or '<none>'}. "
            f"Run `gh release edit {tag} --repo {release_repo} --latest` or mark {tag} as latest on GitHub."
        )

    result["published"] = True
    result["latestTag"] = latest_tag
    return result
