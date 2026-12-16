"""Finder-free DMG & ditto ZIP packager with hash-pinned dmgbuild cache."""
from __future__ import annotations

import fcntl
import hashlib
import html
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from .bundle import BundleError, app_output_path
from .config import resolve_env, resolve_inside_repo
from .macho_signing import is_developer_id_identity


class PackagingError(RuntimeError):
    """Raised when DMG/ZIP creation or round-trip verification fails."""


def _write_solid_png(path: Path, width: int, height: int, rgb: tuple[int, int, int] = (249, 249, 251)) -> None:
    """Write a minimal valid RGBA/RGB PNG using only Python stdlib zlib/struct."""
    r, g, b = rgb
    row = b"\x00" + bytes([r, g, b]) * width
    raw = row * height

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, level=6)) + chunk(b"IEND", b"")
    path.write_bytes(png)


def _write_offline_install_guide(path: Path, app_name: str, repo: str, *, notarized: bool = False) -> None:
    esc_name = html.escape(app_name)
    esc_repo = html.escape(repo)
    shell_quoted_dmg = html.escape(f'"$HOME/Downloads/{app_name}.dmg"')
    if notarized:
        title_zh = f"安装 {esc_name}"
        title_en = f"Install {esc_name}"
        notice_block = f"""  <div class="notice">
    <div data-lang="zh">
      <strong>已通过 Apple 公证：</strong>本版本使用 Developer ID 签名并已通过 Apple 公证，拖进「应用程序」即可直接打开。
    </div>
    <div data-lang="en">
      <strong>Notarized by Apple:</strong> This release is signed with Developer ID and notarized by Apple. Drag to Applications and open directly.
    </div>
  </div>"""
        extra_steps = ""
    else:
        title_zh = f"安装 {esc_name}（免费社区版）"
        title_en = f"Install {esc_name} (Community Build)"
        notice_block = f"""  <div class="notice">
    <div data-lang="zh">
      <strong>为什么首次打开会被 macOS 拦一下？</strong><br>
      免费社区版使用项目自签证书，未加入 Apple Developer Program（每年 $99 会员费含公证能力）。macOS 显示「无法验证」仅表示 Apple 没检查过此文件，<strong>并不是</strong>发现恶意软件。按下面 3 步 30 秒即可完成打开。
    </div>
    <div data-lang="en">
      <strong>Why does macOS prompt on first launch?</strong><br>
      This free Community build is self-signed without Apple Developer Program membership ($99/yr, which includes notarization). The prompt means Apple has not checked the file — it does <strong>not</strong> mean malware was found. Follow the 3 steps below.
    </div>
  </div>"""
        extra_steps = f"""
  <section class="card">
    <div class="step-head">
      <span class="badge">2</span>
      <h2>
        <span data-lang="zh">弹窗点「完成」，不要点「移到废纸篓」</span>
        <span data-lang="en">Click “Done” — do not click “Move to Trash”</span>
      </h2>
    </div>
    <p data-lang="zh">macOS 弹出「Apple 无法验证 {esc_name} 是否包含恶意软件」时，点击右侧的 <strong>完成</strong>。</p>
    <p data-lang="en">When macOS shows “Apple could not verify {esc_name} is free of malware”, click <strong>Done</strong>.</p>
    <div class="mock">
      <div data-lang="zh">“{esc_name}”未打开 · Apple 无法验证此 App 是否包含恶意软件。</div>
      <div data-lang="en">“{esc_name}” Not Opened · Apple could not verify this app is free of malware.</div>
      <div class="mock-btns">
        <span class="btn-ghost"><span data-lang="zh">移到废纸篓（别点）</span><span data-lang="en">Move to Trash (skip)</span></span>
        <span class="btn-ok"><span data-lang="zh">完成 ✓</span><span data-lang="en">Done ✓</span></span>
      </div>
    </div>
  </section>

  <section class="card">
    <div class="step-head">
      <span class="badge">3</span>
      <h2>
        <span data-lang="zh">在系统设置里点「仍要打开」</span>
        <span data-lang="en">Click “Open Anyway” in System Settings</span>
      </h2>
    </div>
    <p data-lang="zh">打开 <strong>系统设置 → 隐私与安全性</strong>，向下滚动到「安全性」区域，点击 <strong>{esc_name}</strong> 旁边的 <strong>仍要打开</strong> 并输入开机密码。只需操作一次，以后直接打开。</p>
    <p data-lang="en">Open <strong>System Settings → Privacy &amp; Security</strong>, scroll down to <strong>Security</strong>, and click <strong>Open Anyway</strong> next to <strong>{esc_name}</strong>. You only do this once.</p>
    <a class="action-btn" href="x-apple.systempreferences:com.apple.preference.security?General">
      <span data-lang="zh">一键打开「隐私与安全性」</span>
      <span data-lang="en">Open Privacy &amp; Security Settings</span>
    </a>
    <p style="margin-top:8px;">
      <a href="https://support.apple.com/en-us/102445" target="_blank" rel="noopener">
        <span data-lang="zh">查看 Apple 官方说明（support.apple.com/102445）</span>
        <span data-lang="en">Read Apple's official guide (support.apple.com/102445)</span>
      </a>
    </p>
  </section>"""
    content = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc_name} — 安装指南 · Install Guide</title>
<style>
  :root {{
    --bg: #f6f7f9;
    --card: #ffffff;
    --border: #dfe3ea;
    --text: #1b1f24;
    --muted: #59636e;
    --accent: #2f5bea;
    --accent-soft: #eef2ff;
    --ok-bg: #ecfdf3;
    --ok-text: #067647;
    --ok-border: #abefc6;
    --warn-bg: #fef3f2;
    --warn-text: #b42318;
    --warn-border: #fecdca;
    --code-bg: #f0f2f6;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #111317;
      --card: #191d24;
      --border: #2b313c;
      --text: #eef1f5;
      --muted: #9aa4b2;
      --accent: #6c8eff;
      --accent-soft: #1e2845;
      --ok-bg: #0f291e;
      --ok-text: #6ce9a6;
      --ok-border: #1e563b;
      --warn-bg: #2c1517;
      --warn-text: #fda29b;
      --warn-border: #6b2429;
      --code-bg: #232934;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 18px 48px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif;
    line-height: 1.6;
  }}
  .wrap {{ max-width: 740px; margin: 0 auto; }}
  header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 18px;
  }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.01em; }}
  .lang-switch {{
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    background: var(--card);
  }}
  .lang-switch button {{
    border: 0;
    background: transparent;
    color: var(--muted);
    padding: 6px 12px;
    font-size: 13px;
    cursor: pointer;
    font-weight: 500;
  }}
  .lang-switch button.active {{
    background: var(--accent);
    color: #fff;
  }}
  .notice {{
    background: var(--accent-soft);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
    margin-bottom: 18px;
    font-size: 14px;
  }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px 20px;
    margin-bottom: 14px;
  }}
  .step-head {{
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 8px;
  }}
  .badge {{
    width: 24px;
    height: 24px;
    border-radius: 999px;
    background: var(--accent);
    color: #fff;
    font-size: 13px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }}
  h2 {{ margin: 0; font-size: 16px; }}
  p {{ margin: 6px 0; font-size: 14px; color: var(--muted); }}
  p strong {{ color: var(--text); }}
  .mock {{
    margin-top: 12px;
    padding: 12px 14px;
    border-radius: 10px;
    background: var(--bg);
    border: 1px solid var(--border);
    font-size: 13px;
  }}
  .mock-btns {{
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 10px;
  }}
  .btn-ghost {{
    padding: 5px 12px;
    border-radius: 7px;
    border: 1px dashed var(--warn-border);
    color: var(--warn-text);
    text-decoration: line-through;
    font-size: 12px;
  }}
  .btn-ok {{
    padding: 5px 14px;
    border-radius: 7px;
    background: var(--accent);
    color: #fff;
    font-weight: 600;
    font-size: 12px;
  }}
  .action-btn {{
    display: inline-block;
    margin-top: 10px;
    padding: 8px 14px;
    border-radius: 9px;
    background: var(--accent);
    color: #fff;
    text-decoration: none;
    font-size: 13px;
    font-weight: 600;
  }}
  .dropzone {{
    margin-top: 10px;
    border: 1.5px dashed var(--border);
    border-radius: 10px;
    padding: 16px;
    text-align: center;
    cursor: pointer;
    transition: border-color .15s, background .15s;
  }}
  .dropzone.over {{ border-color: var(--accent); background: var(--accent-soft); }}
  .sha-input {{
    width: 100%;
    margin-top: 10px;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }}
  .verdict {{
    margin-top: 10px;
    padding: 10px 12px;
    border-radius: 9px;
    font-size: 13px;
    display: none;
  }}
  .verdict.ok {{ display: block; background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }}
  .verdict.bad {{ display: block; background: var(--warn-bg); color: var(--warn-text); border: 1px solid var(--warn-border); }}
  .verdict.info {{ display: block; background: var(--code-bg); color: var(--text); border: 1px solid var(--border); }}
  .hash-out {{
    margin-top: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    word-break: break-all;
  }}
  code {{
    background: var(--code-bg);
    padding: 2px 6px;
    border-radius: 5px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }}
  details {{ margin-top: 10px; font-size: 13px; color: var(--muted); }}
  summary {{ cursor: pointer; }}
  .danger {{
    background: var(--warn-bg);
    border: 1px solid var(--warn-border);
    color: var(--warn-text);
    border-radius: 12px;
    padding: 12px 16px;
    font-size: 13px;
  }}
  a {{ color: var(--accent); }}
  [data-lang] {{ display: none; }}
  html[data-active-lang="zh"] [data-lang="zh"] {{ display: block; }}
  html[data-active-lang="en"] [data-lang="en"] {{ display: block; }}
  html[data-active-lang="zh"] span[data-lang="zh"],
  html[data-active-lang="en"] span[data-lang="en"] {{ display: inline; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>
      <span data-lang="zh">{title_zh}</span>
      <span data-lang="en">{title_en}</span>
    </h1>
    <div class="lang-switch" role="tablist">
      <button id="btn-zh" type="button" onclick="setLang('zh')">简体中文</button>
      <button id="btn-en" type="button" onclick="setLang('en')">English</button>
    </div>
  </header>

{notice_block}

  <section class="card">
    <div class="step-head">
      <span class="badge">1</span>
      <h2>
        <span data-lang="zh">拖进「应用程序」并推出磁盘映像</span>
        <span data-lang="en">Drag to Applications and eject the disk image</span>
      </h2>
    </div>
    <p data-lang="zh">把 <strong>{esc_name}.app</strong> 拖进旁边的 <strong>Applications（应用程序）</strong>，推出当前 DMG，再从「应用程序」双击打开 {esc_name}。</p>
    <p data-lang="en">Drag <strong>{esc_name}.app</strong> into <strong>Applications</strong>, eject this disk image, then launch {esc_name} from Applications.</p>
  </section>{extra_steps}

  <section class="card">
    <div class="step-head">
      <span class="badge">✓</span>
      <h2>
        <span data-lang="zh">离线核对安装包校验值（免开终端，拖进来即可）</span>
        <span data-lang="en">Offline SHA-256 Verifier (No Terminal Needed)</span>
      </h2>
    </div>
    <p data-lang="zh">从 <a href="https://github.com/{esc_repo}/releases" target="_blank" rel="noopener">GitHub Releases</a> 发布页复制 SHA-256 贴到下面，再把下载好的 <code>{esc_name}.dmg</code> 拖进虚线框（全部在浏览器本地计算，不上传任何文件）。</p>
    <p data-lang="en">Paste the SHA-256 from <a href="https://github.com/{esc_repo}/releases" target="_blank" rel="noopener">GitHub Releases</a> below, then drop <code>{esc_name}.dmg</code> onto the box (computed locally offline).</p>
    <input id="expected" class="sha-input" type="text" placeholder="粘贴 Release 页里的 64 位 SHA-256 / Paste expected SHA-256 from Release Notes">
    <div id="dropzone" class="dropzone" onclick="document.getElementById('picker').click()">
      <span data-lang="zh">把下载好的 <strong>{esc_name}.dmg</strong> 拖到这里，或点击选择文件</span>
      <span data-lang="en">Drop downloaded <strong>{esc_name}.dmg</strong> here, or click to select file</span>
      <input id="picker" type="file" accept=".dmg,.zip" style="display:none">
    </div>
    <div id="verdict" class="verdict"></div>
    <details>
      <summary>
        <span data-lang="zh">终端命令方式（适合开发者）</span>
        <span data-lang="en">Terminal command fallback</span>
      </summary>
      <p><code>shasum -a 256 {shell_quoted_dmg}</code></p>
    </details>
  </section>

  <div class="danger">
    <div data-lang="zh"><strong>安全红线：</strong>如果 macOS 提示「文件已损坏」「包含恶意软件」或「会损坏你的电脑」，或者校验值不一致，请<strong>立即停止并删除文件</strong>，不要强行打开。</div>
    <div data-lang="en"><strong>Stop immediately</strong> if macOS warns that the file is damaged or contains malware, or if the SHA-256 does not match. Delete the file instead of opening it.</div>
  </div>
</div>

<script>
let lastHash = "";
let lastFile = "";
let lastState = "idle"; // "idle" | "busy" | "done" | "error"
let hashSeq = 0;
function setLang(lang) {{
  document.documentElement.setAttribute("data-active-lang", lang);
  document.getElementById("btn-zh").classList.toggle("active", lang === "zh");
  document.getElementById("btn-en").classList.toggle("active", lang === "en");
  renderVerdict();
}}
function extractHex(raw) {{
  const m = (raw || "").match(/[0-9a-fA-F]{{64}}/);
  return m ? m[0].toLowerCase() : "";
}}
function renderVerdict() {{
  const box = document.getElementById("verdict");
  const lang = document.documentElement.getAttribute("data-active-lang") || "zh";
  if (lastState === "idle") {{
    box.className = "verdict";
    box.textContent = "";
    return;
  }}
  if (lastState === "busy") {{
    box.className = "verdict info";
    box.textContent = lang === "zh" ? "正在本地计算 SHA-256..." : "Computing SHA-256 locally...";
    return;
  }}
  if (lastState === "error") {{
    box.className = "verdict bad";
    box.textContent = lang === "zh" ? "浏览器无法读取或计算校验值，请展开下方终端命令手动校验。" : "Browser could not read or hash the file; use the Terminal fallback below.";
    return;
  }}
  const exp = extractHex(document.getElementById("expected").value);
  const hashLine = '<div class="hash-out">' + lastFile + ': ' + lastHash + '</div>';
  if (!exp) {{
    box.className = "verdict info";
    box.innerHTML = (lang === "zh" ? "已算出本地 SHA-256，请粘贴发布页里的校验值进行比对：" : "Computed local SHA-256. Paste expected value above to compare:") + hashLine;
    return;
  }}
  if (exp === lastHash) {{
    box.className = "verdict ok";
    box.innerHTML = (lang === "zh" ? "<strong>校验完全一致</strong>，文件未被篡改，可以放心按步骤打开。" : "<strong>SHA-256 matches</strong>. File integrity verified — safe to continue.") + hashLine;
  }} else {{
    box.className = "verdict bad";
    box.innerHTML = (lang === "zh" ? "<strong>校验不一致！</strong>请立即删除此安装包并重新从官方 Releases 下载。" : "<strong>SHA-256 mismatch!</strong> Delete this file immediately and re-download from official Releases.") + hashLine;
  }}
}}
async function hashFile(file) {{
  const mySeq = ++hashSeq;
  lastHash = "";
  lastFile = "";
  lastState = "busy";
  renderVerdict();
  try {{
    const buf = await file.arrayBuffer();
    if (mySeq !== hashSeq) return;
    const digest = await crypto.subtle.digest("SHA-256", buf);
    if (mySeq !== hashSeq) return;
    lastHash = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, "0")).join("");
    lastFile = file.name.replace(/[<>&"']/g, "");
    lastState = "done";
    renderVerdict();
  }} catch (err) {{
    if (mySeq !== hashSeq) return;
    lastHash = "";
    lastFile = "";
    lastState = "error";
    renderVerdict();
  }}
}}
const dz = document.getElementById("dropzone");
dz.addEventListener("dragover", e => {{ e.preventDefault(); dz.classList.add("over"); }});
dz.addEventListener("dragleave", () => dz.classList.remove("over"));
dz.addEventListener("drop", e => {{
  e.preventDefault();
  dz.classList.remove("over");
  if (e.dataTransfer.files && e.dataTransfer.files[0]) hashFile(e.dataTransfer.files[0]);
}});
document.getElementById("picker").addEventListener("change", e => {{
  if (e.target.files && e.target.files[0]) hashFile(e.target.files[0]);
}});
document.getElementById("expected").addEventListener("input", renderVerdict);
setLang((navigator.language || "zh").toLowerCase().startsWith("zh") ? "zh" : "en");
</script>
</body>
</html>
"""
    path.write_text(content, encoding="utf-8")


def _ensure_dmgbuild_venv(cache_dir: Path, req_file: Path, python_exe: str) -> Path:
    req_bytes = req_file.read_bytes()
    ver_out = subprocess.check_output([python_exe, "-c", "import sys; print(sys.version, sys.base_prefix)"], text=True)
    key = hashlib.sha256(ver_out.encode("utf-8") + req_bytes).hexdigest()[:16]
    env_dir = cache_dir / f"dmgbuild-{key}"
    ready = env_dir / "ready"
    venv_py = env_dir / "bin" / "python"
    if ready.exists() and venv_py.is_file():
        probe = subprocess.run([str(venv_py), "-c", "import dmgbuild"], capture_output=True, check=False)
        if probe.returncode == 0:
            return env_dir / "bin" / "dmgbuild"

    if env_dir.exists():
        shutil.rmtree(env_dir)
    subprocess.run([python_exe, "-m", "venv", str(env_dir)], check=True)
    subprocess.run(
        [
            str(venv_py),
            "-m",
            "pip",
            "--disable-pip-version-check",
            "install",
            "--no-input",
            "--quiet",
            "--require-hashes",
            "--only-binary=:all:",
            "-r",
            str(req_file),
        ],
        check=True,
    )
    ready.touch()
    return env_dir / "bin" / "dmgbuild"


def promote_files_atomically(pairs: list[tuple[Path, Path]]) -> None:
    """Atomically promote [(src, target), ...] with exclusive dir locking and durable backup on rollback failure."""
    if not pairs:
        return
    lock_dirs = sorted({target.parent.resolve() for _, target in pairs})
    records: list[tuple[Path, Path, Path, bool]] = []
    succeeded = False
    rollback_failed = False
    with ExitStack() as locks:
        for ldir in lock_dirs:
            ldir.mkdir(parents=True, exist_ok=True)
            lf = (ldir / ".macos-app-kit-promote.lock").open("a+", encoding="utf-8")
            locks.callback(lf.close)
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            locks.callback(fcntl.flock, lf.fileno(), fcntl.LOCK_UN)
        try:
            # Phase 1: snapshot every existing target to a sibling hardlink BEFORE mutating any target.
            for src, target in pairs:
                prev = src.with_name(src.name + ".previous")
                existed = target.exists()
                if existed:
                    os.link(target, prev)
                records.append((src, target, prev, existed))
            # Phase 2: replace each target; any exception or KeyboardInterrupt restores the full previous set.
            for src, target, _prev, _existed in records:
                os.replace(src, target)
            succeeded = True
        except BaseException:
            for src, target, prev, existed in reversed(records):
                try:
                    if existed:
                        if prev.exists():
                            os.replace(prev, target)
                    else:
                        if target.exists() and not src.exists():
                            os.replace(target, src)
                except OSError:
                    rollback_failed = True
                    # Preserve the backup outside ephemeral staging dirs so TemporaryDirectory cleanup cannot delete it.
                    if existed and prev.exists():
                        recovery_dir = target.parent / "recovery.noindex"
                        try:
                            recovery_dir.mkdir(parents=True, exist_ok=True)
                            recovery_path = recovery_dir / f"{target.name}.{os.getpid()}.previous"
                            os.replace(prev, recovery_path)
                        except OSError:
                            pass
            raise
        finally:
            if succeeded or not rollback_failed:
                for _src, _target, prev, _existed in records:
                    if prev.exists():
                        try:
                            prev.unlink()
                        except OSError:
                            pass


def _build_and_verify_zip(app_path: Path, stage_zip: Path, check_parent: Path) -> Path:
    subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app_path), str(stage_zip)], check=True)
    subprocess.run(["unzip", "-tq", str(stage_zip)], capture_output=True, check=True)
    check_dir = check_parent / "check.noindex"
    check_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ditto", "-x", "-k", str(stage_zip), str(check_dir)], check=True)
    extracted = check_dir / app_path.name
    if extracted.is_symlink() or not extracted.is_dir():
        raise PackagingError(f"Round-trip ZIP did not extract expected bundle {app_path.name}")
    ver = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(extracted)], capture_output=True, text=True, check=False)
    if ver.returncode != 0:
        raise PackagingError(f"Round-trip ZIP signature check failed: {ver.stderr.strip()}")
    return stage_zip


def create_zip_archive(app_path: Path, zip_path: Path) -> Path:
    """Package `.app` via ditto preserving resource forks & framework symlinks, then verify round-trip."""
    if app_path.is_symlink() or not app_path.is_dir():
        raise PackagingError(f"Expected a regular .app bundle: {app_path}")
    if zip_path.is_symlink():
        raise PackagingError(f"Refusing symlinked ZIP output: {zip_path}")
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=zip_path.parent, prefix=".macos-app-zip-") as tmp:
        tmp_dir = Path(tmp)
        stage_zip = tmp_dir / zip_path.name
        _build_and_verify_zip(app_path, stage_zip, tmp_dir)
        stage_zip.replace(zip_path)
    return zip_path


def package_dmg_and_zip(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    templates_dir: Path,
    build_dir: Path | None = None,
    python_exe: str | None = None,
) -> tuple[Path, Path]:
    """Create signed DMG (via dmgbuild) and verified ZIP archive (F-11)."""
    repo_real = repo_root.resolve()
    out_build = build_dir if build_dir is not None else repo_real / "build"
    app_path = app_output_path(cfg, out_build)
    if not app_path.is_dir() or app_path.is_symlink():
        raise PackagingError(f"Built app missing: {app_path}. Run bundle first.")

    ver_proc = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_path)], capture_output=True, text=True, check=False)
    if ver_proc.returncode != 0:
        raise PackagingError(f"Built app signature invalid: {ver_proc.stderr.strip()}")

    plist = plistlib.loads((app_path / "Contents" / "Info.plist").read_bytes())
    version = str(plist.get("CFBundleShortVersionString", ""))
    if not version:
        raise PackagingError("Info.plist missing CFBundleShortVersionString")

    app_name = cfg["app"]["name"]
    dmg_out = out_build / f"{app_name}-{version}.dmg"
    zip_out = out_build / f"{app_name}-{version}.zip"
    if out_build.is_symlink() or dmg_out.is_symlink() or zip_out.is_symlink():
        raise PackagingError("Refusing symlinked output path")

    dmg_cfg = cfg["packaging"]["dmg"]
    icon_path = resolve_inside_repo(repo_real, cfg["app"]["icon"], "app.icon")
    if not icon_path.is_file():
        raise PackagingError(f"Missing app icon for DMG: {icon_path}")

    cache_dir = out_build / "cache.noindex"
    cache_dir.mkdir(parents=True, exist_ok=True)
    py = python_exe or os.environ.get("PYTHON", "python3")
    dmgbuild_bin = _ensure_dmgbuild_venv(cache_dir, templates_dir / "dmg-requirements.txt", py)
    settings_py = templates_dir / "dmg-settings.py"
    if not settings_py.is_file():
        raise PackagingError(f"Missing dmgbuild settings template: {settings_py}")

    sign_identity = resolve_env(cfg, "SIGN_IDENTITY") or cfg["signing"]["defaultIdentity"]
    notarized_mode = resolve_env(cfg, "NOTARIZE") == "1" or is_developer_id_identity(sign_identity)
    release_repo = resolve_env(cfg, "RELEASE_REPOSITORY") or cfg["app"]["repository"]
    pkg_dir = resolve_inside_repo(repo_real, cfg["build"]["packageDir"], "build.packageDir", allow_dot=True)

    with tempfile.TemporaryDirectory(dir=out_build, prefix=".macos-app-dmg-") as tmp:
        stage = Path(tmp)
        # Freeze ONE immutable .app snapshot so DMG and ZIP always package the exact same signed bundle.
        snap_parent = stage / "app-snapshot.noindex"
        snap_parent.mkdir()
        stage_app = snap_parent / app_path.name
        subprocess.run(["ditto", str(app_path), str(stage_app)], check=True)
        snap_ver = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(stage_app)],
            capture_output=True,
            text=True,
            check=False,
        )
        if snap_ver.returncode != 0:
            raise PackagingError(f"Snapshotted app signature invalid: {snap_ver.stderr.strip()}")
        snap_plist = plistlib.loads((stage_app / "Contents" / "Info.plist").read_bytes())
        snap_version = str(snap_plist.get("CFBundleShortVersionString", ""))
        if snap_version != version:
            raise PackagingError(f"App bundle version changed during packaging ({version} -> {snap_version})")

        bg = stage / "background.png"
        guide_file: Path | None = None

        if dmg_cfg.get("artworkCommand"):
            subprocess.run([*dmg_cfg["artworkCommand"], str(stage)], cwd=pkg_dir, stdout=sys.stderr, check=True)
            if dmg_cfg["includeOfflineGuide"]:
                guide_file = stage / dmg_cfg["guideName"]
                if not guide_file.is_file():
                    raise PackagingError(f"artworkCommand did not create {guide_file}")
        else:
            _write_solid_png(bg, dmg_cfg["windowWidth"], dmg_cfg["windowHeight"])
            if dmg_cfg["includeOfflineGuide"]:
                guide_file = stage / dmg_cfg["guideName"]
                _write_offline_install_guide(guide_file, app_name, release_repo, notarized=notarized_mode)

        icon_locations: dict[str, list[int]] = {
            f"{app_name}.app": dmg_cfg["appIconPos"],
            "Applications": dmg_cfg["appsLinkPos"],
        }
        if guide_file is not None:
            icon_locations[guide_file.name] = dmg_cfg["guidePos"]

        stage_dmg = stage / f"{app_name}.dmg"
        cmd = [
            str(dmgbuild_bin),
            "-s",
            str(settings_py),
            "-D",
            f"app={stage_app}",
            "-D",
            f"icon={icon_path}",
            "-D",
            f"background={bg}",
            "-D",
            f"window_width={dmg_cfg['windowWidth']}",
            "-D",
            f"window_height={dmg_cfg['windowHeight']}",
            "-D",
            f"icon_locations={json.dumps(icon_locations)}",
        ]
        if guide_file is not None:
            cmd.extend(["-D", f"guide={guide_file}"])
        cmd.extend([app_name, str(stage_dmg)])
        subprocess.run(cmd, stdout=sys.stderr, check=True)

        if sign_identity and sign_identity != "-":
            sign_cmd = ["codesign", "--force", "--sign", sign_identity]
            if is_developer_id_identity(sign_identity):
                sign_cmd.append("--timestamp")
            sign_cmd.append(str(stage_dmg))
            subprocess.run(sign_cmd, check=True)
            subprocess.run(["codesign", "--verify", "--strict", str(stage_dmg)], check=True)

        subprocess.run(["hdiutil", "verify", str(stage_dmg)], capture_output=True, check=True)

        mount_dir = stage / "mounted"
        mount_dir.mkdir()
        mounted = False
        try:
            subprocess.run(
                ["diskutil", "image", "attach", "--readOnly", "--mountOptions", "nobrowse", "--mountPoint", str(mount_dir), str(stage_dmg)],
                capture_output=True,
                check=True,
            )
            mounted = True
            mounted_app = mount_dir / f"{app_name}.app"
            subprocess.run(["codesign", "--verify", "--deep", "--strict", str(mounted_app)], check=True)
            main_exe = cfg["build"]["mainExecutable"]["name"]
            for rel in ("Contents/_CodeSignature/CodeResources", f"Contents/MacOS/{main_exe}"):
                subprocess.run(["cmp", "-s", str(stage_app / rel), str(mounted_app / rel)], check=True)
            if guide_file is not None:
                subprocess.run(["cmp", "-s", str(guide_file), str(mount_dir / guide_file.name)], check=True)
            if os.readlink(mount_dir / "Applications") != "/Applications" or not (mount_dir / ".DS_Store").stat().st_size:
                raise PackagingError("Mounted DMG lacks /Applications symlink or non-empty .DS_Store")
        finally:
            if mounted:
                subprocess.run(["diskutil", "eject", str(mount_dir)], capture_output=True, check=False)

        stage_zip = stage / zip_out.name
        _build_and_verify_zip(stage_app, stage_zip, stage / "zipcheck")

        promote_files_atomically([(stage_dmg, dmg_out), (stage_zip, zip_out)])

    return dmg_out, zip_out
