"""Finder-free DMG & ditto ZIP packager with hash-pinned dmgbuild cache."""
from __future__ import annotations

import base64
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
from .macho_signing import is_developer_id_identity, matching_identities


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


def _render_icon_data_uri(icon_path: Path | None) -> str | None:
    """Convert a project's real `.icns`/`.png` app icon to a compact offline 128px PNG data URI.

    Returns None on missing, symlinked, or unreadable inputs so the guide cleanly falls back to a monogram.
    """
    if icon_path is None or icon_path.is_symlink() or not icon_path.is_file():
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="macos-app-icon-") as tmp:
            out_png = Path(tmp) / "icon.png"
            proc = subprocess.run(
                ["sips", "-s", "format", "png", "-Z", "128", str(icon_path), "--out", str(out_png)],
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0 or not out_png.is_file():
                return None
            raw = out_png.read_bytes()
            if not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw) > 256 * 1024:
                return None
            return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")
    except OSError:
        return None


def _write_offline_install_guide(
    path: Path,
    app_name: str,
    repo: str,
    *,
    notarized: bool = False,
    icon_path: Path | None = None,
) -> None:
    esc_name = html.escape(app_name)
    esc_repo = html.escape(repo)
    raw_cmd = f'shasum -a 256 "$HOME/Downloads/{app_name}.dmg"'
    shell_quoted_dmg = html.escape(f'"$HOME/Downloads/{app_name}.dmg"')
    esc_cmd_attr = html.escape(raw_cmd, quote=True)
    monogram = html.escape((app_name.strip()[:1] or "A").upper())
    icon_uri = _render_icon_data_uri(icon_path)

    def _app_icon_html(size: str) -> str:
        if icon_uri:
            return f'<img class="app-icon-img app-icon-{size}" src="{icon_uri}" alt="" aria-hidden="true">'
        return f'<div class="app-squircle app-squircle-{size}" aria-hidden="true">{monogram}</div>'

    icon_sm = _app_icon_html("sm")
    icon_md = _app_icon_html("md")
    icon_lg = _app_icon_html("lg")

    # Shared crisp inline SVGs (consistent 1.75 stroke weight, zero Unicode glyph icons)
    svg_check = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 8.5 6.4 11.7 12.8 4.8"/></svg>'
    svg_chevron = '<svg class="chev" viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.2 6.2 8 10l3.8-3.8"/></svg>'
    svg_ext = '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.5 3.5h6v6M12.5 3.5 6 10M11 9.5v2.2a1.3 1.3 0 0 1-1.3 1.3H4.3A1.3 1.3 0 0 1 3 11.7V6.3A1.3 1.3 0 0 1 4.3 5h2.2"/></svg>'
    svg_eject = '<svg viewBox="0 0 16 16" width="12" height="12" fill="currentColor" aria-hidden="true"><path d="M8 3.2 13 9.2H3L8 3.2ZM3 11h10v1.6H3V11Z"/></svg>'
    svg_shield = '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2.5 16 5v4.8c0 3.7-2.6 6.7-6 7.7-3.4-1-6-4-6-7.7V5l6-2.5Z"/><path d="M7.5 10.2 9.3 12l3.4-3.6"/></svg>'
    svg_alert = '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 2.8h6l4.2 4.2v6L13 17.2H7L2.8 13V7L7 2.8Z"/><path d="M10 6.8v3.8"/><circle cx="10" cy="13.4" r=".7" fill="currentColor" stroke="none"/></svg>'
    svg_upload = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V5"/><path d="m7.5 9.5 4.5-4.5 4.5 4.5"/><path d="M4 16.5v1.8A1.7 1.7 0 0 0 5.7 20h12.6a1.7 1.7 0 0 0 1.7-1.7v-1.8"/></svg>'
    svg_copy = '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5.5" y="5.5" width="7.5" height="7.5" rx="1.6"/><path d="M10.5 5.5V4.2A1.2 1.2 0 0 0 9.3 3H4.2A1.2 1.2 0 0 0 3 4.2v5.1a1.2 1.2 0 0 0 1.2 1.2h1.3"/></svg>'
    svg_x_sm = '<svg viewBox="0 0 14 14" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="m3.5 3.5 7 7M10.5 3.5l-7 7"/></svg>'
    svg_down_sm = '<svg viewBox="0 0 14 14" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 2.5v8.5M3.8 8 7 11.2 10.2 8"/></svg>'
    svg_settings = '<svg viewBox="0 0 18 18" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 2.3 14.3 4.5v4.3c0 3.2-2.2 5.9-5.3 6.9-3.1-1-5.3-3.7-5.3-6.9V4.5L9 2.3Z"/><path d="M9 6.2v3.3"/><circle cx="9" cy="11.8" r=".6" fill="currentColor" stroke="none"/></svg>'
    svg_folder_apps = (
        '<svg viewBox="0 0 56 48" width="52" height="45" fill="none" aria-hidden="true">'
        '<defs><linearGradient id="macFolderGrad" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#68C5FF"/><stop offset="100%" stop-color="#1E88E5"/>'
        '</linearGradient></defs>'
        '<path d="M3 10.5A5.5 5.5 0 0 1 8.5 5h12.2a5 5 0 0 1 3.7 1.6l2.3 2.5A3 3 0 0 0 28.9 10H47.5A5.5 5.5 0 0 1 53 15.5v22A5.5 5.5 0 0 1 47.5 43h-39A5.5 5.5 0 0 1 3 37.5v-27Z" fill="#3AA5F5"/>'
        '<rect x="3" y="13" width="50" height="30" rx="5.5" fill="url(#macFolderGrad)"/>'
        '<path d="M28 20.5 22.5 34.5h2.6l1.1-3h3.6l1.1 3h2.6L28 20.5Zm-1 8.8 1-2.9 1 2.9h-2Z" fill="rgba(255,255,255,0.88)"/>'
        '</svg>'
    )
    svg_caution_badge = (
        '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">'
        '<path d="M9.1 2.7a1 1 0 0 1 1.8 0l7.2 13a1 1 0 0 1-.9 1.5H2.8a1 1 0 0 1-.9-1.5l7.2-13Z" fill="#F59E0B" stroke="#FFFFFF" stroke-width="1.4"/>'
        '<path d="M10 7.2v4.1" stroke="#1C1917" stroke-width="1.8" stroke-linecap="round"/>'
        '<circle cx="10" cy="13.8" r="1" fill="#1C1917"/>'
        '</svg>'
    )
    svg_sidebar_shield = (
        '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">'
        '<rect x="0.5" y="0.5" width="15" height="15" rx="3.8" fill="rgba(255,255,255,0.20)" stroke="rgba(255,255,255,0.34)" stroke-width="0.9"/>'
        '<path d="M8 3.2 12 4.9v3c0 2.3-1.6 4.1-4 4.9-2.4-.8-4-2.6-4-4.9v-3L8 3.2Z" fill="#FFFFFF" fill-opacity="0.95"/>'
        '</svg>'
    )

    if notarized:
        mode_attr = "notarized"
        badge_html = (
            '<span class="mode-pill mode-notarized">'
            '<span class="status-dot"></span>'
            '<span data-lang="zh">Apple 已公证</span>'
            '<span data-lang="en">Apple Notarized</span>'
            '</span>'
        )
        progress_bar_html = ""
        hero_html = f"""  <section class="hero">
    <p class="hero-lead" data-lang="zh">本版本使用 Developer ID 签名并已通过 Apple 官方公证，将 <strong>{esc_name}.app</strong> 拖入「应用程序」后即可直接打开，无需额外系统设置。</p>
    <p class="hero-lead" data-lang="en">This release is signed with Developer ID and notarized by Apple. Drag <strong>{esc_name}.app</strong> to Applications and open it directly.</p>
  </section>"""
        step1_done_btn = ""
        extra_steps = ""
        done_banner = ""
        redline_left_zh = "本版本已通过 Apple 官方公证，从「应用程序」打开不会触发未知开发者拦截。"
        redline_left_en = "This build is notarized by Apple and opens normally from Applications without extra steps."
    else:
        mode_attr = "community"
        badge_html = (
            '<span class="mode-pill mode-community">'
            '<span class="status-dot"></span>'
            '<span data-lang="zh">免费社区版</span>'
            '<span data-lang="en">Community Build</span>'
            '</span>'
        )
        progress_bar_html = '<div class="progress-track" aria-hidden="true"><div id="progress-fill" class="progress-fill"></div></div>'
        hero_html = f"""  <section class="hero">
    <div class="hero-row">
      <p class="hero-lead" data-lang="zh">社区版采用自签名，未经 Apple 公证。首次启动 <strong>{esc_name}.app</strong> 时，macOS 会拦截，需要手动放行。请用 Safari 或 Chrome 从发布页直接下载 <strong>{esc_name}.dmg</strong> 并核对 SHA-256，别在飞书或微信里保存安装包。</p>
      <p class="hero-lead" data-lang="en">This build is self-signed and not notarized by Apple. macOS blocks the first launch of <strong>{esc_name}.app</strong> until you approve it. Download <strong>{esc_name}.dmg</strong> directly from the release page in Safari or Chrome and verify SHA-256. Avoid saving it in Feishu or WeChat.</p>
    </div>
    <div class="why-wrap">
      <button id="why-toggle" class="text-disclosure" type="button" aria-expanded="false" aria-controls="why-panel">
        <span data-lang="zh">为什么点了「仍要打开」还会被拦？</span>
        <span data-lang="en">Why am I still blocked after “Open Anyway”?</span>
        {svg_chevron}
      </button>
      <div id="why-panel" class="collapse" data-open="false">
        <div class="collapse-inner">
          <div class="why-box">
            <p data-lang="zh">社区版未通过 Apple Developer Program 公证，所以首次启动需要手动放行。若放行后仍遇到 <code>-10810</code> 或 <code>Operation not permitted</code>，聊天应用可能给文件加了 <code>0x0004</code> 隔离标记。请用浏览器重新下载并核对校验值。</p>
            <p data-lang="en">This build is not notarized through the Apple Developer Program, so the first launch needs your approval. If you still see <code>-10810</code> or <code>Operation not permitted</code>, a chat app may have set quarantine flag <code>0x0004</code>. Download a fresh copy in your browser and verify the checksum.</p>
          </div>
        </div>
      </div>
    </div>
  </section>"""
        step1_done_btn = f"""        <div class="step-actions">
          <button class="done-toggle" type="button" data-step-toggle="1" aria-pressed="false">
            <span class="done-check">{svg_check}</span>
            <span class="lbl-todo" data-lang="zh">标记已完成</span>
            <span class="lbl-done" data-lang="zh">已完成</span>
            <span class="lbl-todo" data-lang="en">Mark done</span>
            <span class="lbl-done" data-lang="en">Completed</span>
          </button>
        </div>"""
        extra_steps = f"""
    <article class="step-item" data-step="2">
      <div class="rail" aria-hidden="true">
        <button class="rail-node" type="button" data-step-toggle="2" tabindex="-1" aria-label="Step 2">
          <span class="node-num">2</span>
          <span class="node-ok">{svg_check}</span>
        </button>
        <div class="rail-line"></div>
      </div>
      <section class="step-card">
        <div class="step-grid">
          <div class="step-copy">
            <div class="step-head-inline">
              <span class="mobile-step-num">2</span>
              <h2>
                <span data-lang="zh">弹窗点「完成」，别点「移到废纸篓」</span>
                <span data-lang="en">Click “Done” — do not click “Move to Trash”</span>
              </h2>
            </div>
            <p data-lang="zh">若应用正常启动，安装就完成了。仅当 macOS 提示「无法验证」时，点 <strong>完成</strong> 关闭弹窗，再按第 3 步操作。</p>
            <p data-lang="en">If the app opens, you’re done. If macOS says it cannot verify the app, click <strong>Done</strong> and continue to Step 3.</p>
            <div class="step-actions">
              <button class="done-toggle" type="button" data-step-toggle="2" aria-pressed="false">
                <span class="done-check">{svg_check}</span>
                <span class="lbl-todo" data-lang="zh">标记已完成</span>
                <span class="lbl-done" data-lang="zh">已完成</span>
                <span class="lbl-todo" data-lang="en">Mark done</span>
                <span class="lbl-done" data-lang="en">Completed</span>
              </button>
            </div>
          </div>

          <div class="stage" aria-hidden="true">
            <div class="mac-alert">
              <div class="mac-alert-icon">
                {icon_md}
                <span class="caution-pin">{svg_caution_badge}</span>
              </div>
              <div class="mac-alert-title">
                <span data-lang="zh">“{esc_name}”未打开</span>
                <span data-lang="en">“{esc_name}” Not Opened</span>
              </div>
              <div class="mac-alert-desc">
                <span data-lang="zh">Apple 无法验证“{esc_name}”是否包含可能危害你 Mac 或损害隐私的恶意软件。</span>
                <span data-lang="en">Apple could not verify “{esc_name}” is free of malware that may harm your Mac.</span>
              </div>
              <div class="mac-alert-actions">
                <div class="callout-wrap">
                  <span class="callout-tag">
                    <span data-lang="zh">点这里</span>
                    <span data-lang="en">Click</span>
                  </span>
                  <div class="mac-btn mac-btn-primary">
                    <span data-lang="zh">完成</span>
                    <span data-lang="en">Done</span>
                  </div>
                </div>
                <div class="mac-btn mac-btn-secondary">
                  <span data-lang="zh">移到废纸篓</span>
                  <span data-lang="en">Move to Trash</span>
                </div>
                <div class="dont-click-note">
                  {svg_x_sm}
                  <span data-lang="zh">不要点这个</span>
                  <span data-lang="en">Do not click this</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div class="trouble-bar">
          <span class="trouble-label">
            <span data-lang="zh">我看到的提示不一样？</span>
            <span data-lang="en">Seeing a different prompt?</span>
          </span>
          <div class="chip-row" role="tablist">
            <button class="chip" type="button" data-trouble="unverified" aria-selected="false">
              <span data-lang="zh">提示「无法验证」</span>
              <span data-lang="en">“Could not verify”</span>
            </button>
            <button class="chip" type="button" data-trouble="damaged" aria-selected="false">
              <span data-lang="zh">提示「文件已损坏」</span>
              <span data-lang="en">“App is damaged”</span>
            </button>
            <button class="chip" type="button" data-trouble="missing" aria-selected="false">
              <span data-lang="zh">设置里找不到按钮</span>
              <span data-lang="en">No “Open Anyway”</span>
            </button>
          </div>
          <div id="trouble-panel" class="collapse" data-open="false">
            <div class="collapse-inner">
              <div id="trouble-answer" class="trouble-answer"></div>
            </div>
          </div>
        </div>
      </section>
    </article>

    <article class="step-item" data-step="3">
      <div class="rail" aria-hidden="true">
        <button class="rail-node" type="button" data-step-toggle="3" tabindex="-1" aria-label="Step 3">
          <span class="node-num">3</span>
          <span class="node-ok">{svg_check}</span>
        </button>
      </div>
      <section class="step-card">
        <div class="step-grid">
          <div class="step-copy">
            <div class="step-head-inline">
              <span class="mobile-step-num">3</span>
              <h2>
                <span data-lang="zh">去系统设置最底部点「仍要打开」</span>
                <span data-lang="en">Click “Open Anyway” at the bottom of Settings</span>
              </h2>
            </div>
            <p data-lang="zh">确认来源可信且 SHA-256 一致后，打开 <strong>系统设置 → 隐私与安全性</strong>，向下滚动到「安全性」。点 <strong>{esc_name}</strong> 旁的 <strong>仍要打开</strong> 并确认。若系统拦截的是安装包，请对 <strong>{esc_name}.dmg</strong> 执行相同步骤。</p>
            <p data-lang="en">If you trust the source and the SHA-256 matches, open <strong>System Settings → Privacy &amp; Security</strong> and scroll to Security. Click <strong>Open Anyway</strong> next to <strong>{esc_name}</strong> and confirm. If macOS blocks the disk image, do the same for <strong>{esc_name}.dmg</strong>.</p>
            <div class="step-actions">
              <a id="open-settings-btn" class="primary-cta" href="x-apple.systempreferences:com.apple.preference.security?General">
                {svg_settings}
                <span data-lang="zh">一键打开「隐私与安全性」</span>
                <span data-lang="en">Open Privacy &amp; Security</span>
              </a>
              <button class="done-toggle" type="button" data-step-toggle="3" aria-pressed="false">
                <span class="done-check">{svg_check}</span>
                <span class="lbl-todo" data-lang="zh">已完成打开</span>
                <span class="lbl-done" data-lang="zh">已完成</span>
                <span class="lbl-todo" data-lang="en">Mark done</span>
                <span class="lbl-done" data-lang="en">Completed</span>
              </button>
            </div>
            <div class="apple-ref">
              <a class="inline-link" href="https://support.apple.com/en-us/102445" target="_blank" rel="noopener">
                <span data-lang="zh">查看 Apple 官方说明（support.apple.com/102445）</span>
                <span data-lang="en">Read Apple's official support guide (102445)</span>
                {svg_ext}
              </a>
            </div>
          </div>

          <div class="stage" aria-hidden="true">
            <div class="mac-settings">
              <div class="mac-chrome">
                <span class="dots"><i></i><i></i><i></i></span>
                <span class="chrome-title">
                  <span data-lang="zh">隐私与安全性</span>
                  <span data-lang="en">Privacy &amp; Security</span>
                </span>
              </div>
              <div class="settings-body">
                <div class="settings-side">
                  <div class="side-skel"></div>
                  <div class="side-skel short"></div>
                  <div class="side-active">
                    {svg_sidebar_shield}
                    <span data-lang="zh">隐私与安全</span>
                    <span data-lang="en">Privacy</span>
                  </div>
                  <div class="side-skel"></div>
                  <div class="side-skel short"></div>
                </div>
                <div class="settings-main">
                  <div class="fade-rows">
                    <div class="skel-row"></div>
                    <div class="skel-row"></div>
                  </div>
                  <div class="scroll-hint">
                    {svg_down_sm}
                    <span data-lang="zh">向下滚动到底部</span>
                    <span data-lang="en">Scroll to bottom</span>
                  </div>
                  <div class="sec-group-label">
                    <span data-lang="zh">安全性</span>
                    <span data-lang="en">Security</span>
                  </div>
                  <div class="sec-card">
                    <div class="sec-text">
                      <span data-lang="zh">已阻止“{esc_name}”使用，无法验证开发者。</span>
                      <span data-lang="en">“{esc_name}” was blocked to protect your Mac.</span>
                    </div>
                    <div class="open-anyway-wrap">
                      <span class="callout-tag callout-tag-sm">
                        <span data-lang="zh">点这里</span>
                        <span data-lang="en">Click</span>
                      </span>
                      <span class="mac-btn-inline">
                        <span data-lang="zh">仍要打开</span>
                        <span data-lang="en">Open Anyway</span>
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </article>"""
        done_banner = f"""  <div id="all-done-banner" class="all-done-banner" hidden>
    <span class="all-done-ico">{svg_check}</span>
    <div>
      <span data-lang="zh"><strong>全部完成！</strong>请从「应用程序」打开 {esc_name}。</span>
      <span data-lang="en"><strong>All set!</strong> Open {esc_name} from Applications.</span>
    </div>
  </div>"""
        redline_left_zh = "提示「Apple 无法验证此 App 是否包含恶意软件」属于免费自签名正常现象，按上方 3 步打开即可。"
        redline_left_en = "“Apple could not verify this app is free of malware” is expected for free self-signed builds. Follow the 3 steps above."

    content = f"""<!doctype html>
<html lang="zh-CN" data-active-lang="zh" data-mode="{mode_attr}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{esc_name} — 安装指南 · Install Guide</title>
<style>
  :root {{
    color-scheme: light dark;
    /* Living Teal + refined tonal surfaces (zero purple/indigo) */
    --bg-canvas: #f5f7f7;
    --bg-surface: #fcfdfd;
    --bg-well: #eef2f2;
    --bg-glass: rgba(245, 247, 247, 0.82);
    --ambient-glow: radial-gradient(680px 260px at 50% -48px, rgba(0, 125, 121, 0.09), transparent 72%);

    --border-subtle: rgba(15, 28, 30, 0.085);
    --border-strong: rgba(15, 28, 30, 0.16);
    --inner-highlight: inset 0 1px 0 rgba(255, 255, 255, 0.90);

    --text-primary: #111819;
    --text-secondary: #465457;
    --text-muted: #566568;

    --accent: #007d79;
    --accent-hover: #006663;
    --accent-soft: rgba(0, 125, 121, 0.09);
    --accent-border: rgba(0, 125, 121, 0.28);
    --accent-fg: #ffffff;

    --macos-blue: #007aff;
    --macos-window-bg: #ffffff;
    --macos-chrome-bg: #f1f3f4;
    --macos-btn-bg: rgba(15, 23, 25, 0.075);
    --macos-skel: rgba(15, 28, 30, 0.09);

    --ok-bg: #ecfdf5;
    --ok-text: #066b47;
    --ok-border: #a7f3d0;
    --warn-bg: #fffbeb;
    --warn-text: #92400e;
    --warn-border: #fde68a;
    --danger-bg: #fef2f2;
    --danger-text: #b42318;
    --danger-border: #fecaca;

    --code-bg: #e7eded;
    --shadow-mock: 0 14px 34px rgba(15, 28, 30, 0.11), 0 2px 6px rgba(15, 28, 30, 0.06);
    --radius-card: 16px;
    --radius-inner: 11px;
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
  }}

  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg-canvas: #0b0f10;
      --bg-surface: #12181a;
      --bg-well: #171f21;
      --bg-glass: rgba(11, 15, 16, 0.80);
      --ambient-glow: radial-gradient(720px 280px at 50% -60px, rgba(45, 212, 191, 0.13), transparent 72%);

      --border-subtle: rgba(235, 247, 247, 0.09);
      --border-strong: rgba(235, 247, 247, 0.18);
      --inner-highlight: inset 0 1px 0 rgba(255, 255, 255, 0.06);

      --text-primary: #edf3f3;
      --text-secondary: #a4b4b7;
      --text-muted: #84979a;

      --accent: #2dd4bf;
      --accent-hover: #5eead4;
      --accent-soft: rgba(45, 212, 191, 0.12);
      --accent-border: rgba(45, 212, 191, 0.32);
      --accent-fg: #071b1a;

      --macos-blue: #0a84ff;
      --macos-window-bg: #23272a;
      --macos-chrome-bg: #2c3136;
      --macos-btn-bg: rgba(255, 255, 255, 0.11);
      --macos-skel: rgba(235, 247, 247, 0.10);

      --ok-bg: rgba(16, 185, 129, 0.12);
      --ok-text: #6ee7b7;
      --ok-border: rgba(16, 185, 129, 0.30);
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-text: #fcd34d;
      --warn-border: rgba(245, 158, 11, 0.30);
      --danger-bg: rgba(239, 68, 68, 0.12);
      --danger-text: #fca5a5;
      --danger-border: rgba(239, 68, 68, 0.30);

      --code-bg: #1e2729;
      --shadow-mock: 0 18px 44px rgba(0, 0, 0, 0.50), 0 0 0 1px rgba(255, 255, 255, 0.08);
    }}
  }}

  * {{ box-sizing: border-box; }}
  ::selection {{ background: var(--accent-soft); color: var(--text-primary); }}
  :focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 6px; }}

  body {{
    margin: 0;
    min-height: 100vh;
    background-color: var(--bg-canvas);
    background-image: var(--ambient-glow);
    background-repeat: no-repeat;
    color: var(--text-primary);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Hiragino Sans GB", sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
    line-height: 1.6;
  }}

  /* Sticky glass header */
  .topbar {{
    position: sticky;
    top: 0;
    z-index: 30;
    background: var(--bg-glass);
    backdrop-filter: blur(18px) saturate(160%);
    -webkit-backdrop-filter: blur(18px) saturate(160%);
    border-bottom: 1px solid var(--border-subtle);
  }}
  .topbar-inner {{
    max-width: 820px;
    margin: 0 auto;
    padding: 12px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 11px;
    min-width: 0;
  }}
  .app-squircle {{
    border-radius: 9px;
    background: linear-gradient(145deg, #0d9488 0%, #065f5b 100%);
    color: #f0fdfa;
    font-weight: 700;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 2px 6px rgba(0, 60, 58, 0.24);
    letter-spacing: -0.02em;
    user-select: none;
  }}
  .app-squircle-sm {{ width: 30px; height: 30px; font-size: 14px; border-radius: 8px; }}
  .app-squircle-md {{ width: 42px; height: 42px; font-size: 19px; border-radius: 11px; }}
  .app-squircle-lg {{ width: 48px; height: 48px; font-size: 21px; border-radius: 12px; }}
  .app-icon-img {{
    display: block;
    object-fit: contain;
    flex-shrink: 0;
    user-select: none;
    filter: drop-shadow(0 2px 5px rgba(15, 28, 30, 0.16));
  }}
  .app-icon-sm {{ width: 32px; height: 32px; }}
  .app-icon-md {{ width: 48px; height: 48px; }}
  .app-icon-lg {{ width: 54px; height: 54px; }}

  .brand-title {{
    display: flex;
    align-items: center;
    gap: 9px;
    flex-wrap: wrap;
    min-width: 0;
  }}
  h1 {{
    margin: 0;
    font-size: 17px;
    font-weight: 650;
    letter-spacing: -0.02em;
    line-height: 1.25;
  }}
  .mode-pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 550;
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    white-space: nowrap;
  }}
  .status-dot {{
    width: 6.5px;
    height: 6.5px;
    border-radius: 999px;
    background: var(--accent);
    flex-shrink: 0;
  }}
  .mode-notarized .status-dot {{ background: var(--ok-text); }}

  /* Segmented language switch */
  .lang-switch {{
    position: relative;
    display: inline-grid;
    grid-template-columns: 1fr 1fr;
    padding: 3px;
    border-radius: 9px;
    background: var(--bg-well);
    border: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }}
  .lang-switch::before {{
    content: "";
    position: absolute;
    top: 3px;
    bottom: 3px;
    left: 3px;
    width: calc(50% - 3px);
    border-radius: 6.5px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    box-shadow: 0 1px 2px rgba(15, 28, 30, 0.07);
    transform: translateX(0);
    transition: transform 200ms var(--ease);
  }}
  html[data-active-lang="en"] .lang-switch::before {{
    transform: translateX(100%);
  }}
  .lang-switch button {{
    position: relative;
    z-index: 1;
    border: 0;
    background: transparent;
    color: var(--text-muted);
    padding: 4px 11px;
    font-size: 12.5px;
    font-weight: 550;
    cursor: pointer;
    border-radius: 6px;
    transition: color 160ms var(--ease);
    white-space: nowrap;
  }}
  .lang-switch button.active {{
    color: var(--text-primary);
  }}

  .progress-track {{
    height: 2px;
    width: 100%;
    background: transparent;
    overflow: hidden;
  }}
  .progress-fill {{
    height: 100%;
    width: 0%;
    background: var(--accent);
    transition: width 260ms var(--ease);
  }}

  /* Main container */
  .wrap {{
    max-width: 820px;
    margin: 0 auto;
    padding: 20px 20px 56px;
  }}

  /* Compact hero */
  .hero {{
    margin-bottom: 20px;
  }}
  .hero-lead {{
    margin: 0;
    font-size: 14.5px;
    color: var(--text-secondary);
    max-width: 68ch;
  }}
  .hero-lead strong {{ color: var(--text-primary); font-weight: 600; }}
  .why-wrap {{ margin-top: 8px; }}
  .text-disclosure {{
    appearance: none;
    border: 0;
    padding: 3px 0;
    background: transparent;
    color: var(--accent);
    font: inherit;
    font-size: 13px;
    font-weight: 550;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    transition: color 150ms var(--ease);
  }}
  .text-disclosure:hover {{ color: var(--accent-hover); }}
  .chev {{ transition: transform 200ms var(--ease); flex-shrink: 0; }}
  [aria-expanded="true"] .chev {{ transform: rotate(180deg); }}

  /* Smooth grid-rows collapse */
  .collapse {{
    display: grid;
    grid-template-rows: 0fr;
    opacity: 0;
    transition: grid-template-rows 210ms var(--ease), opacity 180ms var(--ease);
  }}
  .collapse[data-open="true"] {{
    grid-template-rows: 1fr;
    opacity: 1;
  }}
  .collapse-inner {{ overflow: hidden; }}

  .why-box {{
    margin-top: 10px;
    padding: 13px 15px;
    border-radius: var(--radius-inner);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--inner-highlight);
    font-size: 13px;
    color: var(--text-secondary);
  }}
  .why-box p {{ margin: 0; }}
  .why-box strong {{ color: var(--text-primary); }}

  /* Vertical step timeline */
  .steps {{
    display: flex;
    flex-direction: column;
    gap: 16px;
  }}
  .step-item {{
    display: grid;
    grid-template-columns: 32px minmax(0, 1fr);
    gap: 14px;
    align-items: stretch;
  }}
  html[data-mode="notarized"] .step-item {{
    grid-template-columns: minmax(0, 1fr);
  }}
  html[data-mode="notarized"] .rail {{ display: none; }}

  .rail {{
    display: flex;
    flex-direction: column;
    align-items: center;
    padding-top: 18px;
  }}
  .rail-node {{
    width: 28px;
    height: 28px;
    border-radius: 999px;
    border: 1.5px solid var(--accent-border);
    background: var(--bg-surface);
    color: var(--accent);
    font-size: 13px;
    font-weight: 650;
    font-variant-numeric: tabular-nums;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    padding: 0;
    flex-shrink: 0;
    transition: background-color 180ms var(--ease), border-color 180ms var(--ease), color 180ms var(--ease), transform 140ms var(--ease);
  }}
  .rail-node:active {{ transform: scale(0.95); }}
  .rail-node .node-ok {{ display: none; }}
  .step-item.is-done .rail-node {{
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
  }}
  .step-item.is-done .rail-node .node-num {{ display: none; }}
  .step-item.is-done .rail-node .node-ok {{ display: inline-flex; }}
  .rail-line {{
    width: 2px;
    flex: 1;
    margin-top: 8px;
    margin-bottom: -24px;
    border-radius: 2px;
    background: var(--border-subtle);
    transition: background-color 220ms var(--ease);
  }}
  .step-item.is-done .rail-line {{
    background: var(--accent-border);
  }}

  /* Step card */
  .step-card {{
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--inner-highlight);
    border-radius: var(--radius-card);
    padding: 20px 22px;
    transition: border-color 180ms var(--ease), opacity 200ms var(--ease);
  }}
  .step-item.is-current .step-card {{
    border-color: var(--accent-border);
  }}
  .step-item.is-done .step-card {{
    opacity: 0.78;
  }}
  .step-item.is-done .step-card:hover {{
    opacity: 1;
  }}

  .step-grid {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) 312px;
    gap: 22px;
    align-items: center;
  }}
  .step-head-inline {{
    display: flex;
    align-items: center;
    gap: 9px;
    margin-bottom: 8px;
  }}
  .mobile-step-num {{
    display: none;
    width: 22px;
    height: 22px;
    border-radius: 999px;
    border: 1.5px solid var(--accent-border);
    color: var(--accent);
    font-size: 12px;
    font-weight: 650;
    font-variant-numeric: tabular-nums;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }}
  h2 {{
    margin: 0;
    font-size: 16px;
    font-weight: 650;
    letter-spacing: -0.015em;
    line-height: 1.35;
    text-wrap: balance;
  }}
  .step-copy p {{
    margin: 0;
    font-size: 13.75px;
    color: var(--text-secondary);
    line-height: 1.62;
  }}
  .step-copy p strong {{ color: var(--text-primary); font-weight: 600; }}

  .step-actions {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    margin-top: 14px;
  }}
  .primary-cta {{
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 8.5px 14px;
    border-radius: 10px;
    background: var(--accent);
    color: var(--accent-fg);
    text-decoration: none;
    font-size: 13px;
    font-weight: 600;
    transition: background-color 150ms var(--ease), transform 140ms var(--ease);
  }}
  .primary-cta:hover {{ background: var(--accent-hover); }}
  .primary-cta:active {{ transform: scale(0.97); }}

  .done-toggle {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6.5px 11px;
    border-radius: 9px;
    border: 1px solid var(--border-subtle);
    background: var(--bg-well);
    color: var(--text-secondary);
    font: inherit;
    font-size: 12.5px;
    font-weight: 550;
    cursor: pointer;
    transition: background-color 150ms var(--ease), border-color 150ms var(--ease), color 150ms var(--ease), transform 140ms var(--ease);
  }}
  .done-toggle:hover {{ border-color: var(--border-strong); color: var(--text-primary); }}
  .done-toggle:active {{ transform: scale(0.97); }}
  .done-check {{
    width: 16px;
    height: 16px;
    border-radius: 999px;
    border: 1.5px solid var(--border-strong);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: transparent;
    transition: background-color 160ms var(--ease), border-color 160ms var(--ease), color 160ms var(--ease);
  }}
  .done-toggle[aria-pressed="true"] {{
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }}
  .done-toggle[aria-pressed="true"] .done-check {{
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
  }}
  .done-toggle .lbl-done {{ display: none !important; }}
  .done-toggle[aria-pressed="true"] .lbl-todo {{ display: none !important; }}
  html[data-active-lang="zh"] .done-toggle[aria-pressed="true"] .lbl-done[data-lang="zh"],
  html[data-active-lang="en"] .done-toggle[aria-pressed="true"] .lbl-done[data-lang="en"] {{
    display: inline !important;
  }}

  .apple-ref {{ margin-top: 11px; }}
  .inline-link {{
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 12.5px;
    font-weight: 500;
    color: var(--accent);
    text-decoration: none;
    text-underline-offset: 3px;
    transition: color 150ms var(--ease);
  }}
  .inline-link:hover {{ color: var(--accent-hover); text-decoration: underline; }}

  /* Preview stage well for authentic macOS mockups */
  .stage {{
    background-color: var(--bg-well);
    background-image: radial-gradient(circle at 1px 1px, var(--border-subtle) 1px, transparent 0);
    background-size: 14px 14px;
    border: 1px solid var(--border-subtle);
    border-radius: 13px;
    padding: 16px 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 176px;
  }}

  /* Shared macOS window chrome */
  .mac-chrome {{
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 10px;
    background: var(--macos-chrome-bg);
    border-bottom: 1px solid var(--border-subtle);
  }}
  .dots {{
    display: inline-flex;
    gap: 5px;
    flex-shrink: 0;
  }}
  .dots i {{
    width: 7.5px;
    height: 7.5px;
    border-radius: 999px;
    display: block;
  }}
  .dots i:nth-child(1) {{ background: #ff5f57; }}
  .dots i:nth-child(2) {{ background: #febc2e; }}
  .dots i:nth-child(3) {{ background: #28c840; }}
  .chrome-title {{
    flex: 1;
    text-align: center;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
    margin-right: 26px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}

  /* Mockup 1: Finder DMG Window */
  .mac-finder {{
    width: 100%;
    max-width: 280px;
    background: var(--macos-window-bg);
    border-radius: 11px;
    overflow: hidden;
    box-shadow: var(--shadow-mock);
  }}
  .finder-body {{
    padding: 18px 16px 14px;
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    align-items: center;
    gap: 8px;
  }}
  .finder-item {{
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }}
  .finder-label {{
    font-size: 10.5px;
    font-weight: 550;
    color: var(--text-secondary);
    text-align: center;
    max-width: 92px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .drag-arrow {{
    display: flex;
    align-items: center;
    color: var(--accent);
    animation: nudgeRight 2.4s var(--ease) infinite;
  }}
  @keyframes nudgeRight {{
    0%, 100% {{ transform: translateX(-2px); opacity: 0.72; }}
    50% {{ transform: translateX(3px); opacity: 1; }}
  }}
  .finder-footer {{
    padding: 6px 10px;
    border-top: 1px solid var(--border-subtle);
    background: var(--macos-chrome-bg);
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-muted);
  }}

  /* Mockup 2: macOS Sequoia/Tahoe Gatekeeper Alert */
  .mac-alert {{
    width: 240px;
    background: var(--macos-window-bg);
    border-radius: 14px;
    padding: 15px 15px 12px;
    text-align: center;
    box-shadow: var(--shadow-mock);
  }}
  .mac-alert-icon {{
    position: relative;
    display: inline-flex;
    margin-bottom: 8px;
  }}
  .caution-pin {{
    position: absolute;
    right: -3px;
    bottom: -2px;
    display: inline-flex;
  }}
  .mac-alert-title {{
    font-size: 12.5px;
    font-weight: 650;
    color: var(--text-primary);
    line-height: 1.3;
  }}
  .mac-alert-desc {{
    margin-top: 4px;
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: 1.42;
  }}
  .mac-alert-actions {{
    margin-top: 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .callout-wrap {{
    position: relative;
    border-radius: 9px;
    padding: 2px;
    border: 2px solid var(--accent);
  }}
  .callout-tag {{
    position: absolute;
    top: -10px;
    right: 6px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--accent);
    color: var(--accent-fg);
    font-size: 9.5px;
    font-weight: 650;
    line-height: 1.4;
    white-space: nowrap;
  }}
  .mac-btn {{
    width: 100%;
    padding: 5.5px 10px;
    border-radius: 6.5px;
    font-size: 11.5px;
    font-weight: 600;
    line-height: 1.3;
  }}
  .mac-btn-primary {{
    background: var(--macos-blue);
    color: #ffffff;
  }}
  .mac-btn-secondary {{
    background: var(--macos-btn-bg);
    color: var(--text-secondary);
    font-weight: 500;
  }}
  .dont-click-note {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 3px;
    font-size: 10px;
    font-weight: 600;
    color: var(--danger-text);
  }}

  /* Mockup 3: macOS System Settings -> Privacy & Security */
  .mac-settings {{
    width: 100%;
    max-width: 288px;
    background: var(--macos-window-bg);
    border-radius: 11px;
    overflow: hidden;
    box-shadow: var(--shadow-mock);
  }}
  .settings-body {{
    display: grid;
    grid-template-columns: 86px minmax(0, 1fr);
    min-height: 152px;
  }}
  .settings-side {{
    background: var(--macos-chrome-bg);
    border-right: 1px solid var(--border-subtle);
    padding: 10px 5px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }}
  .side-skel {{
    height: 7px;
    border-radius: 4px;
    background: var(--macos-skel);
    width: 82%;
  }}
  .side-skel.short {{ width: 58%; }}
  .side-active {{
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 4px 5px;
    border-radius: 6px;
    background: var(--macos-blue);
    color: #ffffff;
    font-size: 8.8px;
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
  }}
  .side-active svg {{ flex-shrink: 0; }}
  .settings-main {{
    padding: 9px 10px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .fade-rows {{
    display: flex;
    flex-direction: column;
    gap: 5px;
    opacity: 0.45;
  }}
  .skel-row {{
    height: 12px;
    border-radius: 5px;
    background: var(--macos-skel);
  }}
  .scroll-hint {{
    align-self: center;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 9.5px;
    font-weight: 600;
  }}
  .sec-group-label {{
    font-size: 10px;
    font-weight: 650;
    color: var(--text-primary);
    margin-top: 2px;
  }}
  .sec-card {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px;
    border-radius: 8px;
    background: var(--macos-chrome-bg);
    border: 1px solid var(--border-subtle);
  }}
  .sec-text {{
    font-size: 9.5px;
    line-height: 1.38;
    color: var(--text-secondary);
  }}
  .open-anyway-wrap {{
    position: relative;
    flex-shrink: 0;
    border-radius: 7px;
    padding: 2px;
    border: 2px solid var(--accent);
  }}
  .callout-tag-sm {{
    top: -11px;
    right: 2px;
    font-size: 8.5px;
    padding: 0 5px;
  }}
  .mac-btn-inline {{
    display: inline-block;
    padding: 3.5px 7.5px;
    border-radius: 5px;
    background: var(--macos-window-bg);
    border: 1px solid var(--border-strong);
    color: var(--text-primary);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
  }}

  /* Step 2 inline troubleshooter */
  .trouble-bar {{
    margin-top: 16px;
    padding-top: 14px;
    border-top: 1px solid var(--border-subtle);
  }}
  .trouble-label {{
    display: block;
    font-size: 12px;
    font-weight: 550;
    color: var(--text-muted);
    margin-bottom: 8px;
  }}
  .chip-row {{
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
  }}
  .chip {{
    appearance: none;
    border: 1px solid var(--border-subtle);
    background: var(--bg-well);
    color: var(--text-secondary);
    padding: 5px 11px;
    border-radius: 999px;
    font: inherit;
    font-size: 12px;
    font-weight: 550;
    cursor: pointer;
    transition: background-color 150ms var(--ease), border-color 150ms var(--ease), color 150ms var(--ease), transform 130ms var(--ease);
  }}
  .chip:hover {{ border-color: var(--border-strong); color: var(--text-primary); }}
  .chip:active {{ transform: scale(0.97); }}
  .chip[aria-selected="true"] {{
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }}
  .trouble-answer {{
    margin-top: 10px;
    padding: 11px 13px;
    border-radius: var(--radius-inner);
    background: var(--bg-well);
    border: 1px solid var(--border-subtle);
    font-size: 13px;
    color: var(--text-secondary);
  }}
  .trouble-answer.is-danger {{
    background: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger-text);
  }}

  /* All-done celebration banner */
  .all-done-banner {{
    margin-top: 16px;
    padding: 13px 16px;
    border-radius: 13px;
    background: var(--ok-bg);
    border: 1px solid var(--ok-border);
    color: var(--ok-text);
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 13.5px;
  }}
  .all-done-banner[hidden] {{ display: none; }}
  .all-done-ico {{
    width: 22px;
    height: 22px;
    border-radius: 999px;
    background: var(--ok-text);
    color: var(--bg-surface);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }}

  /* Secondary quiet SHA-256 drawer */
  .verify-drawer {{
    margin-top: 22px;
    border-radius: var(--radius-card);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--inner-highlight);
    overflow: hidden;
  }}
  .drawer-trigger {{
    width: 100%;
    border: 0;
    background: transparent;
    padding: 15px 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    cursor: pointer;
    color: var(--text-primary);
    font: inherit;
    text-align: left;
    transition: background-color 150ms var(--ease);
  }}
  .drawer-trigger:hover {{ background: var(--bg-well); }}
  .drawer-left {{
    display: flex;
    align-items: center;
    gap: 8px 10px;
    min-width: 0;
    flex-wrap: wrap;
  }}
  .drawer-title-row {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }}
  .drawer-ico {{
    color: var(--accent);
    display: inline-flex;
    flex-shrink: 0;
  }}
  .drawer-title {{
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }}
  .drawer-pill {{
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--bg-well);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 550;
  }}
  .drawer-right {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--accent);
    font-size: 12.5px;
    font-weight: 600;
    flex-shrink: 0;
  }}
  .drawer-trigger[aria-expanded="true"] .drawer-act-open {{ display: none !important; }}
  .drawer-trigger .drawer-act-close {{ display: none !important; }}
  html[data-active-lang="zh"] .drawer-trigger[aria-expanded="true"] .drawer-act-close[data-lang="zh"],
  html[data-active-lang="en"] .drawer-trigger[aria-expanded="true"] .drawer-act-close[data-lang="en"] {{
    display: inline !important;
  }}
  .copy-btn .copy-lbl-done {{ display: none !important; }}
  .copy-btn.copied .copy-lbl-idle {{ display: none !important; }}
  html[data-active-lang="zh"] .copy-btn.copied .copy-lbl-done[data-lang="zh"],
  html[data-active-lang="en"] .copy-btn.copied .copy-lbl-done[data-lang="en"] {{
    display: inline !important;
  }}
  .drawer-body {{
    padding: 0 18px 18px;
    border-top: 1px solid var(--border-subtle);
  }}
  .drawer-intro {{
    margin: 14px 0 12px;
    font-size: 13px;
    color: var(--text-secondary);
  }}

  .sha-field-wrap {{
    position: relative;
  }}
  .sha-input {{
    width: 100%;
    padding: 10px 12px;
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    background: var(--bg-well);
    color: var(--text-primary);
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    transition: border-color 150ms var(--ease), background-color 150ms var(--ease);
  }}
  .sha-input:focus {{
    outline: none;
    border-color: var(--accent);
    background: var(--bg-surface);
  }}
  .sha-hint {{
    margin-top: 6px;
    font-size: 12px;
    color: var(--ok-text);
    min-height: 0;
    display: none;
  }}
  .sha-hint.visible {{ display: block; }}

  .dropzone {{
    margin-top: 11px;
    border: 1.5px dashed var(--border-strong);
    border-radius: 12px;
    padding: 20px 16px;
    text-align: center;
    cursor: pointer;
    background: var(--bg-well);
    color: var(--text-secondary);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    font-size: 13.5px;
    transition: border-color 160ms var(--ease), background-color 160ms var(--ease), color 160ms var(--ease);
  }}
  .dropzone:hover, .dropzone.over {{
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--text-primary);
  }}
  .dropzone-ico {{ color: var(--accent); display: inline-flex; }}
  .dropzone-sub {{ font-size: 12px; color: var(--text-muted); }}

  .verdict {{
    margin-top: 12px;
    padding: 12px 14px;
    border-radius: 11px;
    font-size: 13px;
    display: none;
  }}
  .verdict.ok {{ display: block; background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }}
  .verdict.bad {{ display: block; background: var(--danger-bg); color: var(--danger-text); border: 1px solid var(--danger-border); }}
  .verdict.info {{ display: block; background: var(--bg-well); color: var(--text-primary); border: 1px solid var(--border-subtle); }}
  .hash-out {{
    margin-top: 7px;
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    word-break: break-all;
    opacity: 0.92;
  }}
  .hash-diff {{
    margin-top: 8px;
    display: grid;
    gap: 6px;
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    word-break: break-all;
  }}
  .hash-diff-row {{
    padding: 6px 8px;
    border-radius: 7px;
    background: rgba(0, 0, 0, 0.06);
  }}
  @media (prefers-color-scheme: dark) {{
    .hash-diff-row {{ background: rgba(0, 0, 0, 0.28); }}
  }}
  .hash-diff-label {{
    display: block;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif;
    font-size: 10.5px;
    font-weight: 600;
    margin-bottom: 2px;
    opacity: 0.85;
  }}

  /* Terminal command fallback */
  .term-wrap {{ margin-top: 12px; }}
  .cmd-box {{
    margin-top: 8px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 11px;
    border-radius: 9px;
    background: var(--code-bg);
    border: 1px solid var(--border-subtle);
  }}
  .cmd-box code {{
    background: transparent;
    padding: 0;
    font-size: 12px;
    color: var(--text-primary);
    overflow-x: auto;
    white-space: nowrap;
  }}
  .copy-btn {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    border-radius: 7px;
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font: inherit;
    font-size: 12px;
    font-weight: 550;
    cursor: pointer;
    flex-shrink: 0;
    transition: border-color 150ms var(--ease), color 150ms var(--ease), transform 130ms var(--ease);
  }}
  .copy-btn:hover {{ border-color: var(--border-strong); color: var(--text-primary); }}
  .copy-btn:active {{ transform: scale(0.96); }}
  .copy-btn.copied {{ color: var(--ok-text); border-color: var(--ok-border); }}

  code {{
    background: var(--code-bg);
    padding: 2px 6px;
    border-radius: 5px;
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }}

  /* Split safety comparison (replaces loud red wall; full subtle border + dual columns) */
  .safety-compare {{
    margin-top: 18px;
    display: grid;
    grid-template-columns: 1fr 1fr;
    border-radius: var(--radius-card);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    overflow: hidden;
  }}
  .safety-col {{
    padding: 15px 17px;
    font-size: 13px;
    color: var(--text-secondary);
  }}
  .safety-col-danger {{
    background: var(--danger-bg);
    border-left: 1px solid var(--danger-border);
    color: var(--danger-text);
  }}
  .safety-head {{
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 13px;
    font-weight: 650;
    margin-bottom: 5px;
  }}
  .safety-col-ok .safety-head {{ color: var(--ok-text); }}
  .safety-col-danger .safety-head {{ color: var(--danger-text); }}
  .safety-col p {{ margin: 0; line-height: 1.55; }}

  /* Language visibility */
  [data-lang] {{ display: none; }}
  html[data-active-lang="zh"] [data-lang="zh"] {{ display: block; }}
  html[data-active-lang="en"] [data-lang="en"] {{ display: block; }}
  html[data-active-lang="zh"] span[data-lang="zh"],
  html[data-active-lang="en"] span[data-lang="en"] {{ display: inline; }}

  /* Responsive */
  @media (max-width: 760px) {{
    .step-grid {{ grid-template-columns: minmax(0, 1fr); gap: 16px; }}
    .stage {{ min-height: 158px; }}
    .safety-compare {{ grid-template-columns: 1fr; }}
    .safety-col-danger {{ border-left: 0; border-top: 1px solid var(--danger-border); }}
  }}
  @media (max-width: 560px) {{
    .topbar-inner {{ padding: 10px 14px; }}
    .wrap {{ padding: 16px 14px 44px; }}
    .step-item {{ grid-template-columns: minmax(0, 1fr); gap: 0; }}
    .rail {{ display: none; }}
    .mobile-step-num {{ display: inline-flex; }}
    html[data-mode="notarized"] .mobile-step-num {{ display: none; }}
    .step-card {{ padding: 16px; }}
    h1 {{ font-size: 15.5px; }}
    h2 {{ text-wrap: normal; }}
  }}

  @media (prefers-reduced-motion: reduce) {{
    *, *::before, *::after {{
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
    }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      {icon_sm}
      <div class="brand-title">
        <h1>
          <span data-lang="zh">安装 {esc_name}</span>
          <span data-lang="en">Install {esc_name}</span>
        </h1>
        {badge_html}
      </div>
    </div>
    <div class="lang-switch" role="tablist" aria-label="Language">
      <button id="btn-zh" type="button" role="tab" aria-selected="true" onclick="setLang('zh')">简体中文</button>
      <button id="btn-en" type="button" role="tab" aria-selected="false" onclick="setLang('en')">English</button>
    </div>
  </div>
  {progress_bar_html}
</header>

<main class="wrap">
{hero_html}

  <div class="steps">
    <article class="step-item is-current" data-step="1">
      <div class="rail" aria-hidden="true">
        <button class="rail-node" type="button" data-step-toggle="1" tabindex="-1" aria-label="Step 1">
          <span class="node-num">1</span>
          <span class="node-ok">{svg_check}</span>
        </button>
        <div class="rail-line"></div>
      </div>
      <section class="step-card">
        <div class="step-grid">
          <div class="step-copy">
            <div class="step-head-inline">
              <span class="mobile-step-num">1</span>
              <h2>
                <span data-lang="zh">拖进「应用程序」并推出磁盘映像</span>
                <span data-lang="en">Drag to Applications and eject the disk image</span>
              </h2>
            </div>
            <p data-lang="zh">将 DMG 窗口里的 <strong>{esc_name}.app</strong> 拖进旁边的 <strong>Applications（应用程序）</strong>，完成后推出磁盘映像，再从「应用程序」双击打开 {esc_name}。</p>
            <p data-lang="en">Drag <strong>{esc_name}.app</strong> into <strong>Applications</strong>, eject this disk image, then launch {esc_name} from Applications.</p>
{step1_done_btn}
          </div>

          <div class="stage" aria-hidden="true">
            <div class="mac-finder">
              <div class="mac-chrome">
                <span class="dots"><i></i><i></i><i></i></span>
                <span class="chrome-title">{esc_name}.dmg</span>
              </div>
              <div class="finder-body">
                <div class="finder-item">
                  {icon_lg}
                  <span class="finder-label">{esc_name}.app</span>
                </div>
                <div class="drag-arrow">
                  <svg viewBox="0 0 46 20" width="44" height="18" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10h36" stroke-dasharray="3.5 3.5"/><path d="m33 4.8 6.2 5.2-6.2 5.2"/></svg>
                </div>
                <div class="finder-item">
                  {svg_folder_apps}
                  <span class="finder-label">Applications</span>
                </div>
              </div>
              <div class="finder-footer">
                {svg_eject}
                <span data-lang="zh">拖入后在侧边栏推出镜像</span>
                <span data-lang="en">Eject disk image from sidebar</span>
              </div>
            </div>
          </div>
        </div>
      </section>
    </article>{extra_steps}
  </div>

{done_banner}

  <section class="verify-drawer" aria-labelledby="verify-heading">
    <button id="verify-toggle" class="drawer-trigger" type="button" aria-expanded="false" aria-controls="verify-panel">
      <span class="drawer-left">
        <span class="drawer-title-row">
          <span class="drawer-ico">{svg_shield}</span>
          <span id="verify-heading" class="drawer-title">
            <span data-lang="zh">可选 · 验证安装包完整性 (SHA-256)</span>
            <span data-lang="en">Optional · Verify Installer Integrity (SHA-256)</span>
          </span>
        </span>
        <span class="drawer-pill">
          <span data-lang="zh">本地计算 · 不上传</span>
          <span data-lang="en">100% offline</span>
        </span>
      </span>
      <span class="drawer-right">
        <span class="drawer-act-open" data-lang="zh">展开校验</span>
        <span class="drawer-act-open" data-lang="en">Verify</span>
        <span class="drawer-act-close" data-lang="zh">收起</span>
        <span class="drawer-act-close" data-lang="en">Hide</span>
        {svg_chevron}
      </span>
    </button>

    <div id="verify-panel" class="collapse" data-open="false">
      <div class="collapse-inner">
        <div class="drawer-body">
          <p class="drawer-intro" data-lang="zh">从 <a class="inline-link" href="https://github.com/{esc_repo}/releases" target="_blank" rel="noopener">GitHub Releases {svg_ext}</a> 复制整行或 64 位 SHA-256 贴入下方（支持自动提取），再拖入下载好的 <code>{esc_name}.dmg</code> 即可离线比对。</p>
          <p class="drawer-intro" data-lang="en">Copy the SHA-256 line from <a class="inline-link" href="https://github.com/{esc_repo}/releases" target="_blank" rel="noopener">GitHub Releases {svg_ext}</a> and paste it below (auto-extracted), then drop your downloaded <code>{esc_name}.dmg</code>.</p>

          <div class="sha-field-wrap">
            <input id="expected" class="sha-input" type="text" spellcheck="false" autocomplete="off" placeholder="粘贴 Release 页里的 64 位 SHA-256（支持粘贴整行）">
            <div id="sha-hint" class="sha-hint"></div>
          </div>

          <div id="dropzone" class="dropzone" role="button" tabindex="0">
            <span class="dropzone-ico">{svg_upload}</span>
            <div>
              <span data-lang="zh">把下载好的 <strong>{esc_name}.dmg</strong> 拖到这里，或点击选择文件</span>
              <span data-lang="en">Drop downloaded <strong>{esc_name}.dmg</strong> here, or click to select</span>
            </div>
            <span class="dropzone-sub">
              <span data-lang="zh">文件仅在浏览器本地读取计算，不会离开你的 Mac</span>
              <span data-lang="en">Computed locally in your browser; nothing leaves your Mac</span>
            </span>
            <input id="picker" type="file" accept=".dmg,.zip" style="display:none">
          </div>

          <div id="verdict" class="verdict" aria-live="polite"></div>

          <div class="term-wrap">
            <button id="term-toggle" class="text-disclosure" type="button" aria-expanded="false" aria-controls="term-panel">
              <span data-lang="zh">终端命令方式（适合开发者）</span>
              <span data-lang="en">Terminal command fallback</span>
              {svg_chevron}
            </button>
            <div id="term-panel" class="collapse" data-open="false">
              <div class="collapse-inner">
                <div class="cmd-box">
                  <code id="term-cmd">shasum -a 256 {shell_quoted_dmg}</code>
                  <button id="copy-cmd" class="copy-btn" type="button" data-copy="{esc_cmd_attr}">
                    {svg_copy}
                    <span class="copy-lbl-idle" data-lang="zh">复制命令</span>
                    <span class="copy-lbl-idle" data-lang="en">Copy</span>
                    <span class="copy-lbl-done" data-lang="zh">已复制</span>
                    <span class="copy-lbl-done" data-lang="en">Copied</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="safety-compare" aria-label="Safety guide">
    <div class="safety-col safety-col-ok">
      <div class="safety-head">
        {svg_shield}
        <span data-lang="zh">正常现象 · 可放心继续</span>
        <span data-lang="en">Expected · Safe to continue</span>
      </div>
      <p data-lang="zh">{redline_left_zh}</p>
      <p data-lang="en">{redline_left_en}</p>
    </div>
    <div class="safety-col safety-col-danger">
      <div class="safety-head">
        {svg_alert}
        <span data-lang="zh">安全红线 · 立即停止并删除</span>
        <span data-lang="en">Red line · Stop and delete</span>
      </div>
      <p data-lang="zh">若 macOS 提示「文件已损坏」「包含恶意软件」或「会损坏你的电脑」，或 SHA-256 校验不一致，请<strong>立即删除安装包</strong>，不要强行打开。</p>
      <p data-lang="en">If macOS warns the file is damaged or contains malware, or if SHA-256 mismatches, <strong>delete the installer immediately</strong> instead of opening it.</p>
    </div>
  </section>
</main>

<script>
let lastHash = "";
let lastFile = "";
let lastState = "idle"; // "idle" | "busy" | "done" | "error"
let hashSeq = 0;
let activeTrouble = "";
const doneSteps = new Set();

function getLang() {{
  return document.documentElement.getAttribute("data-active-lang") || "zh";
}}

function setLang(lang) {{
  const next = lang === "en" ? "en" : "zh";
  document.documentElement.setAttribute("data-active-lang", next);
  if (typeof document.documentElement.lang !== "undefined") {{
    document.documentElement.lang = next === "zh" ? "zh-CN" : "en";
  }}
  const btnZh = document.getElementById("btn-zh");
  const btnEn = document.getElementById("btn-en");
  if (btnZh) {{
    btnZh.classList.toggle("active", next === "zh");
    if (btnZh.setAttribute) btnZh.setAttribute("aria-selected", next === "zh" ? "true" : "false");
  }}
  if (btnEn) {{
    btnEn.classList.toggle("active", next === "en");
    if (btnEn.setAttribute) btnEn.setAttribute("aria-selected", next === "en" ? "true" : "false");
  }}
  const expEl = document.getElementById("expected");
  if (expEl && "placeholder" in expEl) {{
    expEl.placeholder = next === "zh"
      ? "粘贴 Release 页里的 64 位 SHA-256（支持粘贴整行）"
      : "Paste the 64-char SHA-256 from Release Notes (full line ok)";
  }}
  try {{
    if (typeof localStorage !== "undefined") localStorage.setItem("macos_app_guide_lang", next);
  }} catch (_) {{}}
  updateShaHint();
  renderTrouble();
  renderVerdict();
}}

function bindDisclosure(btnId, panelId) {{
  const btn = document.getElementById(btnId);
  const panel = document.getElementById(panelId);
  if (!btn || !panel || !btn.addEventListener) return;
  btn.addEventListener("click", () => {{
    const open = panel.getAttribute("data-open") === "true";
    const next = !open;
    panel.setAttribute("data-open", next ? "true" : "false");
    btn.setAttribute("aria-expanded", next ? "true" : "false");
  }});
}}

function updateProgress() {{
  const items = document.querySelectorAll ? document.querySelectorAll(".step-item[data-step]") : [];
  const total = items.length || 0;
  let firstPending = null;
  items.forEach(item => {{
    const step = item.getAttribute("data-step");
    const isDone = doneSteps.has(step);
    item.classList.toggle("is-done", isDone);
    if (!isDone && !firstPending) firstPending = item;
    item.querySelectorAll("[data-step-toggle]").forEach(btn => {{
      if (btn.classList && btn.classList.contains("done-toggle")) {{
        btn.setAttribute("aria-pressed", isDone ? "true" : "false");
      }}
    }});
  }});
  items.forEach(item => item.classList.toggle("is-current", item === firstPending));
  const fill = document.getElementById("progress-fill");
  if (fill && total > 0) {{
    fill.style.width = Math.round((doneSteps.size / total) * 100) + "%";
  }}
  const banner = document.getElementById("all-done-banner");
  if (banner && total > 0) {{
    banner.hidden = doneSteps.size < total;
  }}
}}

function renderTrouble() {{
  const panel = document.getElementById("trouble-panel");
  const out = document.getElementById("trouble-answer");
  if (!panel || !out) return;
  const lang = getLang();
  const chips = document.querySelectorAll ? document.querySelectorAll(".chip[data-trouble]") : [];
  chips.forEach(c => c.setAttribute("aria-selected", c.getAttribute("data-trouble") === activeTrouble ? "true" : "false"));
  if (!activeTrouble) {{
    panel.setAttribute("data-open", "false");
    return;
  }}
  const copy = {{
    unverified: {{
      danger: false,
      zh: "这是免费自签名版本的正常提示。请点弹窗里的「完成」（不要点移到废纸篓），然后直接按第 3 步去系统设置底部点「仍要打开」。",
      en: "Normal for a free self-signed build. Click “Done” (not “Move to Trash”), then continue to Step 3 and click “Open Anyway” in System Settings.",
    }},
    damaged: {{
      danger: true,
      zh: "请立即停止安装并删除此文件！重新从官方 GitHub Releases 下载，再用下方 SHA-256 校验器确认文件完整。",
      en: "Stop immediately and delete this file. Re-download from official GitHub Releases and verify its SHA-256 below before opening.",
    }},
    missing: {{
      danger: false,
      zh: "请确认两件事：① 你已经从「应用程序」双击触发过一次拦截弹窗并点了「完成」；② 在「隐私与安全性」里已经把右侧内容滚动到最底部。",
      en: "Check two things: (1) you launched the app once from Applications and clicked “Done” on the prompt, and (2) you scrolled Privacy & Security all the way to the bottom.",
    }},
  }}[activeTrouble];
  if (!copy) return;
  out.className = copy.danger ? "trouble-answer is-danger" : "trouble-answer";
  out.textContent = copy[lang];
  panel.setAttribute("data-open", "true");
}}

function extractHex(raw) {{
  const m = (raw || "").match(/[0-9a-fA-F]{{64}}/);
  return m ? m[0].toLowerCase() : "";
}}

function updateShaHint() {{
  const hint = document.getElementById("sha-hint");
  const expEl = document.getElementById("expected");
  if (!hint || !expEl) return;
  const raw = (expEl.value || "").trim();
  const hex = extractHex(raw);
  const lang = getLang();
  if (hex && raw.toLowerCase() !== hex) {{
    hint.textContent = lang === "zh"
      ? "已自动提取 64 位 SHA-256：" + hex.slice(0, 12) + "…" + hex.slice(-8)
      : "Auto-extracted 64-char SHA-256: " + hex.slice(0, 12) + "…" + hex.slice(-8);
    hint.className = "sha-hint visible";
  }} else {{
    hint.textContent = "";
    hint.className = "sha-hint";
  }}
}}

function renderVerdict() {{
  const box = document.getElementById("verdict");
  if (!box) return;
  const lang = getLang();
  if (lastState === "idle") {{
    box.className = "verdict";
    box.textContent = "";
    return;
  }}
  if (lastState === "busy") {{
    box.className = "verdict info";
    box.textContent = lang === "zh" ? "正在本地计算 SHA-256…" : "Computing SHA-256 locally…";
    return;
  }}
  if (lastState === "error") {{
    box.className = "verdict bad";
    box.textContent = lang === "zh"
      ? "浏览器无法读取或计算校验值，请展开下方终端命令手动校验。"
      : "Browser could not read or hash the file; use the Terminal fallback below.";
    return;
  }}
  const expEl = document.getElementById("expected");
  const exp = extractHex(expEl ? expEl.value : "");
  const hashLine = '<div class="hash-out">' + lastFile + ": " + lastHash + "</div>";
  if (!exp) {{
    box.className = "verdict info";
    box.innerHTML = (lang === "zh"
      ? "已算出本地 SHA-256，请粘贴发布页里的校验值进行比对："
      : "Computed local SHA-256. Paste the expected value above to compare:") + hashLine;
    return;
  }}
  if (exp === lastHash) {{
    box.className = "verdict ok";
    box.innerHTML = (lang === "zh"
      ? "<strong>校验完全一致</strong>，文件未被篡改，可以放心按步骤打开。"
      : "<strong>SHA-256 matches</strong>. File integrity verified — safe to continue.") + hashLine;
  }} else {{
    box.className = "verdict bad";
    const expLbl = lang === "zh" ? "官方期望值" : "Expected (official)";
    const actLbl = lang === "zh" ? "当前文件实际值（" + lastFile + "）" : "Actual file (" + lastFile + ")";
    box.innerHTML = (lang === "zh"
      ? "<strong>校验不一致！</strong>请立即删除此安装包并重新从官方 Releases 下载。"
      : "<strong>SHA-256 mismatch!</strong> Delete this file immediately and re-download from official Releases.")
      + '<div class="hash-diff">'
      + '<div class="hash-diff-row"><span class="hash-diff-label">' + expLbl + '</span>' + exp + '</div>'
      + '<div class="hash-diff-row"><span class="hash-diff-label">' + actLbl + '</span>' + lastHash + '</div>'
      + '</div>';
  }}
}}

async function hashFile(file) {{
  const mySeq = ++hashSeq;
  lastHash = "";
  lastFile = "";
  lastState = "busy";
  renderVerdict();
  try {{
    if (!globalThis.crypto || !globalThis.crypto.subtle) {{
      throw new Error("Web Crypto unavailable");
    }}
    const buf = await file.arrayBuffer();
    if (mySeq !== hashSeq) return;
    const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
    if (mySeq !== hashSeq) return;
    lastHash = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, "0")).join("");
    lastFile = String(file.name || "file").replace(/[<>&"']/g, "");
    lastState = "done";
    renderVerdict();
  }} catch (_) {{
    if (mySeq !== hashSeq) return;
    lastHash = "";
    lastFile = "";
    lastState = "error";
    renderVerdict();
  }}
}}

function copyTextFallback(text) {{
  if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {{
    return navigator.clipboard.writeText(text).catch(() => copyViaTextarea(text));
  }}
  return copyViaTextarea(text);
}}

function copyViaTextarea(text) {{
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {{ document.execCommand("copy"); }} catch (_) {{}}
  document.body.removeChild(ta);
  return Promise.resolve();
}}

bindDisclosure("why-toggle", "why-panel");
bindDisclosure("verify-toggle", "verify-panel");
bindDisclosure("term-toggle", "term-panel");

if (document.querySelectorAll) {{
  document.querySelectorAll("[data-step-toggle]").forEach(btn => {{
    btn.addEventListener("click", () => {{
      const s = btn.getAttribute("data-step-toggle");
      if (doneSteps.has(s)) doneSteps.delete(s);
      else doneSteps.add(s);
      updateProgress();
    }});
  }});
  document.querySelectorAll(".chip[data-trouble]").forEach(chip => {{
    chip.addEventListener("click", () => {{
      const key = chip.getAttribute("data-trouble");
      activeTrouble = activeTrouble === key ? "" : key;
      renderTrouble();
    }});
  }});
}}

const openSettingsBtn = document.getElementById("open-settings-btn");
if (openSettingsBtn && openSettingsBtn.addEventListener) {{
  openSettingsBtn.addEventListener("click", () => {{
    doneSteps.add("1");
    doneSteps.add("2");
    updateProgress();
  }});
}}

const copyBtn = document.getElementById("copy-cmd");
if (copyBtn && copyBtn.addEventListener) {{
  let copyTimer = null;
  copyBtn.addEventListener("click", () => {{
    const cmd = copyBtn.getAttribute("data-copy") || "";
    copyTextFallback(cmd).then(() => {{
      copyBtn.classList.add("copied");
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {{
        copyBtn.classList.remove("copied");
      }}, 2000);
    }});
  }});
}}

const dz = document.getElementById("dropzone");
const picker = document.getElementById("picker");
if (dz && dz.addEventListener) {{
  dz.addEventListener("click", () => {{ if (picker && picker.click) picker.click(); }});
  dz.addEventListener("keydown", e => {{
    if (e.key === "Enter" || e.key === " ") {{
      e.preventDefault();
      if (picker && picker.click) picker.click();
    }}
  }});
  dz.addEventListener("dragover", e => {{ e.preventDefault(); dz.classList.add("over"); }});
  dz.addEventListener("dragleave", () => dz.classList.remove("over"));
  dz.addEventListener("drop", e => {{
    e.preventDefault();
    dz.classList.remove("over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) hashFile(e.dataTransfer.files[0]);
  }});
}}
if (picker && picker.addEventListener) {{
  picker.addEventListener("change", e => {{
    if (e.target && e.target.files && e.target.files[0]) hashFile(e.target.files[0]);
  }});
}}
const expInput = document.getElementById("expected");
if (expInput && expInput.addEventListener) {{
  expInput.addEventListener("input", () => {{ updateShaHint(); renderVerdict(); }});
}}

let savedLang = "";
try {{
  if (typeof localStorage !== "undefined") savedLang = localStorage.getItem("macos_app_guide_lang") || "";
}} catch (_) {{}}
const initialLang = (savedLang === "zh" || savedLang === "en")
  ? savedLang
  : ((navigator.language || "zh").toLowerCase().startsWith("zh") ? "zh" : "en");
setLang(initialLang);
updateProgress();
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


def dmg_sign_command(sign_identity: str, dmg_path: Path, *, notarized: bool) -> list[str] | None:
    """Return the DMG `codesign` command, or None on the Community Track, whose image must stay unsigned.

    An untrusted signature makes Gatekeeper block the image itself on open; an unsigned image mounts (F-23).
    """
    if not notarized:
        return None
    try:
        listing = subprocess.run(
            ["security", "find-identity", "-p", "codesigning"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=30, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise PackagingError(f"Could not list signing identities to sign the DMG: {exc}") from exc
    # Only require that a Developer ID certificate is among the matches; codesign itself refuses an ambiguous name.
    matches = matching_identities(sign_identity, listing)
    if not any(cn.startswith("Developer ID Application:") for cn in matches.values()):
        raise PackagingError(
            f"The notarized track needs a Developer ID Application identity to sign the DMG, but {sign_identity!r} does not "
            "select one in the keychain. Set MACOS_APP_SIGN_IDENTITY to its full name or SHA-1, or unset MACOS_APP_NOTARIZE."
        )
    cmd = ["codesign", "--force", "--sign", sign_identity]
    # A SHA-1 identity keys `matches` directly, so the listing above already proves it is a Developer ID certificate.
    if sign_identity.startswith("Developer ID Application:") or sign_identity.lower() in matches:
        cmd.append("--timestamp")
    return [*cmd, str(dmg_path)]


def package_dmg_and_zip(
    cfg: dict[str, Any],
    repo_root: Path,
    *,
    templates_dir: Path,
    build_dir: Path | None = None,
    python_exe: str | None = None,
) -> tuple[Path, Path]:
    """Create DMG (via dmgbuild, signed only on the Developer ID Track) and verified ZIP archive (F-11, F-23)."""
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
                _write_offline_install_guide(
                    guide_file,
                    app_name,
                    release_repo,
                    notarized=notarized_mode,
                    icon_path=icon_path,
                )

        icon_locations: dict[str, list[int]] = {
            f"{app_name}.app": dmg_cfg["appIconPos"],
            "Applications": dmg_cfg["appsLinkPos"],
        }
        if guide_file is not None:
            icon_locations[guide_file.name] = dmg_cfg["guidePos"]

        stage_dmg = stage / f"{app_name}.dmg"
        sign_cmd = dmg_sign_command(sign_identity, stage_dmg, notarized=notarized_mode)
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

        if sign_cmd is not None:
            if subprocess.run(sign_cmd, check=False).returncode != 0:
                raise PackagingError(f"Could not sign the DMG with {sign_identity!r}; see the codesign error above.")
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
