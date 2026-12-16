// Template: Runtime installation & owner-only file guards for Rust macOS apps (std-only).
// Citations: F-04 (0700/0600 owner-only storage), F-10 (App Translocation / read-only volume deferral).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallIssue {
    Translocated,
    ReadOnlyVolume,
}

/// Detect whether the running `.app` is inside Gatekeeper AppTranslocation or mounted read-only (e.g. a DMG).
pub fn detect_install_issue(executable_path: &Path) -> Option<InstallIssue> {
    if executable_path
        .components()
        .any(|c| c == Component::Normal("AppTranslocation".as_ref()))
    {
        return Some(InstallIssue::Translocated);
    }

    // Heuristic check for read-only `/Volumes/...` disk images without extra crates;
    // pair with `statfs` (`MNT_RDONLY`) in production if checking custom read-only mounts.
    let mut parts = executable_path.components();
    if matches!(
        (parts.next(), parts.next()),
        (Some(Component::RootDir), Some(Component::Normal(p))) if p == "Volumes"
    ) {
        if let Some(bundle_dir) = executable_path.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")) {
            let probe = bundle_dir.join(".write_probe_unused");
            if OpenOptions::new().write(true).create_new(true).open(&probe).is_err() {
                return Some(InstallIssue::ReadOnlyVolume);
            }
            let _ = fs::remove_file(&probe);
        }
    }

    None
}

/// Write sensitive bytes atomically into `~/Library/Application Support/<app_folder>/` with `0700` dir and `0600` file modes (F-04).
pub fn write_owner_only_secret(dir: &Path, file_name: &str, payload: &[u8]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;

    let tmp_path: PathBuf = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(payload)?;
        file.sync_all()?;
    }

    let final_path = dir.join(file_name);
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Preview-session boundary helpers (F-20): keep menu-bar icons exclusive to the installed app and signal user window close.
pub fn is_preview_process(stub_env_key: &str) -> bool {
    std::env::var(stub_env_key).is_ok_and(|v| v == "1")
}

pub fn should_show_menu_bar_icon(is_preview: bool) -> bool {
    !is_preview
}

pub fn mark_preview_closed_by_user(lease_env_key: &str) {
    if let Ok(lease) = std::env::var(lease_env_key) {
        let lease_path = Path::new(&lease);
        if !lease.is_empty() && lease_path.exists() {
            let _ = fs::write(format!("{lease}.closed"), b"closed\n");
        }
    }
}

/// Production single-instance decision helper (F-21): refuse duplicate production launches when another live PID owns the bundle.
pub fn should_refuse_duplicate_instance(
    current_pid: u32,
    other_pids: &[u32],
    is_preview: bool,
    needs_installation: bool,
) -> bool {
    if is_preview || needs_installation {
        return false;
    }
    other_pids.iter().any(|&pid| pid != current_pid)
}
