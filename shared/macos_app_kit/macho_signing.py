"""Mach-O inspection, rpath scrubbing, path-leak scanning, and inside-out signing."""
from __future__ import annotations

import os
import plistlib
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable

from .config import MACHINE_RPATH_PREFIXES, is_machine_rpath

DISABLE_LIBRARY_VALIDATION_KEY = "com.apple.security.cs.disable-library-validation"
SHA1_HEX_RE = re.compile(r"^[0-9A-Fa-f]{40}$")


MACHO_SINGLE_MAGICS = {
    b"\xfe\xed\xfa\xce",  # MH_MAGIC
    b"\xce\xfa\xed\xfe",  # MH_CIGAM
    b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
    b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64
}
MACHO_FAT_BIG_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
MACHO_FAT_LITTLE_MAGICS = {b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}
ARCH_HEADER_RE = re.compile(r"\(architecture ([^)]+)\):$")


class SigningError(RuntimeError):
    """Raised when Mach-O scrubbing, leak check, or inside-out signing fails."""


def run_cmd(cmd: list[str], *, cwd: Path | None = None, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, cwd=cwd, input=input_bytes, capture_output=True, check=False)


def _has_macho_magic(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
    except OSError as exc:
        raise SigningError(f"Could not read binary header of {path}: {exc}") from exc
    if len(head) < 4:
        return False
    magic = head[:4]
    if magic in MACHO_SINGLE_MAGICS:
        return True
    if len(head) < 8:
        return False
    if magic in MACHO_FAT_BIG_MAGICS:
        # Distinguish Mach-O FAT_MAGIC (nfat_arch <= 32) from Java .class (major >= 45).
        nfat = int.from_bytes(head[4:8], "big")
        return 1 <= nfat <= 32
    if magic in MACHO_FAT_LITTLE_MAGICS:
        nfat = int.from_bytes(head[4:8], "little")
        return 1 <= nfat <= 32
    return False


def is_macho_executable(path: Path) -> bool:
    if not _has_macho_magic(path):
        return False
    res = run_cmd(["otool", "-arch", "all", "-hv", str(path)])
    if res.returncode != 0:
        raise SigningError(f"otool -arch all -hv failed on Mach-O binary {path}: {res.stderr.decode(errors='replace').strip()}")
    return "EXECUTE" in res.stdout.decode("utf-8", errors="replace")


def is_macho_binary(path: Path) -> bool:
    if not _has_macho_magic(path):
        return False
    res = run_cmd(["otool", "-arch", "all", "-hv", str(path)])
    if res.returncode != 0:
        raise SigningError(f"otool -arch all -hv failed on Mach-O binary {path}: {res.stderr.decode(errors='replace').strip()}")
    out = res.stdout.decode("utf-8", errors="replace")
    return any(kind in out for kind in ("EXECUTE", "DYLIB", "BUNDLE"))


def inspect_macho_rpaths_by_arch(path: Path) -> dict[str, list[str]]:
    """Return {arch_label: [rpaths...]} across all architectures via `otool -arch all -l`."""
    rpath_proc = run_cmd(["otool", "-arch", "all", "-l", str(path)])
    if rpath_proc.returncode != 0:
        raise SigningError(f"otool -arch all -l failed on {path}: {rpath_proc.stderr.decode(errors='replace')}")
    by_arch: dict[str, list[str]] = {}
    current_arch = "single"
    lines = rpath_proc.stdout.decode("utf-8", errors="replace").splitlines()
    for idx, line in enumerate(lines):
        m = ARCH_HEADER_RE.search(line.strip())
        if m:
            current_arch = m.group(1).strip()
            by_arch.setdefault(current_arch, [])
            continue
        if not by_arch and line.strip().endswith(":"):
            by_arch.setdefault(current_arch, [])
        if "cmd LC_RPATH" in line:
            by_arch.setdefault(current_arch, [])
            for lookahead in lines[idx + 1 : idx + 6]:
                stripped = lookahead.strip()
                if stripped.startswith("path "):
                    val = stripped.split(" ", 1)[1].rsplit(" (offset", 1)[0].strip()
                    if val not in by_arch[current_arch]:
                        by_arch[current_arch].append(val)
                    break
    if not by_arch:
        by_arch["single"] = []
    return by_arch


def inspect_macho_loads(path: Path) -> tuple[list[str], list[str], list[str]]:
    """Return (rpaths, load_dylibs, id_dylibs) across all architectures in a Mach-O file."""
    by_arch = inspect_macho_rpaths_by_arch(path)
    rpaths: list[str] = []
    for arch_rpaths in by_arch.values():
        for val in arch_rpaths:
            if val not in rpaths:
                rpaths.append(val)

    libs_proc = run_cmd(["otool", "-arch", "all", "-L", str(path)])
    if libs_proc.returncode != 0:
        raise SigningError(f"otool -arch all -L failed on {path}: {libs_proc.stderr.decode(errors='replace')}")
    load_dylibs: list[str] = []
    for line in libs_proc.stdout.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.endswith(":") or "(architecture " in s:
            continue
        dep = s.rsplit(" (compatibility version", 1)[0].strip()
        if dep and dep not in load_dylibs:
            load_dylibs.append(dep)

    id_proc = run_cmd(["otool", "-arch", "all", "-D", str(path)])
    if id_proc.returncode != 0:
        raise SigningError(f"otool -arch all -D failed on {path}: {id_proc.stderr.decode(errors='replace')}")
    id_dylibs: list[str] = []
    for line in id_proc.stdout.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.endswith(":") or "(architecture " in s:
            continue
        if s not in id_dylibs:
            id_dylibs.append(s)
    return rpaths, load_dylibs, id_dylibs


def resolve_bundled_dylib_links(binary_path: Path, app_root: Path, extra_rpaths: Iterable[str] = ()) -> list[str]:
    """Return non-system bundled library dependencies resolved against bundle Contents/Frameworks."""
    rpaths, load_dylibs, _ = inspect_macho_loads(binary_path)
    merged_rpaths = list(dict.fromkeys([*rpaths, *extra_rpaths]))
    bundled_deps: list[str] = []
    exe_dir = binary_path.parent
    loader_dir = binary_path.parent
    for dep in load_dylibs:
        if dep.startswith(("/System/", "/usr/lib/")):
            continue
        if dep.startswith("@executable_path/"):
            rel = dep[len("@executable_path/") :]
            target = (exe_dir / rel).resolve()
            if _is_inside(target, app_root):
                bundled_deps.append(dep)
        elif dep.startswith("@loader_path/"):
            rel = dep[len("@loader_path/") :]
            target = (loader_dir / rel).resolve()
            if _is_inside(target, app_root):
                bundled_deps.append(dep)
        elif dep.startswith("@rpath/"):
            rel = dep[len("@rpath/") :]
            for rp in merged_rpaths:
                base = None
                if rp.startswith("@executable_path/"):
                    base = exe_dir / rp[len("@executable_path/") :]
                elif rp.startswith("@loader_path/"):
                    base = loader_dir / rp[len("@loader_path/") :]
                if base is not None:
                    candidate = (base / rel).resolve()
                    if candidate.exists() and _is_inside(candidate, app_root):
                        bundled_deps.append(dep)
                        break
        elif _is_inside(Path(dep), app_root):
            bundled_deps.append(dep)
    return bundled_deps


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _apply_rpath_edits(target: Path, to_delete: list[str], to_add: list[str]) -> None:
    for rp in to_delete:
        res = run_cmd(["install_name_tool", "-delete_rpath", rp, str(target)])
        if res.returncode != 0:
            raise SigningError(
                f"Failed to delete machine LC_RPATH {rp!r} from {target}: "
                f"{res.stderr.decode(errors='replace').strip()}"
            )
    for rp in to_add:
        res = run_cmd(["install_name_tool", "-add_rpath", rp, str(target)])
        if res.returncode != 0:
            raise SigningError(
                f"Failed to add LC_RPATH {rp!r} to {target}: "
                f"{res.stderr.decode(errors='replace').strip()}"
            )


def scrub_rpaths_and_symbols(
    binary_path: Path,
    *,
    required_rpaths: Iterable[str] = (),
    strip_symbols: bool = True,
) -> None:
    """Delete toolchain LC_RPATH entries per architecture, enforce required RPATHs, and strip debug symbols."""
    req_list = list(dict.fromkeys(required_rpaths))
    for rp in req_list:
        if is_machine_rpath(rp):
            raise SigningError(f"Refusing machine-specific LC_RPATH {rp!r} on {binary_path}")

    by_arch = inspect_macho_rpaths_by_arch(binary_path)
    plan: dict[str, tuple[list[str], list[str]]] = {}
    for arch, arch_rpaths in by_arch.items():
        to_delete = [rp for rp in arch_rpaths if is_machine_rpath(rp)]
        to_add = [rp for rp in req_list if rp not in arch_rpaths]
        plan[arch] = (to_delete, to_add)

    unique_edits = set((tuple(d), tuple(a)) for d, a in plan.values())
    if len(by_arch) <= 1 or len(unique_edits) == 1:
        to_delete, to_add = next(iter(plan.values()))
        _apply_rpath_edits(binary_path, to_delete, to_add)
    else:
        # Multi-arch binary has asymmetric RPATHs across slices: thin, edit per slice, then re-lipo.
        orig_mode = binary_path.stat().st_mode
        with tempfile.TemporaryDirectory(prefix="macos-app-lipo-", dir=binary_path.parent) as tmp:
            tdir = Path(tmp)
            slice_paths: list[Path] = []
            for arch, (to_delete, to_add) in plan.items():
                slice_path = tdir / f"{binary_path.name}.{arch}"
                thin = run_cmd(["lipo", str(binary_path), "-thin", arch, "-output", str(slice_path)])
                if thin.returncode != 0:
                    raise SigningError(
                        f"lipo -thin {arch} failed on {binary_path}: {thin.stderr.decode(errors='replace').strip()}"
                    )
                _apply_rpath_edits(slice_path, to_delete, to_add)
                slice_paths.append(slice_path)
            rebuilt = tdir / f"{binary_path.name}.universal"
            comb = run_cmd(["lipo", "-create", *[str(p) for p in slice_paths], "-output", str(rebuilt)])
            if comb.returncode != 0:
                raise SigningError(
                    f"lipo -create failed on {binary_path}: {comb.stderr.decode(errors='replace').strip()}"
                )
            os.chmod(rebuilt, orig_mode)
            os.replace(rebuilt, binary_path)

    # Post-condition: verify every architecture slice has zero machine RPATHs and all required RPATHs.
    after = inspect_macho_rpaths_by_arch(binary_path)
    for arch, arch_rpaths in after.items():
        bad = [rp for rp in arch_rpaths if is_machine_rpath(rp)]
        if bad:
            raise SigningError(f"Machine LC_RPATH remained in {binary_path} ({arch}): {bad}")
        missing = [rp for rp in req_list if rp not in arch_rpaths]
        if missing:
            raise SigningError(f"Required LC_RPATH missing in {binary_path} ({arch}): {missing}")

    if strip_symbols:
        res = run_cmd(["xcrun", "strip", "-S", str(binary_path)])
        if res.returncode != 0:
            raise SigningError(
                f"xcrun strip -S failed on {binary_path}: {res.stderr.decode(errors='replace').strip()}"
            )


def find_leaked_paths(binary_path: Path, forbidden_prefixes: Iterable[str]) -> list[str]:
    """Scan binary bytes for local repository, home, or Cargo source paths (F-09, F-17)."""
    raw = binary_path.read_bytes()
    hits: list[str] = []
    for prefix in forbidden_prefixes:
        if not prefix:
            continue
        clean = prefix.rstrip("/")
        if not clean:
            continue
        slash_needle = (clean + "/").encode("utf-8")
        nul_needle = (clean + "\0").encode("utf-8")
        bare_bytes = clean.encode("utf-8")
        if slash_needle in raw:
            hits.append(clean + "/")
        elif nul_needle in raw or raw.endswith(bare_bytes):
            hits.append(clean)
    # Also detect local macOS home path sequences (with or without trailing slash) embedded by toolchains.
    home_prefix = b"/" + b"Users/"
    for match in re.finditer(home_prefix + rb"([A-Za-z0-9._-]+)(?:/(?:[^\x00]{1,120})|(?=\x00|$))", raw):
        username = match.group(1).decode("utf-8", errors="ignore")
        if username in {"you", "me", "user", "username", "name", "example"}:
            continue
        sample = match.group(0).decode("utf-8", errors="replace")
        if sample not in hits:
            hits.append(sample)
        if len(hits) >= 5:
            break
    return hits


def scan_bundle_leaked_paths(bundle_root: Path, forbidden_prefixes: Iterable[str]) -> dict[str, list[str]]:
    """Scan every Mach-O executable or library in a bundle (including nested apps) for leaked paths."""
    findings: dict[str, list[str]] = {}
    for root, dirs, files in os.walk(bundle_root, followlinks=False):
        rp = Path(root)
        dirs[:] = sorted(d for d in dirs if not (rp / d).is_symlink())
        for name in sorted(files):
            candidate = rp / name
            if candidate.is_symlink() or not is_macho_binary(candidate):
                continue
            hits = find_leaked_paths(candidate, forbidden_prefixes)
            if hits:
                findings[candidate.relative_to(bundle_root).as_posix()] = hits
    return findings


def read_entitlements(path: Path) -> dict[str, object]:
    res = run_cmd(["codesign", "-d", "--entitlements", "-", "--xml", str(path)])
    if res.returncode != 0:
        raise SigningError(f"codesign --entitlements failed on {path}: {res.stderr.decode(errors='replace').strip()}")
    raw = res.stdout.strip()
    if not raw:
        return {}
    try:
        parsed = plistlib.loads(raw)
        if not isinstance(parsed, dict):
            raise SigningError(f"Unexpected non-dict entitlements on {path}")
        return parsed
    except Exception as exc:
        raise SigningError(f"Malformed entitlements plist on {path}: {exc}") from exc


def codesign_details(path: Path) -> tuple[str, list[str]]:
    res = run_cmd(["codesign", "-dvv", str(path)])
    if res.returncode != 0:
        raise SigningError(f"codesign -dvv failed on {path}: {res.stderr.decode(errors='replace').strip()}")
    stderr = res.stderr.decode("utf-8", errors="replace")
    return stderr, stderr.splitlines()


def _lookup_identity_common_names(identity: str) -> list[str]:
    """Resolve matching certificate Common Name(s) from `security find-identity -p codesigning`."""
    res = run_cmd(["security", "find-identity", "-p", "codesigning"])
    if res.returncode != 0:
        return []
    out = res.stdout.decode("utf-8", errors="replace")
    needle = identity.lower()
    is_hash = bool(SHA1_HEX_RE.fullmatch(identity))
    names: list[str] = []
    for line in out.splitlines():
        m = re.search(r"([0-9A-Fa-f]{40})\s+\"([^\"]+)\"", line)
        if not m:
            continue
        sha1_hex, cn = m.group(1), m.group(2)
        if is_hash:
            if sha1_hex.lower() == needle:
                names.append(cn)
        elif needle in cn.lower():
            names.append(cn)
    return names


def matching_identities(identity: str, listing: str) -> dict[str, str]:
    """Map lowercase SHA-1 to Common Name for each certificate `identity` selects in `security find-identity` output.

    Mirrors codesign(1) as observed (F-02): names match case-insensitively and an exact name wins over a partial one.
    More than one result means the identity is ambiguous.
    """
    if identity == "-":
        return {}
    needle = identity.lower()
    rows = {sha1.lower(): cn for sha1, cn in re.findall(r'([0-9A-Fa-f]{40})\s+"(.*)"', listing)}
    if SHA1_HEX_RE.fullmatch(identity):
        return {sha1: cn for sha1, cn in rows.items() if sha1 == needle}
    exact = {sha1: cn for sha1, cn in rows.items() if cn.lower() == needle}
    return exact or {sha1: cn for sha1, cn in rows.items() if needle in cn.lower()}


def is_developer_id_identity(identity: str) -> bool:
    if identity == "-":
        return False
    if identity.startswith("Developer ID Application:"):
        return True
    if SHA1_HEX_RE.fullmatch(identity):
        return any(cn.startswith("Developer ID Application:") for cn in _lookup_identity_common_names(identity))
    return False


def _target_has_developer_id_authority(target: Path) -> bool:
    try:
        _, lines = codesign_details(target)
    except SigningError:
        return False
    return any(line.startswith("Authority=Developer ID Application:") for line in lines)


def verify_identity_available(identity: str) -> None:
    if identity == "-":
        return
    # Never pass `-v` here: `-v` hides locally created self-signed certificates (F-02).
    res = run_cmd(["security", "find-identity", "-p", "codesigning"])
    if res.returncode != 0:
        raise SigningError("Failed to query codesigning identities via security(1)")
    out = res.stdout.decode("utf-8", errors="replace")
    if identity.lower() not in out.lower():
        raise SigningError(
            f"Code signing identity {identity!r} is unavailable in keychain. "
            "Run `create-signing-cert.sh` and import it via handoff, or set SIGN_IDENTITY."
        )


def _merge_entitlements_file(
    base_plist: Path | None,
    add_disable_lib_val: bool,
    tmp_dir: Path,
    label: str,
) -> Path | None:
    data: dict[str, object] = {}
    if base_plist is not None:
        raw = plistlib.loads(base_plist.read_bytes())
        if not isinstance(raw, dict):
            raise SigningError(f"Entitlements plist must be a dictionary: {base_plist}")
        data.update(raw)
    if add_disable_lib_val:
        existing = data.get(DISABLE_LIBRARY_VALIDATION_KEY)
        if existing is False:
            raise SigningError(
                f"Entitlements conflict on {label}: {base_plist} sets {DISABLE_LIBRARY_VALIDATION_KEY}=false "
                "but component requires disable-library-validation"
            )
        data[DISABLE_LIBRARY_VALIDATION_KEY] = True
    if not data:
        return None
    out = tmp_dir / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', label)}.entitlements"
    out.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML))
    return out


def _sign_target(
    target: Path,
    identity: str,
    *,
    entitlements: Path | None = None,
    preserve_entitlements: bool = False,
) -> None:
    cmd = ["codesign", "--force", "--sign", identity, "--options", "runtime"]
    if is_developer_id_identity(identity):
        cmd.append("--timestamp")
    if preserve_entitlements:
        cmd.append("--preserve-metadata=entitlements")
    elif entitlements is not None:
        cmd.extend(["--entitlements", str(entitlements)])
    cmd.append(str(target))
    res = run_cmd(cmd)
    if res.returncode != 0:
        raise SigningError(f"codesign failed on {target}: {res.stderr.decode(errors='replace').strip()}")


def _sign_sparkle_framework(sparkle: Path, identity: str) -> None:
    # Exact order per Sparkle sandboxing docs (F-06).
    sparkle_real = sparkle.resolve()
    for rel, preserve in (
        ("Versions/B/XPCServices/Installer.xpc", False),
        ("Versions/B/XPCServices/Downloader.xpc", True),
        ("Versions/B/Autoupdate", False),
        ("Versions/B/Updater.app", False),
    ):
        comp = sparkle / rel
        if comp.exists() or comp.is_symlink():
            if not _is_inside(comp, sparkle_real):
                raise SigningError(f"Refusing Sparkle component resolving outside framework: {comp}")
            _sign_target(comp, identity, preserve_entitlements=preserve)
    _sign_target(sparkle, identity)


def _needs_disable_library_validation(
    binary_path: Path,
    app_root: Path,
    identity: str,
    allow_community_exception: bool,
    extra_rpaths: Iterable[str] = (),
) -> bool:
    if identity == "-" or is_developer_id_identity(identity):
        return False
    if not allow_community_exception:
        return False
    _, lines = codesign_details(binary_path)
    no_team = any(line == "TeamIdentifier=not set" for line in lines)
    hardened = any(line.startswith("CodeDirectory ") and "runtime" in line for line in lines)
    if not (no_team and hardened):
        return False
    bundled = resolve_bundled_dylib_links(binary_path, app_root, extra_rpaths=extra_rpaths)
    return bool(bundled)


def sign_single_bundle(
    bundle_root: Path,
    *,
    identity: str,
    outer_app_root: Path,
    main_entitlements: Path | None,
    helper_entitlements: dict[str, Path | None],
    helper_disable_lib_val: dict[str, bool],
    main_disable_lib_val: bool,
    extra_rpaths: dict[str, list[str]],
    nested_configs: dict[str, dict[str, object]],
    tmp_dir: Path,
) -> None:
    """Recursively sign nested apps, frameworks, helpers, and main app inside-out (F-05, F-06)."""
    contents = bundle_root / "Contents"
    # 1. Nested .app bundles first (inside Helpers/ or MacOS/)
    for subdir in ("Helpers", "MacOS"):
        folder = contents / subdir
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            if entry.is_dir() and not entry.is_symlink() and entry.name.endswith(".app"):
                nested_rel_key = f"{subdir}/{entry.name}"
                ncfg = nested_configs.get(nested_rel_key, {})
                sign_single_bundle(
                    entry,
                    identity=identity,
                    outer_app_root=outer_app_root,
                    main_entitlements=ncfg.get("entitlements"),  # type: ignore[arg-type]
                    helper_entitlements={},
                    helper_disable_lib_val={},
                    main_disable_lib_val=bool(ncfg.get("disable_lib_val", True)),
                    extra_rpaths={str(ncfg.get("exe_rel", "")): list(ncfg.get("rpaths", []))},  # type: ignore[arg-type]
                    nested_configs={},
                    tmp_dir=tmp_dir,
                )

    # 2. Frameworks inside Contents/Frameworks
    frameworks_dir = contents / "Frameworks"
    if frameworks_dir.is_dir():
        sparkle = frameworks_dir / "Sparkle.framework"
        if sparkle.is_dir():
            _sign_sparkle_framework(sparkle, identity)
        for item in sorted(frameworks_dir.iterdir()):
            if item == sparkle or item.is_symlink():
                continue
            if item.suffix in {".framework", ".dylib"} or is_macho_binary(item):
                _sign_target(item, identity)

    # 3. Bare executables in Contents/Helpers and secondary executables in Contents/MacOS
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    main_exe_name = info.get("CFBundleExecutable")
    for subdir in ("Helpers", "MacOS"):
        folder = contents / subdir
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink() or entry.is_dir():
                continue
            if subdir == "MacOS" and entry.name == main_exe_name:
                continue
            if not is_macho_executable(entry):
                continue
            rel_key = f"{subdir}/{entry.name}"
            base_ent = helper_entitlements.get(rel_key)
            _sign_target(entry, identity, entitlements=base_ent)
            if _needs_disable_library_validation(
                entry,
                outer_app_root,
                identity,
                helper_disable_lib_val.get(rel_key, True),
                extra_rpaths=extra_rpaths.get(rel_key, ()),
            ):
                merged = _merge_entitlements_file(base_ent, True, tmp_dir, rel_key)
                _sign_target(entry, identity, entitlements=merged)
            # Developer ID builds must never carry disable-library-validation on bare helpers either (F-05).
            if identity != "-" and (is_developer_id_identity(identity) or _target_has_developer_id_authority(entry)):
                helper_ents = read_entitlements(entry)
                if helper_ents.get(DISABLE_LIBRARY_VALIDATION_KEY) is True:
                    raise SigningError(
                        f"Developer ID helper {rel_key} in {bundle_root.name} must not carry {DISABLE_LIBRARY_VALIDATION_KEY}"
                    )

    # 4. Outer bundle / main executable
    main_exe_path = contents / "MacOS" / str(main_exe_name)
    _sign_target(bundle_root, identity, entitlements=main_entitlements)
    main_rel_key = f"MacOS/{main_exe_name}"
    if is_macho_executable(main_exe_path) and _needs_disable_library_validation(
        main_exe_path,
        outer_app_root,
        identity,
        main_disable_lib_val,
        extra_rpaths=extra_rpaths.get(main_rel_key, ()),
    ):
        merged = _merge_entitlements_file(main_entitlements, True, tmp_dir, bundle_root.name)
        _sign_target(bundle_root, identity, entitlements=merged)

    # Developer ID builds must never carry disable-library-validation (F-05).
    if identity != "-" and is_macho_executable(main_exe_path) and (
        is_developer_id_identity(identity) or _target_has_developer_id_authority(bundle_root)
    ):
        ents = read_entitlements(bundle_root)
        if ents.get(DISABLE_LIBRARY_VALIDATION_KEY) is True:
            raise SigningError(
                f"Developer ID build {bundle_root.name} must not carry {DISABLE_LIBRARY_VALIDATION_KEY}"
            )

    verify = run_cmd(["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(bundle_root)])
    if verify.returncode != 0:
        raise SigningError(
            f"codesign --verify failed on {bundle_root}: {verify.stderr.decode(errors='replace').strip()}"
        )
