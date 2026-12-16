"""Configuration loader, schema validator, path guard, and project detector."""
from __future__ import annotations

import copy
import json
import os
import plistlib
import posixpath
import re
from pathlib import Path
from typing import Any

NAME_RE = re.compile(r"^(?!(?:\.|\.\.)$)[A-Za-z0-9][A-Za-z0-9._ -]*$")
EXEC_RE = re.compile(r"^(?!(?:\.|\.\.)$)[A-Za-z0-9][A-Za-z0-9._-]*$")
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
MIN_OS_RE = re.compile(r"^[0-9]+(\.[0-9]+){0,2}$")
REPO_RE = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9._-]*$")
TCC_RE = re.compile(r"^kTCCService[A-Za-z0-9]+$")
ENV_PREFIX_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
SCENE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SUFFIX_RE = re.compile(r"^\.[A-Za-z0-9-]+$")
CASK_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
GUIDE_NAME_RE = re.compile(r"^(?!(?:\.|\.\.)$)[^/\\]+$")
VALID_ARCHS = {"arm64", "x86_64"}
VALID_ADAPTERS = {"swiftpm", "cargo", "custom"}
VALID_SUBDIRS = {"MacOS", "Helpers"}
VALID_LIFECYCLES = {"resident", "onDemand"}
MACHINE_RPATH_PREFIXES = ("/Library/Developer/", "/Applications/Xcode")


class ConfigError(ValueError):
    """Raised when .agents/macos-app.json violates schema or safety boundaries."""


def validate_rel_path(value: Any, field: str, *, allow_dot: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{field}: must be a non-empty relative path")
    if value == ".":
        if allow_dot:
            return value
        raise ConfigError(f"{field}: '.' is not permitted here")
    if value.startswith("/") or "\\" in value or "\0" in value:
        raise ConfigError(f"{field}: must be a relative POSIX path without backslashes")
    parts = value.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ConfigError(f"{field}: path segments '.', '..', and empty slashes are forbidden ({value!r})")
    return value


def resolve_inside_repo(repo_root: Path, rel_path: str, field: str, *, allow_dot: bool = False) -> Path:
    clean = validate_rel_path(rel_path, field, allow_dot=allow_dot)
    root_real = repo_root.resolve()
    candidate = root_real if clean == "." else root_real / clean
    # Check ancestor symlinks inside repo_root before resolving final leaf.
    cur = root_real
    if clean != ".":
        for part in clean.split("/"):
            cur = cur / part
            if cur.is_symlink():
                raise ConfigError(f"{field}: symlinked path inside repository is forbidden: {cur}")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise ConfigError(f"{field}: escapes repository root: {rel_path}") from exc
    return resolved


def _require_dict(obj: Any, field: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ConfigError(f"{field}: expected JSON object")
    return obj


def _reject_unknown_keys(obj: dict[str, Any], allowed: set[str], field: str) -> None:
    extra = sorted(set(obj) - allowed)
    if extra:
        raise ConfigError(f"{field}: unknown key(s): {', '.join(extra)}")


def _require_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"{field}: expected boolean")
    return val


def _require_int(val: Any, field: str, minimum: int = 0) -> int:
    if type(val) is not int or val < minimum:
        raise ConfigError(f"{field}: expected integer >= {minimum}")
    return val


def _require_str(val: Any, field: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(val, str) or not val:
        raise ConfigError(f"{field}: expected non-empty string")
    if pattern is not None and not pattern.fullmatch(val):
        raise ConfigError(f"{field}: invalid value {val!r}")
    return val


def is_machine_rpath(rpath: str) -> bool:
    """Return True if rpath resolves to a machine-local Xcode/CommandLineTools prefix."""
    # Collapse leading '//' because POSIX normpath preserves a leading double slash.
    collapsed = re.sub(r"^/+", "/", rpath)
    norm = posixpath.normpath(collapsed)
    return norm.startswith(MACHINE_RPATH_PREFIXES) or norm in ("/Library/Developer", "/Applications/Xcode")


def _validate_rpaths(val: Any, field: str) -> list[str]:
    if not isinstance(val, list):
        raise ConfigError(f"{field}: expected array of strings")
    out: list[str] = []
    for idx, item in enumerate(val):
        s = _require_str(item, f"{field}[{idx}]")
        if "\0" in s:
            raise ConfigError(f"{field}[{idx}]: null byte forbidden")
        if is_machine_rpath(s):
            raise ConfigError(f"{field}[{idx}]: machine-specific rpath is forbidden ({s!r})")
        out.append(s)
    return out


def validate_config(raw: Any) -> dict[str, Any]:
    """Validate raw JSON dict against macos-app.v1 contract and return normalized dict."""
    root = _require_dict(raw, "root")
    _reject_unknown_keys(
        root,
        {"$schema", "version", "app", "build", "signing", "permissions", "preview", "updates", "packaging"},
        "root",
    )
    if type(root.get("version")) is not int or root.get("version") != 1:
        raise ConfigError("version: must equal integer 1")

    # app
    app_in = _require_dict(root.get("app"), "app")
    _reject_unknown_keys(
        app_in,
        {"name", "bundleId", "minMacOS", "archs", "infoPlist", "resourcesDir", "icon", "repository"},
        "app",
    )
    archs_raw = app_in.get("archs", ["arm64", "x86_64"])
    if not isinstance(archs_raw, list) or not archs_raw:
        raise ConfigError("app.archs: expected non-empty unique array")
    seen_archs: set[str] = set()
    for idx, a in enumerate(archs_raw):
        if not isinstance(a, str) or a not in VALID_ARCHS:
            raise ConfigError(f"app.archs[{idx}]: unsupported arch {a!r}")
        if a in seen_archs:
            raise ConfigError(f"app.archs[{idx}]: duplicate arch {a!r}")
        seen_archs.add(a)
    app = {
        "name": _require_str(app_in.get("name"), "app.name", NAME_RE),
        "bundleId": _require_str(app_in.get("bundleId"), "app.bundleId", BUNDLE_ID_RE),
        "minMacOS": _require_str(app_in.get("minMacOS"), "app.minMacOS", MIN_OS_RE),
        "archs": list(archs_raw),
        "infoPlist": validate_rel_path(app_in.get("infoPlist", "Resources/Info.plist"), "app.infoPlist"),
        "resourcesDir": validate_rel_path(app_in.get("resourcesDir", "Resources"), "app.resourcesDir"),
        "icon": validate_rel_path(app_in.get("icon", "Resources/AppIcon.icns"), "app.icon"),
        "repository": _require_str(app_in.get("repository"), "app.repository", REPO_RE),
    }

    # build
    build_in = _require_dict(root.get("build"), "build")
    _reject_unknown_keys(
        build_in,
        {
            "adapter",
            "packageDir",
            "command",
            "preBuildCommands",
            "cargo",
            "mainExecutable",
            "extraExecutables",
            "nestedApps",
            "frameworks",
            "licenses",
            "buildNumberOffset",
        },
        "build",
    )
    adapter = build_in.get("adapter")
    if not isinstance(adapter, str) or adapter not in VALID_ADAPTERS:
        raise ConfigError(f"build.adapter: must be one of {sorted(VALID_ADAPTERS)}")
    package_dir = validate_rel_path(build_in.get("packageDir", "."), "build.packageDir", allow_dot=True)

    command = build_in.get("command")
    if command is not None:
        if not isinstance(command, list) or not command or not all(isinstance(x, str) and x for x in command):
            raise ConfigError("build.command: must be a non-empty array of strings")
    elif adapter == "custom":
        raise ConfigError("build.command: required when build.adapter == 'custom'")

    pre_cmds_raw = build_in.get("preBuildCommands", [])
    if not isinstance(pre_cmds_raw, list):
        raise ConfigError("build.preBuildCommands: expected array of command arrays")
    pre_cmds: list[list[str]] = []
    for idx, cmd in enumerate(pre_cmds_raw):
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
            raise ConfigError(f"build.preBuildCommands[{idx}]: expected non-empty array of strings")
        pre_cmds.append(list(cmd))

    cargo_raw = build_in.get("cargo", {})
    cargo_dict = _require_dict(cargo_raw, "build.cargo")
    _reject_unknown_keys(cargo_dict, {"workspace", "package", "bins", "profile", "locked", "remapPathPrefixes"}, "build.cargo")
    cargo_bins = cargo_dict.get("bins", [])
    if not isinstance(cargo_bins, list) or not all(isinstance(x, str) and x for x in cargo_bins):
        raise ConfigError("build.cargo.bins: expected array of strings")
    cargo = {
        "workspace": _require_bool(cargo_dict.get("workspace", False), "build.cargo.workspace"),
        "package": _require_str(cargo_dict["package"], "build.cargo.package") if "package" in cargo_dict else None,
        "bins": list(cargo_bins),
        "profile": _require_str(cargo_dict.get("profile", "release"), "build.cargo.profile"),
        "locked": _require_bool(cargo_dict.get("locked", True), "build.cargo.locked"),
        "remapPathPrefixes": _require_bool(cargo_dict.get("remapPathPrefixes", True), "build.cargo.remapPathPrefixes"),
    }

    main_in = _require_dict(build_in.get("mainExecutable"), "build.mainExecutable")
    _reject_unknown_keys(
        main_in,
        {"name", "source", "bundleSubdir", "entitlements", "communityDisableLibraryValidation", "rpaths"},
        "build.mainExecutable",
    )
    if main_in.get("bundleSubdir", "MacOS") != "MacOS":
        raise ConfigError("build.mainExecutable.bundleSubdir: main executable must reside in 'MacOS'")
    main_exe = {
        "name": _require_str(main_in.get("name"), "build.mainExecutable.name", EXEC_RE),
        "source": validate_rel_path(main_in["source"], "build.mainExecutable.source") if "source" in main_in else None,
        "bundleSubdir": "MacOS",
        "entitlements": validate_rel_path(main_in["entitlements"], "build.mainExecutable.entitlements") if "entitlements" in main_in else None,
        "communityDisableLibraryValidation": _require_bool(
            main_in["communityDisableLibraryValidation"],
            "build.mainExecutable.communityDisableLibraryValidation",
        )
        if "communityDisableLibraryValidation" in main_in
        else None,
        "rpaths": _validate_rpaths(main_in.get("rpaths", []), "build.mainExecutable.rpaths"),
    }

    seen_destinations: set[tuple[str, str]] = {("MacOS", main_exe["name"].lower())}
    extra_raw = build_in.get("extraExecutables", [])
    if not isinstance(extra_raw, list):
        raise ConfigError("build.extraExecutables: expected array")
    extras: list[dict[str, Any]] = []
    for idx, item in enumerate(extra_raw):
        ed = _require_dict(item, f"build.extraExecutables[{idx}]")
        _reject_unknown_keys(
            ed,
            {"name", "source", "bundleSubdir", "lifecycle", "entitlements", "communityDisableLibraryValidation", "rpaths"},
            f"build.extraExecutables[{idx}]",
        )
        ename = _require_str(ed.get("name"), f"build.extraExecutables[{idx}].name", EXEC_RE)
        esrc = validate_rel_path(ed.get("source"), f"build.extraExecutables[{idx}].source")
        esub = ed.get("bundleSubdir", "Helpers")
        if not isinstance(esub, str) or esub not in VALID_SUBDIRS:
            raise ConfigError(f"build.extraExecutables[{idx}].bundleSubdir: must be MacOS or Helpers")
        elifc = ed.get("lifecycle", "onDemand")
        if not isinstance(elifc, str) or elifc not in VALID_LIFECYCLES:
            raise ConfigError(f"build.extraExecutables[{idx}].lifecycle: must be resident or onDemand")
        dest_key = (esub, ename.lower())
        if dest_key in seen_destinations:
            raise ConfigError(f"build.extraExecutables[{idx}]: destination collision in Contents/{esub}/{ename}")
        seen_destinations.add(dest_key)
        extras.append({
            "name": ename,
            "source": esrc,
            "bundleSubdir": esub,
            "lifecycle": elifc,
            "entitlements": validate_rel_path(ed["entitlements"], f"build.extraExecutables[{idx}].entitlements")
            if "entitlements" in ed
            else None,
            "communityDisableLibraryValidation": _require_bool(
                ed["communityDisableLibraryValidation"],
                f"build.extraExecutables[{idx}].communityDisableLibraryValidation",
            )
            if "communityDisableLibraryValidation" in ed
            else None,
            "rpaths": _validate_rpaths(ed.get("rpaths", []), f"build.extraExecutables[{idx}].rpaths"),
        })

    nested_raw = build_in.get("nestedApps", [])
    if not isinstance(nested_raw, list):
        raise ConfigError("build.nestedApps: expected array")
    nested_apps: list[dict[str, Any]] = []
    nested_names: set[str] = set()
    nested_names_lower: set[str] = set()
    seen_bundle_ids: set[str] = {app["bundleId"].lower()}
    for idx, item in enumerate(nested_raw):
        nd = _require_dict(item, f"build.nestedApps[{idx}]")
        _reject_unknown_keys(
            nd,
            {
                "name",
                "bundleId",
                "bundleSubdir",
                "executable",
                "infoPlist",
                "displayName",
                "lsuiElement",
                "resourcesDir",
                "icon",
                "lifecycle",
                "frameworks",
            },
            f"build.nestedApps[{idx}]",
        )
        nname = _require_str(nd.get("name"), f"build.nestedApps[{idx}].name", NAME_RE)
        if nname.lower() in nested_names_lower:
            raise ConfigError(f"build.nestedApps[{idx}].name: duplicate nested app name {nname!r}")
        nested_names_lower.add(nname.lower())
        nbid = _require_str(nd.get("bundleId"), f"build.nestedApps[{idx}].bundleId", BUNDLE_ID_RE)
        if nbid.lower() in seen_bundle_ids:
            raise ConfigError(f"build.nestedApps[{idx}].bundleId: duplicate bundle identifier {nbid}")
        seen_bundle_ids.add(nbid.lower())
        nsub = nd.get("bundleSubdir", "Helpers")
        if not isinstance(nsub, str) or nsub not in VALID_SUBDIRS:
            raise ConfigError(f"build.nestedApps[{idx}].bundleSubdir: must be Helpers or MacOS")
        dest_key = (nsub, f"{nname.lower()}.app")
        if dest_key in seen_destinations:
            raise ConfigError(f"build.nestedApps[{idx}]: destination collision in Contents/{nsub}/{nname}.app")
        seen_destinations.add(dest_key)
        nested_names.add(nname)
        nlifc = nd.get("lifecycle", "onDemand")
        if not isinstance(nlifc, str) or nlifc not in VALID_LIFECYCLES:
            raise ConfigError(f"build.nestedApps[{idx}].lifecycle: must be resident or onDemand")

        ex = _require_dict(nd.get("executable"), f"build.nestedApps[{idx}].executable")
        _reject_unknown_keys(
            ex,
            {"name", "source", "entitlements", "communityDisableLibraryValidation", "rpaths"},
            f"build.nestedApps[{idx}].executable",
        )
        nfws_raw = nd.get("frameworks", [])
        if not isinstance(nfws_raw, list):
            raise ConfigError(f"build.nestedApps[{idx}].frameworks: expected array")
        nfws: list[str] = []
        seen_nfw_names: set[str] = set()
        for j, fw in enumerate(nfws_raw):
            clean_nfw = validate_rel_path(fw, f"build.nestedApps[{idx}].frameworks[{j}]")
            base_nfw = Path(clean_nfw).name.lower()
            if base_nfw in seen_nfw_names:
                raise ConfigError(f"build.nestedApps[{idx}].frameworks[{j}]: duplicate framework name {base_nfw}")
            seen_nfw_names.add(base_nfw)
            nfws.append(clean_nfw)

        nested_apps.append({
            "name": nname,
            "bundleId": nbid,
            "bundleSubdir": nsub,
            "executable": {
                "name": _require_str(ex.get("name"), f"build.nestedApps[{idx}].executable.name", EXEC_RE),
                "source": validate_rel_path(ex["source"], f"build.nestedApps[{idx}].executable.source")
                if "source" in ex
                else None,
                "entitlements": validate_rel_path(ex["entitlements"], f"build.nestedApps[{idx}].executable.entitlements")
                if "entitlements" in ex
                else None,
                "communityDisableLibraryValidation": _require_bool(
                    ex["communityDisableLibraryValidation"],
                    f"build.nestedApps[{idx}].executable.communityDisableLibraryValidation",
                )
                if "communityDisableLibraryValidation" in ex
                else None,
                "rpaths": _validate_rpaths(ex.get("rpaths", []), f"build.nestedApps[{idx}].executable.rpaths"),
            },
            "infoPlist": validate_rel_path(nd["infoPlist"], f"build.nestedApps[{idx}].infoPlist")
            if "infoPlist" in nd
            else None,
            "displayName": _require_str(nd["displayName"], f"build.nestedApps[{idx}].displayName")
            if "displayName" in nd
            else nname,
            "lsuiElement": _require_bool(nd.get("lsuiElement", False), f"build.nestedApps[{idx}].lsuiElement"),
            "resourcesDir": validate_rel_path(nd["resourcesDir"], f"build.nestedApps[{idx}].resourcesDir")
            if "resourcesDir" in nd
            else None,
            "icon": validate_rel_path(nd["icon"], f"build.nestedApps[{idx}].icon") if "icon" in nd else None,
            "lifecycle": nlifc,
            "frameworks": nfws,
        })

    fws_raw = build_in.get("frameworks", [])
    if not isinstance(fws_raw, list):
        raise ConfigError("build.frameworks: expected array")
    fws: list[str] = []
    seen_fw_names: set[str] = set()
    for idx, fw in enumerate(fws_raw):
        clean_fw = validate_rel_path(fw, f"build.frameworks[{idx}]")
        base_fw = Path(clean_fw).name.lower()
        if base_fw in seen_fw_names:
            raise ConfigError(f"build.frameworks[{idx}]: duplicate framework name {base_fw}")
        seen_fw_names.add(base_fw)
        fws.append(clean_fw)

    lic_raw = build_in.get("licenses", [])
    if not isinstance(lic_raw, list):
        raise ConfigError("build.licenses: expected array")
    licenses: list[dict[str, str]] = []
    seen_lic_dest: set[str] = set()
    for idx, item in enumerate(lic_raw):
        ld = _require_dict(item, f"build.licenses[{idx}]")
        _reject_unknown_keys(ld, {"source", "dest"}, f"build.licenses[{idx}]")
        dest = _require_str(ld.get("dest"), f"build.licenses[{idx}].dest", EXEC_RE)
        if dest.lower() in seen_lic_dest:
            raise ConfigError(f"build.licenses[{idx}].dest: duplicate destination {dest}")
        seen_lic_dest.add(dest.lower())
        licenses.append({
            "source": validate_rel_path(ld.get("source"), f"build.licenses[{idx}].source"),
            "dest": dest,
        })

    build = {
        "adapter": adapter,
        "packageDir": package_dir,
        "command": list(command) if command else None,
        "preBuildCommands": pre_cmds,
        "cargo": cargo,
        "mainExecutable": main_exe,
        "extraExecutables": extras,
        "nestedApps": nested_apps,
        "frameworks": fws,
        "licenses": licenses,
        "buildNumberOffset": _require_int(build_in.get("buildNumberOffset", 0), "build.buildNumberOffset", 0),
    }

    # signing
    sign_in = _require_dict(root.get("signing"), "signing")
    _reject_unknown_keys(
        sign_in,
        {"defaultIdentity", "envPrefix", "communityDisableLibraryValidation", "entitlements", "rejectLeakedPaths"},
        "signing",
    )
    signing = {
        "defaultIdentity": _require_str(sign_in.get("defaultIdentity"), "signing.defaultIdentity"),
        "envPrefix": _require_str(sign_in["envPrefix"], "signing.envPrefix", ENV_PREFIX_RE)
        if "envPrefix" in sign_in
        else None,
        "communityDisableLibraryValidation": _require_bool(
            sign_in.get("communityDisableLibraryValidation", True),
            "signing.communityDisableLibraryValidation",
        ),
        "entitlements": validate_rel_path(sign_in["entitlements"], "signing.entitlements")
        if "entitlements" in sign_in
        else None,
        "rejectLeakedPaths": _require_bool(sign_in.get("rejectLeakedPaths", True), "signing.rejectLeakedPaths"),
    }

    # permissions
    perms_raw = root.get("permissions", [])
    if not isinstance(perms_raw, list):
        raise ConfigError("permissions: expected array")
    perms: list[dict[str, Any]] = []
    for idx, item in enumerate(perms_raw):
        pd = _require_dict(item, f"permissions[{idx}]")
        _reject_unknown_keys(pd, {"name", "tccService", "optional", "appliesTo", "featureCondition"}, f"permissions[{idx}]")
        applies_to = pd.get("appliesTo", "main")
        if not isinstance(applies_to, str) or (applies_to != "main" and applies_to not in nested_names):
            raise ConfigError(f"permissions[{idx}].appliesTo: unknown component {applies_to!r}")
        perms.append({
            "name": _require_str(pd.get("name"), f"permissions[{idx}].name"),
            "tccService": _require_str(pd.get("tccService"), f"permissions[{idx}].tccService", TCC_RE),
            "optional": _require_bool(pd.get("optional", False), f"permissions[{idx}].optional"),
            "appliesTo": applies_to,
            "featureCondition": _require_str(pd["featureCondition"], f"permissions[{idx}].featureCondition")
            if "featureCondition" in pd
            else None,
        })

    # preview
    prev_in = _require_dict(root.get("preview", {}), "preview")
    _reject_unknown_keys(
        prev_in,
        {"enabled", "bundleIdSuffix", "stubEnv", "sceneEnvVar", "darkEnvVar", "outputEnvVar", "leaseEnvVar", "scenes"},
        "preview",
    )
    stub_env = prev_in.get("stubEnv", {})
    if not isinstance(stub_env, dict) or not all(isinstance(k, str) and k and isinstance(v, str) for k, v in stub_env.items()):
        raise ConfigError("preview.stubEnv: expected string-to-string map")
    scenes_raw = prev_in.get("scenes", [])
    if not isinstance(scenes_raw, list):
        raise ConfigError("preview.scenes: expected array")
    scenes = [_require_str(s, f"preview.scenes[{i}]", SCENE_RE) for i, s in enumerate(scenes_raw)]
    preview = {
        "enabled": _require_bool(prev_in.get("enabled", False), "preview.enabled"),
        "bundleIdSuffix": _require_str(prev_in.get("bundleIdSuffix", ".preview"), "preview.bundleIdSuffix", SUFFIX_RE),
        "stubEnv": dict(stub_env),
        "sceneEnvVar": _require_str(prev_in.get("sceneEnvVar", "MACOS_APP_DEBUG_SCENE"), "preview.sceneEnvVar"),
        "darkEnvVar": _require_str(prev_in.get("darkEnvVar", "MACOS_APP_DEBUG_DARK"), "preview.darkEnvVar"),
        "outputEnvVar": _require_str(prev_in.get("outputEnvVar", "MACOS_APP_PREVIEW_OUTPUT"), "preview.outputEnvVar"),
        "leaseEnvVar": _require_str(prev_in.get("leaseEnvVar", "MACOS_APP_PREVIEW_LEASE"), "preview.leaseEnvVar"),
        "scenes": scenes,
    }

    # updates
    upd_in = _require_dict(root.get("updates", {}), "updates")
    _reject_unknown_keys(upd_in, {"enabled", "deltaUpdates", "account", "sparkleBinDir", "feedUrlTemplate"}, "updates")
    feed_tpl = _require_str(
        upd_in.get("feedUrlTemplate", "https://github.com/{repository}/releases/latest/download/appcast.xml"),
        "updates.feedUrlTemplate",
    )
    if not feed_tpl.startswith("https://"):
        raise ConfigError("updates.feedUrlTemplate: must use https://")
    updates = {
        "enabled": _require_bool(upd_in.get("enabled", False), "updates.enabled"),
        "deltaUpdates": _require_bool(upd_in.get("deltaUpdates", False), "updates.deltaUpdates"),
        "account": _require_str(upd_in["account"], "updates.account") if "account" in upd_in else None,
        "sparkleBinDir": validate_rel_path(upd_in.get("sparkleBinDir", ".build/artifacts/sparkle/Sparkle/bin"), "updates.sparkleBinDir"),
        "feedUrlTemplate": feed_tpl,
    }

    # packaging
    pkg_in = _require_dict(root.get("packaging", {}), "packaging")
    _reject_unknown_keys(pkg_in, {"dmg", "homebrewCask"}, "packaging")
    dmg_in = _require_dict(pkg_in.get("dmg", {}), "packaging.dmg")
    _reject_unknown_keys(
        dmg_in,
        {"windowWidth", "windowHeight", "appIconPos", "appsLinkPos", "guidePos", "artworkCommand", "includeOfflineGuide", "guideName"},
        "packaging.dmg",
    )
    def _pos(name: str, default: list[int]) -> list[int]:
        v = dmg_in.get(name, default)
        if not isinstance(v, list) or len(v) != 2 or not all(type(x) is int and x >= 0 for x in v):
            raise ConfigError(f"packaging.dmg.{name}: expected [int, int]")
        return list(v)

    art_cmd = dmg_in.get("artworkCommand")
    if art_cmd is not None:
        if not isinstance(art_cmd, list) or not art_cmd or not all(isinstance(x, str) and x for x in art_cmd):
            raise ConfigError("packaging.dmg.artworkCommand: expected non-empty array of strings")

    dmg = {
        "windowWidth": _require_int(dmg_in.get("windowWidth", 640), "packaging.dmg.windowWidth", 320),
        "windowHeight": _require_int(dmg_in.get("windowHeight", 480), "packaging.dmg.windowHeight", 240),
        "appIconPos": _pos("appIconPos", [160, 146]),
        "appsLinkPos": _pos("appsLinkPos", [480, 146]),
        "guidePos": _pos("guidePos", [110, 368]),
        "artworkCommand": list(art_cmd) if art_cmd else None,
        "includeOfflineGuide": _require_bool(dmg_in.get("includeOfflineGuide", True), "packaging.dmg.includeOfflineGuide"),
        "guideName": _require_str(dmg_in.get("guideName", "Help 安装帮助.html"), "packaging.dmg.guideName", GUIDE_NAME_RE),
    }

    cask_in = _require_dict(pkg_in.get("homebrewCask", {}), "packaging.homebrewCask")
    _reject_unknown_keys(cask_in, {"enabled", "token", "homepage", "desc", "dependsOnMacOS", "template"}, "packaging.homebrewCask")
    default_token = re.sub(r"[^a-z0-9-]+", "-", app["name"].lower()).strip("-") or "macos-app"
    cask_homepage = cask_in.get("homepage", f"https://github.com/{app['repository']}")
    if not isinstance(cask_homepage, str) or not cask_homepage.startswith("https://"):
        raise ConfigError("packaging.homebrewCask.homepage: must use https://")
    depends = cask_in.get("dependsOnMacOS", f'"{app["minMacOS"]}"')
    if "dependsOnMacOS" in cask_in:
        dep_raw = _require_str(cask_in["dependsOnMacOS"], "packaging.homebrewCask.dependsOnMacOS")
        if not re.fullmatch(r"^:[a-z0-9_]+$|^[0-9]+(\.[0-9]+)?$", dep_raw):
            raise ConfigError("packaging.homebrewCask.dependsOnMacOS: invalid version or symbol")
        depends = dep_raw if dep_raw.startswith(":") else f'"{dep_raw}"'
    homebrew_cask = {
        "enabled": _require_bool(cask_in.get("enabled", True), "packaging.homebrewCask.enabled"),
        "token": _require_str(cask_in.get("token", default_token), "packaging.homebrewCask.token", CASK_TOKEN_RE),
        "homepage": cask_homepage,
        "desc": _require_str(cask_in.get("desc", f"{app['name']} macOS application"), "packaging.homebrewCask.desc"),
        "dependsOnMacOS": depends,
        "template": validate_rel_path(cask_in["template"], "packaging.homebrewCask.template") if "template" in cask_in else None,
    }

    return {
        "version": 1,
        "app": app,
        "build": build,
        "signing": signing,
        "permissions": perms,
        "preview": preview,
        "updates": updates,
        "packaging": {"dmg": dmg, "homebrewCask": homebrew_cask},
    }


def load_config(repo_root: Path, config_path: Path | None = None) -> tuple[dict[str, Any], Path]:
    """Load and validate `.agents/macos-app.json` (or explicit --config path)."""
    target = config_path if config_path is not None else repo_root / ".agents" / "macos-app.json"
    if target.is_symlink():
        raise ConfigError(f"Config file must not be a symlink: {target}")
    if not target.is_file():
        raise ConfigError(f"Config file not found: {target}. Run `init-config` to infer one.")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {target}: {exc}") from exc
    return validate_config(raw), target.resolve()


def resolve_env(cfg: dict[str, Any], suffix: str, default: str | None = None) -> str | None:
    """Resolve `MACOS_APP_<SUFFIX>` first, then optional `<envPrefix>_<SUFFIX>`."""
    for key in _candidate_env_keys(cfg, suffix):
        val = os.environ.get(key)
        if val is not None and val != "":
            return val
    return default


def _candidate_env_keys(cfg: dict[str, Any], suffix: str) -> list[str]:
    keys = [f"MACOS_APP_{suffix}"]
    prefix = cfg["signing"].get("envPrefix")
    if prefix:
        keys.append(f"{prefix}_{suffix}")
    return keys


def infer_config(repo_root: Path) -> dict[str, Any]:
    """Read-only heuristic inspector proposing `.agents/macos-app.json` for SwiftPM or Cargo repos."""
    root = repo_root.resolve()
    plist_path = root / "Resources" / "Info.plist"
    app_name = root.name
    exe_from_plist: str | None = None
    bundle_id = f"io.github.owner.{re.sub(r'[^a-z0-9]+', '', root.name.lower()) or 'app'}"
    min_os = "14.0"
    if plist_path.is_file():
        try:
            pl = plistlib.loads(plist_path.read_bytes())
            app_name = str(pl.get("CFBundleName") or pl.get("CFBundleExecutable") or app_name)
            if isinstance(pl.get("CFBundleExecutable"), str) and pl["CFBundleExecutable"].strip():
                exe_from_plist = pl["CFBundleExecutable"].strip()
            if isinstance(pl.get("CFBundleIdentifier"), str):
                bundle_id = pl["CFBundleIdentifier"]
            if isinstance(pl.get("LSMinimumSystemVersion"), str):
                min_os = pl["LSMinimumSystemVersion"]
        except Exception:
            pass

    has_pkg = (root / "Package.swift").is_file()
    has_cargo = (root / "Cargo.toml").is_file()
    adapter = "swiftpm" if has_pkg else ("cargo" if has_cargo else "custom")
    clean_app_name = re.sub(r"[^A-Za-z0-9._ -]+", "", app_name).strip()
    if not clean_app_name or not NAME_RE.fullmatch(clean_app_name):
        clean_app_name = "MyApp"
    if adapter == "swiftpm":
        raw_bin = exe_from_plist or re.sub(r"[^A-Za-z0-9._-]+", "", clean_app_name)
    else:
        raw_bin = exe_from_plist or re.sub(r"[^a-z0-9_-]+", "-", clean_app_name.lower()).strip("-")
    main_bin = re.sub(r"[^A-Za-z0-9._-]+", "", raw_bin)
    if not main_bin or not EXEC_RE.fullmatch(main_bin):
        main_bin = "myapp"
    proposal: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/Adonis0123/macos-app-kit/main/schemas/macos-app.v1.schema.json",
        "version": 1,
        "app": {
            "name": clean_app_name,
            "bundleId": bundle_id if BUNDLE_ID_RE.fullmatch(bundle_id) else "com.example.myapp",
            "minMacOS": min_os if MIN_OS_RE.fullmatch(min_os) else "14.0",
            "archs": ["arm64", "x86_64"],
            "repository": "owner/repo",
        },
        "build": {
            "adapter": adapter,
            "packageDir": ".",
            "mainExecutable": {"name": main_bin, "bundleSubdir": "MacOS"},
            "buildNumberOffset": 0,
        },
        "signing": {
            "defaultIdentity": f"{clean_app_name} Self-Signed Code Signing",
            "communityDisableLibraryValidation": True,
            "rejectLeakedPaths": True,
        },
        "permissions": [],
        "preview": {"enabled": False},
        "updates": {"enabled": False},
    }
    if adapter == "custom":
        proposal["build"]["command"] = ["echo", "replace-with-build-command"]
    if has_pkg and "sparkle" in (root / "Package.swift").read_text(encoding="utf-8", errors="ignore").lower():
        proposal["build"]["frameworks"] = ["Sparkle.framework"]
        proposal["updates"] = {"enabled": True, "account": f"{main_bin.lower()}-updates"}
    # Verify the serialized proposal round-trips cleanly through validate_config (no null placeholders).
    validate_config(json.loads(json.dumps(proposal)))
    return proposal
