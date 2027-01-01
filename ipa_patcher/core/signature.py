# -*- coding: utf-8 -*-
import os
import re
import plistlib
import shutil
import hashlib
from .constants import SIGNATURE_DIRS, SIGNATURE_FILES
from .macho import (
    get_main_executable,
    extract_entitlements_from_binary,
    extract_identifier_from_binary,
    adhoc_sign_binary,
    is_macho_binary,
)
from .plist_editor import load_plist_safe
from utils import color_print, log_message
from i18n import t


def clean_signature_files(app_path):
    for root, dirs, files in os.walk(app_path, topdown=True):
        to_delete = [d for d in dirs if d in SIGNATURE_DIRS]
        for d in to_delete:
            full = os.path.join(root, d)
            try:
                shutil.rmtree(full)
                log_message(f"Removed signature folder: {full}", 'INFO')
                color_print(t("sig_dir_removed", path=full), 'red')
            except Exception as e:
                log_message(f"Error removing folder {full}: {e}", 'WARN')

        dirs[:] = [d for d in dirs if d not in SIGNATURE_DIRS]
        for f in files:
            if f in SIGNATURE_FILES:
                full = os.path.join(root, f)
                try:
                    os.remove(full)
                    log_message(f"Removed signature file: {full}", 'INFO')
                    color_print(t("sig_file_removed", path=full), 'red')
                except Exception as e:
                    log_message(f"Error removing file {full}: {e}", 'WARN')


def generate_code_resources(app_dir, main_executable_name=None):
    app_real = os.path.realpath(app_dir)
    sig_dir = os.path.join(app_real, "_CodeSignature")
    os.makedirs(sig_dir, exist_ok=True)
    res_path = os.path.join(sig_dir, "CodeResources")

    rules = {
        "^.*": True,
        "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
        "^.*\\.lproj/locversion\\.plist$": {"omit": True, "weight": 1100.0},
        "^Base\\.lproj/": {"weight": 1010.0},
        "^version.plist$": True,
    }

    rules2 = {
        ".*\\.dSYM($|/)": {"weight": 11.0},
        "^(.*/)?\\.DS_Store$": {"omit": True, "weight": 2000.0},
        "^.*": True,
        "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
        "^.*\\.lproj/locversion\\.plist$": {"omit": True, "weight": 1100.0},
        "^Base\\.lproj/": {"weight": 1010.0},
        "^Info\\.plist$": {"omit": True, "weight": 20.0},
        "^PkgInfo$": {"omit": True, "weight": 20.0},
        "^embedded\\.provisionprofile$": {"weight": 20.0},
        "^version\\.plist$": {"weight": 20.0},
    }

    nested_bundle_prefixes = []
    for root, dirs, _ in os.walk(app_real):
        for d in dirs:
            if d.endswith((".framework", ".appex", ".app")):
                full_d = os.path.realpath(os.path.join(root, d))
                rel_d = os.path.relpath(full_d, app_real).replace("\\", "/") + "/"
                if rel_d != "./":
                    nested_bundle_prefixes.append(rel_d)

    files_dict = {}
    files2_dict = {}

    opt_re = re.compile(r"^.*\.lproj/", re.IGNORECASE)

    for root, dirs, filenames in os.walk(app_real):
        dirs[:] = [d for d in dirs if d != "_CodeSignature" and d != "__MACOSX"]
        for fn in filenames:
            if fn in (".DS_Store", "CodeResources") or fn.startswith("._"):
                continue

            full_p = os.path.join(root, fn)
            rel_p = os.path.relpath(full_p, app_real).replace("\\", "/")

            if main_executable_name and (rel_p == main_executable_name or os.path.basename(rel_p) == main_executable_name):
                continue
            if rel_p in ("Info.plist", "PkgInfo"):
                continue

            in_nested = False
            for nb in nested_bundle_prefixes:
                if rel_p.startswith(nb):
                    in_nested = True
                    break
            if in_nested:
                continue

            is_optional = bool(opt_re.match(rel_p))

            if os.path.islink(full_p):
                target = os.readlink(full_p)
                entry2 = {"symlink": target}
                if is_optional:
                    entry2["optional"] = True
                files2_dict[rel_p] = entry2
                continue

            try:
                with open(full_p, "rb") as f:
                    content = f.read()
                h1 = hashlib.sha1(content).digest()
                h2 = hashlib.sha256(content).digest()

                if is_optional:
                    files_dict[rel_p] = {"hash": h1, "optional": True}
                    files2_dict[rel_p] = {"hash": h1, "hash2": h2, "optional": True}
                else:
                    files_dict[rel_p] = h1
                    files2_dict[rel_p] = {"hash": h1, "hash2": h2}
            except Exception as e:
                log_message(f"CodeResources hashing skip {rel_p}: {e}", 'WARN')

    code_resources_data = {
        "files": files_dict,
        "files2": files2_dict,
        "rules": rules,
        "rules2": rules2,
    }

    try:
        with open(res_path, "wb") as f:
            plistlib.dump(code_resources_data, f, fmt=plistlib.FMT_XML)
        log_message(f"CodeResources generated: {res_path} ({len(files2_dict)} files)", 'INFO')
        with open(res_path, "rb") as f:
            return f.read()
    except Exception as e:
        log_message(f"Failed to write CodeResources: {e}", 'ERROR')
        return None


def sign_bundle_adhoc(
    app_dir,
    bundle_id=None,
    team_id=None,
    entitlements_data=None,
    include_sha1=True,
    platform=0,
    extra_flags=0,
):
    app_real = os.path.realpath(app_dir)
    info_path = os.path.join(app_real, "Info.plist")
    plist_data = load_plist_safe(info_path) if os.path.isfile(info_path) else {}

    main_exec = get_main_executable(app_real, plist_data)
    main_real = os.path.realpath(main_exec) if main_exec and os.path.isfile(main_exec) else None
    main_name = os.path.basename(main_real) if main_real else None

    if not team_id:
        prov_path = os.path.join(app_real, "embedded.mobileprovision")
        if os.path.isfile(prov_path):
            try:
                from .entitlements import extract_team_id
                team_id = extract_team_id(prov_path)
            except Exception:
                pass

    if not team_id and isinstance(entitlements_data, dict):
        team_id = entitlements_data.get("com.apple.developer.team-identifier")

    signed_nested = 0
    signed_reals = {main_real} if main_real else set()

    for root, _, files in os.walk(app_real):
        for fn in files:
            if fn.startswith("._"):
                continue
            fp = os.path.join(root, fn)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            rp = os.path.realpath(fp)
            if rp in signed_reals:
                continue
            if is_macho_binary(fp):
                signed_reals.add(rp)
                sub_ent = extract_entitlements_from_binary(fp)
                sub_id = extract_identifier_from_binary(fp) or fn
                if adhoc_sign_binary(
                    fp,
                    identifier=sub_id,
                    entitlements_data=sub_ent,
                    team_id=team_id,
                    platform=platform,
                    include_sha1=include_sha1,
                    extra_flags=extra_flags,
                ):
                    signed_nested += 1

    code_res_bytes = generate_code_resources(app_real, main_executable_name=main_name)

    info_bytes = None
    if os.path.isfile(info_path):
        try:
            with open(info_path, "rb") as f:
                info_bytes = f.read()
        except Exception:
            pass

    main_signed = False
    if main_real and is_macho_binary(main_real):
        bid = bundle_id or plist_data.get("CFBundleIdentifier") or main_name
        main_signed = adhoc_sign_binary(
            main_real,
            identifier=bid,
            entitlements_data=entitlements_data,
            preserve_entitlements=True,
            info_plist_data=info_bytes,
            resource_dir_data=code_res_bytes,
            team_id=team_id,
            platform=platform,
            include_sha1=include_sha1,
            extra_flags=extra_flags,
        )

    log_message(
        f"Bundle Ad-Hoc sign complete: main={'OK' if main_signed else 'FAIL'}, "
        f"nested={signed_nested}, code_res={'OK' if code_res_bytes else 'NONE'}",
        'SUCCESS' if main_signed else 'WARN'
    )
    return main_signed, signed_nested


def merge_tipa_entitlements(app_dir, bundle_id=None, team_id=None, silent=False):
    entitlements_path = os.path.join(app_dir, "entitlements.plist")

    ts_flags = {
        'com.apple.developer.kernel.extended-virtual-addressing': True,
        'com.apple.security.cs.allow-jit': True,
        'com.apple.security.cs.allow-unsigned-executable-memory': True,
        'com.apple.security.cs.disable-library-validation': True,
        'get-task-allow': True,
    }

    data = {}

    if os.path.exists(entitlements_path):
        try:
            with open(entitlements_path, 'rb') as f:
                data = plistlib.load(f)
            if not isinstance(data, dict):
                data = {}
            log_message("Original entitlements loaded for merge", 'INFO')
            if not silent:
                color_print(t("sig_ent_loaded"), 'blue')
        except Exception as e:
            log_message(f"Failed to load existing entitlements: {e}", 'WARN')
            if not silent:
                color_print(t("sig_ent_load_warn", err=e), 'yellow')
            data = {}
    else:
        info_path = os.path.join(app_dir, "Info.plist")
        pl = load_plist_safe(info_path) if os.path.isfile(info_path) else {}
        main_exec = get_main_executable(app_dir, pl or {})
        bin_ent = extract_entitlements_from_binary(main_exec) if main_exec else None
        if isinstance(bin_ent, dict):
            data = bin_ent
            log_message("Extracted embedded entitlements from Mach-O for TIPA merge", 'INFO')
            if not silent:
                color_print(t("ent_extracted_bin", count=len(data)), 'green')
        else:
            log_message("No existing entitlements found, creating new", 'INFO')
            if not silent:
                color_print(t("sig_ent_new"), 'blue')

    if bundle_id and team_id:
        data['application-identifier'] = f"{team_id}.{bundle_id}"
        data['com.apple.developer.team-identifier'] = team_id

    data.update(ts_flags)

    try:
        with open(entitlements_path, 'wb') as f:
            plistlib.dump(data, f)
        log_message(f"TrollStore entitlements merged to {entitlements_path}", 'INFO')
        if not silent:
            keys_added = [k for k in ts_flags.keys() if k in data]
            color_print(t("sig_ent_merged", count=len(keys_added)), 'green')
        return True
    except Exception as e:
        log_message(f"Failed to save merged entitlements: {e}", 'ERROR')
        color_print(t("sig_ent_save_err", err=e), 'red')
        return False


def prepare_tipa_entitlements(app_dir, silent=False):
    return merge_tipa_entitlements(app_dir, silent=silent)


def open_tipa_with_trollstore(tipa_path):
    color_print("\n" + "=" * 49, 'cyan')
    color_print(t("sig_ts_hdr"), 'cyan')
    color_print("=" * 49, 'cyan')

    if not os.path.exists(tipa_path):
        log_message(f"TIPA not found: {tipa_path}", 'ERROR')
        color_print(t("sig_tipa_not_found_err"), 'red')
        return False, t("sig_tipa_not_found")

    color_print(t("sig_tipa_ready", name=os.path.basename(tipa_path)), 'green')
    color_print(t("sig_ts_opening"), 'blue')

    try:
        import console
        try:
            from core.ipa_utils import PYTHONISTA
        except Exception:
            PYTHONISTA = False

        if PYTHONISTA and hasattr(console, 'open_in'):
            console.open_in(tipa_path)
            log_message("Share Sheet opened for .tipa", 'INFO')
            color_print(t("sig_ts_opened"), 'green')
            return True, t("sig_sheet_opened")
        else:
            color_print(t("sig_ts_disk"), 'green')
            color_print(t("sig_ts_manual"), 'yellow')
            return True, t("sig_saved_short")
    except Exception as e:
        log_message(f"Share Sheet error for .tipa: {e}", 'ERROR')
        color_print(t("sig_sheet_err", err=e), 'red')
        color_print(t("sig_ts_fallback_manual"), 'yellow')
        return False, str(e)


def sign_app_bundle_with_path(ipa_path, bundle_id):
    color_print("\n" + "=" * 49, 'cyan')
    color_print(t("sig_export_hdr"), 'cyan')
    color_print("=" * 49, 'cyan')

    if not os.path.exists(ipa_path):
        log_message(f"IPA not found: {ipa_path}", 'ERROR')
        color_print(t("sig_ipa_not_found_err"), 'red')
        return False, t("sig_ipa_not_found")

    color_print(t("sig_build_ready", name=os.path.basename(ipa_path)), 'green')

    try:
        import console
        try:
            from core.ipa_utils import PYTHONISTA
        except Exception:
            PYTHONISTA = False
        if PYTHONISTA and hasattr(console, 'open_in'):
            console.open_in(ipa_path)
            log_message("Share Sheet launched successfully", 'INFO')
            return True, t("sig_sheet_opened")
        else:
            raise ImportError
    except (ImportError, AttributeError):
        color_print(t("sig_saved_disk"), 'green')
        return True, t("sig_console_saved")
    except Exception as e:
        log_message(f"Share Sheet error: {e}", 'ERROR')
        color_print(t("sig_sheet_err", err=e), 'red')
        return False, str(e)
