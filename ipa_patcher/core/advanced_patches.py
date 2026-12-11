# -*- coding: utf-8 -*-
import os
import shutil
from .plist_editor import load_plist, save_plist
from .macho import is_macho_binary, patch_min_os_version
from utils import log_message, color_print, ask_yes_no


def check_patch_availability(app_dir, plist_data):
    available = {}

    available["lower_ios"] = "MinimumOSVersion" in plist_data

    available["remove_supported_devices"] = "UISupportedDevices" in plist_data

    plugins_path = os.path.join(app_dir, "PlugIns")
    available["remove_plugins"] = os.path.exists(plugins_path) and os.path.isdir(plugins_path)

    available["remove_watch"] = False
    for watch_dir in ["Watch", "WatchPlugIns"]:
        w_path = os.path.join(app_dir, watch_dir)
        if os.path.exists(w_path) and os.path.isdir(w_path):
            available["remove_watch"] = True
            break

    available["remove_url_schemes"] = "CFBundleURLTypes" in plist_data

    available["fix_white_icon"] = any(key in plist_data for key in ["CFBundleIcons", "CFBundleIcons~ipad", "CFBundleIconName"])

    return available


def _patch_macho_min_os_in_bundle(app_dir, target_os):
    patched_count = 0
    for root, _, files in os.walk(app_dir):
        for f in files:
            if f.startswith("._"):
                continue
            fp = os.path.join(root, f)
            if os.path.isfile(fp) and is_macho_binary(fp):
                if patch_min_os_version(fp, target_os):
                    patched_count += 1
    return patched_count


def apply_advanced_patches(app_dir, plist_data, options):
    modified = False

    target_os = options.get("lower_ios")
    if target_os:
        try:
            plist_data["MinimumOSVersion"] = target_os
            log_message(f"Минимальная iOS снижена до {target_os}", 'INFO')
            modified = True

            plugins_path = os.path.join(app_dir, "PlugIns")
            if os.path.isdir(plugins_path):
                for ext in os.listdir(plugins_path):
                    if ext.endswith(".appex"):
                        ext_plist_path = os.path.join(plugins_path, ext, "Info.plist")
                        if os.path.isfile(ext_plist_path):
                            try:
                                ext_plist = load_plist(ext_plist_path)
                                ext_plist["MinimumOSVersion"] = target_os
                                save_plist(ext_plist, ext_plist_path)
                            except Exception as e:
                                log_message(f"Не удалось изменить версию в плагине: {e}", 'WARN')

            macho_patched = _patch_macho_min_os_in_bundle(app_dir, target_os)
            if macho_patched > 0:
                color_print(f"[INFO] LC_BUILD_VERSION / minOS updated in {macho_patched} Mach-O binary(ies)", 'green')
        except Exception as e:
            log_message(f"Ошибка понижения iOS версии: {e}", 'ERROR')

    if options.get("remove_supported_devices"):
        if "UISupportedDevices" in plist_data:
            plist_data.pop("UISupportedDevices")
            log_message("Ограничения поддерживаемых устройств удалены", 'INFO')
            modified = True

    if options.get("remove_plugins"):
        plugins_path = os.path.join(app_dir, "PlugIns")
        if os.path.exists(plugins_path):
            shutil.rmtree(plugins_path, ignore_errors=True)
            log_message("Папка PlugIns полностью удалена из пакета", 'INFO')
            modified = True

    if options.get("remove_watch"):
        for watch_dir in ["Watch", "WatchPlugIns"]:
            w_path = os.path.join(app_dir, watch_dir)
            if os.path.exists(w_path):
                shutil.rmtree(w_path, ignore_errors=True)
                log_message(f"Компоненты {watch_dir} удалены", 'INFO')
                modified = True

    if options.get("remove_url_schemes"):
        if "CFBundleURLTypes" in plist_data:
            plist_data.pop("CFBundleURLTypes")
            log_message("Кастомные URL-схемы удалены", 'INFO')
            modified = True

    if options.get("fix_white_icon"):
        try:
            removed = False
            for key in ["CFBundleIcons", "CFBundleIcons~ipad", "CFBundleIconName"]:
                if key in plist_data:
                    plist_data.pop(key)
                    removed = True
            if removed:
                log_message("Фикс белых иконок успешно применен", 'INFO')
                modified = True
        except Exception as e:
            log_message(f"Ошибка применения фикса иконок: {e}", 'WARN')

    return modified
