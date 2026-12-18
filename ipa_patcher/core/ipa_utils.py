# -*- coding: utf-8 -*-
import os
import sys
import zipfile
import tempfile
import shutil
import time
from utils import TEMP_DIR, PYTHONISTA
from i18n import t

try:
    import dialogs
except ImportError:
    dialogs = None

try:
    from tqdm import tqdm
    HAVE_TQDM = True
except ImportError:
    HAVE_TQDM = False

_ZIP_STREAM_CHUNK = 1024 * 1024


def get_user_tmp_dir():
    home = os.path.expanduser('~')
    if os.path.basename(home).lower() == 'documents':
        docs = home
    else:
        docs = os.path.join(home, 'Documents')

    target = os.path.join(docs, 'tmp')
    try:
        os.makedirs(target, exist_ok=True)
        return target
    except Exception:
        return TEMP_DIR


def get_web_transfer_dir():
    home = os.path.expanduser('~')
    if os.path.basename(home).lower() == 'documents':
        docs = home
    else:
        docs = os.path.join(home, 'Documents')
    return os.path.join(docs, 'IPA_Patcher_Files')


class ProgressBar:
    def __init__(self, total, description="Progress", width=46):
        if HAVE_TQDM:
            self.tqdm = tqdm(total=total, desc=description, unit="files")
            self.use_tqdm = True
        else:
            self.use_tqdm = False
            self.total = total
            self.description = description
            self.width = width
            self.current = 0
            self.last_percent = -1

    def update(self, n=1):
        if self.use_tqdm:
            self.tqdm.update(n)
            return

        self.current += n
        if self.total == 0:
            return
        percent = 100 * self.current // self.total
        if percent != self.last_percent:
            self.last_percent = percent
            filled = int(self.width * percent / 100)
            bar = '[' + '=' * filled + '>' + '-' * (self.width - filled - 1) + ']'
            sys.stdout.write(f'\r{self.description}: {bar} {percent}%')
            sys.stdout.flush()
            if percent == 100:
                sys.stdout.write('\n')

    def close(self):
        if self.use_tqdm:
            self.tqdm.close()


def show_progress(current, total, prefix="", suffix=""):
    bar_length = 40
    if total == 0:
        return
    percent = current / total
    filled = int(bar_length * percent)
    bar = '=' * filled + '-' * (bar_length - filled)
    sys.stdout.write(f'\r{prefix} |{bar}| {percent*100:.1f}% {suffix}')
    sys.stdout.flush()
    if current == total:
        sys.stdout.write('\n')


def _is_safe_zip_path(member_name, dest_dir):
    real_dest = os.path.realpath(dest_dir)
    real_target = os.path.realpath(os.path.join(dest_dir, member_name))
    return real_target == real_dest or real_target.startswith(real_dest + os.sep)


def _is_zip_symlink(info):
    return ((info.external_attr >> 16) & 0xF000) == 0xA000


def _collect_zip_entries(source_dir):
    entries = []
    for root, dirs, files in os.walk(source_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d != '__MACOSX']
        for d in dirs:
            full_d = os.path.join(root, d)
            if os.path.islink(full_d):
                arcname = os.path.relpath(full_d, source_dir)
                entries.append((full_d, arcname))
        for f in files:
            if f == '.DS_Store' or f.startswith('._'):
                continue
            full_f = os.path.join(root, f)
            arcname = os.path.relpath(full_f, source_dir)
            entries.append((full_f, arcname))
    return entries


def _write_file_to_zip(zf, full_path, arcname, compress_type, compresslevel=6):
    arcname = arcname.replace(os.sep, '/')

    if os.path.islink(full_path):
        st = os.lstat(full_path)
        try:
            dt = time.localtime(st.st_mtime)[:6]
            if dt[0] < 1980:
                dt = (1980, 1, 1, 0, 0, 0)
        except Exception:
            dt = (1980, 1, 1, 0, 0, 0)

        link_target = os.readlink(full_path)
        info = zipfile.ZipInfo(arcname, date_time=dt)
        info.create_system = 3
        info.external_attr = ((st.st_mode & 0xFFFF) or 0o120777) << 16
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, link_target.encode('utf-8'))
        return

    st = os.stat(full_path)
    try:
        dt = time.localtime(st.st_mtime)[:6]
        if dt[0] < 1980:
            dt = (1980, 1, 1, 0, 0, 0)
    except Exception:
        dt = (1980, 1, 1, 0, 0, 0)

    info = zipfile.ZipInfo(arcname, date_time=dt)
    info.create_system = 3
    info.external_attr = (st.st_mode & 0xFFFF) << 16
    info.compress_type = compress_type
    info.file_size = st.st_size

    if hasattr(zf, 'compresslevel'):
        zf.compresslevel = compresslevel

    zip64_limit = getattr(zipfile, 'ZIP64_LIMIT', (1 << 31) - 1)
    force_z64 = st.st_size >= zip64_limit

    with open(full_path, 'rb') as fh, zf.open(info, 'w', force_zip64=force_z64) as dest:
        shutil.copyfileobj(fh, dest, _ZIP_STREAM_CHUNK)


def _extract_member_safe(zf, member, dest_dir):
    if not _is_safe_zip_path(member.filename, dest_dir):
        return
    if _is_zip_symlink(member):
        target_path = os.path.join(dest_dir, member.filename)
        target_dir = os.path.dirname(target_path)
        if target_dir and not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)
        link_target = zf.read(member).decode('utf-8', errors='ignore')
        real_dest = os.path.realpath(dest_dir)
        real_link = os.path.realpath(os.path.join(target_dir, link_target))
        if real_link == real_dest or real_link.startswith(real_dest + os.sep):
            if os.path.lexists(target_path):
                if os.path.isdir(target_path) and not os.path.islink(target_path):
                    shutil.rmtree(target_path)
                else:
                    os.unlink(target_path)
            try:
                os.symlink(link_target, target_path)
            except OSError:
                with open(target_path, 'w', encoding='utf-8') as f:
                    f.write(link_target)
    else:
        zf.extract(member, dest_dir)


def extract_ipa_with_progress(ipa_path, dest_dir, delay=0.0):
    with zipfile.ZipFile(ipa_path, 'r') as zf:
        files = zf.infolist()
        pb = ProgressBar(len(files), t("iu_unpacking"))
        for member in files:
            _extract_member_safe(zf, member, dest_dir)
            if delay > 0:
                time.sleep(delay)
            pb.update()
        pb.close()


def pack_ipa_with_progress(source_dir, output_path, delay=0.0):
    file_list = _collect_zip_entries(source_dir)
    pb = ProgressBar(len(file_list), t("iu_packing"))
    with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for full, arcname in file_list:
            _write_file_to_zip(zf, full, arcname, zipfile.ZIP_DEFLATED, compresslevel=6)
            if delay > 0:
                time.sleep(delay)
            pb.update()
    pb.close()


def pack_ipa_with_compression(source_dir, output_path, compression=zipfile.ZIP_DEFLATED, compresslevel=6, delay=0.0):
    file_list = _collect_zip_entries(source_dir)
    text_extensions = ('.json', '.plist', '.strings', '.xml', '.html', '.css', '.js', '.txt', '.nib', '.xib')

    pb = ProgressBar(len(file_list), t("iu_packing"))

    with zipfile.ZipFile(output_path, 'w', compression, allowZip64=True) as zf:
        for full, arcname in file_list:
            if compression == zipfile.ZIP_DEFLATED and arcname.lower().endswith(text_extensions):
                lvl = 9
            else:
                lvl = compresslevel
            _write_file_to_zip(zf, full, arcname, compression, compresslevel=lvl)
            if delay > 0:
                time.sleep(delay)
            pb.update()
    pb.close()


def is_tipa_file(file_path):
    return file_path.lower().endswith('.tipa')


def extract_tipa_with_progress(tipa_path, dest_dir, delay=0.0):
    return extract_ipa_with_progress(tipa_path, dest_dir, delay=delay)


def pack_tipa_with_progress(source_dir, output_path, delay=0.0):
    file_list = _collect_zip_entries(source_dir)
    pb = ProgressBar(len(file_list), t("iu_packing_tipa"))
    with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_STORED, allowZip64=True) as zf:
        for full, arcname in file_list:
            _write_file_to_zip(zf, full, arcname, zipfile.ZIP_STORED, compresslevel=0)
            if delay > 0:
                time.sleep(delay)
            pb.update()
    pb.close()


def extract_with_symlinks(zip_path, dest_dir):
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for info in zf.infolist():
            _extract_member_safe(zf, info, dest_dir)


def copy_with_symlinks(src, dst, follow_symlinks=False):
    if os.path.islink(src):
        link_target = os.readlink(src)
        if os.path.exists(dst) or os.path.islink(dst):
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst)
            else:
                os.unlink(dst)
        os.symlink(link_target, dst)
        return True
    elif os.path.isdir(src):
        if os.path.exists(dst) and not os.path.islink(dst):
            shutil.rmtree(dst)
        elif os.path.islink(dst):
            os.unlink(dst)
        shutil.copytree(src, dst, symlinks=not follow_symlinks, ignore_dangling_symlinks=True)
        return True
    else:
        shutil.copy2(src, dst)
        return True


def copytree_with_symlinks(src, dst, ignore=None, follow_symlinks=False):
    names = os.listdir(src)
    if ignore is not None:
        ignored_names = ignore(src, names)
    else:
        ignored_names = set()

    if not os.path.exists(dst):
        os.makedirs(dst, exist_ok=True)

    errors = []
    for name in names:
        if name in ignored_names:
            continue
        srcname = os.path.join(src, name)
        dstname = os.path.join(dst, name)
        try:
            if os.path.islink(srcname):
                link_target = os.readlink(srcname)
                if os.path.exists(dstname) or os.path.islink(dstname):
                    if os.path.isdir(dstname) and not os.path.islink(dstname):
                        shutil.rmtree(dstname)
                    else:
                        os.unlink(dstname)
                os.symlink(link_target, dstname)
            elif os.path.isdir(srcname):
                copytree_with_symlinks(srcname, dstname, ignore, follow_symlinks)
            else:
                shutil.copy2(srcname, dstname)
                if hasattr(os, 'chmod'):
                    st = os.stat(srcname)
                    os.chmod(dstname, st.st_mode)
        except (IOError, OSError) as why:
            errors.append((srcname, dstname, str(why)))
    if errors:
        raise shutil.Error(errors)
    return dst


def get_platform_temp_dir():
    os.makedirs(TEMP_DIR, exist_ok=True)
    return TEMP_DIR


def make_temp_ipa_dir():
    return tempfile.mkdtemp(prefix="ipa_patch_", dir=TEMP_DIR)


def find_app_dir(payload_path):
    if not os.path.isdir(payload_path):
        return None
    for item in os.listdir(payload_path):
        if item.endswith(".app"):
            return os.path.join(payload_path, item)
    return None


def smart_find_in_tmp(extensions):
    user_tmp = get_user_tmp_dir()
    web_dir = get_web_transfer_dir()
    found = []
    seen = set()

    search_dirs = [user_tmp, web_dir, os.getcwd(), TEMP_DIR]
    for sdir in search_dirs:
        if not os.path.isdir(sdir):
            continue
        for f in os.listdir(sdir):
            full = os.path.join(sdir, f)
            if os.path.isfile(full):
                for ext in extensions:
                    if f.lower().endswith(f'.{ext.lower()}'):
                        real_full = os.path.realpath(full)
                        if real_full not in seen:
                            found.append((f, full))
                            seen.add(real_full)
    return found


def pick_ipa_file():
    if PYTHONISTA and dialogs:
        try:
            path = dialogs.pick_document(types=["public.data", "public.item", "com.apple.itunes.ipa"])
        except Exception:
            path = None
        if path:
            if not (path.lower().endswith('.ipa') or path.lower().endswith('.tipa')):
                print(t("iu_err_need_ipa"))
                return pick_ipa_file()
            return path

    user_tmp = get_user_tmp_dir()
    found = smart_find_in_tmp(['ipa', 'tipa'])
    if found:
        print(t("iu_avail_ipa", dir=user_tmp))
        for i, (name, full) in enumerate(found, 1):
            try:
                size = os.path.getsize(full)
                size_str = f"({size / (1024*1024):.1f} MB)"
            except Exception:
                size_str = ""
            folder_hint = f" [{os.path.basename(os.path.dirname(full))}]"
            print(f"  {i:>3}) {name} {size_str}{folder_hint}")
        print(t("iu_manual_0"))

        try:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

        while True:
            try:
                prompt = t("iu_pick_1") if len(found) == 1 else t("iu_pick_num")
                ch = input(prompt).strip()

                if not ch:
                    if len(found) == 1:
                        return found[0][1]
                    print(t("iu_pick_multi"))
                    continue

                if ch == '0':
                    break
                num = int(ch)
                if 1 <= num <= len(found):
                    return found[num - 1][1]
                print(t("iu_bad_num_range", max=len(found)))
            except ValueError:
                print(t("iu_enter_int"))
    else:
        print(t("iu_no_ipa", dir=user_tmp))
        print(t("iu_ashell_hint"))

    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        pass

    path = input(t("iu_in_ipa")).strip().strip('"')
    if path and path.isdigit() and found:
        idx = int(path) - 1
        if 0 <= idx < len(found):
            return found[idx][1]
    return os.path.expanduser(path) if path else None


def pick_tweak_files():
    """Pick one or multiple tweak files (.dylib, .deb, .zip, .tar, .zst, etc.)."""
    selected = []

    if PYTHONISTA and dialogs:
        try:
            while True:
                path = dialogs.pick_document(types=[
                    "public.item",
                    "public.data",
                    "public.archive",
                    "public.executable",
                    "com.apple.mach-o-binary"
                ])
                if path and path not in selected:
                    selected.append(path)
                    try:
                        ans = dialogs.alert("Tweak Selected", os.path.basename(path), "Add More", "Done", hide_cancel_button=True)
                        if ans != 1:
                            break
                    except Exception:
                        break
                else:
                    break
            if selected:
                return selected
        except Exception:
            pass

    user_tmp = get_user_tmp_dir()
    found = smart_find_in_tmp(['dylib', 'zip', 'deb', 'tar', 'lzma', 'xz', 'gz', 'tgz', 'zst'])
    if found:
        print(t("iu_avail_tweak", dir=user_tmp))
        for i, (name, full) in enumerate(found, 1):
            try:
                sz_str = f" ({os.path.getsize(full) / (1024*1024):.1f} MB)"
            except Exception:
                sz_str = ""
            print(f"  {i:>3}) {name}{sz_str} [{os.path.basename(os.path.dirname(full))}]")
        print(t("iu_manual_0"))
        print(t("iu_multi_hint"))

        try:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

        while True:
            try:
                prompt = t("iu_pick_1") if len(found) == 1 else t("iu_pick_num")
                ch = input(prompt).strip()
                if not ch:
                    if len(found) == 1:
                        return [found[0][1]]
                    print(t("iu_pick_multi"))
                    continue
                if ch == '0':
                    break

                from file_explorer.macho_tools import parse_number_input
                indices = parse_number_input(ch, len(found))
                if indices:
                    return [found[idx][1] for idx in indices]
                print(t("iu_bad_num_range", max=len(found)))
            except ValueError:
                print(t("iu_enter_int"))
    else:
        print(t("iu_no_tweak", dir=user_tmp))
        print(t("iu_ashell_hint"))

    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        pass

    raw_input_paths = input(t("iu_in_tweak")).strip().strip('"')
    if not raw_input_paths:
        return []

    res = []
    for chunk in raw_input_paths.split():
        clean = chunk.strip().strip('"').strip("'")
        if clean.isdigit() and found:
            idx = int(clean) - 1
            if 0 <= idx < len(found):
                res.append(found[idx][1])
                continue
        exp = os.path.expanduser(clean)
        if os.path.isfile(exp):
            res.append(exp)
    return res


def pick_tweak_file():
    """Backwards-compatible wrapper returning a single tweak path or None."""
    files = pick_tweak_files()
    return files[0] if files else None


def pick_substrate_file():
    if PYTHONISTA and dialogs:
        try:
            path = dialogs.pick_document(types=[
                "public.item",
                "public.data",
                "public.archive",
                "public.executable",
                "com.apple.mach-o-binary"
            ])
        except Exception:
            path = None
        if path:
            return path

    user_tmp = get_user_tmp_dir()
    found = smart_find_in_tmp(['dylib', 'deb', 'zip', 'zst'])
    if found:
        print(t("iu_avail_sub", dir=user_tmp))
        for i, (name, full) in enumerate(found, 1):
            print(f"  {i}) {name} [{os.path.basename(os.path.dirname(full))}]")
        print(t("iu_manual_0"))

        try:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

        while True:
            try:
                prompt = t("iu_pick_1") if len(found) == 1 else t("iu_pick_num")
                ch = input(prompt).strip()
                if not ch:
                    if len(found) == 1:
                        return found[0][1]
                    print(t("iu_pick_multi"))
                    continue
                if ch == '0':
                    break
                num = int(ch)
                if 1 <= num <= len(found):
                    return found[num - 1][1]
                print(t("iu_bad_num_range", max=len(found)))
            except ValueError:
                print(t("iu_enter_int"))
    else:
        print(t("iu_no_sub", dir=user_tmp))
        print(t("iu_ashell_hint"))

    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        pass

    path = input(t("iu_in_sub")).strip().strip('"')
    if path and path.isdigit() and found:
        idx = int(path) - 1
        if 0 <= idx < len(found):
            return found[idx][1]
    return os.path.expanduser(path) if path else None


def pick_icon_file():
    if PYTHONISTA and dialogs:
        try:
            path = dialogs.pick_document(types=["public.png", "public.image"])
        except Exception:
            path = None
        if path:
            if not path.lower().endswith('.png'):
                print(t("iu_err_need_png"))
                return pick_icon_file()
            return path

    user_tmp = get_user_tmp_dir()
    found = smart_find_in_tmp(['png'])
    if found:
        print(t("iu_avail_png", dir=user_tmp))
        for i, (name, full) in enumerate(found, 1):
            print(f"  {i}) {name} [{os.path.basename(os.path.dirname(full))}]")
        print(t("iu_manual_0"))

        try:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

        while True:
            try:
                prompt = t("iu_pick_1") if len(found) == 1 else t("iu_pick_num")
                ch = input(prompt).strip()
                if not ch:
                    if len(found) == 1:
                        return found[0][1]
                    print(t("iu_pick_multi"))
                    continue
                if ch == '0':
                    break
                num = int(ch)
                if 1 <= num <= len(found):
                    return found[num - 1][1]
                print(t("iu_bad_num_range", max=len(found)))
            except ValueError:
                print(t("iu_enter_int"))
    else:
        print(t("iu_no_png", dir=user_tmp))
        print(t("iu_ashell_hint"))

    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        pass

    path = input(t("iu_in_png")).strip().strip('"')
    if path and path.isdigit() and found:
        idx = int(path) - 1
        if 0 <= idx < len(found):
            return found[idx][1]
    return os.path.expanduser(path) if path else None


def pick_cert_zip():
    if PYTHONISTA and dialogs:
        try:
            path = dialogs.pick_document(types=["public.zip", "public.archive"])
        except Exception:
            path = None
        if path:
            if not path.lower().endswith('.zip'):
                print(t("iu_err_need_zip"))
                return pick_cert_zip()
            return path

    user_tmp = get_user_tmp_dir()
    found = smart_find_in_tmp(['zip'])
    if found:
        print(t("iu_avail_cert", dir=user_tmp))
        for i, (name, full) in enumerate(found, 1):
            print(f"  {i}) {name} [{os.path.basename(os.path.dirname(full))}]")
        print(t("iu_manual_0"))

        try:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass

        while True:
            try:
                prompt = t("iu_pick_1") if len(found) == 1 else t("iu_pick_num")
                ch = input(prompt).strip()
                if not ch:
                    if len(found) == 1:
                        return found[0][1]
                    print(t("iu_pick_multi"))
                    continue
                if ch == '0':
                    break
                num = int(ch)
                if 1 <= num <= len(found):
                    return found[num - 1][1]
                print(t("iu_bad_num_range", max=len(found)))
            except ValueError:
                print(t("iu_enter_int"))
    else:
        print(t("iu_no_cert", dir=user_tmp))
        print(t("iu_ashell_hint"))

    try:
        import termios
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:
        pass

    path = input(t("iu_in_cert")).strip().strip('"')
    if path and path.isdigit() and found:
        idx = int(path) - 1
        if 0 <= idx < len(found):
            return found[idx][1]
    return os.path.expanduser(path) if path else None
