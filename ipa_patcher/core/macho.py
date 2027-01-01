# -*- coding: utf-8 -*-
import struct
import os
import plistlib
import hashlib
from .constants import (
    MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32,
    FAT_MAGIC, FAT_CIGAM, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_RPATH,
    LC_CODE_SIGNATURE, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB,
    MH_PIE, LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB,
    LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_FUNCTION_STARTS, LC_DATA_IN_CODE,
    LC_SEGMENT_SPLIT_INFO, LC_LINKER_OPTIMIZATION_HINT,
    LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS,
    LC_VERSION_MIN_IPHONEOS, LC_BUILD_VERSION,
)
from utils import log_message

FAT_MAGIC_64 = 0xcafebabf
FAT_CIGAM_64 = 0xbfbafeca

ARM64_CPUTYPE = 0x0100000C
ARM64_SUBTYPE = 0
ARM64E_SUBTYPE = 2
X86_64_CPUTYPE = 0x01000007

CS_MAGIC_SUPERBLOB = 0xFADE0CC0
CS_MAGIC_CODEDIRECTORY = 0xFADE0C02
CS_MAGIC_REQUIREMENTS = 0xFADE0C01
CS_MAGIC_ENTITLEMENT = 0xFADE7171
CS_MAGIC_DER_ENTITLEMENT = 0xFADE7172

_DYLIB_LOAD_CMDS = (
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
)


def is_arm64_slice(cputype, cpusubtype):
    clean_subtype = cpusubtype & 0x0FFFFFFF
    if cputype == ARM64_CPUTYPE:
        if clean_subtype in (ARM64_SUBTYPE, ARM64E_SUBTYPE):
            return True
    return False


def get_arch_slices(data, offset=0):
    slices = []
    if offset + 4 > len(data):
        return slices
    magic = struct.unpack_from('>I', data, offset)[0]
    if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        endian = '>' if magic in (FAT_MAGIC, FAT_MAGIC_64) else '<'
        is_fat_64 = magic in (FAT_MAGIC_64, FAT_CIGAM_64)
        nfat = struct.unpack_from(endian + 'I', data, offset + 4)[0]
        if nfat > 20 or nfat < 1:
            return slices
        arch_size = 32 if is_fat_64 else 20
        for i in range(nfat):
            arch_off = offset + 8 + i * arch_size
            if arch_off + arch_size > len(data):
                break
            cputype = struct.unpack_from(endian + 'i', data, arch_off)[0]
            cpusubtype = struct.unpack_from(endian + 'i', data, arch_off + 4)[0]
            if is_fat_64:
                slice_offset = struct.unpack_from(endian + 'Q', data, arch_off + 8)[0]
                slice_size = struct.unpack_from(endian + 'Q', data, arch_off + 16)[0]
                align = struct.unpack_from(endian + 'I', data, arch_off + 24)[0]
            else:
                slice_offset = struct.unpack_from(endian + 'I', data, arch_off + 8)[0]
                slice_size = struct.unpack_from(endian + 'I', data, arch_off + 12)[0]
                align = struct.unpack_from(endian + 'I', data, arch_off + 16)[0]
            if slice_offset + slice_size <= len(data):
                slices.append({
                    'cputype': cputype,
                    'cpusubtype': cpusubtype,
                    'offset': slice_offset,
                    'size': slice_size,
                    'align': align
                })
    return slices


def parse_arch_name(cputype, cpusubtype):
    if cputype == ARM64_CPUTYPE:
        clean_subtype = cpusubtype & 0x0FFFFFFF
        if clean_subtype == ARM64_SUBTYPE:
            return "arm64"
        elif clean_subtype == ARM64E_SUBTYPE:
            return "arm64e"
        else:
            return f"arm64_subtype_{clean_subtype}"
    elif cputype == X86_64_CPUTYPE:
        return "x86_64"
    else:
        return f"cputype_{cputype}"


def list_all_archs(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        slices = get_arch_slices(data)
        if slices:
            return [parse_arch_name(s['cputype'], s['cpusubtype']) for s in slices]
        if len(data) >= 12:
            magic = struct.unpack_from('<I', data, 0)[0]
            if magic in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
                endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
                cputype = struct.unpack_from(endian + 'i', data, 4)[0]
                cpusubtype = struct.unpack_from(endian + 'i', data, 8)[0]
                return [parse_arch_name(cputype, cpusubtype)]
        return ["unknown"]
    except Exception as e:
        log_message(f"Failed to list architectures for {binary_path}: {e}", 'ERROR')
        return ["unknown"]


def is_macho_binary(file_path):
    try:
        with open(file_path, 'rb') as f:
            magic_bytes = f.read(4)
            if len(magic_bytes) < 4:
                return False
            magic_le = struct.unpack('<I', magic_bytes)[0]
            magic_be = struct.unpack('>I', magic_bytes)[0]
            return magic_le in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32) or \
                   magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64)
    except Exception as e:
        log_message(f"Failed to check Mach-O binary {file_path}: {e}", 'ERROR')
        return False


def is_fat_binary(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            magic_bytes = f.read(4)
            if len(magic_bytes) < 4:
                return False
            magic = struct.unpack_from('>I', magic_bytes)[0]
            return magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64)
    except Exception:
        return False


def get_binary_bitness(binary_path):
    info = {"has_32": False, "has_64": False, "is_32bit_only": False}
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 4:
            return info
        magic_be = struct.unpack_from('>I', data, 0)[0]
        if magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            for s in get_arch_slices(data):
                off = s['offset']
                if off + 4 <= len(data):
                    sm = struct.unpack_from('<I', data, off)[0]
                    if sm in (MH_MAGIC_32, MH_CIGAM_32):
                        info["has_32"] = True
                    elif sm in (MH_MAGIC_64, MH_CIGAM_64):
                        info["has_64"] = True
        else:
            magic_le = struct.unpack_from('<I', data, 0)[0]
            if magic_le in (MH_MAGIC_32, MH_CIGAM_32):
                info["has_32"] = True
            elif magic_le in (MH_MAGIC_64, MH_CIGAM_64):
                info["has_64"] = True
        info["is_32bit_only"] = info["has_32"] and not info["has_64"]
    except Exception:
        pass
    return info


def thin_binary_to_arm64(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())

        if len(data) < 8:
            return False

        magic = struct.unpack_from('>I', data, 0)[0]
        if magic not in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            return True

        slices = get_arch_slices(data)
        if not slices:
            return False

        arm64_slice = None
        for s in slices:
            if is_arm64_slice(s['cputype'], s['cpusubtype']):
                arm64_slice = data[s['offset']:s['offset'] + s['size']]
                break

        if arm64_slice is None or len(arm64_slice) < 4:
            log_message("No arm64 slice found in FAT binary", 'WARN')
            return False

        with open(binary_path, 'wb') as f:
            f.write(arm64_slice)

        os.chmod(binary_path, 0o755)
        log_message(f"Binary thinned to arm64 only: {os.path.basename(binary_path)}", 'INFO')
        return True
    except Exception as e:
        log_message(f"Failed to thin binary: {e}", 'ERROR')
        return False


def verify_binary_architecture(file_path):
    if not os.path.isfile(file_path):
        return False
    if not is_macho_binary(file_path):
        return False
    archs = list_all_archs(file_path)
    return any('arm64' in a.lower() for a in archs)


def get_min_section_offset(data, offset, endian, ncmds, header_size, sizeofcmds):
    min_section_offset = None
    cmd_offset = offset + header_size
    max_offset = len(data)

    if ncmds > 1000:
        return None

    for _ in range(ncmds):
        if cmd_offset + 8 > offset + header_size + sizeofcmds or cmd_offset + 8 > max_offset:
            break
        cmd, cmdsize_cur = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize_cur < 8 or cmdsize_cur > 4096:
            break
        if cmd in (0x19, 0x01):
            if cmd == 0x19:
                nsects_off = cmd_offset + 64
                sect_base = cmd_offset + 72
                sect_size = 80
                foff_inner_offset = 48
            else:
                nsects_off = cmd_offset + 48
                sect_base = cmd_offset + 56
                sect_size = 68
                foff_inner_offset = 40
            if nsects_off + 4 > max_offset:
                break
            nsects = struct.unpack_from(endian + 'I', data, nsects_off)[0]
            if nsects > 1000:
                break
            for s in range(nsects):
                foff_off = sect_base + (s * sect_size) + foff_inner_offset
                if foff_off + 4 <= max_offset:
                    foff = struct.unpack_from(endian + 'I', data, foff_off)[0]
                    if foff > 0:
                        abs_foff = offset + foff
                        if min_section_offset is None or abs_foff < min_section_offset:
                            min_section_offset = abs_foff
        cmd_offset += cmdsize_cur
    return min_section_offset


def get_main_executable(app_dir, plist_data):
    executable_name = plist_data.get("CFBundleExecutable")
    if not executable_name:
        return None
    path = os.path.join(app_dir, executable_name)
    if os.path.isfile(path):
        return path
    for root, _, files in os.walk(app_dir):
        if executable_name in files:
            return os.path.join(root, executable_name)
    return None


def _inject_load_dylib_into_slice(data, offset, dylib_install_name, cmd_type=LC_LOAD_DYLIB):
    try:
        if cmd_type not in _DYLIB_LOAD_CMDS:
            cmd_type = LC_LOAD_DYLIB
        if offset + 4 > len(data):
            return False
        magic = struct.unpack_from('<I', data, offset)[0]
        endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
        is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
        header_size = 32 if is_64 else 28
        if offset + header_size > len(data):
            return False
        ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
        if ncmds > 1000:
            return False
        sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
        cmd_offset = offset + header_size
        max_offset = len(data)

        for _ in range(ncmds):
            if cmd_offset + 8 > offset + header_size + sizeofcmds or cmd_offset + 8 > max_offset:
                break
            cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
            if cmdsize < 8 or cmdsize > 4096:
                break
            if cmd in _DYLIB_LOAD_CMDS:
                if cmd_offset + 12 > max_offset:
                    break
                name_offset = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
                name_start = cmd_offset + name_offset
                if name_start >= max_offset:
                    break
                name_end = name_start
                while name_end < cmd_offset + cmdsize and name_end < max_offset and data[name_end] != 0:
                    name_end += 1
                if name_start < max_offset and name_end <= max_offset and name_end > name_start:
                    existing_name = data[name_start:name_end].decode('utf-8', errors='replace')
                    if existing_name == dylib_install_name:
                        if cmd != cmd_type:
                            struct.pack_into(endian + 'I', data, cmd_offset, cmd_type)
                        return True
            cmd_offset += cmdsize

        raw_name = dylib_install_name.encode('utf-8') + b'\x00'
        cmdsize = (24 + len(raw_name) + 7) & ~7
        if cmdsize > 4096:
            return False
        padding = cmdsize - 24 - len(raw_name)
        new_cmd = struct.pack(endian + 'IIIIII',
                              cmd_type, cmdsize, 24,
                              0, 0x00010000, 0x00010000)
        new_cmd += raw_name + (b'\x00' * padding)

        insert_at = offset + header_size + sizeofcmds
        min_section_offset = get_min_section_offset(data, offset, endian, ncmds, header_size, sizeofcmds)
        if min_section_offset is None:
            return False
        available_space = min_section_offset - insert_at
        if available_space < len(new_cmd):
            log_message(f"Not enough space: need {len(new_cmd)} bytes, available {available_space}", 'ERROR')
            return False

        if insert_at + len(new_cmd) > max_offset:
            return False

        data[insert_at:insert_at + len(new_cmd)] = new_cmd
        new_ncmds = ncmds + 1
        new_sizeofcmds = sizeofcmds + len(new_cmd)
        struct.pack_into(endian + 'I', data, offset + 16, new_ncmds)
        struct.pack_into(endian + 'I', data, offset + 20, new_sizeofcmds)
        return True
    except Exception as e:
        log_message(f"Failed to inject load dylib command: {e}", 'ERROR')
        return False


def inject_lc_load_dylib(binary_path, dylib_install_name, cmd_type=LC_LOAD_DYLIB):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
    except Exception as e:
        log_message(f"Failed to read binary: {e}", 'ERROR')
        return False

    if len(data) < 4:
        return False

    magic = struct.unpack_from('>I', data, 0)[0]
    success = False
    if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        slices = get_arch_slices(data)
        if not slices:
            return False
        any_ok = False
        for s in slices:
            if is_arm64_slice(s['cputype'], s['cpusubtype']):
                if _inject_load_dylib_into_slice(data, s['offset'], dylib_install_name, cmd_type=cmd_type):
                    any_ok = True
        success = any_ok
    else:
        success = _inject_load_dylib_into_slice(data, 0, dylib_install_name, cmd_type=cmd_type)

    if not success:
        return False
    try:
        with open(binary_path, 'wb') as f:
            f.write(data)
        os.chmod(binary_path, 0o755)
        return True
    except Exception as e:
        log_message(f"Failed to write binary: {e}", 'ERROR')
        return False


def _weaken_dylib_in_slice(data, offset, dylib_install_name):
    if offset + 4 > len(data):
        return False
    magic = struct.unpack_from('<I', data, offset)[0]
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28
    if offset + header_size > len(data):
        return False
    ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
    if ncmds > 1000:
        return False

    cmd_offset = offset + header_size
    end_cmds = min(len(data), cmd_offset + sizeofcmds)
    changed = False
    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_LOAD_DYLIB and cmd_offset + 12 <= end_cmds:
            name_offset = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
            name_start = cmd_offset + name_offset
            name_end = name_start
            while name_end < cmd_offset + cmdsize and name_end < end_cmds and data[name_end] != 0:
                name_end += 1
            if name_end > name_start:
                existing = data[name_start:name_end].decode('utf-8', errors='replace')
                if existing == dylib_install_name:
                    struct.pack_into(endian + 'I', data, cmd_offset, LC_LOAD_WEAK_DYLIB)
                    changed = True
        cmd_offset += cmdsize
    return changed


def weaken_load_dylib(binary_path, dylib_install_name):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
    except Exception as e:
        log_message(f"Failed to read binary: {e}", 'ERROR')
        return False

    if len(data) < 4:
        return False

    magic = struct.unpack_from('>I', data, 0)[0]
    changed = False
    if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        for s in get_arch_slices(data):
            if _weaken_dylib_in_slice(data, s['offset'], dylib_install_name):
                changed = True
    else:
        changed = _weaken_dylib_in_slice(data, 0, dylib_install_name)

    if not changed:
        return False
    try:
        with open(binary_path, 'wb') as f:
            f.write(data)
        os.chmod(binary_path, 0o755)
        log_message(f"Weakened dylib to LC_LOAD_WEAK_DYLIB: {dylib_install_name}", 'INFO')
        return True
    except Exception as e:
        log_message(f"Failed to write binary: {e}", 'ERROR')
        return False


def _inject_rpath_into_slice(data, offset, rpath_path):
    try:
        if offset + 4 > len(data):
            return False
        magic = struct.unpack_from('<I', data, offset)[0]
        endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
        is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
        header_size = 32 if is_64 else 28
        if offset + header_size > len(data):
            return False
        ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
        if ncmds > 1000:
            return False
        sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
        cmd_offset = offset + header_size
        max_offset = len(data)

        for _ in range(ncmds):
            if cmd_offset + 8 > offset + header_size + sizeofcmds or cmd_offset + 8 > max_offset:
                break
            cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
            if cmdsize < 8 or cmdsize > 4096:
                break
            if cmd == LC_RPATH:
                if cmd_offset + 12 > max_offset:
                    break
                path_offset = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
                path_start = cmd_offset + path_offset
                if path_start >= max_offset:
                    break
                path_end = path_start
                while path_end < cmd_offset + cmdsize and path_end < max_offset and data[path_end] != 0:
                    path_end += 1
                if path_start < max_offset and path_end <= max_offset and path_end > path_start:
                    existing = data[path_start:path_end].decode('utf-8', errors='replace')
                    if existing == rpath_path:
                        return True
            cmd_offset += cmdsize

        raw_path = rpath_path.encode('utf-8') + b'\x00'
        cmdsize = (12 + len(raw_path) + 7) & ~7
        if cmdsize > 4096:
            return False
        padding = cmdsize - 12 - len(raw_path)
        new_cmd = struct.pack(endian + 'III', LC_RPATH, cmdsize, 12)
        new_cmd += raw_path + (b'\x00' * padding)

        insert_at = offset + header_size + sizeofcmds
        min_section_offset = get_min_section_offset(data, offset, endian, ncmds, header_size, sizeofcmds)
        if min_section_offset is None:
            return False
        available_space = min_section_offset - insert_at
        if available_space < len(new_cmd):
            log_message(f"Not enough space for LC_RPATH: need {len(new_cmd)} bytes, available {available_space}", 'ERROR')
            return False

        if insert_at + len(new_cmd) > max_offset:
            return False

        data[insert_at:insert_at + len(new_cmd)] = new_cmd
        new_ncmds = ncmds + 1
        new_sizeofcmds = sizeofcmds + len(new_cmd)
        struct.pack_into(endian + 'I', data, offset + 16, new_ncmds)
        struct.pack_into(endian + 'I', data, offset + 20, new_sizeofcmds)
        return True
    except Exception as e:
        log_message(f"Failed to inject LC_RPATH: {e}", 'ERROR')
        return False


def inject_rpath(binary_path, rpath_path):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
    except Exception as e:
        log_message(f"Failed to read binary: {e}", 'ERROR')
        return False

    if len(data) < 4:
        return False

    magic = struct.unpack_from('>I', data, 0)[0]
    success = False
    if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        slices = get_arch_slices(data)
        if not slices:
            return False
        any_ok = False
        for s in slices:
            if is_arm64_slice(s['cputype'], s['cpusubtype']):
                if _inject_rpath_into_slice(data, s['offset'], rpath_path):
                    any_ok = True
        success = any_ok
    else:
        success = _inject_rpath_into_slice(data, 0, rpath_path)

    if not success:
        return False
    try:
        with open(binary_path, 'wb') as f:
            f.write(data)
        os.chmod(binary_path, 0o755)
        return True
    except Exception as e:
        log_message(f"Failed to write binary: {e}", 'ERROR')
        return False


def has_rpath(binary_path, rpath_path):
    return rpath_path in get_rpaths(binary_path)


def get_rpaths(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 4:
            return []
        magic = struct.unpack_from('>I', data, 0)[0]
        offset = 0
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            arm = [s for s in slices if is_arm64_slice(s['cputype'], s['cpusubtype'])]
            if not arm and not slices:
                return []
            offset = (arm[0] if arm else slices[0])['offset']

        if offset + 4 > len(data):
            return []
        lm = struct.unpack_from('<I', data, offset)[0]
        endian = '>' if lm in (MH_CIGAM_64, MH_CIGAM_32) else '<'
        is_64 = lm in (MH_MAGIC_64, MH_CIGAM_64)
        header_size = 32 if is_64 else 28
        if offset + header_size > len(data):
            return []
        ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
        sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
        if ncmds > 1000:
            return []
        cmd_offset = offset + header_size
        end_cmds = min(len(data), cmd_offset + sizeofcmds)
        rpaths = []
        for _ in range(ncmds):
            if cmd_offset + 8 > end_cmds:
                break
            cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
            if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
                break
            if cmd == LC_RPATH and cmd_offset + 12 <= end_cmds:
                path_offset = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
                path_start = cmd_offset + path_offset
                path_end = path_start
                while path_end < cmd_offset + cmdsize and path_end < end_cmds and data[path_end] != 0:
                    path_end += 1
                if path_end > path_start:
                    rpaths.append(data[path_start:path_end].decode('utf-8', errors='replace'))
            cmd_offset += cmdsize
        return rpaths
    except Exception:
        return []


def _get_code_signature_superblob(data, offset):
    if offset + 4 > len(data):
        return None
    magic = struct.unpack_from('<I', data, offset)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return None
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28
    if offset + header_size > len(data):
        return None
    ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
    if ncmds > 1000:
        return None

    cmd_offset = offset + header_size
    end_cmds = min(len(data), cmd_offset + sizeofcmds)
    sig_dataoff = None
    sig_datasize = None

    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sig_dataoff, sig_datasize = struct.unpack_from(endian + 'II', data, cmd_offset + 8)
            break
        cmd_offset += cmdsize

    if sig_dataoff is None or not sig_datasize:
        return None

    sig_abs = offset + sig_dataoff
    if sig_abs + 12 > len(data):
        return None

    cs_magic, _, cs_count = struct.unpack_from('>III', data, sig_abs)
    if cs_magic != CS_MAGIC_SUPERBLOB or cs_count > 64:
        return None
    return sig_abs, cs_count


def _extract_entitlements_from_slice(data, offset):
    sb = _get_code_signature_superblob(data, offset)
    if sb is None:
        return None
    sig_abs, cs_count = sb

    for i in range(cs_count):
        idx_off = sig_abs + 12 + i * 8
        if idx_off + 8 > len(data):
            break
        _, blob_rel = struct.unpack_from('>II', data, idx_off)
        blob_abs = sig_abs + blob_rel
        if blob_abs + 8 > len(data):
            continue
        b_magic, b_len = struct.unpack_from('>II', data, blob_abs)
        if b_magic == CS_MAGIC_ENTITLEMENT and b_len > 8 and blob_abs + b_len <= len(data):
            xml_bytes = bytes(data[blob_abs + 8:blob_abs + b_len])
            try:
                parsed = plistlib.loads(xml_bytes)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
    return None


def _extract_identifier_from_slice(data, offset):
    sb = _get_code_signature_superblob(data, offset)
    if sb is None:
        return None
    sig_abs, cs_count = sb

    for i in range(cs_count):
        idx_off = sig_abs + 12 + i * 8
        if idx_off + 8 > len(data):
            break
        slot_type, blob_rel = struct.unpack_from('>II', data, idx_off)
        if slot_type != 0:
            continue
        blob_abs = sig_abs + blob_rel
        if blob_abs + 24 > len(data):
            continue
        b_magic, b_len = struct.unpack_from('>II', data, blob_abs)
        if b_magic == CS_MAGIC_CODEDIRECTORY and b_len >= 24 and blob_abs + b_len <= len(data):
            ident_off = struct.unpack_from('>I', data, blob_abs + 20)[0]
            if 24 <= ident_off < b_len:
                start = blob_abs + ident_off
                end = data.find(b'\x00', start, blob_abs + b_len)
                if end == -1:
                    end = blob_abs + b_len
                if end > start:
                    return bytes(data[start:end]).decode('utf-8', errors='replace')
    return None


def extract_entitlements_from_binary(binary_path):
    if not binary_path or not os.path.isfile(binary_path):
        return None
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 4:
            return None
        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            ordered = sorted(slices, key=lambda s: not is_arm64_slice(s['cputype'], s['cpusubtype']))
            for s in ordered:
                res = _extract_entitlements_from_slice(data, s['offset'])
                if res is not None:
                    return res
            return None
        return _extract_entitlements_from_slice(data, 0)
    except Exception as e:
        log_message(f"Failed to extract entitlements from binary: {e}", 'WARN')
        return None


def extract_identifier_from_binary(binary_path):
    if not binary_path or not os.path.isfile(binary_path):
        return None
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 4:
            return None
        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            ordered = sorted(slices, key=lambda s: not is_arm64_slice(s['cputype'], s['cpusubtype']))
            for s in ordered:
                res = _extract_identifier_from_slice(data, s['offset'])
                if res:
                    return res
            return None
        return _extract_identifier_from_slice(data, 0)
    except Exception:
        return None


def _add_code_signature_to_slice(data, offset, sig_offset, sig_size):
    try:
        if offset + 4 > len(data):
            return False
        magic = struct.unpack_from('<I', data, offset)[0]
        endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
        is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
        header_size = 32 if is_64 else 28
        if offset + header_size > len(data):
            return False
        ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
        if ncmds > 1000:
            return False
        sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
        cmd_offset = offset + header_size
        max_offset = len(data)
        found = False

        for _ in range(ncmds):
            if cmd_offset + 8 > offset + header_size + sizeofcmds or cmd_offset + 8 > max_offset:
                break
            cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
            if cmdsize < 8 or cmdsize > 4096:
                break
            if cmd == LC_CODE_SIGNATURE:
                if cmd_offset + 16 > max_offset:
                    break
                struct.pack_into(endian + 'II', data, cmd_offset + 8, sig_offset, sig_size)
                found = True
                break
            cmd_offset += cmdsize

        if not found:
            new_cmd = struct.pack(endian + 'IIII', LC_CODE_SIGNATURE, 16, sig_offset, sig_size)
            insert_at = offset + header_size + sizeofcmds
            min_section_offset = get_min_section_offset(data, offset, endian, ncmds, header_size, sizeofcmds)
            if min_section_offset is None:
                return False
            available_space = min_section_offset - insert_at
            if available_space < len(new_cmd):
                log_message(f"No space for LC_CODE_SIGNATURE (need {len(new_cmd)} bytes)", 'ERROR')
                return False
            if insert_at + len(new_cmd) > max_offset:
                return False
            data[insert_at:insert_at + len(new_cmd)] = new_cmd
            struct.pack_into(endian + 'I', data, offset + 16, ncmds + 1)
            struct.pack_into(endian + 'I', data, offset + 20, sizeofcmds + len(new_cmd))
        return True
    except Exception as e:
        log_message(f"Failed to add code signature: {e}", 'ERROR')
        return False


def _check_aslr_in_slice(data, offset):
    if offset + 28 > len(data):
        return False
    magic = struct.unpack_from('<I', data, offset)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return False
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    flags = struct.unpack_from(endian + 'I', data, offset + 24)[0]
    return bool(flags & MH_PIE)


def _remove_aslr_in_slice(data, offset):
    if offset + 28 > len(data):
        return False
    magic = struct.unpack_from('<I', data, offset)[0]
    if magic not in (MH_MAGIC_32, MH_CIGAM_32):
        return False
    endian = '>' if magic == MH_CIGAM_32 else '<'
    flags = struct.unpack_from(endian + 'I', data, offset + 24)[0]
    if not (flags & MH_PIE):
        return False
    flags &= ~MH_PIE
    struct.pack_into(endian + 'I', data, offset + 24, flags)
    return True


def is_aslr_enabled(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 28:
            return False
        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            return any(_check_aslr_in_slice(data, s['offset']) for s in slices)
        return _check_aslr_in_slice(data, 0)
    except Exception:
        return False


def remove_aslr(binary_path):
    try:
        bitness = get_binary_bitness(binary_path)
        if not bitness["is_32bit_only"]:
            log_message(
                f"ASLR removal blocked for {os.path.basename(binary_path)}: "
                f"only 32-bit binaries are supported (has_32={bitness['has_32']}, has_64={bitness['has_64']})",
                'WARN'
            )
            return False

        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
        if len(data) < 28:
            return False

        magic = struct.unpack_from('>I', data, 0)[0]
        changed = False
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            for s in get_arch_slices(data):
                if _remove_aslr_in_slice(data, s['offset']):
                    changed = True
        else:
            changed = _remove_aslr_in_slice(data, 0)

        if not changed:
            return False

        with open(binary_path, 'wb') as f:
            f.write(data)
        os.chmod(binary_path, 0o755)
        log_message(f"ASLR (MH_PIE) removed: {os.path.basename(binary_path)}", 'INFO')
        return True
    except Exception as e:
        log_message(f"Failed to remove ASLR: {e}", 'ERROR')
        return False


def _has_sig_in_slice(data, offset):
    if offset + 4 > len(data):
        return False
    magic = struct.unpack_from('<I', data, offset)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return False
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28
    if offset + header_size > len(data):
        return False
    ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
    if ncmds > 1000:
        return False
    cmd_offset = offset + header_size
    end_cmds = min(len(data), cmd_offset + sizeofcmds)
    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_CODE_SIGNATURE:
            return True
        cmd_offset += cmdsize
    return False


def has_code_signature(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = f.read()
        if len(data) < 28:
            return False
        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            return any(_has_sig_in_slice(data, s['offset']) for s in slices)
        return _has_sig_in_slice(data, 0)
    except Exception:
        return False


def _strip_code_sig_thin(slice_data):
    if len(slice_data) < 28:
        return False, slice_data

    magic = struct.unpack_from('<I', slice_data, 0)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return False, slice_data

    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28
    if len(slice_data) < header_size:
        return False, slice_data

    cputype = struct.unpack_from(endian + 'i', slice_data, 4)[0]
    ncmds = struct.unpack_from(endian + 'I', slice_data, 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', slice_data, 20)[0]
    if ncmds > 1000:
        return False, slice_data

    cmds_start = header_size
    cmds_end = min(len(slice_data), cmds_start + sizeofcmds)
    cmd_offset = cmds_start

    new_cmds = bytearray()
    new_ncmds = 0
    sig_dataoff = None
    sig_datasize = None
    max_other_end = 0
    linkedit_cmd_pos = None
    linkedit_fileoff = 0
    linkedit_filesize = 0

    linkedit_data_cmds = (
        LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SEGMENT_SPLIT_INFO,
        LC_LINKER_OPTIMIZATION_HINT, LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS,
    )

    for _ in range(ncmds):
        if cmd_offset + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', slice_data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > cmds_end:
            break

        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sig_dataoff, sig_datasize = struct.unpack_from(endian + 'II', slice_data, cmd_offset + 8)
            cmd_offset += cmdsize
            continue

        chunk = bytearray(slice_data[cmd_offset:cmd_offset + cmdsize])

        if cmd == LC_SEGMENT_64 and cmdsize >= 56:
            segname = chunk[8:24].rstrip(b'\x00')
            _, _, fileoff, filesize = struct.unpack_from(endian + 'QQQQ', chunk, 24)
            if segname == b'__LINKEDIT':
                linkedit_cmd_pos = len(new_cmds)
                linkedit_fileoff = fileoff
                linkedit_filesize = filesize
            elif filesize > 0:
                max_other_end = max(max_other_end, fileoff + filesize)
        elif cmd == LC_SEGMENT and cmdsize >= 40:
            segname = chunk[8:24].rstrip(b'\x00')
            _, _, fileoff, filesize = struct.unpack_from(endian + 'IIII', chunk, 24)
            if segname == b'__LINKEDIT':
                linkedit_cmd_pos = len(new_cmds)
                linkedit_fileoff = fileoff
                linkedit_filesize = filesize
            elif filesize > 0:
                max_other_end = max(max_other_end, fileoff + filesize)
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + 'IIII', chunk, 8)
            if nsyms > 0:
                max_other_end = max(max_other_end, symoff + nsyms * (16 if is_64 else 12))
            if strsize > 0:
                max_other_end = max(max_other_end, stroff + strsize)
        elif cmd == LC_DYSYMTAB and cmdsize >= 80:
            dy_fields = struct.unpack_from(endian + 'IIIIIIIIIIII', chunk, 32)
            dy_sizes = (8, 56 if is_64 else 52, 4, 4, 8, 8)
            for idx_d, elem_sz in enumerate(dy_sizes):
                d_off = dy_fields[idx_d * 2]
                d_cnt = dy_fields[idx_d * 2 + 1]
                if d_cnt > 0 and d_off > 0:
                    max_other_end = max(max_other_end, d_off + d_cnt * elem_sz)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) and cmdsize >= 48:
            for idx_p in range(5):
                d_off, d_sz = struct.unpack_from(endian + 'II', chunk, 8 + idx_p * 8)
                if d_sz > 0:
                    max_other_end = max(max_other_end, d_off + d_sz)
        elif cmd in linkedit_data_cmds and cmdsize >= 16:
            d_off, d_sz = struct.unpack_from(endian + 'II', chunk, 8)
            if d_sz > 0:
                max_other_end = max(max_other_end, d_off + d_sz)

        new_cmds.extend(chunk)
        new_ncmds += 1
        cmd_offset += cmdsize

    if sig_dataoff is None:
        return False, slice_data

    new_sizeofcmds = len(new_cmds)
    pad_len = (cmds_end - cmds_start) - new_sizeofcmds
    if pad_len > 0:
        new_cmds.extend(b'\x00' * pad_len)

    slice_data[cmds_start:cmds_end] = new_cmds[:cmds_end - cmds_start]
    struct.pack_into(endian + 'I', slice_data, 16, new_ncmds)
    struct.pack_into(endian + 'I', slice_data, 20, new_sizeofcmds)

    if sig_dataoff > 0 and sig_datasize and sig_dataoff + sig_datasize <= len(slice_data):
        sig_end = sig_dataoff + sig_datasize
        trailing_zeros = (sig_end == len(slice_data)) or all(b == 0 for b in slice_data[sig_end:])
        if trailing_zeros and max_other_end <= sig_dataoff:
            if linkedit_cmd_pos is not None and linkedit_fileoff <= sig_dataoff <= linkedit_fileoff + linkedit_filesize:
                new_filesize = sig_dataoff - linkedit_fileoff
                page_size = 0x4000 if (is_64 and cputype == ARM64_CPUTYPE) else 0x1000
                new_vmsize = ((new_filesize + page_size - 1) // page_size) * page_size if new_filesize > 0 else 0
                abs_seg_pos = cmds_start + linkedit_cmd_pos
                if is_64:
                    struct.pack_into(endian + 'Q', slice_data, abs_seg_pos + 32, new_vmsize)
                    struct.pack_into(endian + 'Q', slice_data, abs_seg_pos + 48, new_filesize)
                else:
                    struct.pack_into(endian + 'I', slice_data, abs_seg_pos + 28, new_vmsize)
                    struct.pack_into(endian + 'I', slice_data, abs_seg_pos + 36, new_filesize)
            slice_data = slice_data[:sig_dataoff]
        else:
            slice_data[sig_dataoff:sig_end] = b'\x00' * sig_datasize

    return True, slice_data


def _repack_fat(magic, endian, slices, processed_slices):
    is_fat_64 = magic in (FAT_MAGIC_64, FAT_CIGAM_64)
    arch_size = 32 if is_fat_64 else 20
    header_len = 8 + len(slices) * arch_size

    out = bytearray(struct.pack('>I', magic))
    out.extend(struct.pack(endian + 'I', len(slices)))
    out.extend(b'\x00' * (len(slices) * arch_size))

    cur_off = header_len
    for idx, (s, new_s) in enumerate(processed_slices):
        align_pow = s['align'] if 0 <= s['align'] <= 16 else 14
        align_bytes = 1 << align_pow
        cur_off = (cur_off + align_bytes - 1) & ~(align_bytes - 1)
        if cur_off > len(out):
            out.extend(b'\x00' * (cur_off - len(out)))
        out.extend(new_s)

        arch_off = 8 + idx * arch_size
        if is_fat_64:
            struct.pack_into(endian + 'iiQQII', out, arch_off,
                             s['cputype'], s['cpusubtype'], cur_off, len(new_s), align_pow, 0)
        else:
            struct.pack_into(endian + 'iiIII', out, arch_off,
                             s['cputype'], s['cpusubtype'], cur_off, len(new_s), align_pow)
        cur_off += len(new_s)
    return out


def strip_code_signature(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
        if len(data) < 28:
            return False

        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            if not slices:
                return False

            endian = '>' if magic in (FAT_MAGIC, FAT_MAGIC_64) else '<'
            any_changed = False
            processed_slices = []
            for s in slices:
                s_bytes = bytearray(data[s['offset']:s['offset'] + s['size']])
                changed, new_s = _strip_code_sig_thin(s_bytes)
                if changed:
                    any_changed = True
                processed_slices.append((s, new_s))

            if not any_changed:
                return False

            final_data = _repack_fat(magic, endian, slices, processed_slices)
        else:
            changed, final_data = _strip_code_sig_thin(data)
            if not changed:
                return False

        with open(binary_path, 'wb') as f:
            f.write(final_data)
        os.chmod(binary_path, 0o755)
        log_message(f"Code signature stripped: {os.path.basename(binary_path)}", 'INFO')
        return True
    except Exception as e:
        log_message(f"Failed to strip code signature: {e}", 'ERROR')
        return False


def encode_macho_version(ver_str):
    parts = [int(p) for p in str(ver_str).strip().split('.') if p.isdigit()]
    major = parts[0] if len(parts) > 0 else 10
    minor = parts[1] if len(parts) > 1 else 0
    patch = parts[2] if len(parts) > 2 else 0
    return ((major & 0xFFFF) << 16) | ((minor & 0xFF) << 8) | (patch & 0xFF)


def _patch_min_os_in_slice(data, offset, encoded_ver):
    if offset + 4 > len(data):
        return False
    magic = struct.unpack_from('<I', data, offset)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return False
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28
    if offset + header_size > len(data):
        return False
    ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
    if ncmds > 1000:
        return False

    cmd_offset = offset + header_size
    end_cmds = min(len(data), cmd_offset + sizeofcmds)
    changed = False
    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_VERSION_MIN_IPHONEOS and cmdsize >= 16:
            cur_ver = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
            if cur_ver != encoded_ver:
                struct.pack_into(endian + 'I', data, cmd_offset + 8, encoded_ver)
                changed = True
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            cur_minos = struct.unpack_from(endian + 'I', data, cmd_offset + 12)[0]
            if cur_minos != encoded_ver:
                struct.pack_into(endian + 'I', data, cmd_offset + 12, encoded_ver)
                changed = True
        cmd_offset += cmdsize
    return changed


def patch_min_os_version(binary_path, target_version_str):
    try:
        encoded = encode_macho_version(target_version_str)
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
        if len(data) < 28:
            return False

        magic = struct.unpack_from('>I', data, 0)[0]
        changed = False
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            for s in get_arch_slices(data):
                if _patch_min_os_in_slice(data, s['offset'], encoded):
                    changed = True
        else:
            changed = _patch_min_os_in_slice(data, 0, encoded)

        if not changed:
            return False

        with open(binary_path, 'wb') as f:
            f.write(data)
        os.chmod(binary_path, 0o755)
        log_message(f"Updated Mach-O min OS to {target_version_str} in {os.path.basename(binary_path)}", 'INFO')
        return True
    except Exception as e:
        log_message(f"Failed to patch Mach-O min OS: {e}", 'WARN')
        return False


def _der_tlv(tag, payload):
    length = len(payload)
    if length < 0x80:
        return bytes([tag, length]) + payload
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(len_bytes)]) + len_bytes + payload


def _der_encode_integer(val):
    if val == 0:
        return _der_tlv(0x02, b'\x00')
    nbytes = max(1, (val.bit_length() + 8) // 8)
    raw = val.to_bytes(nbytes, 'big', signed=True)
    while len(raw) > 1 and ((raw[0] == 0x00 and not (raw[1] & 0x80)) or (raw[0] == 0xFF and (raw[1] & 0x80))):
        raw = raw[1:]
    return _der_tlv(0x02, raw)


def _der_encode_dict(d):
    pairs = bytearray()
    for k, v in sorted(d.items(), key=lambda kv: str(kv[0]).encode('utf-8')):
        k_der = _der_tlv(0x0C, str(k).encode('utf-8'))
        v_der = _der_encode_value(v)
        pairs.extend(_der_tlv(0x30, k_der + v_der))
    return _der_tlv(0xB0, bytes(pairs))


def _der_encode_value(val):
    if val is None:
        return _der_tlv(0x05, b'')
    if isinstance(val, bool):
        return _der_tlv(0x01, b'\xff' if val else b'\x00')
    if isinstance(val, int):
        return _der_encode_integer(val)
    if isinstance(val, str):
        return _der_tlv(0x0C, val.encode('utf-8'))
    if isinstance(val, (bytes, bytearray)):
        return _der_tlv(0x04, bytes(val))
    if isinstance(val, (list, tuple)):
        items = b''.join(_der_encode_value(item) for item in val)
        return _der_tlv(0x30, items)
    if isinstance(val, dict):
        return _der_encode_dict(val)
    return _der_tlv(0x0C, str(val).encode('utf-8'))


def _encode_der_entitlements(ent_dict):
    if not isinstance(ent_dict, dict):
        return None
    version_der = _der_encode_integer(1)
    dict_der = _der_encode_dict(ent_dict)
    payload = _der_tlv(0x70, version_der + dict_der)
    return struct.pack('>II', CS_MAGIC_DER_ENTITLEMENT, 8 + len(payload)) + payload


def _compute_exec_seg_flags(ent_dict):
    flags = 0
    if not isinstance(ent_dict, dict):
        return flags
    if ent_dict.get("get-task-allow") is True or ent_dict.get("run-unsigned-code") is True:
        flags |= 0x010
    if ent_dict.get("com.apple.private.cs.debugger") is True:
        flags |= 0x020
    if ent_dict.get("dynamic-codesigning") is True:
        flags |= 0x040
    if ent_dict.get("com.apple.private.skip-library-validation") is True:
        flags |= 0x080
    if ent_dict.get("com.apple.private.amfi.can-load-cdhash") is True:
        flags |= 0x100
    if ent_dict.get("com.apple.private.amfi.can-execute-cdhash") is True:
        flags |= 0x200
    return flags


def _build_code_directory_blob(
    hash_algo,
    identifier,
    team_id,
    code_limit,
    slice_data,
    info_plist_data,
    requirements_blob,
    resource_dir_data,
    ent_blob,
    der_ent_blob,
    exec_seg_base,
    exec_seg_limit,
    exec_seg_flags,
    platform=0,
    flags=0x00000002,
):
    if hash_algo == 'sha1':
        hash_func = hashlib.sha1
        hash_type = 1
        hash_size = 20
    else:
        hash_func = hashlib.sha256
        hash_type = 2
        hash_size = 32

    zero_hash = b'\x00' * hash_size
    h1 = hash_func(info_plist_data).digest() if info_plist_data else zero_hash
    h2 = hash_func(requirements_blob).digest() if requirements_blob else zero_hash
    h3 = hash_func(resource_dir_data).digest() if resource_dir_data else zero_hash
    h4 = zero_hash
    h5 = hash_func(ent_blob).digest() if ent_blob else zero_hash
    h6 = zero_hash
    h7 = hash_func(der_ent_blob).digest() if der_ent_blob else zero_hash

    if der_ent_blob:
        n_special_slots = 7
    elif ent_blob:
        n_special_slots = 5
    elif resource_dir_data:
        n_special_slots = 3
    elif requirements_blob:
        n_special_slots = 2
    elif info_plist_data:
        n_special_slots = 1
    else:
        n_special_slots = 0

    all_slots = [None, h1, h2, h3, h4, h5, h6, h7]
    special_hashes = bytearray()
    for s_idx in range(n_special_slots, 0, -1):
        special_hashes.extend(all_slots[s_idx])

    ident_bytes = (identifier or "adhoc").encode('utf-8') + b'\x00'
    team_bytes = (team_id.encode('utf-8') + b'\x00') if team_id else b""

    cd_header_size = 88
    ident_offset = cd_header_size
    if team_bytes:
        team_offset = ident_offset + len(ident_bytes)
        special_hashes_start = team_offset + len(team_bytes)
        team_id_offset_val = team_offset
    else:
        team_id_offset_val = 0
        special_hashes_start = ident_offset + len(ident_bytes)

    hash_offset = special_hashes_start + (n_special_slots * hash_size)

    cs_page_pow = 12
    cs_page_size = 1 << cs_page_pow
    n_code_slots = (code_limit + cs_page_size - 1) // cs_page_size
    cd_length = hash_offset + (n_code_slots * hash_size)

    cd_header = struct.pack(
        '>IIIIIIIIIBBBBIIIIQQQQ',
        CS_MAGIC_CODEDIRECTORY,
        cd_length,
        0x00020400,
        flags,
        hash_offset,
        ident_offset,
        n_special_slots,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        platform,
        cs_page_pow,
        0,
        0,
        team_id_offset_val,
        0,
        0,
        exec_seg_base,
        exec_seg_limit,
        exec_seg_flags,
    )

    code_hashes = bytearray()
    for page_off in range(0, code_limit, cs_page_size):
        chunk = slice_data[page_off:min(page_off + cs_page_size, code_limit)]
        code_hashes.extend(hash_func(chunk).digest())

    cd_blob = bytearray(cd_header)
    cd_blob.extend(ident_bytes)
    if team_bytes:
        cd_blob.extend(team_bytes)
    cd_blob.extend(special_hashes)
    cd_blob.extend(code_hashes)
    return bytes(cd_blob)


def _adhoc_sign_thin(
    slice_data,
    identifier,
    ent_blob=None,
    der_ent_blob=None,
    exec_flags_extra=0,
    info_plist_data=None,
    resource_dir_data=None,
    team_id=None,
    platform=0,
    include_sha1=True,
    extra_flags=0,
):
    _, slice_data = _strip_code_sig_thin(bytearray(slice_data))

    if len(slice_data) < 32:
        return False, slice_data

    magic = struct.unpack_from('<I', slice_data, 0)[0]
    if magic not in (MH_MAGIC_64, MH_CIGAM_64, MH_MAGIC_32, MH_CIGAM_32):
        return False, slice_data

    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28

    cputype = struct.unpack_from(endian + 'i', slice_data, 4)[0]
    filetype = struct.unpack_from(endian + 'I', slice_data, 12)[0]
    ncmds = struct.unpack_from(endian + 'I', slice_data, 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', slice_data, 20)[0]
    if ncmds > 1000:
        return False, slice_data

    code_limit = (len(slice_data) + 15) & ~15
    if len(slice_data) < code_limit:
        slice_data.extend(b'\x00' * (code_limit - len(slice_data)))

    cmd_offset = header_size
    end_cmds = min(len(slice_data), cmd_offset + sizeofcmds)

    exec_left = None
    exec_right = 0
    text_base = 0
    text_limit = 0
    exec_seg_flags = (1 if filetype == 2 else 0) | exec_flags_extra
    page_align = 0x4000 if (is_64 and cputype == ARM64_CPUTYPE) else 0x1000

    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', slice_data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 64:
            segname = slice_data[cmd_offset + 8:cmd_offset + 24].rstrip(b'\x00')
            _, _, fileoff, filesize = struct.unpack_from(endian + 'QQQQ', slice_data, cmd_offset + 24)
            initprot = struct.unpack_from(endian + 'I', slice_data, cmd_offset + 60)[0]
            if (initprot & 4) != 0 and filesize > 0:
                exec_left = fileoff if exec_left is None else min(exec_left, fileoff)
                exec_right = max(exec_right, fileoff + filesize)
            if segname == b'__TEXT':
                text_base = fileoff
                text_limit = filesize
        elif cmd == LC_SEGMENT and cmdsize >= 48:
            segname = slice_data[cmd_offset + 8:cmd_offset + 24].rstrip(b'\x00')
            _, _, fileoff, filesize = struct.unpack_from(endian + 'IIII', slice_data, cmd_offset + 24)
            initprot = struct.unpack_from(endian + 'I', slice_data, cmd_offset + 44)[0]
            if (initprot & 4) != 0 and filesize > 0:
                exec_left = fileoff if exec_left is None else min(exec_left, fileoff)
                exec_right = max(exec_right, fileoff + filesize)
            if segname == b'__TEXT':
                text_base = fileoff
                text_limit = filesize
        cmd_offset += cmdsize

    if exec_left is not None and exec_right >= exec_left:
        exec_seg_base = exec_left
        exec_seg_limit = exec_right - exec_left
    else:
        exec_seg_base = text_base
        exec_seg_limit = text_limit

    requirements_blob = struct.pack('>III', CS_MAGIC_REQUIREMENTS, 12, 0)
    cd_flags = 0x00000002 | extra_flags

    cd_sha256 = _build_code_directory_blob(
        'sha256', identifier, team_id, code_limit, slice_data,
        info_plist_data, requirements_blob, resource_dir_data,
        ent_blob, der_ent_blob, exec_seg_base, exec_seg_limit, exec_seg_flags,
        platform=platform, flags=cd_flags
    )

    cd_sha1 = None
    if include_sha1:
        cd_sha1 = _build_code_directory_blob(
            'sha1', identifier, team_id, code_limit, slice_data,
            info_plist_data, requirements_blob, resource_dir_data,
            ent_blob, der_ent_blob, exec_seg_base, exec_seg_limit, exec_seg_flags,
            platform=platform, flags=cd_flags
        )

    slot_entries = [(0, cd_sha256), (2, requirements_blob)]
    if ent_blob:
        slot_entries.append((5, ent_blob))
    if der_ent_blob:
        slot_entries.append((7, der_ent_blob))
    if cd_sha1:
        slot_entries.append((0x1000, cd_sha1))

    super_header_size = 12 + len(slot_entries) * 8
    sig_size = super_header_size + sum(len(b) for _, b in slot_entries)

    if not _add_code_signature_to_slice(slice_data, 0, code_limit, sig_size):
        return False, slice_data

    ncmds = struct.unpack_from(endian + 'I', slice_data, 16)[0]
    sizeofcmds = struct.unpack_from(endian + 'I', slice_data, 20)[0]
    cmd_offset = header_size
    end_cmds = min(len(slice_data), cmd_offset + sizeofcmds)

    for _ in range(ncmds):
        if cmd_offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', slice_data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > end_cmds:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 56:
            segname = slice_data[cmd_offset + 8:cmd_offset + 24].rstrip(b'\x00')
            fileoff = struct.unpack_from(endian + 'Q', slice_data, cmd_offset + 40)[0]
            if segname == b'__LINKEDIT':
                new_filesize = max(0, (code_limit + sig_size) - fileoff)
                new_vmsize = ((new_filesize + page_align - 1) // page_align) * page_align if new_filesize > 0 else 0
                struct.pack_into(endian + 'Q', slice_data, cmd_offset + 32, new_vmsize)
                struct.pack_into(endian + 'Q', slice_data, cmd_offset + 48, new_filesize)
        elif cmd == LC_SEGMENT and cmdsize >= 40:
            segname = slice_data[cmd_offset + 8:cmd_offset + 24].rstrip(b'\x00')
            fileoff = struct.unpack_from(endian + 'I', slice_data, cmd_offset + 32)[0]
            if segname == b'__LINKEDIT':
                new_filesize = max(0, (code_limit + sig_size) - fileoff)
                new_vmsize = ((new_filesize + page_align - 1) // page_align) * page_align if new_filesize > 0 else 0
                struct.pack_into(endian + 'I', slice_data, cmd_offset + 28, new_vmsize)
                struct.pack_into(endian + 'I', slice_data, cmd_offset + 36, new_filesize)
        cmd_offset += cmdsize

    super_blob = bytearray(struct.pack('>III', CS_MAGIC_SUPERBLOB, sig_size, len(slot_entries)))
    cur_blob_off = super_header_size
    for slot_id, blob_bytes in slot_entries:
        super_blob.extend(struct.pack('>II', slot_id, cur_blob_off))
        cur_blob_off += len(blob_bytes)
    for _, blob_bytes in slot_entries:
        super_blob.extend(blob_bytes)

    slice_data.extend(super_blob)
    return True, slice_data


def adhoc_sign_binary(
    binary_path,
    identifier=None,
    entitlements_data=None,
    preserve_entitlements=True,
    info_plist_data=None,
    resource_dir_data=None,
    team_id=None,
    platform=0,
    include_sha1=True,
    extra_flags=0,
):
    try:
        if not os.path.isfile(binary_path):
            return False

        if entitlements_data is None and preserve_entitlements:
            entitlements_data = extract_entitlements_from_binary(binary_path)

        if identifier is None and preserve_entitlements:
            identifier = extract_identifier_from_binary(binary_path)

        ent_dict = None
        ent_blob = None
        der_ent_blob = None
        if entitlements_data:
            if isinstance(entitlements_data, dict):
                ent_dict = entitlements_data
                xml_bytes = plistlib.dumps(entitlements_data, fmt=plistlib.FMT_XML)
            elif isinstance(entitlements_data, str):
                xml_bytes = entitlements_data.encode('utf-8')
                try:
                    ent_dict = plistlib.loads(xml_bytes)
                except Exception:
                    pass
            else:
                xml_bytes = bytes(entitlements_data)
                try:
                    ent_dict = plistlib.loads(xml_bytes)
                except Exception:
                    pass
            ent_blob = struct.pack('>II', CS_MAGIC_ENTITLEMENT, 8 + len(xml_bytes)) + xml_bytes
            if isinstance(ent_dict, dict):
                der_ent_blob = _encode_der_entitlements(ent_dict)

        if not team_id and ent_dict:
            team_id = ent_dict.get("com.apple.developer.team-identifier")

        exec_flags_extra = _compute_exec_seg_flags(ent_dict)
        ident = identifier or os.path.basename(binary_path)

        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
        if len(data) < 32:
            return False

        magic = struct.unpack_from('>I', data, 0)[0]
        if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
            slices = get_arch_slices(data)
            if not slices:
                return False

            endian = '>' if magic in (FAT_MAGIC, FAT_MAGIC_64) else '<'
            processed_slices = []
            any_signed = False
            for s in slices:
                s_bytes = bytearray(data[s['offset']:s['offset'] + s['size']])
                ok, new_s = _adhoc_sign_thin(
                    s_bytes,
                    ident,
                    ent_blob=ent_blob,
                    der_ent_blob=der_ent_blob,
                    exec_flags_extra=exec_flags_extra,
                    info_plist_data=info_plist_data,
                    resource_dir_data=resource_dir_data,
                    team_id=team_id,
                    platform=platform,
                    include_sha1=include_sha1,
                    extra_flags=extra_flags,
                )
                if ok:
                    any_signed = True
                processed_slices.append((s, new_s))

            if not any_signed:
                return False

            final_data = _repack_fat(magic, endian, slices, processed_slices)
        else:
            ok, final_data = _adhoc_sign_thin(
                data,
                ident,
                ent_blob=ent_blob,
                der_ent_blob=der_ent_blob,
                exec_flags_extra=exec_flags_extra,
                info_plist_data=info_plist_data,
                resource_dir_data=resource_dir_data,
                team_id=team_id,
                platform=platform,
                include_sha1=include_sha1,
                extra_flags=extra_flags,
            )
            if not ok:
                return False

        with open(binary_path, 'wb') as f:
            f.write(final_data)
        os.chmod(binary_path, 0o755)
        log_message(
            f"Ad-Hoc signed: {os.path.basename(binary_path)} "
            f"(id={ident}, team={team_id or 'none'}, flags=0x{exec_flags_extra:X}, sha1={'yes' if include_sha1 else 'no'}, der={'yes' if der_ent_blob else 'no'})",
            'INFO'
        )
        return True
    except Exception as e:
        log_message(f"Failed to ad-hoc sign binary: {e}", 'ERROR')
        return False


def _check_encryption_in_slice(f, offset):
    try:
        f.seek(offset)
        magic_bytes = f.read(4)
        if len(magic_bytes) < 4:
            return None
        magic = struct.unpack('<I', magic_bytes)[0]
        endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
        is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
        header_size = 32 if is_64 else 28
        f.seek(offset + 16)
        ncmds_bytes = f.read(4)
        if len(ncmds_bytes) < 4:
            return None
        ncmds = struct.unpack(endian + 'I', ncmds_bytes)[0]
        if ncmds > 1000:
            return None
        f.seek(offset + header_size)

        for _ in range(ncmds):
            cmd_data = f.read(8)
            if len(cmd_data) < 8:
                break
            cmd, cmdsize = struct.unpack(endian + 'II', cmd_data)
            if cmdsize < 8 or cmdsize > 4096:
                break
            if cmd in (0x21, 0x2C):
                crypt_data = f.read(12)
                if len(crypt_data) >= 12:
                    _, _, cryptid = struct.unpack(endian + 'III', crypt_data)
                    if cryptid != 0:
                        return True
                    remaining = cmdsize - 8 - 12
                    if remaining > 0:
                        f.seek(remaining, 1)
                else:
                    return None
            else:
                f.seek(cmdsize - 8, 1)
        return False
    except Exception as e:
        log_message(f"Failed to check encryption: {e}", 'ERROR')
        return None


def is_ipa_encrypted(app_dir, plist_data):
    executable_name = plist_data.get("CFBundleExecutable")
    if not executable_name:
        return None
    executable_path = os.path.join(app_dir, executable_name)
    if not os.path.isfile(executable_path):
        for root, _, files in os.walk(app_dir):
            if executable_name in files:
                executable_path = os.path.join(root, executable_name)
                break
    if not os.path.isfile(executable_path):
        return None
    try:
        with open(executable_path, 'rb') as f:
            magic_bytes = f.read(4)
            if len(magic_bytes) < 4:
                return None
            magic = struct.unpack('>I', magic_bytes)[0]
            if magic in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
                f.seek(0)
                file_head = f.read(4096)
                slices = get_arch_slices(file_head)
                for s in slices:
                    if is_arm64_slice(s['cputype'], s['cpusubtype']):
                        res = _check_encryption_in_slice(f, s['offset'])
                        if res is True:
                            return True
                return False
            else:
                return _check_encryption_in_slice(f, 0)
    except Exception as e:
        log_message(f"Failed to check IPA encryption: {e}", 'ERROR')
        return None


def get_load_dylibs(binary_path):
    try:
        with open(binary_path, 'rb') as f:
            data = bytearray(f.read())
    except Exception as e:
        log_message(f"Failed to read binary: {e}", 'ERROR')
        return []

    if len(data) < 4:
        return []

    magic_be = struct.unpack_from('>I', data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        slices = get_arch_slices(data)
        if not slices:
            return []
        target_slices = [s for s in slices if is_arm64_slice(s['cputype'], s['cpusubtype'])]
        if not target_slices:
            return []
        offset = target_slices[0]['offset']
    else:
        offset = 0

    if offset + 4 > len(data):
        return []

    magic = struct.unpack_from('<I', data, offset)[0]
    endian = '>' if magic in (MH_CIGAM_64, MH_CIGAM_32) else '<'
    is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is_64 else 28

    if offset + header_size > len(data):
        return []

    ncmds = struct.unpack_from(endian + 'I', data, offset + 16)[0]
    if ncmds > 1000:
        return []

    sizeofcmds = struct.unpack_from(endian + 'I', data, offset + 20)[0]
    cmd_offset = offset + header_size
    max_offset = len(data)
    dylibs = []

    for _ in range(ncmds):
        if cmd_offset + 8 > offset + header_size + sizeofcmds or cmd_offset + 8 > max_offset:
            break
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > offset + header_size + sizeofcmds:
            break

        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB):
            if cmd_offset + 12 > max_offset:
                break
            name_offset = struct.unpack_from(endian + 'I', data, cmd_offset + 8)[0]
            name_start = cmd_offset + name_offset
            if name_start >= max_offset:
                break
            name_end = name_start
            while name_end < cmd_offset + cmdsize and name_end < max_offset and data[name_end] != 0:
                name_end += 1
            if name_start < max_offset and name_end <= max_offset and name_end > name_start:
                dylib_path = data[name_start:name_end].decode('utf-8', errors='replace')
                dylibs.append(dylib_path)

        cmd_offset += cmdsize

    return dylibs


def get_macho_summary(binary_path):
    info = {
        'size': 0,
        'is_fat': False,
        'archs': [],
        'dylibs_count': 0,
        'all_archs': [],
        'rpaths': [],
        'has_aslr': False,
        'has_signature': False,
    }
    try:
        info['size'] = os.path.getsize(binary_path)
        archs = list_all_archs(binary_path)
        if archs:
            info['archs'] = archs
            info['is_fat'] = len(archs) > 1
            info['all_archs'] = archs
        dylibs = get_load_dylibs(binary_path)
        info['dylibs_count'] = len(dylibs)
        info['rpaths'] = get_rpaths(binary_path)
        info['has_aslr'] = is_aslr_enabled(binary_path)
        info['has_signature'] = has_code_signature(binary_path)
    except Exception as e:
        log_message(f"Failed to get Mach-O summary: {e}", 'WARN')
    return info
