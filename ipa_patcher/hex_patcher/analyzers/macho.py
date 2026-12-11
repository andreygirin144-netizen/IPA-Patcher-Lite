# -*- coding: utf-8 -*-
import os
import struct
from bisect import bisect_right
from typing import Optional, List, Dict, Any, Tuple
from ..core.exceptions import MachOError
from ..core.types import MachOInfo


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return val - (1 << bits) if (val & sign_bit) else val


class MachOAnalyzer:
    @staticmethod
    def check_info(file_path: str) -> Optional[MachOInfo]:
        try:
            with open(file_path, 'rb') as f:
                magic = f.read(4)
                if len(magic) < 4:
                    return None

                if magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
                    endian = '>' if magic == b'\xca\xfe\xba\xbe' else '<'
                    f.seek(4)
                    nfat = struct.unpack(f'{endian}I', f.read(4))[0]

                    archs = []
                    offsets = []

                    for _ in range(nfat):
                        cpu_type = struct.unpack(f'{endian}I', f.read(4))[0]
                        cpu_subtype = struct.unpack(f'{endian}I', f.read(4))[0]
                        offset = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.read(4)  # size
                        f.read(4)  # align

                        archs.append(MachOAnalyzer._cpu_name(cpu_type, cpu_subtype))
                        offsets.append(offset)

                    if len(archs) == 1:
                        return MachOInfo(
                            type="Mach-O 64-bit",
                            archs=archs,
                            offsets=[offsets[0]]
                        )
                    return MachOInfo(
                        type="Fat Binary",
                        archs=archs,
                        offsets=offsets
                    )

                elif magic in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe'):
                    endian = '<' if magic == b'\xce\xfa\xed\xfe' else '>'
                    f.seek(4)
                    cpu_type = struct.unpack(f'{endian}I', f.read(4))[0]
                    return MachOInfo(
                        type="Mach-O 32-bit",
                        archs=[MachOAnalyzer._cpu_name(cpu_type, 0)],
                        offsets=[0]
                    )

                elif magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe'):
                    endian = '<' if magic == b'\xcf\xfa\xed\xfe' else '>'
                    f.seek(4)
                    cpu_type = struct.unpack(f'{endian}I', f.read(4))[0]
                    cpu_subtype = struct.unpack(f'{endian}I', f.read(4))[0]
                    return MachOInfo(
                        type="Mach-O 64-bit",
                        archs=[MachOAnalyzer._cpu_name(cpu_type, cpu_subtype)],
                        offsets=[0]
                    )

                return None

        except Exception as e:
            raise MachOError(f"Failed to analyze Mach-O: {e}")

    @staticmethod
    def _cpu_name(cpu_type: int, cpu_subtype: int) -> str:
        if cpu_type == 0x0100000C:
            return "arm64e" if (cpu_subtype & 0x00FFFFFF) == 2 else "arm64"
        elif cpu_type == 0x01000007:
            return "x86_64"
        elif cpu_type == 12:
            return "armv7"
        return f"unknown_{hex(cpu_type)}"

    @staticmethod
    def va_to_offset(file_path: str, va: int, arch_offset: int = 0) -> Optional[int]:
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)

                magic = f.read(4)
                if len(magic) < 4 or magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
                    return None

                endian = '<' if magic in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe') else '>'
                is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')

                f.seek(arch_offset + 4)
                cpu_type = struct.unpack(f'{endian}I', f.read(4))[0]

                if not is_64 and cpu_type not in (12, 0x01000007):
                    return None
                if is_64 and cpu_type not in (0x0100000C, 0x01000007):
                    return None

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + (32 if is_64 else 28)

                for _ in range(ncmds):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)

                    if is_64 and cmd == 0x19:
                        seg_data = f.read(64)
                        if len(seg_data) >= 48:
                            vmaddr = struct.unpack(f'{endian}Q', seg_data[16:24])[0]
                            vmsize = struct.unpack(f'{endian}Q', seg_data[24:32])[0]
                            fileoff = struct.unpack(f'{endian}Q', seg_data[32:40])[0]
                            filesize = struct.unpack(f'{endian}Q', seg_data[40:48])[0]
                            span = filesize if filesize > 0 else vmsize
                            if vmaddr <= va < vmaddr + span:
                                res = arch_offset + fileoff + (va - vmaddr)
                                return res if res < fsize else None

                    elif not is_64 and cmd == 0x01:
                        seg_data = f.read(48)
                        if len(seg_data) >= 32:
                            vmaddr = struct.unpack(f'{endian}I', seg_data[16:20])[0]
                            vmsize = struct.unpack(f'{endian}I', seg_data[20:24])[0]
                            fileoff = struct.unpack(f'{endian}I', seg_data[24:28])[0]
                            filesize = struct.unpack(f'{endian}I', seg_data[28:32])[0]
                            span = filesize if filesize > 0 else vmsize
                            if vmaddr <= va < vmaddr + span:
                                res = arch_offset + fileoff + (va - vmaddr)
                                return res if res < fsize else None

                    cmd_start += cmdsize

                return None
        except Exception:
            return None

    @staticmethod
    def offset_to_va(file_path: str, file_offset: int, arch_offset: int = 0) -> Optional[int]:
        try:
            if file_offset < arch_offset:
                return None
            rel_offset = file_offset - arch_offset
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
                    return None

                endian = '<' if magic in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe') else '>'
                is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + (32 if is_64 else 28)

                for _ in range(ncmds):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)

                    if is_64 and cmd == 0x19:
                        seg_data = f.read(64)
                        if len(seg_data) >= 48:
                            vmaddr = struct.unpack(f'{endian}Q', seg_data[16:24])[0]
                            fileoff = struct.unpack(f'{endian}Q', seg_data[32:40])[0]
                            filesize = struct.unpack(f'{endian}Q', seg_data[40:48])[0]
                            if filesize > 0 and fileoff <= rel_offset < fileoff + filesize:
                                return vmaddr + (rel_offset - fileoff)

                    elif not is_64 and cmd == 0x01:
                        seg_data = f.read(48)
                        if len(seg_data) >= 32:
                            vmaddr = struct.unpack(f'{endian}I', seg_data[16:20])[0]
                            fileoff = struct.unpack(f'{endian}I', seg_data[24:28])[0]
                            filesize = struct.unpack(f'{endian}I', seg_data[28:32])[0]
                            if filesize > 0 and fileoff <= rel_offset < fileoff + filesize:
                                return vmaddr + (rel_offset - fileoff)

                    cmd_start += cmdsize

                return None
        except Exception:
            return None

    @staticmethod
    def get_arch_offset(file_path: str, arch_name: str) -> Optional[int]:
        info = MachOAnalyzer.check_info(file_path)
        if not info or info.type != "Fat Binary":
            return 0

        for i, name in enumerate(info.archs):
            if name == arch_name:
                return info.offsets[i]

        return None

    @staticmethod
    def extract_symbols(file_path: str, arch_offset: int = 0) -> List[Dict[str, Any]]:
        results = []
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
                    return results

                endian = '<' if magic in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe') else '>'
                is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + (32 if is_64 else 28)

                symoff = nsyms = stroff = strsize = 0
                for _ in range(ncmds):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)
                    if cmd == 0x02 and cmdsize >= 24:
                        symoff, nsyms, stroff, strsize = struct.unpack(f'{endian}IIII', f.read(16))
                        break
                    cmd_start += cmdsize

                if not nsyms or not strsize or arch_offset + stroff + strsize > fsize:
                    return results

                f.seek(arch_offset + stroff)
                strtab = f.read(strsize)

                nlist_size = 16 if is_64 else 12
                nlist_fmt = f'{endian}IBBHQ' if is_64 else f'{endian}IBBHI'
                if arch_offset + symoff + nsyms * nlist_size > fsize:
                    return results

                f.seek(arch_offset + symoff)
                sym_bytes = f.read(nsyms * nlist_size)

                for i in range(0, len(sym_bytes), nlist_size):
                    n_strx, n_type, _, _, n_value = struct.unpack_from(nlist_fmt, sym_bytes, i)
                    if n_type & 0xE0:
                        continue
                    if n_strx >= len(strtab):
                        continue
                    end_idx = strtab.find(b'\x00', n_strx)
                    if end_idx == -1:
                        end_idx = len(strtab)
                    name = strtab[n_strx:end_idx].decode('utf-8', errors='replace')
                    if not name:
                        continue
                    results.append({
                        "kind": "SYM",
                        "name": name,
                        "va": n_value,
                        "offset": MachOAnalyzer.va_to_offset(file_path, n_value, arch_offset) if n_value else None,
                    })
        except Exception:
            pass
        return results

    @staticmethod
    def extract_objc_strings(file_path: str, arch_offset: int = 0, include_cstring: bool = False) -> List[Dict[str, Any]]:
        results = []
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
                    return results

                endian = '<' if magic in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe') else '>'
                is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + (32 if is_64 else 28)

                target_sections = {
                    b'__objc_classname': 'CLASS',
                    b'__objc_methnames': 'METH',
                }
                if include_cstring:
                    target_sections[b'__cstring'] = 'CSTR'

                for _ in range(ncmds):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)

                    if is_64 and cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            if sectname in target_sections:
                                kind = target_sections[sectname]
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    cur_pos = f.tell()
                                    f.seek(arch_offset + sec_off)
                                    raw_sec = f.read(sec_size)
                                    f.seek(cur_pos)
                                    pos = 0
                                    while pos < len(raw_sec):
                                        nul = raw_sec.find(b'\x00', pos)
                                        if nul == -1:
                                            nul = len(raw_sec)
                                        if nul > pos:
                                            txt = raw_sec[pos:nul].decode('utf-8', errors='replace')
                                            results.append({
                                                "kind": kind,
                                                "name": txt,
                                                "va": sec_addr + pos,
                                                "offset": arch_offset + sec_off + pos,
                                            })
                                        pos = nul + 1

                    elif not is_64 and cmd == 0x01 and cmdsize >= 56:
                        f.seek(cmd_start + 48)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 56)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(68)
                            if len(sec) < 68:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            if sectname in target_sections:
                                kind = target_sections[sectname]
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}III', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    cur_pos = f.tell()
                                    f.seek(arch_offset + sec_off)
                                    raw_sec = f.read(sec_size)
                                    f.seek(cur_pos)
                                    pos = 0
                                    while pos < len(raw_sec):
                                        nul = raw_sec.find(b'\x00', pos)
                                        if nul == -1:
                                            nul = len(raw_sec)
                                        if nul > pos:
                                            txt = raw_sec[pos:nul].decode('utf-8', errors='replace')
                                            results.append({
                                                "kind": kind,
                                                "name": txt,
                                                "va": sec_addr + pos,
                                                "offset": arch_offset + sec_off + pos,
                                            })
                                        pos = nul + 1

                    cmd_start += cmdsize
        except Exception:
            pass
        return results

    @staticmethod
    def build_va_annotations(file_path: str, arch_offset: int = 0) -> Tuple[Dict[int, str], Dict[int, str]]:
        """Return (va_to_comment, va_to_sym_name)."""
        va_comments: Dict[int, str] = {}
        va_labels: Dict[int, str] = {}

        for item in MachOAnalyzer.extract_objc_strings(file_path, arch_offset, include_cstring=True):
            va = item["va"]
            if not va:
                continue
            txt = item["name"]
            if len(txt) > 48:
                txt = txt[:45] + "..."
            va_comments[va] = f'"{txt}"'

        for sym in MachOAnalyzer.extract_symbols(file_path, arch_offset):
            va = sym["va"]
            if not va:
                continue
            name = sym["name"]
            va_labels[va] = name
            va_comments[va] = name

        return va_comments, va_labels

    @staticmethod
    def find_xrefs_to_va(
        file_path: str,
        target_va: int,
        arch_offset: int = 0,
        sym_index: Optional[Tuple[List[int], List[str]]] = None,
        max_results: int = 200,
    ) -> List[Dict[str, Any]]:
        """Find direct and indirect (ObjC selref/classref/cfstring/got) ARM64 XREFs to target_va."""
        xrefs: List[Dict[str, Any]] = []
        if not target_va:
            return xrefs

        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf'):
                    return xrefs

                endian = '<' if magic == b'\xcf\xfa\xed\xfe' else '>'
                f.seek(arch_offset + 4)
                cpu_type = struct.unpack(f'{endian}I', f.read(4))[0]
                if cpu_type != 0x0100000C:
                    return xrefs

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + 32

                text_vmaddr = 0
                text_sections = []
                ptr_sections = []
                ptr_sect_names = {
                    b'__objc_selrefs',
                    b'__objc_classrefs',
                    b'__objc_superrefs',
                    b'__cfstring',
                    b'__got',
                    b'__la_symbol_ptr',
                    b'__nl_symbol_ptr',
                }

                for _ in range(min(ncmds, 1000)):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)
                    if cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 8)
                        segname = f.read(16).rstrip(b'\x00')
                        vmaddr = struct.unpack(f'{endian}Q', f.read(8))[0]
                        if segname == b'__TEXT':
                            text_vmaddr = vmaddr
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                            sec_flags = struct.unpack_from(f'{endian}I', sec, 64)[0]
                            if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                if sectname == b'__text' or (sec_flags & 0x80000000):
                                    text_sections.append((sec_addr, arch_offset + sec_off, sec_size))
                                if sectname in ptr_sect_names:
                                    ptr_sections.append((sectname.decode('ascii', errors='ignore'), sec_addr, arch_offset + sec_off, sec_size))
                    cmd_start += cmdsize

                if not text_sections:
                    return xrefs

                target_map: Dict[int, str] = {target_va: ""}
                target_rel = target_va - text_vmaddr if (text_vmaddr and target_va >= text_vmaddr) else None

                for s_name, s_addr, s_off, s_size in ptr_sections:
                    if s_size > 32 * 1024 * 1024:
                        continue
                    f.seek(s_off)
                    sec_bytes = f.read(s_size)
                    limit = len(sec_bytes) - (len(sec_bytes) % 8)
                    for pos in range(0, limit, 8):
                        ptr = struct.unpack_from(f'{endian}Q', sec_bytes, pos)[0]
                        matched = (ptr == target_va)
                        if not matched and target_rel is not None:
                            if (ptr & 0xFFFFFFFFF) in (target_va, target_rel):
                                matched = True
                            elif (ptr & (1 << 63)) and not (ptr & (1 << 62)) and (ptr & 0xFFFFFFFF) == target_rel:
                                matched = True
                        if matched:
                            if s_name == '__cfstring' and (pos % 32) == 16:
                                target_map[s_addr + pos - 16] = s_name
                            else:
                                target_map[s_addr + pos] = s_name

                if sym_index is None:
                    syms = [s for s in MachOAnalyzer.extract_symbols(file_path, arch_offset) if s["va"]]
                    syms.sort(key=lambda x: x["va"])
                    sym_vas = [s["va"] for s in syms]
                    sym_names = [s["name"] for s in syms]
                else:
                    sym_vas, sym_names = sym_index

                def _resolve_func(va_val: int) -> str:
                    if not sym_vas:
                        return ""
                    i = bisect_right(sym_vas, va_val) - 1
                    if i >= 0:
                        return sym_names[i]
                    return ""

                for sec_addr, sec_off, sec_size in text_sections:
                    f.seek(sec_off)
                    raw_text = f.read(sec_size)
                    limit = len(raw_text) - (len(raw_text) % 4)
                    mv = memoryview(raw_text)[:limit]
                    adrp_pages: Dict[int, Tuple[int, int]] = {}

                    for idx, (insn,) in enumerate(struct.iter_unpack(f'{endian}I', mv)):
                        cur_va = sec_addr + idx * 4
                        cur_off = sec_off + idx * 4

                        # ADRP
                        if (insn & 0x9F000000) == 0x90000000:
                            immlo = (insn >> 29) & 0x3
                            immhi = (insn >> 5) & 0x7FFFF
                            imm = _sign_extend((immhi << 2) | immlo, 21)
                            rd = insn & 0x1F
                            if rd != 31:
                                adrp_pages[rd] = ((cur_va & ~0xFFF) + (imm << 12), idx)
                            continue

                        # ADR
                        if (insn & 0x9F000000) == 0x10000000:
                            immlo = (insn >> 29) & 0x3
                            immhi = (insn >> 5) & 0x7FFFF
                            imm = _sign_extend((immhi << 2) | immlo, 21)
                            rd = insn & 0x1F
                            adrp_pages.pop(rd, None)
                            t_va = cur_va + imm
                            if t_va in target_map:
                                via = target_map[t_va]
                                kind = f"ADR -> {via}" if via else "ADR"
                                xrefs.append({
                                    "va": cur_va,
                                    "offset": cur_off,
                                    "kind": kind,
                                    "func": _resolve_func(cur_va),
                                })
                                if len(xrefs) >= max_results:
                                    return xrefs
                            continue

                        # ADD Xd, Xn, #imm12 (sh=0)
                        if (insn & 0xFF800000) == 0x91000000:
                            imm12 = (insn >> 10) & 0xFFF
                            rn = (insn >> 5) & 0x1F
                            rd = insn & 0x1F
                            if rn in adrp_pages:
                                page, adrp_idx = adrp_pages[rn]
                                if idx - adrp_idx <= 32:
                                    t_va = page + imm12
                                    if t_va in target_map:
                                        via = target_map[t_va]
                                        kind = f"ADRP+ADD -> {via}" if via else "ADRP+ADD"
                                        xrefs.append({
                                            "va": cur_va,
                                            "offset": cur_off,
                                            "kind": kind,
                                            "func": _resolve_func(cur_va),
                                        })
                                        if len(xrefs) >= max_results:
                                            return xrefs
                            adrp_pages.pop(rd, None)
                            continue

                        # LDR Xt, [Xn, #imm12]
                        if (insn & 0xFFC00000) == 0xF9400000:
                            imm12 = ((insn >> 10) & 0xFFF) << 3
                            rn = (insn >> 5) & 0x1F
                            rt = insn & 0x1F
                            if rn in adrp_pages:
                                page, adrp_idx = adrp_pages[rn]
                                if idx - adrp_idx <= 32:
                                    t_va = page + imm12
                                    if t_va in target_map:
                                        via = target_map[t_va]
                                        kind = f"ADRP+LDR -> {via}" if via else "ADRP+LDR"
                                        xrefs.append({
                                            "va": cur_va,
                                            "offset": cur_off,
                                            "kind": kind,
                                            "func": _resolve_func(cur_va),
                                        })
                                        if len(xrefs) >= max_results:
                                            return xrefs
                            adrp_pages.pop(rt, None)
                            continue

                        # B / BL
                        if (insn & 0x7C000000) == 0x14000000:
                            imm26 = _sign_extend(insn & 0x03FFFFFF, 26) << 2
                            if cur_va + imm26 == target_va:
                                mnem = "BL" if ((insn >> 31) & 1) else "B"
                                xrefs.append({
                                    "va": cur_va,
                                    "offset": cur_off,
                                    "kind": mnem,
                                    "func": _resolve_func(cur_va),
                                })
                                if len(xrefs) >= max_results:
                                    return xrefs
                            continue

                        # B.cond / CBZ / CBNZ
                        if (insn & 0xFF000010) == 0x54000000 or (insn & 0x7E000000) == 0x34000000:
                            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
                            if cur_va + imm19 == target_va:
                                if (insn & 0xFF000010) == 0x54000000:
                                    kind = "B.cond"
                                else:
                                    kind = "CBNZ" if ((insn >> 24) & 1) else "CBZ"
                                xrefs.append({
                                    "va": cur_va,
                                    "offset": cur_off,
                                    "kind": kind,
                                    "func": _resolve_func(cur_va),
                                })
                                if len(xrefs) >= max_results:
                                    return xrefs
                            continue

                        # TBZ / TBNZ
                        if (insn & 0x7E000000) == 0x36000000:
                            imm14 = _sign_extend((insn >> 5) & 0x3FFF, 14) << 2
                            if cur_va + imm14 == target_va:
                                kind = "TBNZ" if ((insn >> 24) & 1) else "TBZ"
                                xrefs.append({
                                    "va": cur_va,
                                    "offset": cur_off,
                                    "kind": kind,
                                    "func": _resolve_func(cur_va),
                                })
                                if len(xrefs) >= max_results:
                                    return xrefs
                            continue

                        # LDR literal
                        if (insn & 0x3F000000) == 0x18000000:
                            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
                            if cur_va + imm19 in target_map:
                                rt = insn & 0x1F
                                adrp_pages.pop(rt, None)
                                xrefs.append({
                                    "va": cur_va,
                                    "offset": cur_off,
                                    "kind": "LDR lit",
                                    "func": _resolve_func(cur_va),
                                })
                                if len(xrefs) >= max_results:
                                    return xrefs
                            continue

                        if insn in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
                            adrp_pages.clear()
        except Exception:
            pass
        return xrefs
