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
    def _read_chained_fixups_meta(
        f,
        fsize: int,
        arch_offset: int,
        fixups_off: int,
        fixups_size: int,
    ) -> Tuple[List[str], Dict[int, int]]:
        chained_names: List[str] = []
        seg_ptr_fmt: Dict[int, int] = {}
        if not fixups_off or fixups_size < 28 or arch_offset + fixups_off + fixups_size > fsize:
            return chained_names, seg_ptr_fmt
        try:
            fx_base = arch_offset + fixups_off
            f.seek(fx_base)
            fx_hdr = f.read(28)
            ver, starts_off, imp_off, syms_off, imp_cnt, imp_fmt, syms_fmt = struct.unpack('<7I', fx_hdr)
            if ver == 0 and syms_fmt == 0 and 0 < imp_cnt <= 200000:
                pool_start = fx_base + syms_off
                pool_len = (fx_base + fixups_size) - pool_start
                if pool_len > 0:
                    f.seek(pool_start)
                    sym_pool = f.read(pool_len)
                    f.seek(fx_base + imp_off)
                    if imp_fmt == 1 and fx_base + imp_off + imp_cnt * 4 <= fsize:
                        raw_imp = f.read(imp_cnt * 4)
                        for (v,) in struct.iter_unpack('<I', raw_imp):
                            n_off = (v >> 9) & 0x7FFFFF
                            e_i = sym_pool.find(b'\x00', n_off)
                            chained_names.append(sym_pool[n_off:e_i if e_i != -1 else len(sym_pool)].decode('utf-8', errors='replace'))
                    elif imp_fmt == 2 and fx_base + imp_off + imp_cnt * 8 <= fsize:
                        raw_imp = f.read(imp_cnt * 8)
                        for v, _ in struct.iter_unpack('<Ii', raw_imp):
                            n_off = (v >> 9) & 0x7FFFFF
                            e_i = sym_pool.find(b'\x00', n_off)
                            chained_names.append(sym_pool[n_off:e_i if e_i != -1 else len(sym_pool)].decode('utf-8', errors='replace'))
                    elif imp_fmt == 3 and fx_base + imp_off + imp_cnt * 16 <= fsize:
                        raw_imp = f.read(imp_cnt * 16)
                        for v, _ in struct.iter_unpack('<QQ', raw_imp):
                            n_off = (v >> 32) & 0xFFFFFFFF
                            e_i = sym_pool.find(b'\x00', n_off)
                            chained_names.append(sym_pool[n_off:e_i if e_i != -1 else len(sym_pool)].decode('utf-8', errors='replace'))

            if starts_off and fx_base + starts_off + 4 <= fsize:
                st_base = fx_base + starts_off
                f.seek(st_base)
                sc = struct.unpack('<I', f.read(4))[0]
                if sc <= 64 and st_base + 4 + sc * 4 <= fsize:
                    seg_offs = struct.unpack(f'<{sc}I', f.read(sc * 4))
                    for s_i, s_off in enumerate(seg_offs):
                        if s_off and st_base + s_off + 22 <= fsize:
                            f.seek(st_base + s_off + 6)
                            seg_ptr_fmt[s_i] = struct.unpack('<H', f.read(2))[0]
        except Exception:
            pass
        return chained_names, seg_ptr_fmt

    @staticmethod
    def extract_stub_symbols(file_path: str, arch_offset: int = 0) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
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
                ind_off = n_ind = 0
                fixups_off = fixups_size = 0

                stub_sections = []
                got_sections = []
                seg_index = 0

                for _ in range(min(ncmds, 1000)):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)

                    if cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
                        symoff, nsyms, stroff, strsize = struct.unpack(f'{endian}IIII', f.read(16))
                    elif cmd == 0x0B and cmdsize >= 64:  # LC_DYSYMTAB
                        f.seek(cmd_start + 56)
                        ind_off, n_ind = struct.unpack(f'{endian}II', f.read(8))
                    elif cmd == 0x80000034 and cmdsize >= 16:  # LC_DYLD_CHAINED_FIXUPS
                        fixups_off, fixups_size = struct.unpack(f'{endian}II', f.read(8))
                    elif is_64 and cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                            sec_flags, res1, res2 = struct.unpack_from(f'{endian}III', sec, 64)
                            sec_type = sec_flags & 0xFF
                            if sec_type == 0x08 and sec_size > 0:
                                stub_sections.append((sectname, sec_addr, sec_size, sec_off, res1, res2, seg_index))
                            elif sec_type in (0x06, 0x07) and sec_size > 0:
                                got_sections.append((sectname, sec_addr, sec_size, sec_off, res1, res2, seg_index))
                        seg_index += 1
                    elif not is_64 and cmd == 0x01 and cmdsize >= 56:
                        f.seek(cmd_start + 48)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 56)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(68)
                            if len(sec) < 68:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}III', sec, 32)
                            sec_flags, res1, res2 = struct.unpack_from(f'{endian}III', sec, 56)
                            sec_type = sec_flags & 0xFF
                            if sec_type == 0x08 and sec_size > 0:
                                stub_sections.append((sectname, sec_addr, sec_size, sec_off, res1, res2, seg_index))
                            elif sec_type in (0x06, 0x07) and sec_size > 0:
                                got_sections.append((sectname, sec_addr, sec_size, sec_off, res1, res2, seg_index))
                        seg_index += 1

                    cmd_start += cmdsize

                strtab = b""
                sym_bytes = b""
                nlist_size = 16 if is_64 else 12
                if nsyms and strsize and arch_offset + stroff + strsize <= fsize and arch_offset + symoff + nsyms * nlist_size <= fsize:
                    f.seek(arch_offset + stroff)
                    strtab = f.read(strsize)
                    f.seek(arch_offset + symoff)
                    sym_bytes = f.read(nsyms * nlist_size)

                indirect_syms: Tuple[int, ...] = ()
                if n_ind and n_ind <= 500000 and arch_offset + ind_off + n_ind * 4 <= fsize:
                    f.seek(arch_offset + ind_off)
                    ind_raw = f.read(n_ind * 4)
                    indirect_syms = struct.unpack(f'{endian}{n_ind}I', ind_raw)

                def _sym_name(s_idx: int) -> Optional[str]:
                    if not strtab or s_idx >= nsyms:
                        return None
                    n_strx = struct.unpack_from(f'{endian}I', sym_bytes, s_idx * nlist_size)[0]
                    if n_strx >= len(strtab):
                        return None
                    end_i = strtab.find(b'\x00', n_strx)
                    if end_i == -1:
                        end_i = len(strtab)
                    name = strtab[n_strx:end_i].decode('utf-8', errors='replace')
                    return name or None

                stub_map: Dict[int, Tuple[str, Optional[int]]] = {}
                got_map: Dict[int, Tuple[str, Optional[int]]] = {}
                ptr_sz = 8 if is_64 else 4

                if indirect_syms:
                    for sectname, sec_addr, sec_size, sec_off, res1, res2, _ in stub_sections:
                        stride = res2 if res2 > 0 else (16 if b'auth' in sectname else 12)
                        count = sec_size // stride
                        for k in range(count):
                            ind_i = res1 + k
                            if ind_i >= len(indirect_syms):
                                break
                            s_idx = indirect_syms[ind_i]
                            if s_idx & 0xC0000000:
                                continue
                            name = _sym_name(s_idx)
                            if name:
                                va = sec_addr + k * stride
                                off = (arch_offset + sec_off + k * stride) if sec_off else None
                                stub_map[va] = (name, off)

                    for _, sec_addr, sec_size, sec_off, res1, _, _ in got_sections:
                        count = sec_size // ptr_sz
                        for k in range(count):
                            ind_i = res1 + k
                            if ind_i >= len(indirect_syms):
                                break
                            s_idx = indirect_syms[ind_i]
                            if s_idx & 0xC0000000:
                                continue
                            name = _sym_name(s_idx)
                            if name:
                                va = sec_addr + k * ptr_sz
                                off = (arch_offset + sec_off + k * ptr_sz) if sec_off else None
                                got_map[va] = (name, off)

                if is_64 and fixups_off:
                    chained_names, seg_ptr_fmt = MachOAnalyzer._read_chained_fixups_meta(
                        f, fsize, arch_offset, fixups_off, fixups_size
                    )
                    if chained_names:
                        for _, sec_addr, sec_size, sec_off, _, _, s_idx in got_sections:
                            if not sec_off or arch_offset + sec_off + sec_size > fsize:
                                continue
                            p_fmt = seg_ptr_fmt.get(s_idx, 2)
                            f.seek(arch_offset + sec_off)
                            got_raw = f.read(sec_size)
                            limit = len(got_raw) - (len(got_raw) % 8)
                            for k, (ptr_val,) in enumerate(struct.iter_unpack('<Q', memoryview(got_raw)[:limit])):
                                va = sec_addr + k * 8
                                if va in got_map:
                                    continue
                                if p_fmt in (1, 5, 7):
                                    is_bind = (ptr_val >> 62) & 1
                                    ordinal = (ptr_val & 0xFFFF) if p_fmt in (1, 5) else (ptr_val & 0xFFFFFF)
                                else:
                                    is_bind = (ptr_val >> 63) & 1
                                    ordinal = ptr_val & 0xFFFFFF
                                if is_bind and ordinal < len(chained_names):
                                    nm = chained_names[ordinal]
                                    if nm:
                                        got_map[va] = (nm, arch_offset + sec_off + k * 8)

                if is_64 and got_map:
                    for sectname, sec_addr, sec_size, sec_off, _, res2, _ in stub_sections:
                        if not sec_off or arch_offset + sec_off + sec_size > fsize:
                            continue
                        stride = res2 if res2 > 0 else (16 if b'auth' in sectname else 12)
                        if stride < 8:
                            continue
                        f.seek(arch_offset + sec_off)
                        stub_raw = f.read(sec_size)
                        count = len(stub_raw) // stride
                        for k in range(count):
                            va = sec_addr + k * stride
                            if va in stub_map:
                                continue
                            pos = k * stride
                            i0, i1 = struct.unpack_from('<II', stub_raw, pos)
                            if (i0 & 0x9F000000) == 0x90000000:
                                immlo = (i0 >> 29) & 0x3
                                immhi = (i0 >> 5) & 0x7FFFF
                                imm = _sign_extend((immhi << 2) | immlo, 21)
                                rd0 = i0 & 0x1F
                                page = (va & ~0xFFF) + (imm << 12)
                                target_got = None
                                if (i1 & 0xFFC00000) == 0xF9400000 and ((i1 >> 5) & 0x1F) == rd0:
                                    imm12 = ((i1 >> 10) & 0xFFF) << 3
                                    target_got = page + imm12
                                elif (i1 & 0xFF800000) == 0x91000000 and ((i1 >> 5) & 0x1F) == rd0:
                                    imm12 = (i1 >> 10) & 0xFFF
                                    target_got = page + imm12
                                if target_got in got_map:
                                    stub_map[va] = (got_map[target_got][0], arch_offset + sec_off + pos)

                for va in sorted(stub_map):
                    nm, off = stub_map[va]
                    results.append({"kind": "STUB", "name": nm, "va": va, "offset": off})
                for va in sorted(got_map):
                    nm, off = got_map[va]
                    results.append({"kind": "GOT", "name": nm, "va": va, "offset": off})

        except Exception:
            pass
        return results

    @staticmethod
    def extract_symbols(file_path: str, arch_offset: int = 0, include_stubs: bool = True) -> List[Dict[str, Any]]:
        """Extract LC_SYMTAB symbols + optionally __stubs / __got imports."""
        results: List[Dict[str, Any]] = []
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

                if nsyms and strsize and arch_offset + stroff + strsize <= fsize:
                    f.seek(arch_offset + stroff)
                    strtab = f.read(strsize)

                    nlist_size = 16 if is_64 else 12
                    nlist_fmt = f'{endian}IBBHQ' if is_64 else f'{endian}IBBHI'
                    if arch_offset + symoff + nsyms * nlist_size <= fsize:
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

        if include_stubs:
            results.extend(MachOAnalyzer.extract_stub_symbols(file_path, arch_offset))
        return results

    @staticmethod
    def extract_objc_classes(file_path: str, arch_offset: int = 0) -> List[Dict[str, Any]]:
        """Parse __objc_classlist and extract classes with instance/class methods & IMPs."""
        classes: List[Dict[str, Any]] = []
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf'):
                    return classes

                endian = '<' if magic == b'\xcf\xfa\xed\xfe' else '>'
                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + 32

                classlist_sects = []
                segments = []

                for _ in range(min(ncmds, 1000)):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)
                    if cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 24)
                        vmaddr, vmsize, fileoff, filesize = struct.unpack(f'{endian}QQQQ', f.read(32))
                        span = filesize if filesize > 0 else vmsize
                        if span > 0:
                            segments.append((vmaddr, vmaddr + span, arch_offset + fileoff, fsize))
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            if sectname == b'__objc_classlist':
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    classlist_sects.append((sec_addr, sec_size, arch_offset + sec_off))
                    cmd_start += cmdsize

                if not classlist_sects:
                    return classes

                def _va_to_off(v: int) -> Optional[int]:
                    for v_start, v_end, f_base, fs in segments:
                        if v_start <= v < v_end:
                            res = f_base + (v - v_start)
                            return res if res < fs else None
                    return None

                def _read_ptr(va: int) -> int:
                    off = _va_to_off(va)
                    if off is None or off + 8 > fsize:
                        return 0
                    f.seek(off)
                    p = struct.unpack(f'{endian}Q', f.read(8))[0]
                    return p & 0x7FFFFFFFFFFFFFFF

                def _read_cstr(va: int) -> str:
                    off = _va_to_off(va)
                    if off is None or off >= fsize:
                        return ""
                    f.seek(off)
                    buf = f.read(128)
                    nul = buf.find(b'\x00')
                    if nul != -1:
                        buf = buf[:nul]
                    return buf.decode('utf-8', errors='replace')

                def _parse_method_list(m_list_va: int, is_class_meth: bool) -> List[Dict[str, Any]]:
                    methods = []
                    if not m_list_va:
                        return methods
                    m_off = _va_to_off(m_list_va)
                    if m_off is None or m_off + 8 > fsize:
                        return methods
                    f.seek(m_off)
                    hdr = f.read(8)
                    entsize_flags, count = struct.unpack(f'{endian}II', hdr)
                    is_relative = bool(entsize_flags & 0x80000000)
                    entsize = (entsize_flags & 0x7FFFFFFF) if is_relative else (entsize_flags & ~3)
                    if count > 5000 or entsize < 8:
                        return methods

                    for i in range(count):
                        entry_va = m_list_va + 8 + i * entsize
                        entry_off = _va_to_off(entry_va)
                        if entry_off is None or entry_off + entsize > fsize:
                            break
                        f.seek(entry_off)

                        if is_relative:
                            i_name, _, i_imp = struct.unpack(f'{endian}iii', f.read(12))
                            name_ptr_va = entry_va + i_name
                            name_off = _va_to_off(name_ptr_va)
                            m_name = ""
                            if name_off is not None and name_off < fsize:
                                f.seek(name_off)
                                probe = f.read(4)
                                if probe and all(32 <= b <= 126 for b in probe.rstrip(b'\x00')):
                                    m_name = _read_cstr(name_ptr_va)
                                else:
                                    ptr_v = _read_ptr(name_ptr_va)
                                    m_name = _read_cstr(ptr_v)
                            imp_va = (entry_va + 8) + i_imp
                        else:
                            p_name, _, p_imp = struct.unpack(f'{endian}QQQ', f.read(24))
                            m_name = _read_cstr(p_name)
                            imp_va = p_imp

                        if m_name and imp_va:
                            methods.append({
                                "name": m_name,
                                "va": imp_va,
                                "type": "+" if is_class_meth else "-",
                            })
                    return methods

                for _, sec_size, sec_off in classlist_sects:
                    count = sec_size // 8
                    f.seek(sec_off)
                    raw_cls_ptrs = f.read(sec_size)
                    for k in range(count):
                        cls_ptr = struct.unpack_from(f'{endian}Q', raw_cls_ptrs, k * 8)[0]
                        cls_va = cls_ptr & 0x7FFFFFFFFFFFFFFF
                        if not cls_va:
                            continue

                        cls_off = _va_to_off(cls_va)
                        if cls_off is None or cls_off + 40 > fsize:
                            continue
                        f.seek(cls_off)
                        raw_cls = f.read(40)
                        isa_ptr, super_ptr, _, _, data_ptr = struct.unpack(f'{endian}QQQQQ', raw_cls)
                        data_va = data_ptr & ~7
                        if not data_va:
                            continue

                        ro_off = _va_to_off(data_va)
                        if ro_off is None or ro_off + 40 > fsize:
                            continue
                        f.seek(ro_off + 24)
                        name_ptr, m_list_ptr = struct.unpack(f'{endian}QQ', f.read(16))
                        class_name = _read_cstr(name_ptr)
                        if not class_name:
                            continue

                        super_name = ""
                        super_va = super_ptr & 0x7FFFFFFFFFFFFFFF
                        if super_va:
                            s_off = _va_to_off(super_va)
                            if s_off and s_off + 40 <= fsize:
                                f.seek(s_off + 32)
                                s_data_ptr = struct.unpack(f'{endian}Q', f.read(8))[0] & ~7
                                s_ro_off = _va_to_off(s_data_ptr)
                                if s_ro_off and s_ro_off + 32 <= fsize:
                                    f.seek(s_ro_off + 24)
                                    super_name = _read_cstr(struct.unpack(f'{endian}Q', f.read(8))[0])

                        inst_methods = _parse_method_list(m_list_ptr, False)

                        class_methods = []
                        isa_va = isa_ptr & 0x7FFFFFFFFFFFFFFF
                        if isa_va and isa_va != cls_va:
                            meta_off = _va_to_off(isa_va)
                            if meta_off and meta_off + 40 <= fsize:
                                f.seek(meta_off + 32)
                                meta_data_ptr = struct.unpack(f'{endian}Q', f.read(8))[0] & ~7
                                meta_ro_off = _va_to_off(meta_data_ptr)
                                if meta_ro_off and meta_ro_off + 40 <= fsize:
                                    f.seek(meta_ro_off + 32)
                                    meta_mlist_ptr = struct.unpack(f'{endian}Q', f.read(8))[0]
                                    class_methods = _parse_method_list(meta_mlist_ptr, True)

                        classes.append({
                            "name": class_name,
                            "va": cls_va,
                            "super": super_name,
                            "instance_methods": inst_methods,
                            "class_methods": class_methods,
                        })

        except Exception:
            pass
        return classes

    @staticmethod
    def _extract_objc_and_cfstring_refs(
        file_path: str,
        arch_offset: int,
        raw_strings: Dict[int, str],
        sym_labels: Dict[int, str],
    ) -> Dict[int, str]:
        refs: Dict[int, str] = {}
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf'):
                    return refs

                endian = '<' if magic == b'\xcf\xfa\xed\xfe' else '>'
                is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')

                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + 32

                text_vmaddr = 0
                fixups_off = fixups_size = 0
                target_sects = []
                ref_names = {b'__objc_selrefs', b'__objc_classrefs', b'__objc_superrefs', b'__cfstring'}
                seg_index = 0

                for _ in range(min(ncmds, 1000)):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)

                    if cmd == 0x80000034 and cmdsize >= 16:
                        fixups_off, fixups_size = struct.unpack(f'{endian}II', f.read(8))
                    elif is_64 and cmd == 0x19 and cmdsize >= 72:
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
                            if sectname in ref_names:
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    target_sects.append((sectname, sec_addr, sec_size, sec_off, seg_index))
                        seg_index += 1
                    elif not is_64 and cmd == 0x01 and cmdsize >= 56:
                        f.seek(cmd_start + 8)
                        segname = f.read(16).rstrip(b'\x00')
                        vmaddr = struct.unpack(f'{endian}I', f.read(4))[0]
                        if segname == b'__TEXT':
                            text_vmaddr = vmaddr
                        f.seek(cmd_start + 48)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 56)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(68)
                            if len(sec) < 68:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            if sectname in ref_names:
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}III', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    target_sects.append((sectname, sec_addr, sec_size, sec_off, seg_index))
                        seg_index += 1

                    cmd_start += cmdsize

                if not target_sects:
                    return refs

                chained_names: List[str] = []
                seg_ptr_fmt: Dict[int, int] = {}
                if is_64 and fixups_off:
                    chained_names, seg_ptr_fmt = MachOAnalyzer._read_chained_fixups_meta(
                        f, fsize, arch_offset, fixups_off, fixups_size
                    )

                def _resolve_ptr(ptr: int, p_fmt: int) -> Tuple[Optional[int], Optional[str]]:
                    if is_64 and chained_names:
                        if p_fmt in (1, 5, 7):
                            auth = (ptr >> 63) & 1
                            bind = (ptr >> 62) & 1
                            if bind:
                                ordinal = (ptr & 0xFFFF) if p_fmt in (1, 5) else (ptr & 0xFFFFFF)
                                if ordinal < len(chained_names):
                                    return None, chained_names[ordinal]
                                return None, None
                            raw_off = (ptr & 0xFFFFFFFF) if auth else (ptr & 0x7FFFFFFFFFF)
                            if raw_off in raw_strings or raw_off in sym_labels:
                                return raw_off, None
                            if text_vmaddr:
                                cand = text_vmaddr + (raw_off & 0xFFFFFFFF)
                                if cand in raw_strings or cand in sym_labels:
                                    return cand, None
                            return raw_off, None
                        else:
                            bind = (ptr >> 63) & 1
                            if bind:
                                ordinal = ptr & 0xFFFFFF
                                if ordinal < len(chained_names):
                                    return None, chained_names[ordinal]
                                return None, None
                            cand = ptr & 0xFFFFFFFFF
                            if p_fmt == 6 and text_vmaddr:
                                vm_cand = text_vmaddr + cand
                                if vm_cand in raw_strings or vm_cand in sym_labels:
                                    return vm_cand, None
                            if cand in raw_strings or cand in sym_labels:
                                return cand, None
                            if text_vmaddr:
                                vm_cand = text_vmaddr + (cand & 0xFFFFFFFF)
                                if vm_cand in raw_strings or vm_cand in sym_labels:
                                    return vm_cand, None
                            return cand, None

                    if ptr in raw_strings or ptr in sym_labels:
                        return ptr, None
                    if text_vmaddr:
                        cand = text_vmaddr + (ptr & 0xFFFFFFFF)
                        if cand in raw_strings or cand in sym_labels:
                            return cand, None
                    return ptr, None

                ptr_fmt_char = f'{endian}{"Q" if is_64 else "I"}'
                ptr_sz = 8 if is_64 else 4

                for sectname, sec_addr, sec_size, sec_off, s_idx in target_sects:
                    if sec_size > 16 * 1024 * 1024:
                        continue
                    f.seek(arch_offset + sec_off)
                    sec_raw = f.read(sec_size)
                    p_fmt = seg_ptr_fmt.get(s_idx, 2)

                    if sectname == b'__cfstring':
                        stride = 32 if is_64 else 16
                        str_ptr_off = 16 if is_64 else 8
                        for pos in range(0, len(sec_raw) - stride + 1, stride):
                            ptr = struct.unpack_from(ptr_fmt_char, sec_raw, pos + str_ptr_off)[0]
                            t_va, _ = _resolve_ptr(ptr, p_fmt)
                            if t_va in raw_strings:
                                txt = raw_strings[t_va]
                                if len(txt) > 44:
                                    txt = txt[:41] + "..."
                                refs[sec_addr + pos] = f'@"{txt}"'
                    elif sectname == b'__objc_selrefs':
                        for pos in range(0, len(sec_raw) - ptr_sz + 1, ptr_sz):
                            ptr = struct.unpack_from(ptr_fmt_char, sec_raw, pos)[0]
                            t_va, ext_nm = _resolve_ptr(ptr, p_fmt)
                            if t_va in raw_strings:
                                refs[sec_addr + pos] = f'@selector("{raw_strings[t_va]}")'
                            elif ext_nm:
                                refs[sec_addr + pos] = f'@selector("{ext_nm}")'
                    else:  # __objc_classrefs, __objc_superrefs
                        for pos in range(0, len(sec_raw) - ptr_sz + 1, ptr_sz):
                            ptr = struct.unpack_from(ptr_fmt_char, sec_raw, pos)[0]
                            t_va, ext_nm = _resolve_ptr(ptr, p_fmt)
                            cls_name = ext_nm or (sym_labels.get(t_va) if t_va else None)
                            if cls_name:
                                for pref in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_", "OBJC_CLASS_$_"):
                                    if cls_name.startswith(pref):
                                        cls_name = cls_name[len(pref):]
                                        break
                                refs[sec_addr + pos] = f'class:{cls_name}'
        except Exception:
            pass
        return refs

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
        raw_strings: Dict[int, str] = {}

        for item in MachOAnalyzer.extract_objc_strings(file_path, arch_offset, include_cstring=True):
            va = item["va"]
            if not va:
                continue
            txt = item["name"]
            raw_strings[va] = txt
            if len(txt) > 48:
                txt = txt[:45] + "..."
            va_comments[va] = f'"{txt}"'

        for sym in MachOAnalyzer.extract_symbols(file_path, arch_offset, include_stubs=True):
            va = sym["va"]
            if not va:
                continue
            name = sym["name"]
            kind = sym.get("kind", "SYM")
            if kind == "GOT":
                va_comments[va] = f"got:{name}"
            else:
                va_labels[va] = name
                va_comments[va] = name

        for cls in MachOAnalyzer.extract_objc_classes(file_path, arch_offset):
            c_name = cls["name"]
            for m in cls.get("instance_methods", []):
                m_va = m["va"]
                if m_va and m_va not in va_labels:
                    full_name = f"-[{c_name} {m['name']}]"
                    va_labels[m_va] = full_name
                    va_comments[m_va] = full_name
            for m in cls.get("class_methods", []):
                m_va = m["va"]
                if m_va and m_va not in va_labels:
                    full_name = f"+[{c_name} {m['name']}]"
                    va_labels[m_va] = full_name
                    va_comments[m_va] = full_name

        objc_refs = MachOAnalyzer._extract_objc_and_cfstring_refs(file_path, arch_offset, raw_strings, va_labels)
        va_comments.update(objc_refs)

        return va_comments, va_labels

    @staticmethod
    def find_xrefs_to_va(
        file_path: str,
        target_va: int,
        arch_offset: int = 0,
        sym_index: Optional[Tuple[List[int], List[str]]] = None,
        max_results: int = 200,
    ) -> List[Dict[str, Any]]:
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
                    b'__auth_got',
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
                    syms = [
                        s for s in MachOAnalyzer.extract_symbols(file_path, arch_offset, include_stubs=False)
                        if s["va"]
                    ]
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
