# -*- coding: utf-8 -*-
import os
import mmap
import struct
from bisect import bisect_right
from typing import Optional, List, Dict, Any, Tuple
from ..core.exceptions import MachOError
from ..core.types import MachOInfo
from .demangler import demangle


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
                        f.read(4)
                        f.read(4)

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
    def _read_dyld_info_binds(
        f,
        fsize: int,
        arch_offset: int,
        seg_vmaddrs: List[int],
        bind_off: int,
        bind_size: int,
        lazy_off: int,
        lazy_size: int,
        ptr_sz: int = 8,
    ) -> Dict[int, str]:
        binds: Dict[int, str] = {}

        def _read_uleb(buf: bytes, pos: int) -> Tuple[int, int]:
            val = shift = 0
            while pos < len(buf):
                b = buf[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            return val, pos

        def _read_sleb(buf: bytes, pos: int) -> Tuple[int, int]:
            val = shift = 0
            b = 0
            while pos < len(buf):
                b = buf[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            if (b & 0x40) and shift < 64:
                val |= -(1 << shift)
            return val, pos

        for off, sz in ((bind_off, bind_size), (lazy_off, lazy_size)):
            if not off or not sz or arch_offset + off + sz > fsize or sz > 16 * 1024 * 1024:
                continue
            f.seek(arch_offset + off)
            buf = f.read(sz)
            pos = 0
            sym_name = ""
            seg_idx = 0
            seg_off = 0
            while pos < len(buf):
                op = buf[pos] & 0xF0
                imm = buf[pos] & 0x0F
                pos += 1
                if op == 0x00:
                    continue
                elif op == 0x10 or op == 0x30 or op == 0x50:
                    continue
                elif op == 0x20:
                    _, pos = _read_uleb(buf, pos)
                elif op == 0x40:
                    nul = buf.find(b'\x00', pos)
                    if nul == -1:
                        break
                    sym_name = buf[pos:nul].decode('utf-8', errors='replace')
                    pos = nul + 1
                elif op == 0x60:
                    _, pos = _read_sleb(buf, pos)
                elif op == 0x70:
                    seg_idx = imm
                    seg_off, pos = _read_uleb(buf, pos)
                elif op == 0x80:
                    add, pos = _read_uleb(buf, pos)
                    seg_off = (seg_off + add) & 0xFFFFFFFFFFFFFFFF
                elif op == 0x90:
                    if sym_name and 0 <= seg_idx < len(seg_vmaddrs):
                        binds[seg_vmaddrs[seg_idx] + seg_off] = sym_name
                    seg_off += ptr_sz
                elif op == 0xA0:
                    if sym_name and 0 <= seg_idx < len(seg_vmaddrs):
                        binds[seg_vmaddrs[seg_idx] + seg_off] = sym_name
                    add, pos = _read_uleb(buf, pos)
                    seg_off = (seg_off + ptr_sz + add) & 0xFFFFFFFFFFFFFFFF
                elif op == 0xB0:
                    if sym_name and 0 <= seg_idx < len(seg_vmaddrs):
                        binds[seg_vmaddrs[seg_idx] + seg_off] = sym_name
                    seg_off += ptr_sz + imm * ptr_sz
                elif op == 0xC0:
                    cnt, pos = _read_uleb(buf, pos)
                    skip, pos = _read_uleb(buf, pos)
                    for _ in range(min(cnt, 100000)):
                        if sym_name and 0 <= seg_idx < len(seg_vmaddrs):
                            binds[seg_vmaddrs[seg_idx] + seg_off] = sym_name
                        seg_off += ptr_sz + skip
                else:
                    break
        return binds

    @staticmethod
    def _decode_chained_ptr(
        ptr: int,
        p_fmt: int,
        text_vmaddr: int,
        chained_names: List[str],
    ) -> Tuple[Optional[int], Optional[str]]:
        if not ptr:
            return None, None
        if chained_names or p_fmt:
            if p_fmt in (1, 7, 9, 10, 12, 13):
                auth = (ptr >> 63) & 1
                bind = (ptr >> 62) & 1
                if bind:
                    ordinal = (ptr & 0xFFFFFF) if p_fmt == 12 else (ptr & 0xFFFF)
                    if ordinal < len(chained_names):
                        return None, chained_names[ordinal]
                    return None, None
                if auth:
                    raw_off = ptr & 0xFFFFFFFF
                    return (text_vmaddr + raw_off) if text_vmaddr else raw_off, None
                target = ptr & 0x7FFFFFFFFFF
                if p_fmt in (7, 9, 12, 13) or (text_vmaddr and target < text_vmaddr):
                    return (text_vmaddr + target) if text_vmaddr else target, None
                return target, None
            else:
                bind = (ptr >> 63) & 1
                if bind:
                    ordinal = ptr & 0xFFFFFF
                    if ordinal < len(chained_names):
                        return None, chained_names[ordinal]
                    return None, None
                cand = ptr & 0xFFFFFFFFF
                if p_fmt == 6 or (text_vmaddr and cand < text_vmaddr):
                    return (text_vmaddr + cand) if text_vmaddr else cand, None
                return cand, None

        return ptr & 0x7FFFFFFFFFFFFFFF, None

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

                    if cmd == 0x02 and cmdsize >= 24:
                        symoff, nsyms, stroff, strsize = struct.unpack(f'{endian}IIII', f.read(16))
                    elif cmd == 0x0B and cmdsize >= 64:
                        f.seek(cmd_start + 56)
                        ind_off, n_ind = struct.unpack(f'{endian}II', f.read(8))
                    elif cmd == 0x80000034 and cmdsize >= 16:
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
                                _, ext_nm = MachOAnalyzer._decode_chained_ptr(ptr_val, p_fmt, 0, chained_names)
                                if ext_nm:
                                    got_map[va] = (ext_nm, arch_offset + sec_off + k * 8)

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
                    results.append({"kind": "STUB", "name": nm, "demangled": demangle(nm), "va": va, "offset": off})
                for va in sorted(got_map):
                    nm, off = got_map[va]
                    results.append({"kind": "GOT", "name": nm, "demangled": demangle(nm), "va": va, "offset": off})

        except Exception:
            pass
        return results

    @staticmethod
    def extract_symbols(file_path: str, arch_offset: int = 0, include_stubs: bool = True) -> List[Dict[str, Any]]:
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
                                "demangled": demangle(name),
                                "va": n_value,
                                "offset": MachOAnalyzer.va_to_offset(file_path, n_value, arch_offset) if n_value else None,
                            })
        except Exception:
            pass

        if include_stubs:
            results.extend(MachOAnalyzer.extract_stub_symbols(file_path, arch_offset))
        return results

    @staticmethod
    def extract_swift_types(file_path: str, arch_offset: int = 0) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        try:
            fsize = os.path.getsize(file_path)
            with open(file_path, 'rb') as f:
                if arch_offset:
                    f.seek(arch_offset)
                magic = f.read(4)
                if len(magic) < 4 or magic not in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf'):
                    return results

                endian = '<' if magic == b'\xcf\xfa\xed\xfe' else '>'
                f.seek(arch_offset + 16)
                ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
                cmd_start = arch_offset + 32

                swift_sects = []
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
                            segments.append((vmaddr, vmaddr + span, arch_offset + fileoff))
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            if sectname == b'__swift5_types':
                                sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    swift_sects.append((sec_addr, sec_size, arch_offset + sec_off))
                    cmd_start += cmdsize

                if not swift_sects:
                    return results

                def _va_off(v: int) -> Optional[int]:
                    for vs, ve, fb in segments:
                        if vs <= v < ve:
                            r = fb + (v - vs)
                            return r if r < fsize else None
                    return None

                def _read_cstr_va(v: int) -> str:
                    off = _va_off(v)
                    if off is None:
                        return ""
                    f.seek(off)
                    buf = f.read(160).split(b'\x00', 1)[0]
                    return buf.decode('utf-8', errors='replace')

                kind_names = {16: "class", 17: "struct", 18: "enum"}

                for sec_addr, sec_size, sec_off in swift_sects:
                    f.seek(sec_off)
                    raw = f.read(sec_size)
                    count = len(raw) // 4
                    for k in range(count):
                        entry_va = sec_addr + k * 4
                        rel = struct.unpack_from(f'{endian}i', raw, k * 4)[0]
                        if rel == 0:
                            continue
                        desc_va = entry_va + rel
                        desc_off = _va_off(desc_va)
                        if desc_off is None or desc_off + 20 > fsize:
                            continue
                        f.seek(desc_off)
                        flags, _, rel_name, _, rel_fields = struct.unpack(f'{endian}Iiiii', f.read(20))
                        kind_id = flags & 0x1F
                        if kind_id not in kind_names or rel_name == 0:
                            continue
                        t_name = _read_cstr_va(desc_va + 8 + rel_name)
                        if not t_name or not all(32 <= ord(ch) <= 126 for ch in t_name):
                            continue

                        fields = []
                        if rel_fields != 0:
                            f_va = desc_va + 16 + rel_fields
                            f_off = _va_off(f_va)
                            if f_off is not None and f_off + 16 <= fsize:
                                f.seek(f_off)
                                _, _, _, rec_sz, num_fields = struct.unpack(f'{endian}iiHHI', f.read(16))
                                if 12 <= rec_sz <= 64 and num_fields <= 500:
                                    for fi in range(num_fields):
                                        r_va = f_va + 16 + fi * rec_sz
                                        r_off = _va_off(r_va)
                                        if r_off is None or r_off + 12 > fsize:
                                            break
                                        f.seek(r_off)
                                        _, _, rel_fn = struct.unpack(f'{endian}iii', f.read(12))
                                        if rel_fn != 0:
                                            fn = _read_cstr_va(r_va + 8 + rel_fn)
                                            if fn:
                                                fields.append(fn)

                        results.append({
                            "kind": kind_names[kind_id],
                            "name": t_name,
                            "va": desc_va,
                            "fields": fields,
                        })
        except Exception:
            pass
        return results

    @staticmethod
    def extract_objc_classes(file_path: str, arch_offset: int = 0) -> List[Dict[str, Any]]:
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
                methname_ranges = []
                segments = []
                seg_vmaddrs = []
                text_vmaddr = 0
                fixups_off = fixups_size = 0
                bind_off = bind_size = lazy_off = lazy_size = 0
                seg_index = 0

                for _ in range(min(ncmds, 1000)):
                    f.seek(cmd_start)
                    cmd_data = f.read(8)
                    if len(cmd_data) < 8:
                        break
                    cmd, cmdsize = struct.unpack(f'{endian}II', cmd_data)
                    if cmd == 0x80000034 and cmdsize >= 16:
                        fixups_off, fixups_size = struct.unpack(f'{endian}II', f.read(8))
                    elif cmd in (0x22, 0x80000022) and cmdsize >= 40:
                        f.seek(cmd_start + 16)
                        bind_off, bind_size, _, _, lazy_off, lazy_size = struct.unpack(f'{endian}6I', f.read(24))
                    elif cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 8)
                        segname = f.read(16).rstrip(b'\x00')
                        vmaddr, vmsize, fileoff, filesize = struct.unpack(f'{endian}QQQQ', f.read(32))
                        seg_vmaddrs.append(vmaddr)
                        if segname == b'__TEXT':
                            text_vmaddr = vmaddr
                        span = filesize if filesize > 0 else vmsize
                        if span > 0:
                            segments.append((seg_index, vmaddr, vmaddr + span, arch_offset + fileoff, fsize))
                        f.seek(cmd_start + 64)
                        nsects = struct.unpack(f'{endian}I', f.read(4))[0]
                        f.seek(cmd_start + 72)
                        for _ in range(min(nsects, 1000)):
                            sec = f.read(80)
                            if len(sec) < 80:
                                break
                            sectname = sec[:16].rstrip(b'\x00')
                            sec_addr, sec_size, sec_off = struct.unpack_from(f'{endian}QQI', sec, 32)
                            if sectname == b'__objc_classlist':
                                if sec_size > 0 and arch_offset + sec_off + sec_size <= fsize:
                                    classlist_sects.append((seg_index, sec_addr, sec_size, arch_offset + sec_off))
                            elif sectname in (b'__objc_methname', b'__objc_methnames') and sec_size > 0:
                                methname_ranges.append((sec_addr, sec_addr + sec_size))
                        seg_index += 1
                    cmd_start += cmdsize

                if not classlist_sects:
                    return classes

                chained_names: List[str] = []
                seg_ptr_fmt: Dict[int, int] = {}
                if fixups_off:
                    chained_names, seg_ptr_fmt = MachOAnalyzer._read_chained_fixups_meta(
                        f, fsize, arch_offset, fixups_off, fixups_size
                    )

                dyld_binds: Dict[int, str] = {}
                if bind_off or lazy_off:
                    dyld_binds = MachOAnalyzer._read_dyld_info_binds(
                        f, fsize, arch_offset, seg_vmaddrs, bind_off, bind_size, lazy_off, lazy_size, 8
                    )

                default_pfmt = next((pf for pf in seg_ptr_fmt.values() if pf), 0)

                def _va_to_off_seg(v: int) -> Tuple[Optional[int], int]:
                    for s_idx, v_start, v_end, f_base, fs in segments:
                        if v_start <= v < v_end:
                            res = f_base + (v - v_start)
                            return (res if res < fs else None), s_idx
                    return None, -1

                def _decode_raw_ptr(raw_p: int, src_seg: int) -> int:
                    if not raw_p:
                        return 0
                    p_fmt = seg_ptr_fmt.get(src_seg, default_pfmt)
                    va_res, _ = MachOAnalyzer._decode_chained_ptr(raw_p, p_fmt, text_vmaddr, chained_names)
                    if va_res and _va_to_off_seg(va_res)[0] is not None:
                        return va_res
                    fallback = raw_p & 0x7FFFFFFFFFFFFFFF
                    if _va_to_off_seg(fallback)[0] is not None:
                        return fallback
                    return va_res or 0

                def _read_ptr(va: int) -> int:
                    off, s_idx = _va_to_off_seg(va)
                    if off is None or off + 8 > fsize:
                        return 0
                    f.seek(off)
                    raw_p = struct.unpack(f'{endian}Q', f.read(8))[0]
                    return _decode_raw_ptr(raw_p, s_idx)

                def _read_cstr(va: int) -> str:
                    off, _ = _va_to_off_seg(va)
                    if off is None or off >= fsize:
                        return ""
                    f.seek(off)
                    buf = f.read(160)
                    nul = buf.find(b'\x00')
                    if nul != -1:
                        buf = buf[:nul]
                    return buf.decode('utf-8', errors='replace')

                def _in_methnames(va: int) -> bool:
                    return any(a <= va < b for a, b in methname_ranges)

                def _parse_method_list(m_list_va: int, is_class_meth: bool) -> List[Dict[str, Any]]:
                    methods = []
                    if not m_list_va:
                        return methods
                    m_off, m_seg = _va_to_off_seg(m_list_va)
                    if m_off is None or m_off + 8 > fsize:
                        return methods
                    f.seek(m_off)
                    entsize_flags, count = struct.unpack(f'{endian}II', f.read(8))
                    is_relative = bool(entsize_flags & 0x80000000)
                    entsize = (entsize_flags & 0x7FFFFFFF) if is_relative else (entsize_flags & ~3)
                    if count > 5000 or entsize < 8:
                        return methods

                    for i in range(count):
                        entry_va = m_list_va + 8 + i * entsize
                        entry_off, _ = _va_to_off_seg(entry_va)
                        if entry_off is None or entry_off + entsize > fsize:
                            break
                        f.seek(entry_off)

                        if is_relative:
                            i_name, _, i_imp = struct.unpack(f'{endian}iii', f.read(12))
                            name_ptr_va = entry_va + i_name
                            if _in_methnames(name_ptr_va):
                                m_name = _read_cstr(name_ptr_va)
                            else:
                                sel_va = _read_ptr(name_ptr_va)
                                m_name = _read_cstr(sel_va) if sel_va else _read_cstr(name_ptr_va)
                            imp_va = (entry_va + 8) + i_imp
                        else:
                            p_name, _, p_imp = struct.unpack(f'{endian}QQQ', f.read(24))
                            m_name = _read_cstr(_decode_raw_ptr(p_name, m_seg))
                            imp_va = _decode_raw_ptr(p_imp, m_seg)

                        if m_name and imp_va:
                            methods.append({
                                "name": m_name,
                                "va": imp_va,
                                "type": "+" if is_class_meth else "-",
                            })
                    return methods

                def _parse_ivar_list(i_list_va: int) -> List[Dict[str, Any]]:
                    ivars = []
                    if not i_list_va:
                        return ivars
                    iv_off, iv_seg = _va_to_off_seg(i_list_va)
                    if iv_off is None or iv_off + 8 > fsize:
                        return ivars
                    f.seek(iv_off)
                    entsize, count = struct.unpack(f'{endian}II', f.read(8))
                    entsize = entsize & ~3
                    if count > 5000 or entsize < 24:
                        return ivars

                    for i in range(count):
                        entry_off = iv_off + 8 + i * entsize
                        if entry_off + 24 > fsize:
                            break
                        f.seek(entry_off)
                        off_raw, name_raw, type_raw = struct.unpack(f'{endian}QQQ', f.read(24))
                        offset_va = _decode_raw_ptr(off_raw, iv_seg)
                        iv_name = _read_cstr(_decode_raw_ptr(name_raw, iv_seg))
                        iv_type = _read_cstr(_decode_raw_ptr(type_raw, iv_seg))
                        if iv_name and offset_va:
                            ivars.append({
                                "name": iv_name,
                                "type": iv_type,
                                "offset_va": offset_va,
                            })
                    return ivars

                for list_seg, _, sec_size, sec_off in classlist_sects:
                    count = sec_size // 8
                    f.seek(sec_off)
                    raw_cls_ptrs = f.read(sec_size)
                    for k in range(count):
                        raw_cls_ptr = struct.unpack_from(f'{endian}Q', raw_cls_ptrs, k * 8)[0]
                        cls_va = _decode_raw_ptr(raw_cls_ptr, list_seg)
                        if not cls_va:
                            continue

                        cls_off, cls_seg = _va_to_off_seg(cls_va)
                        if cls_off is None or cls_off + 40 > fsize:
                            continue
                        f.seek(cls_off)
                        isa_raw, super_raw, _, _, data_raw = struct.unpack(f'{endian}QQQQQ', f.read(40))
                        data_va = _decode_raw_ptr(data_raw, cls_seg) & ~7
                        if not data_va:
                            continue

                        ro_off, ro_seg = _va_to_off_seg(data_va)
                        if ro_off is None or ro_off + 56 > fsize:
                            continue
                        f.seek(ro_off + 24)
                        name_raw, mlist_raw, _, ivars_raw = struct.unpack(f'{endian}QQQQ', f.read(32))
                        class_name = _read_cstr(_decode_raw_ptr(name_raw, ro_seg))
                        if not class_name:
                            continue

                        super_name = ""
                        super_va = _decode_raw_ptr(super_raw, cls_seg)
                        if super_va:
                            s_off, s_seg = _va_to_off_seg(super_va)
                            if s_off and s_off + 40 <= fsize:
                                f.seek(s_off + 32)
                                s_data_va = _decode_raw_ptr(struct.unpack(f'{endian}Q', f.read(8))[0], s_seg) & ~7
                                s_ro_off, s_ro_seg = _va_to_off_seg(s_data_va)
                                if s_ro_off and s_ro_off + 32 <= fsize:
                                    f.seek(s_ro_off + 24)
                                    super_name = _read_cstr(_decode_raw_ptr(struct.unpack(f'{endian}Q', f.read(8))[0], s_ro_seg))
                        elif (cls_va + 8) in dyld_binds:
                            raw_sup = dyld_binds[cls_va + 8]
                            for pref in ("_OBJC_CLASS_$_", "OBJC_CLASS_$_"):
                                if raw_sup.startswith(pref):
                                    raw_sup = raw_sup[len(pref):]
                                    break
                            super_name = raw_sup

                        inst_methods = _parse_method_list(_decode_raw_ptr(mlist_raw, ro_seg), False)
                        ivars = _parse_ivar_list(_decode_raw_ptr(ivars_raw, ro_seg))

                        class_methods = []
                        isa_va = _decode_raw_ptr(isa_raw, cls_seg)
                        if isa_va and isa_va != cls_va:
                            meta_off, meta_seg = _va_to_off_seg(isa_va)
                            if meta_off and meta_off + 40 <= fsize:
                                f.seek(meta_off + 32)
                                meta_data_va = _decode_raw_ptr(struct.unpack(f'{endian}Q', f.read(8))[0], meta_seg) & ~7
                                meta_ro_off, meta_ro_seg = _va_to_off_seg(meta_data_va)
                                if meta_ro_off and meta_ro_off + 40 <= fsize:
                                    f.seek(meta_ro_off + 32)
                                    meta_mlist_va = _decode_raw_ptr(struct.unpack(f'{endian}Q', f.read(8))[0], meta_ro_seg)
                                    class_methods = _parse_method_list(meta_mlist_va, True)

                        classes.append({
                            "name": class_name,
                            "va": cls_va,
                            "super": super_name,
                            "instance_methods": inst_methods,
                            "class_methods": class_methods,
                            "ivars": ivars,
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
                bind_off = bind_size = lazy_off = lazy_size = 0
                target_sects = []
                seg_vmaddrs = []
                seg_ranges = []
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
                    elif cmd in (0x22, 0x80000022) and cmdsize >= 40:
                        f.seek(cmd_start + 16)
                        bind_off, bind_size, _, _, lazy_off, lazy_size = struct.unpack(f'{endian}6I', f.read(24))
                    elif is_64 and cmd == 0x19 and cmdsize >= 72:
                        f.seek(cmd_start + 8)
                        segname = f.read(16).rstrip(b'\x00')
                        vmaddr, vmsize, fileoff, filesize = struct.unpack(f'{endian}QQQQ', f.read(32))
                        seg_vmaddrs.append(vmaddr)
                        span = filesize if filesize > 0 else vmsize
                        if span > 0:
                            seg_ranges.append((vmaddr, vmaddr + span, arch_offset + fileoff))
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
                        vmaddr, vmsize, fileoff, filesize = struct.unpack(f'{endian}IIII', f.read(16))
                        seg_vmaddrs.append(vmaddr)
                        span = filesize if filesize > 0 else vmsize
                        if span > 0:
                            seg_ranges.append((vmaddr, vmaddr + span, arch_offset + fileoff))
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

                dyld_binds: Dict[int, str] = {}
                if bind_off or lazy_off:
                    dyld_binds = MachOAnalyzer._read_dyld_info_binds(
                        f, fsize, arch_offset, seg_vmaddrs, bind_off, bind_size, lazy_off, lazy_size, 8 if is_64 else 4
                    )

                def _read_cstr_at_va(v: int) -> Optional[str]:
                    for v_st, v_en, f_bs in seg_ranges:
                        if v_st <= v < v_en:
                            s_off = f_bs + (v - v_st)
                            if s_off < fsize:
                                f.seek(s_off)
                                raw_s = f.read(160).split(b'\x00', 1)[0]
                                if raw_s and all(32 <= b <= 126 for b in raw_s):
                                    return raw_s.decode('ascii')
                            break
                    return None

                def _resolve_ptr(ptr: int, p_fmt: int) -> Tuple[Optional[int], Optional[str]]:
                    if not ptr:
                        return None, None
                    if is_64 and (chained_names or seg_ptr_fmt):
                        t_va, ext_nm = MachOAnalyzer._decode_chained_ptr(ptr, p_fmt, text_vmaddr, chained_names)
                        if ext_nm:
                            return None, ext_nm
                        if t_va is not None:
                            if t_va in raw_strings or t_va in sym_labels:
                                return t_va, None
                            if text_vmaddr:
                                cand = text_vmaddr + (t_va & 0xFFFFFFFF)
                                if cand in raw_strings or cand in sym_labels:
                                    return cand, None
                        return t_va, None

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
                            txt = raw_strings.get(t_va) if t_va else None
                            if txt is None and t_va:
                                txt = _read_cstr_at_va(t_va)
                            if txt is not None:
                                if len(txt) > 44:
                                    txt = txt[:41] + "..."
                                refs[sec_addr + pos] = f'@"{txt}"'
                    elif sectname == b'__objc_selrefs':
                        for pos in range(0, len(sec_raw) - ptr_sz + 1, ptr_sz):
                            slot_va = sec_addr + pos
                            if slot_va in dyld_binds:
                                refs[slot_va] = f'@selector("{dyld_binds[slot_va]}")'
                                continue
                            ptr = struct.unpack_from(ptr_fmt_char, sec_raw, pos)[0]
                            t_va, ext_nm = _resolve_ptr(ptr, p_fmt)
                            if t_va in raw_strings:
                                refs[slot_va] = f'@selector("{raw_strings[t_va]}")'
                            elif ext_nm:
                                refs[slot_va] = f'@selector("{ext_nm}")'
                            elif t_va:
                                direct_s = _read_cstr_at_va(t_va)
                                if direct_s:
                                    refs[slot_va] = f'@selector("{direct_s}")'
                    else:
                        for pos in range(0, len(sec_raw) - ptr_sz + 1, ptr_sz):
                            slot_va = sec_addr + pos
                            if slot_va in dyld_binds:
                                cls_name = dyld_binds[slot_va]
                            else:
                                ptr = struct.unpack_from(ptr_fmt_char, sec_raw, pos)[0]
                                t_va, ext_nm = _resolve_ptr(ptr, p_fmt)
                                cls_name = ext_nm or (sym_labels.get(t_va) if t_va else None)
                                if cls_name == "__mh_execute_header":
                                    cls_name = None
                            if cls_name:
                                for pref in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_", "OBJC_CLASS_$_"):
                                    if cls_name.startswith(pref):
                                        cls_name = cls_name[len(pref):]
                                        break
                                refs[slot_va] = f'class:{cls_name}'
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
                    b'__objc_methname': 'METH',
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
            name = sym.get("demangled") or sym["name"]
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
            for iv in cls.get("ivars", []):
                ova = iv.get("offset_va")
                if ova:
                    va_comments[ova] = f"ivar:{c_name}->{iv['name']}"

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
            if fsize < 4:
                return xrefs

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

                if sym_index is None:
                    syms = [
                        s for s in MachOAnalyzer.extract_symbols(file_path, arch_offset, include_stubs=False)
                        if s["va"]
                    ]
                    syms.sort(key=lambda x: x["va"])
                    sym_vas = [s["va"] for s in syms]
                    sym_names = [s.get("demangled") or s["name"] for s in syms]
                else:
                    sym_vas, sym_names = sym_index

                def _resolve_func(va_val: int) -> str:
                    if not sym_vas:
                        return ""
                    i = bisect_right(sym_vas, va_val) - 1
                    if i >= 0:
                        return sym_names[i]
                    return ""

                target_map: Dict[int, str] = {target_va: ""}
                target_rel = target_va - text_vmaddr if (text_vmaddr and target_va >= text_vmaddr) else None
                chunk_bytes = 4 * 1024 * 1024

                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    for s_name, s_addr, s_off, s_size in ptr_sections:
                        if s_size > 32 * 1024 * 1024:
                            continue
                        sec_bytes = mm[s_off:s_off + s_size]
                        limit = len(sec_bytes) - (len(sec_bytes) % 8)
                        for pos in range(0, limit, 8):
                            ptr = struct.unpack_from(f'{endian}Q', sec_bytes, pos)[0]
                            matched = (ptr == target_va)
                            if not matched and target_rel is not None:
                                if (ptr & 0xFFFFFFFFF) in (target_va, target_rel):
                                    matched = True
                                elif not ((ptr >> 62) & 0x3) and (ptr & 0x7FFFFFFFFFF) in (target_va, target_rel):
                                    matched = True
                                elif (ptr & (1 << 63)) and not (ptr & (1 << 62)) and (ptr & 0xFFFFFFFF) == target_rel:
                                    matched = True
                            if matched:
                                if s_name == '__cfstring' and (pos % 32) == 16:
                                    target_map[s_addr + pos - 16] = s_name
                                else:
                                    target_map[s_addr + pos] = s_name

                    for sec_addr, sec_off, sec_size in text_sections:
                        limit = sec_size - (sec_size % 4)
                        adrp_pages: Dict[int, Tuple[int, int]] = {}
                        pos_rel = 0

                        while pos_rel < limit:
                            take = min(chunk_bytes, limit - pos_rel)
                            take -= (take % 4)
                            if take <= 0:
                                break
                            chunk = mm[sec_off + pos_rel:sec_off + pos_rel + take]
                            base_idx = pos_rel // 4

                            for local_idx, (insn,) in enumerate(struct.iter_unpack(f'{endian}I', chunk)):
                                idx = base_idx + local_idx
                                cur_va = sec_addr + idx * 4
                                cur_off = sec_off + idx * 4

                                if (insn & 0x9F000000) == 0x90000000:
                                    immlo = (insn >> 29) & 0x3
                                    immhi = (insn >> 5) & 0x7FFFF
                                    imm = _sign_extend((immhi << 2) | immlo, 21)
                                    rd = insn & 0x1F
                                    if rd != 31:
                                        adrp_pages[rd] = ((cur_va & ~0xFFF) + (imm << 12), idx)
                                    continue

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

                            pos_rel += take
        except Exception:
            pass
        return xrefs
