# -*- coding: utf-8 -*-
import os
import re
import sys
import code
import json
import mmap
import struct
import sqlite3
import plistlib
import traceback
from array import array
from bisect import bisect_right
from typing import Dict, List, Optional, Set, Tuple, Any

from ..analyzers.macho import MachOAnalyzer
from ..analyzers.arm64_disasm import Arm64Disassembler
from ..core.engine import PatchEngine
from ..utils.hex_utils import HexUtils
from core.macho import adhoc_sign_binary, is_macho_binary
from utils import color_print, ask_input, WORKSPACE_DIR, PYTHONISTA
from i18n import get_lang


SCRIPTS_DIR = os.path.join(WORKSPACE_DIR, "Scripts")
BNDB_DIR = os.path.join(WORKSPACE_DIR, "BNDB_Cache")

_COND_TO_NUM = {
    "EQ": 0, "NE": 1, "CS": 2, "HS": 2, "CC": 3, "LO": 3,
    "MI": 4, "PL": 5, "VS": 6, "VC": 7, "HI": 8, "LS": 9,
    "GE": 10, "LT": 11, "GT": 12, "LE": 13, "AL": 14,
}


def _parse_reg(token: str) -> Tuple[int, bool]:
    t = token.strip().upper().rstrip(',')
    if t in ("XZR", "SP"):
        return 31, True
    if t in ("WZR", "WSP"):
        return 31, False
    if t.startswith("X") and t[1:].isdigit():
        idx = int(t[1:])
        if 0 <= idx <= 30:
            return idx, True
    if t.startswith("W") and t[1:].isdigit():
        idx = int(t[1:])
        if 0 <= idx <= 30:
            return idx, False
    raise ValueError(f"Unknown ARM64 register: {token}")


def _parse_fp_reg(token: str) -> Tuple[int, int]:
    t = token.strip().upper().rstrip(',')
    if t.startswith("S") and t[1:].isdigit():
        idx = int(t[1:])
        if 0 <= idx <= 31:
            return idx, 0
    if t.startswith("D") and t[1:].isdigit():
        idx = int(t[1:])
        if 0 <= idx <= 31:
            return idx, 1
    raise ValueError(f"Unknown FP register (expected S0-S31 or D0-D31): {token}")


def _is_imm_token(token: str) -> bool:
    s = token.strip()
    return s.startswith("#") or s.lstrip("+-").isdigit() or s.lower().startswith(("0x", "-0x", "+0x"))


def _parse_mem_bracket(mem_str: str) -> Tuple[int, int]:
    s = mem_str.strip()
    if not (s.startswith("[") and s.endswith("]")):
        raise ValueError(f"Bad memory operand: {mem_str}")
    inner = [p.strip() for p in s[1:-1].split(",")]
    rn, rn_64 = _parse_reg(inner[0])
    if not rn_64:
        raise ValueError(f"Base register must be 64-bit: {inner[0]}")
    imm = 0
    if len(inner) == 2:
        imm = int(inner[1].lstrip("#"), 0)
    elif len(inner) > 2:
        raise ValueError(f"Unsupported memory operand: {mem_str}")
    return rn, imm


def _encode_mov_imm(rd: int, is_64: bool, val: int) -> List[int]:
    if not is_64:
        if -65536 <= val < 0:
            return [0x12800000 | (((~val) & 0xFFFF) << 5) | rd]
        u = val & 0xFFFFFFFF
        lo, hi = u & 0xFFFF, (u >> 16) & 0xFFFF
        if hi == 0:
            return [0x52800000 | (lo << 5) | rd]
        if lo == 0:
            return [0x52A00000 | (hi << 5) | rd]
        return [0x52800000 | (lo << 5) | rd, 0x72A00000 | (hi << 5) | rd]
    else:
        if -65536 <= val < 0:
            return [0x92800000 | (((~val) & 0xFFFF) << 5) | rd]
        u = val & 0xFFFFFFFFFFFFFFFF
        chunks = [(k, (u >> (16 * k)) & 0xFFFF) for k in range(4) if ((u >> (16 * k)) & 0xFFFF) != 0]
        if not chunks:
            return [0xD2800000 | rd]
        k0, v0 = chunks[0]
        insns = [0xD2800000 | (k0 << 21) | (v0 << 5) | rd]
        for k, v in chunks[1:]:
            insns.append(0xF2800000 | (k << 21) | (v << 5) | rd)
        return insns


def _encode_add_sub_imm(rd: int, rn: int, is_64: bool, is_sub: bool, is_s: bool, imm: int) -> int:
    if imm < 0:
        imm = -imm
        is_sub = not is_sub
    if 0 <= imm <= 0xFFF:
        sh, imm12 = 0, imm
    elif (imm & 0xFFF) == 0 and 0 <= (imm >> 12) <= 0xFFF:
        sh, imm12 = 1, imm >> 12
    else:
        raise ValueError(f"ADD/SUB immediate out of 12-bit range: {imm}")
    return (
        (0x80000000 if is_64 else 0)
        | (0x40000000 if is_sub else 0)
        | (0x20000000 if is_s else 0)
        | 0x11000000
        | (sh << 22)
        | (imm12 << 10)
        | (rn << 5)
        | rd
    )


class _SafeConsole(code.InteractiveConsole):
    def showtraceback(self):
        ei = sys.exc_info()
        tb = ei[2].tb_next if (ei[2] and ei[2].tb_next) else ei[2]
        msg = "".join(traceback.format_exception(ei[0], ei[1], tb))
        color_print(msg.rstrip(), 'red')

    def showsyntaxerror(self, filename=None):
        ei = sys.exc_info()
        msg = "".join(traceback.format_exception_only(ei[0], ei[1]))
        color_print(msg.rstrip(), 'red')


class BasicBlock:
    __slots__ = ('start', 'end', 'insns', 'succs', 'preds')

    def __init__(self, start: int):
        self.start: int = start
        self.end: int = start
        self.insns: List[Dict[str, Any]] = []
        self.succs: List[int] = []
        self.preds: List[int] = []

    def __repr__(self):
        return f"<BasicBlock 0x{self.start:X}-0x{self.end:X} ({len(self.insns)} insns)>"


class Function:
    __slots__ = ('bv', 'start', 'name', 'blocks', '_block_map', '_jump_tables')

    def __init__(self, bv: 'BinaryView', start: int, name: str):
        self.bv = bv
        self.start = start
        self.name = name
        self.blocks: List[BasicBlock] = []
        self._block_map: Dict[int, BasicBlock] = {}
        self._jump_tables: Dict[int, Tuple[str, Dict[int, List[int]], Optional[int]]] = {}

    def _detect_jump_table(
        self,
        mm: mmap.mmap,
        history: List[Tuple[int, str, str]],
        end_va: int,
    ) -> Optional[Tuple[str, Dict[int, List[int]], Optional[int]]]:
        if len(history) < 3:
            return None
        br_va, br_m, br_ops = history[-1]
        if br_m != "BR":
            return None
        br_reg = br_ops.strip().upper()
        tail = history[:-1][-14:]

        num_cases = None
        default_va = None
        idx_reg = None
        tbl_reg = None
        base_reg = None
        off_reg = None
        entry_sz = 0
        signed_ent = False
        scale = 1
        pages: Dict[str, int] = {}
        reg_vas: Dict[str, int] = {}

        for _, m, ops in reversed(tail):
            ps = [p.strip() for p in ops.split(",")] if ops else []
            if m == "ADD" and len(ps) >= 3 and ps[0].upper() == br_reg:
                base_reg = ps[1].upper()
                off_reg = ps[2].upper()
                if len(ps) >= 4 and ("#2" in ps[3] or "#0x2" in ps[3].lower()):
                    scale = 4
                break

        if not off_reg or not base_reg:
            return None

        off_norm = off_reg.lstrip("W").lstrip("X")

        for _, m, ops in tail:
            ps = [p.strip() for p in ops.split(",")] if ops else []
            if m == "ADRP" and len(ps) >= 2:
                try:
                    pages[ps[0].upper()] = int(ps[1], 16)
                except ValueError:
                    pass
            elif m == "ADR" and len(ps) >= 2:
                try:
                    reg_vas[ps[0].upper()] = int(ps[1], 16)
                except ValueError:
                    pass
            elif m == "ADD" and len(ps) >= 3 and ps[2].startswith("#") and ps[1].upper() in pages:
                try:
                    reg_vas[ps[0].upper()] = pages[ps[1].upper()] + int(ps[2].lstrip("#"), 0)
                except ValueError:
                    pass
            elif m == "CMP" and len(ps) >= 2 and ps[1].startswith("#"):
                try:
                    num_cases = int(ps[1].lstrip("#"), 0) + 1
                    idx_reg = ps[0].upper()
                except ValueError:
                    pass
            elif m in ("B.HI", "B.CS", "B.HS") and ps:
                try:
                    default_va = int(ps[0], 16)
                    if m in ("B.CS", "B.HS") and num_cases is not None:
                        num_cases -= 1
                except ValueError:
                    pass
            elif m in ("LDRB", "LDRH", "LDRSW", "LDR") and len(ps) >= 2 and ps[0].upper().lstrip("W").lstrip("X") == off_norm:
                mem = ",".join(ps[1:])
                if mem.startswith("[") and "]" in mem:
                    inner = [x.strip() for x in mem[1:mem.index("]")].split(",")]
                    tbl_reg = inner[0].upper()
                    if len(inner) >= 2 and not idx_reg:
                        idx_reg = inner[1].upper()
                    if m == "LDRB":
                        entry_sz, signed_ent = 1, False
                    elif m == "LDRH":
                        entry_sz, signed_ent = 2, False
                    elif m == "LDRSW":
                        entry_sz, signed_ent = 4, True
                    elif m == "LDR":
                        entry_sz = 8 if ps[0].upper().startswith("X") else 4
                        signed_ent = False

        if not num_cases or num_cases < 2 or num_cases > 256:
            return None

        tbl_va = reg_vas.get(tbl_reg) if tbl_reg else None
        if tbl_va is None and tbl_reg in pages:
            tbl_va = pages[tbl_reg]
        base_va = reg_vas.get(base_reg)
        if base_va is None and base_reg == tbl_reg:
            base_va = tbl_va
        if tbl_va is None or (base_va is None and entry_sz != 8) or entry_sz == 0:
            return None

        tbl_off = self.bv.va_to_offset(tbl_va)
        if tbl_off is None or tbl_off + num_cases * entry_sz > len(mm):
            return None

        fmt = {
            (1, False): "<B", (2, False): "<H",
            (4, False): "<I", (4, True): "<i", (8, False): "<Q",
        }.get((entry_sz, signed_ent))
        if not fmt:
            return None

        case_map: Dict[int, List[int]] = {}
        for c_idx in range(num_cases):
            val = struct.unpack_from(fmt, mm, tbl_off + c_idx * entry_sz)[0]
            target_va = val if entry_sz == 8 else (base_va + val * scale)
            if not (self.start <= target_va < end_va) or (target_va % 4) != 0:
                return None
            case_map.setdefault(target_va, []).append(c_idx)

        if len(case_map) < 2:
            return None
        return (idx_reg or "X0"), case_map, default_va

    def _build_cfg(self, max_insns: int = 8000) -> None:
        if self.blocks:
            return

        next_fn_va = self.bv._next_function_start(self.start)
        text_end = self.bv._text_end_va
        end_va = min(next_fn_va, text_end) if next_fn_va else text_end
        if end_va <= self.start or (end_va - self.start) > max_insns * 4:
            end_va = min(text_end, self.start + max_insns * 4)

        self.bv._ensure_annotations()
        ann = self.bv._va_comments

        leaders = {self.start}
        visited = set()
        queue = [self.start]
        linear_hist: Dict[int, List[Tuple[int, str, str]]] = {}

        uncond_terms = ("RET", "RETAB", "RETAA", "BRK")
        cond_branches = ("CBZ", "CBNZ", "TBZ", "TBNZ")

        with open(self.bv.path, 'rb') as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                while queue and len(visited) < max_insns:
                    cur = queue.pop(0)
                    adrp_pages: Dict[int, int] = {}
                    hist: List[Tuple[int, str, str]] = list(linear_hist.get(cur, ()))

                    while self.start <= cur < end_va and cur not in visited and len(visited) < max_insns:
                        off = self.bv.va_to_offset(cur)
                        if off is None or off + 4 > len(mm):
                            break
                        visited.add(cur)
                        insn = struct.unpack_from('<I', mm, off)[0]
                        mnem, ops, _ = Arm64Disassembler.disassemble_one(
                            insn, cur, adrp_pages=adrp_pages, va_annotations=ann
                        )
                        hist.append((cur, mnem, ops))
                        if len(hist) > 20:
                            hist = hist[-20:]

                        if mnem in uncond_terms:
                            break
                        elif mnem == "BR":
                            jt = self._detect_jump_table(mm, hist, end_va)
                            if jt:
                                _, case_map, _ = jt
                                for t_va in case_map:
                                    leaders.add(t_va)
                                    if t_va not in visited:
                                        queue.append(t_va)
                            break
                        elif mnem == "B":
                            try:
                                target = int(ops, 16)
                                if self.start <= target < end_va:
                                    leaders.add(target)
                                    if target not in visited:
                                        queue.append(target)
                            except ValueError:
                                pass
                            break
                        elif mnem.startswith("B.") or mnem in cond_branches:
                            try:
                                target_str = ops.split(",")[-1].strip()
                                target = int(target_str, 16)
                                fallthrough = cur + 4
                                if self.start <= target < end_va:
                                    leaders.add(target)
                                    if target not in visited:
                                        queue.append(target)
                                if self.start <= fallthrough < end_va:
                                    leaders.add(fallthrough)
                                    linear_hist[fallthrough] = list(hist)
                                    if fallthrough not in visited:
                                        queue.append(fallthrough)
                            except ValueError:
                                pass
                            break
                        cur += 4

                sorted_leaders = sorted(leaders)
                prev_insns: List[Tuple[int, str, str]] = []
                for idx, b_start in enumerate(sorted_leaders):
                    b_limit = sorted_leaders[idx + 1] if idx + 1 < len(sorted_leaders) else end_va
                    bb = BasicBlock(b_start)
                    adrp_pages = {}
                    cur = b_start
                    block_hist = list(prev_insns[-12:])

                    while cur < b_limit:
                        off = self.bv.va_to_offset(cur)
                        if off is None or off + 4 > len(mm):
                            break
                        raw = bytes(mm[off:off + 4])
                        insn = struct.unpack_from('<I', raw, 0)[0]
                        mnem, ops, cmt = Arm64Disassembler.disassemble_one(
                            insn, cur, adrp_pages=adrp_pages, va_annotations=ann
                        )
                        bb.insns.append({
                            "va": cur, "offset": off, "bytes": raw,
                            "mnemonic": mnem, "operands": ops, "comment": cmt
                        })
                        block_hist.append((cur, mnem, ops))
                        bb.end = cur + 4

                        if mnem in uncond_terms:
                            break
                        elif mnem == "BR":
                            jt = self._detect_jump_table(mm, block_hist, end_va)
                            if jt:
                                self._jump_tables[bb.start] = jt
                                for t_va in jt[1]:
                                    if t_va in leaders and t_va not in bb.succs:
                                        bb.succs.append(t_va)
                            break
                        elif mnem == "B":
                            try:
                                target = int(ops, 16)
                                if target in leaders:
                                    bb.succs.append(target)
                            except ValueError:
                                pass
                            break
                        elif mnem.startswith("B.") or mnem in cond_branches:
                            try:
                                target = int(ops.split(",")[-1].strip(), 16)
                                if target in leaders:
                                    bb.succs.append(target)
                                if bb.end in leaders:
                                    bb.succs.append(bb.end)
                            except ValueError:
                                pass
                            break
                        cur += 4
                    else:
                        if bb.insns and bb.end in leaders:
                            bb.succs.append(bb.end)

                    if bb.insns:
                        self.blocks.append(bb)
                        self._block_map[bb.start] = bb
                        prev_insns = [(r["va"], r["mnemonic"], r["operands"]) for r in bb.insns]

        for bb in self.blocks:
            for s in bb.succs:
                if s in self._block_map and bb.start not in self._block_map[s].preds:
                    self._block_map[s].preds.append(bb.start)

    def cfg(self) -> None:
        self._build_cfg()
        color_print(f"\n=== CFG: {self.name} (0x{self.start:X}) | Blocks: {len(self.blocks)} ===", 'cyan')
        for bb in self.blocks:
            preds_s = ", ".join(f"0x{p:X}" for p in bb.preds) or "ENTRY"
            succs_s = ", ".join(f"0x{s:X}" for s in bb.succs) or "EXIT"
            color_print(f"\n[loc_0x{bb.start:X}]  preds=[{preds_s}] -> succs=[{succs_s}]", 'yellow')
            for r in bb.insns:
                cmt = f"  ; {r['comment']}" if r['comment'] else ""
                body = f"{r['mnemonic']:<7} {r['operands']}".rstrip()
                print(f"  0x{r['va']:X} (0x{r['offset']:08X})  {body:<30}{cmt}")

    def il(self, hide_arc: bool = True) -> None:
        from .decompiler import MicroDecompiler
        MicroDecompiler(self, hide_arc=hide_arc).print_il()

    def pseudo(self, structured: bool = True, hide_arc: bool = True) -> None:
        from .decompiler import MicroDecompiler
        MicroDecompiler(self, hide_arc=hide_arc).print_pseudo(structured=structured)

    def graph_html(self, out_path: Optional[str] = None) -> str:
        from .decompiler import render_cfg_html
        path = render_cfg_html(self, out_path=out_path)
        color_print(f"[CFG] HTML graph saved: {path}", 'green')
        if PYTHONISTA:
            try:
                import ui
                wv = ui.WebView(name=f"CFG: {self.name}")
                wv.load_url(f"file://{path}")
                wv.present("fullscreen")
            except Exception:
                pass
        return path

    def __repr__(self):
        return f"<Function {self.name} @ 0x{self.start:X}>"


class BinaryView:
    __slots__ = (
        'path', 'engine', 'arch_name', 'arch_offset',
        '_text_vmaddr', '_text_end_va', '_func_starts',
        '_symbols_cache', '_strings_cache', '_classes_cache', '_swift_types_cache',
        '_va_comments', '_va_labels', '_ivar_types', '_func_ret_types',
        '_user_names', '_user_comments', '_bndb_path',
        '_func_cache', '_dirty'
    )

    def __init__(self, path: str, engine: Optional[PatchEngine] = None, arch: str = "arm64"):
        self.path = os.path.abspath(path)
        self.engine = engine or PatchEngine()
        self.arch_name = arch
        self.arch_offset = 0

        info = MachOAnalyzer.check_info(self.path)
        if not info:
            raise ValueError(f"Not a valid Mach-O binary: {self.path}")
        if info.type == "Fat Binary":
            off = MachOAnalyzer.get_arch_offset(self.path, arch)
            if off is not None:
                self.arch_offset = off
            elif info.offsets:
                self.arch_offset = info.offsets[0]
                self.arch_name = info.archs[0]
        elif info.offsets:
            self.arch_offset = info.offsets[0]
            self.arch_name = info.archs[0]

        self._text_vmaddr: int = 0
        self._text_end_va: int = 0
        self._func_starts = array('Q')
        self._symbols_cache: Optional[List[Dict[str, Any]]] = None
        self._strings_cache: Optional[List[Dict[str, Any]]] = None
        self._classes_cache: Optional[List[Dict[str, Any]]] = None
        self._swift_types_cache: Optional[List[Dict[str, Any]]] = None
        self._va_comments: Dict[int, str] = {}
        self._va_labels: Dict[int, str] = {}
        self._ivar_types: Dict[str, str] = {}
        self._func_ret_types: Dict[int, str] = {}
        self._user_names: Dict[int, str] = {}
        self._user_comments: Dict[int, str] = {}
        self._func_cache: Dict[int, Function] = {}
        self._dirty: bool = False

        os.makedirs(BNDB_DIR, exist_ok=True)
        fsize = os.path.getsize(self.path)
        self._bndb_path = os.path.join(BNDB_DIR, f"{os.path.basename(self.path)}_{fsize}_{self.arch_name}.bndb")

        self._parse_text_and_func_starts()
        self._load_db()

    def _parse_text_and_func_starts(self) -> None:
        fs_off = fs_size = 0
        with open(self.path, 'rb') as f:
            f.seek(self.arch_offset)
            magic = f.read(4)
            if len(magic) < 4:
                return
            endian = '<' if magic in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe') else '>'
            is_64 = magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')
            f.seek(self.arch_offset + 16)
            ncmds = struct.unpack(f'{endian}I', f.read(4))[0]
            cmd_pos = self.arch_offset + (32 if is_64 else 28)

            for _ in range(min(ncmds, 1000)):
                f.seek(cmd_pos)
                hdr = f.read(8)
                if len(hdr) < 8:
                    break
                cmd, cmdsize = struct.unpack(f'{endian}II', hdr)
                if cmd == 0x19 and cmdsize >= 56:
                    seg = f.read(48)
                    name = seg[:16].rstrip(b'\x00')
                    if name == b'__TEXT':
                        vmaddr, vmsize = struct.unpack_from(f'{endian}QQ', seg, 16)
                        self._text_vmaddr = vmaddr
                        self._text_end_va = vmaddr + vmsize
                elif cmd == 0x01 and cmdsize >= 40:
                    seg = f.read(32)
                    name = seg[:16].rstrip(b'\x00')
                    if name == b'__TEXT':
                        vmaddr, vmsize = struct.unpack_from(f'{endian}II', seg, 16)
                        self._text_vmaddr = vmaddr
                        self._text_end_va = vmaddr + vmsize
                elif cmd == 0x26 and cmdsize >= 16:
                    fs_off, fs_size = struct.unpack(f'{endian}II', f.read(8))
                cmd_pos += cmdsize

            if fs_off and fs_size and self._text_vmaddr:
                f.seek(self.arch_offset + fs_off)
                blob = f.read(fs_size)
                cur = 0
                pos = 0
                blen = len(blob)
                while pos < blen:
                    val = 0
                    shift = 0
                    while pos < blen:
                        b = blob[pos]
                        pos += 1
                        val |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    if val == 0:
                        break
                    cur += val
                    self._func_starts.append(self._text_vmaddr + cur)

    def _ensure_db_schema(self, conn) -> None:
        conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS user_names (va INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS user_comments (va INTEGER PRIMARY KEY, text TEXT)")

    def _load_db(self) -> None:
        if not os.path.isfile(self._bndb_path):
            color_print("[BNDB] Cache not found. Will create new on bv.save_db().", 'yellow')
            return
        try:
            conn = sqlite3.connect(self._bndb_path)
            self._ensure_db_schema(conn)
            for va, name in conn.execute("SELECT va, name FROM user_names"):
                self._user_names[int(va)] = name
            for va, txt in conn.execute("SELECT va, text FROM user_comments"):
                self._user_comments[int(va)] = txt
            meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
            conn.close()
            if "symbols" in meta:
                self._symbols_cache = json.loads(meta["symbols"])
            if "strings" in meta:
                self._strings_cache = json.loads(meta["strings"])
            if "classes" in meta:
                self._classes_cache = json.loads(meta["classes"])
                self._rebuild_ivar_types()
            if "swift_types" in meta:
                self._swift_types_cache = json.loads(meta["swift_types"])
            if "func_ret_types" in meta:
                self._func_ret_types = {int(k): v for k, v in json.loads(meta["func_ret_types"]).items()}
            if "va_comments" in meta and "va_labels" in meta:
                self._va_comments = {int(k): v for k, v in json.loads(meta["va_comments"]).items()}
                self._va_labels = {int(k): v for k, v in json.loads(meta["va_labels"]).items()}
                self._apply_user_overrides()
            has_meta = "classes" in meta or "symbols" in meta
            tag = "full cache" if has_meta else "user data"
            color_print(
                f"[BNDB] Loaded ({tag}): {os.path.basename(self._bndb_path)} "
                f"[names={len(self._user_names)}, comments={len(self._user_comments)}, ret_types={len(self._func_ret_types)}]",
                'green'
            )
        except Exception as e:
            color_print(f"[BNDB] Load error: {e}", 'red')

    def save_db(self) -> str:
        self.symbols()
        self.strings()
        self.classes()
        self.swift_types()
        self._ensure_annotations()
        conn = sqlite3.connect(self._bndb_path)
        self._ensure_db_schema(conn)
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("symbols", json.dumps(self._symbols_cache)))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("strings", json.dumps(self._strings_cache)))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("classes", json.dumps(self._classes_cache)))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("swift_types", json.dumps(self._swift_types_cache)))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("func_ret_types", json.dumps({str(k): v for k, v in self._func_ret_types.items()})))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("va_comments", json.dumps({str(k): v for k, v in self._va_comments.items()})))
        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", ("va_labels", json.dumps({str(k): v for k, v in self._va_labels.items()})))
        for va, name in self._user_names.items():
            conn.execute("INSERT OR REPLACE INTO user_names(va, name) VALUES (?, ?)", (va, name))
        for va, txt in self._user_comments.items():
            conn.execute("INSERT OR REPLACE INTO user_comments(va, text) VALUES (?, ?)", (va, txt))
        conn.commit()
        conn.close()
        color_print(f"[BNDB] Saved: {os.path.basename(self._bndb_path)}", 'green')
        return self._bndb_path

    def clear_db(self) -> None:
        self._user_names.clear()
        self._user_comments.clear()
        self._symbols_cache = None
        self._strings_cache = None
        self._classes_cache = None
        self._swift_types_cache = None
        self._func_ret_types.clear()
        self._va_comments.clear()
        self._va_labels.clear()
        self._func_cache.clear()
        if os.path.isfile(self._bndb_path):
            os.remove(self._bndb_path)
        color_print("[BNDB] Cache cleared.", 'yellow')

    def _rebuild_ivar_types(self) -> None:
        self._ivar_types.clear()
        for c in (self._classes_cache or ()):
            cname = c.get("name", "")
            for iv in c.get("ivars", ()):
                self._ivar_types[f"{cname}->{iv['name']}"] = iv.get("type", "")

    def _apply_user_overrides(self) -> None:
        for va, name in self._user_names.items():
            self._va_labels[va] = name
            self._va_comments[va] = name
        for va, txt in self._user_comments.items():
            self._va_comments[va] = txt

    def _ensure_annotations(self) -> None:
        if not self._va_comments and not self._va_labels:
            self._va_comments, self._va_labels = MachOAnalyzer.build_va_annotations(self.path, self.arch_offset)
            self._apply_user_overrides()
        if not self._ivar_types:
            self.classes()

    def analyze_types(self, limit: int = 1000, rounds: int = 3) -> int:
        from .decompiler import MicroDecompiler
        self._ensure_annotations()
        starts = list(self._func_starts[:limit])
        if not starts:
            return 0

        start_set = set(starts)
        callees_map: Dict[int, Set[int]] = {va: set() for va in starts}

        with open(self.path, 'rb') as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                for f_va in starts:
                    nxt_va = self._next_function_start(f_va) or self._text_end_va
                    span = min(nxt_va - f_va, 4096 * 4)
                    off = self.va_to_offset(f_va)
                    if off is None or span <= 0 or off + span > len(mm):
                        continue
                    chunk = mm[off:off + (span & ~3)]
                    for idx, (insn,) in enumerate(struct.iter_unpack('<I', chunk)):
                        if (insn & 0xFC000000) == 0x94000000:
                            imm26 = insn & 0x03FFFFFF
                            if imm26 & 0x02000000:
                                imm26 -= 0x04000000
                            t_va = (f_va + idx * 4) + (imm26 << 2)
                            if t_va in start_set and t_va != f_va:
                                callees_map[f_va].add(t_va)

        ordered = sorted(starts, key=lambda v: len(callees_map.get(v, ())))
        changed_total = 0

        for _ in range(max(1, rounds)):
            round_new = 0
            for va in ordered:
                try:
                    prev = self._func_ret_types.get(va)
                    self._func_cache.pop(va, None)
                    fn = self.func_at(va)
                    md = MicroDecompiler(fn, hide_arc=True)
                    if md.inferred_ret_type and md.inferred_ret_type != prev:
                        round_new += 1
                except Exception:
                    continue
            changed_total += round_new
            if round_new == 0:
                break

        color_print(
            f"[TYPES] Callgraph propagation done: {len(self._func_ret_types)} typed functions (+{changed_total} updated).",
            'green'
        )
        return len(self._func_ret_types)

    def _collect_export_symbols(self) -> List[Tuple[int, str]]:
        seen: Dict[int, str] = {}
        for va, name in self._user_names.items():
            seen[va] = name
        for va in self._func_ret_types:
            if va not in seen:
                seen[va] = self._va_labels.get(va, f"sub_{va:X}")
        return sorted(seen.items())

    @staticmethod
    def _sanitize_ident(name: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_]", "_", name)
        if not safe or safe[0].isdigit():
            safe = "fn_" + safe
        return safe

    def export_ida_py(self, out_path: Optional[str] = None) -> str:
        if not out_path:
            out_path = os.path.join(BNDB_DIR, f"{os.path.basename(self.path)}_ida.py")
        lines = [
            "# Auto-generated by IPA Patcher Lite (BinaryView)",
            "import idaapi, idc",
            "",
        ]
        for va, name in self._collect_export_symbols():
            safe_n = self._sanitize_ident(name)
            lines.append(f"idc.set_name(0x{va:X}, {safe_n!r}, idc.SN_NOWARN | idc.SN_NOCHECK)")
        for va, cmt in sorted(self._user_comments.items()):
            lines.append(f"idc.set_cmt(0x{va:X}, {cmt!r}, 0)")
        for va, tp in sorted(self._func_ret_types.items()):
            lines.append(f"idc.set_cmt(0x{va:X}, {'inferred_ret: ' + tp!r}, 1)")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        color_print(f"[EXPORT] IDA script saved: {out_path}", 'green')
        return out_path

    def export_binja_py(self, out_path: Optional[str] = None) -> str:
        if not out_path:
            out_path = os.path.join(BNDB_DIR, f"{os.path.basename(self.path)}_binja.py")
        lines = [
            "# Run inside Binary Ninja Python Console (expects `bv`)",
            "from binaryninja import Symbol, SymbolType",
            "",
        ]
        for va, name in self._collect_export_symbols():
            lines.append(f"bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, 0x{va:X}, {name!r}))")
        for va, cmt in sorted(self._user_comments.items()):
            lines.append(f"bv.set_comment_at(0x{va:X}, {cmt!r})")
        for va, tp in sorted(self._func_ret_types.items()):
            lines.append(f"bv.set_comment_at(0x{va:X}, {'inferred_ret: ' + tp!r})")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        color_print(f"[EXPORT] Binary Ninja script saved: {out_path}", 'green')
        return out_path

    def export_ghidra_py(self, out_path: Optional[str] = None) -> str:
        if not out_path:
            out_path = os.path.join(BNDB_DIR, f"{os.path.basename(self.path)}_ghidra.py")
        lines = [
            "# Run inside Ghidra Script Manager (Python)",
            "from ghidra.program.model.symbol import SourceType",
            "st = currentProgram.getSymbolTable()",
            "listing = currentProgram.getListing()",
            "",
        ]
        for va, name in self._collect_export_symbols():
            safe_n = self._sanitize_ident(name)
            lines.append(f"st.createLabel(toAddr(0x{va:X}), {safe_n!r}, SourceType.USER_DEFINED)")
        for va, cmt in sorted(self._user_comments.items()):
            lines.append(f"listing.setComment(toAddr(0x{va:X}), 0, {cmt!r})")
        for va, tp in sorted(self._func_ret_types.items()):
            lines.append(f"listing.setComment(toAddr(0x{va:X}), 1, {'inferred_ret: ' + tp!r})")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        color_print(f"[EXPORT] Ghidra script saved: {out_path}", 'green')
        return out_path

    def gen_frida_hook(self, target: Any) -> str:
        self._ensure_annotations()
        va = self._resolve_va(target)
        name = self._user_names.get(va) or self._va_labels.get(va, f"sub_{va:X}")

        if name.startswith(("-[", "+[")) and " " in name and name.endswith("]"):
            cls_name, sel = name[2:-1].split(" ", 1)
            prefix = "+ " if name.startswith("+[") else "- "
            js = f"""// Frida ObjC hook for {name}
if (ObjC.available) {{
    const cls = ObjC.classes[{cls_name!r}];
    const method = cls[{prefix + sel!r}];
    Interceptor.attach(method.implementation, {{
        onEnter(args) {{
            console.log("[+] {name} called");
        }},
        onLeave(retval) {{
            console.log("[=] {name} ->", retval);
            // retval.replace(ptr(1)); // force return TRUE
        }}
    }});
}}"""
        else:
            rel_off = va - self._text_vmaddr if self._text_vmaddr and va >= self._text_vmaddr else va
            mod_name = os.path.basename(self.path)
            js = f"""// Frida native hook for {name} (VA: 0x{va:X}, offset from __TEXT: 0x{rel_off:X})
const base = Process.getModuleByName({mod_name!r}).base;
const target = base.add(0x{rel_off:X});
Interceptor.attach(target, {{
    onEnter(args) {{
        console.log("[+] {name} @", target, "x0=", args[0], "x1=", args[1]);
    }},
    onLeave(retval) {{
        console.log("[=] {name} ->", retval);
        // retval.replace(ptr(1));
    }}
}});"""
        print("\n" + js + "\n")
        return js

    def rename(self, target: Any, new_name: str) -> int:
        va = self._resolve_va(target)
        self._ensure_annotations()
        self._user_names[va] = new_name
        self._va_labels[va] = new_name
        self._va_comments[va] = new_name
        self._func_cache.pop(va, None)
        conn = sqlite3.connect(self._bndb_path)
        self._ensure_db_schema(conn)
        conn.execute("INSERT OR REPLACE INTO user_names(va, name) VALUES (?, ?)", (va, new_name))
        conn.commit()
        conn.close()
        color_print(f"[BNDB] 0x{va:X} -> {new_name}", 'green')
        return va

    def comment(self, target: Any, text: str) -> int:
        va = self._resolve_va(target)
        self._ensure_annotations()
        self._user_comments[va] = text
        self._va_comments[va] = text
        self._func_cache.clear()
        conn = sqlite3.connect(self._bndb_path)
        self._ensure_db_schema(conn)
        conn.execute("INSERT OR REPLACE INTO user_comments(va, text) VALUES (?, ?)", (va, text))
        conn.commit()
        conn.close()
        color_print(f"[BNDB] Comment @ 0x{va:X}: {text}", 'green')
        return va

    def _next_function_start(self, va: int) -> Optional[int]:
        if not self._func_starts:
            return None
        idx = bisect_right(self._func_starts, va)
        if idx < len(self._func_starts):
            return self._func_starts[idx]
        return None

    def va_to_offset(self, va: int) -> Optional[int]:
        return MachOAnalyzer.va_to_offset(self.path, va, self.arch_offset)

    def offset_to_va(self, offset: int) -> Optional[int]:
        return MachOAnalyzer.offset_to_va(self.path, offset, self.arch_offset)

    def read(self, va: int, size: int) -> bytes:
        off = self.va_to_offset(va)
        if off is None:
            raise ValueError(f"Invalid VA: 0x{va:X}")
        with open(self.path, 'rb') as f:
            f.seek(off)
            return f.read(size)

    def write(self, va: int, data: Any) -> int:
        if isinstance(data, str):
            hex_str = data.replace(" ", "")
        elif isinstance(data, (bytes, bytearray)):
            hex_str = data.hex()
        else:
            raise TypeError("data must be hex string or bytes")
        off = self.va_to_offset(va)
        if off is None:
            raise ValueError(f"Invalid VA: 0x{va:X}")
        changes = self.engine.apply_offset(self.path, off, hex_str, dry_run=False)
        self.engine.undo_mgr.save_transaction([{"file": self.path, "changes": changes}])
        self._func_cache.clear()
        self._dirty = True
        return len(changes)

    def _parse_branch_target(self, arg: str, cur_va: int) -> int:
        s = arg.strip()
        if s.startswith(("+", "-")):
            return cur_va + int(s, 0)
        return int(s, 16)

    def asm(self, va: int, code_str: str) -> bytes:
        stmts = [s.strip() for s in re.split(r'[;\n]+', code_str) if s.strip()]
        out = bytearray()
        cur_va = va

        for stmt in stmts:
            up = stmt.upper()
            mnem = up.split(None, 1)[0]

            if up == "NOP":
                out.extend(struct.pack('<I', 0xD503201F))

            elif up == "RET":
                out.extend(struct.pack('<I', 0xD65F03C0))

            elif mnem == "RET":
                rn, is_64 = _parse_reg(stmt.split(None, 1)[1])
                if not is_64:
                    raise ValueError("RET requires 64-bit X register")
                out.extend(struct.pack('<I', 0xD65F0000 | (rn << 5)))

            elif mnem == "BRK":
                imm = int(stmt.split(None, 1)[1].strip().lstrip('#'), 0)
                out.extend(struct.pack('<I', 0xD4200000 | ((imm & 0xFFFF) << 5)))

            elif mnem in ("BR", "BLR"):
                rn, is_64 = _parse_reg(stmt.split(None, 1)[1])
                if not is_64:
                    raise ValueError("BR/BLR requires X register")
                base = 0xD63F0000 if mnem == "BLR" else 0xD61F0000
                out.extend(struct.pack('<I', base | (rn << 5)))

            elif mnem in ("B", "BL"):
                target = self._parse_branch_target(stmt.split(None, 1)[1], cur_va)
                delta = target - cur_va
                if delta % 4 != 0 or delta < -0x08000000 or delta > 0x07FFFFFC:
                    raise ValueError(f"B/BL delta out of range or unaligned: {delta}")
                base = 0x94000000 if mnem == "BL" else 0x14000000
                out.extend(struct.pack('<I', base | ((delta >> 2) & 0x03FFFFFF)))

            elif mnem.startswith("B.") and mnem[2:] in _COND_TO_NUM:
                cond = _COND_TO_NUM[mnem[2:]]
                target = self._parse_branch_target(stmt.split(None, 1)[1], cur_va)
                delta = target - cur_va
                if delta % 4 != 0 or delta < -0x100000 or delta > 0xFFFFC:
                    raise ValueError(f"B.{mnem[2:]} delta out of range (+-1MB): {delta}")
                out.extend(struct.pack('<I', 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | cond))

            elif mnem in ("CBZ", "CBNZ"):
                args = [a.strip() for a in stmt.split(None, 1)[1].split(",")]
                if len(args) != 2:
                    raise ValueError(f"Bad {mnem} syntax: {stmt}")
                rt, is_64 = _parse_reg(args[0])
                target = self._parse_branch_target(args[1], cur_va)
                delta = target - cur_va
                if delta % 4 != 0 or delta < -0x100000 or delta > 0xFFFFC:
                    raise ValueError(f"{mnem} delta out of range (+-1MB): {delta}")
                base = (0x80000000 if is_64 else 0) | (0x35000000 if mnem == "CBNZ" else 0x34000000)
                out.extend(struct.pack('<I', base | (((delta >> 2) & 0x7FFFF) << 5) | rt))

            elif mnem == "MOV":
                args = [a.strip() for a in stmt.split(None, 1)[1].split(",")]
                if len(args) != 2:
                    raise ValueError(f"Bad MOV syntax: {stmt}")
                rd, is_64 = _parse_reg(args[0])
                if _is_imm_token(args[1]):
                    imm = int(args[1].lstrip("#"), 0)
                    for ins in _encode_mov_imm(rd, is_64, imm):
                        out.extend(struct.pack('<I', ins))
                else:
                    rm, rm_64 = _parse_reg(args[1])
                    if is_64 != rm_64:
                        raise ValueError("Register width mismatch in MOV")
                    if rd == 31 or rm == 31:
                        out.extend(struct.pack('<I', _encode_add_sub_imm(rd, rm, is_64, False, False, 0)))
                    else:
                        base = 0xAA0003E0 if is_64 else 0x2A0003E0
                        out.extend(struct.pack('<I', base | (rm << 16) | rd))

            elif mnem in ("ADD", "ADDS", "SUB", "SUBS"):
                args = [a.strip() for a in stmt.split(None, 1)[1].split(",")]
                if len(args) != 3:
                    raise ValueError(f"Bad {mnem} syntax: {stmt}")
                rd, is_64 = _parse_reg(args[0])
                rn, rn_64 = _parse_reg(args[1])
                if is_64 != rn_64:
                    raise ValueError(f"Register width mismatch in {mnem}")
                is_sub = mnem.startswith("SUB")
                is_s = mnem.endswith("S")
                if _is_imm_token(args[2]):
                    imm = int(args[2].lstrip("#"), 0)
                    out.extend(struct.pack('<I', _encode_add_sub_imm(rd, rn, is_64, is_sub, is_s, imm)))
                else:
                    rm, rm_64 = _parse_reg(args[2])
                    if is_64 != rm_64:
                        raise ValueError(f"Register width mismatch in {mnem}")
                    insn = (
                        (0x80000000 if is_64 else 0)
                        | (0x40000000 if is_sub else 0)
                        | (0x20000000 if is_s else 0)
                        | 0x0B000000
                        | (rm << 16)
                        | (rn << 5)
                        | rd
                    )
                    out.extend(struct.pack('<I', insn))

            elif mnem in ("CMP", "CMN"):
                args = [a.strip() for a in stmt.split(None, 1)[1].split(",")]
                if len(args) != 2:
                    raise ValueError(f"Bad {mnem} syntax: {stmt}")
                rn, is_64 = _parse_reg(args[0])
                is_sub = (mnem == "CMP")
                if _is_imm_token(args[1]):
                    imm = int(args[1].lstrip("#"), 0)
                    out.extend(struct.pack('<I', _encode_add_sub_imm(31, rn, is_64, is_sub, True, imm)))
                else:
                    rm, rm_64 = _parse_reg(args[1])
                    if is_64 != rm_64:
                        raise ValueError(f"Register width mismatch in {mnem}")
                    insn = (
                        (0x80000000 if is_64 else 0)
                        | (0x40000000 if is_sub else 0)
                        | 0x2B000000
                        | (rm << 16)
                        | (rn << 5)
                        | 31
                    )
                    out.extend(struct.pack('<I', insn))

            elif mnem == "FMOV":
                args = [a.strip() for a in stmt.split(None, 1)[1].split(",")]
                if len(args) != 2:
                    raise ValueError(f"Bad FMOV syntax: {stmt}")
                if args[0].upper()[0] in ("S", "D"):
                    rd, ftype = _parse_fp_reg(args[0])
                    rn, is_64 = _parse_reg(args[1])
                    if (ftype == 1) != is_64:
                        raise ValueError("FMOV width mismatch (use S with W, D with X)")
                    base = 0x9E670000 if is_64 else 0x1E270000
                    out.extend(struct.pack('<I', base | (rn << 5) | rd))
                else:
                    rd, is_64 = _parse_reg(args[0])
                    rn, ftype = _parse_fp_reg(args[1])
                    if (ftype == 1) != is_64:
                        raise ValueError("FMOV width mismatch (use W with S, X with D)")
                    base = 0x9E660000 if is_64 else 0x1E260000
                    out.extend(struct.pack('<I', base | (rn << 5) | rd))

            elif mnem in ("LDR", "STR", "LDRB", "STRB", "LDRH", "STRH"):
                rest = stmt.split(None, 1)[1]
                rt_str, mem_str = rest.split(",", 1)
                rt, is_64 = _parse_reg(rt_str)
                rn, imm = _parse_mem_bracket(mem_str)
                is_load = mnem.startswith("LDR")
                if mnem.endswith("B"):
                    size, scale = 0, 1
                elif mnem.endswith("H"):
                    size, scale = 1, 2
                else:
                    size, scale = (3, 8) if is_64 else (2, 4)
                if imm < 0 or imm % scale != 0 or (imm // scale) > 0xFFF:
                    raise ValueError(f"{mnem} offset must be multiple of {scale} in [0..{0xFFF * scale}]")
                imm12 = imm // scale
                insn = (size << 30) | 0x39000000 | (0x00400000 if is_load else 0) | (imm12 << 10) | (rn << 5) | rt
                out.extend(struct.pack('<I', insn))

            else:
                raise ValueError(f"Unsupported asm instruction: {stmt}")

            cur_va = va + len(out)
        return bytes(out)

    def patch_asm(self, va: int, code_str: str) -> int:
        raw = self.asm(va, code_str)
        cnt = self.write(va, raw)
        color_print(f"[PATCH] 0x{va:X} <- {raw.hex(' ').upper()}", 'green')
        return cnt

    def undo(self):
        res = self.engine.undo_last()
        self._func_cache.clear()
        return res

    def symbols(self, filter_str: str = "") -> List[Dict[str, Any]]:
        if self._symbols_cache is None:
            self._symbols_cache = MachOAnalyzer.extract_symbols(self.path, self.arch_offset)
        if not filter_str:
            return self._symbols_cache
        fl = filter_str.lower()
        return [
            s for s in self._symbols_cache
            if fl in s.get("name", "").lower() or fl in s.get("demangled", "").lower()
        ]

    def strings(self, filter_str: str = "") -> List[Dict[str, Any]]:
        if self._strings_cache is None:
            self._strings_cache = MachOAnalyzer.extract_objc_strings(self.path, self.arch_offset, include_cstring=True)
        if not filter_str:
            return self._strings_cache
        fl = filter_str.lower()
        return [s for s in self._strings_cache if fl in s.get("name", "").lower()]

    def classes(self, filter_str: str = "") -> List[Dict[str, Any]]:
        if self._classes_cache is None:
            self._classes_cache = MachOAnalyzer.extract_objc_classes(self.path, self.arch_offset)
            self._rebuild_ivar_types()
        if not filter_str:
            return self._classes_cache
        fl = filter_str.lower()
        return [c for c in self._classes_cache if fl in c.get("name", "").lower() or fl in c.get("super", "").lower()]

    def swift_types(self, filter_str: str = "") -> List[Dict[str, Any]]:
        if self._swift_types_cache is None:
            self._swift_types_cache = MachOAnalyzer.extract_swift_types(self.path, self.arch_offset)
        if not filter_str:
            return self._swift_types_cache
        fl = filter_str.lower()
        return [
            st for st in self._swift_types_cache
            if fl in st.get("name", "").lower() or any(fl in fld.lower() for fld in st.get("fields", ()))
        ]

    def methods(self, filter_str: str = "") -> List[Dict[str, Any]]:
        all_methods: List[Dict[str, Any]] = []
        for c in self.classes():
            c_name = c["name"]
            for m in c.get("instance_methods", []):
                all_methods.append({
                    "class": c_name,
                    "type": "-",
                    "name": m["name"],
                    "fullname": f"-[{c_name} {m['name']}]",
                    "va": m["va"],
                })
            for m in c.get("class_methods", []):
                all_methods.append({
                    "class": c_name,
                    "type": "+",
                    "name": m["name"],
                    "fullname": f"+[{c_name} {m['name']}]",
                    "va": m["va"],
                })
        if not filter_str:
            return all_methods
        fl = filter_str.lower()
        return [m for m in all_methods if fl in m["fullname"].lower() or fl in m["name"].lower()]

    def find(self, hex_or_mask: str) -> List[int]:
        values, masks = HexUtils.parse_wildcards(hex_or_mask)
        from ..analyzers.search import MaskSearcher
        offs = MaskSearcher.find_matches(self.path, bytes(values), any(m != 0xFF for m in masks), values, masks)
        vas = []
        for o in offs:
            va = self.offset_to_va(o)
            if va is not None:
                vas.append(va)
        return vas

    def xrefs(self, target: Any) -> List[Dict[str, Any]]:
        va = self._resolve_va(target)
        res = MachOAnalyzer.find_xrefs_to_va(self.path, va, arch_offset=self.arch_offset)
        if self._func_starts:
            self._ensure_annotations()
            for xr in res:
                if not xr.get("func") or xr["func"] == "__mh_execute_header":
                    idx = bisect_right(self._func_starts, xr["va"]) - 1
                    if idx >= 0:
                        f_va = self._func_starts[idx]
                        xr["func"] = self._user_names.get(f_va) or self._va_labels.get(f_va, f"sub_{f_va:X}")
        return res

    def _resolve_va(self, target: Any) -> int:
        if isinstance(target, int):
            return target
        if isinstance(target, str):
            t_clean = target.strip()
            if t_clean.lower().startswith("0x"):
                return int(t_clean, 16)

            sel_match = None
            if t_clean.startswith('@selector("') and t_clean.endswith('")'):
                sel_match = t_clean[11:-2]
            elif t_clean.startswith('@selector(') and t_clean.endswith(')'):
                sel_match = t_clean[10:-1].strip().strip('"').strip("'")

            if sel_match:
                for s in self.strings(sel_match):
                    if s.get("name") == sel_match and s.get("kind") == "METH" and s.get("va"):
                        return s["va"]
                for s in self.strings(sel_match):
                    if s.get("name") == sel_match and s.get("va"):
                        return s["va"]
                canonical_sel = f'@selector("{sel_match}")'
                self._ensure_annotations()
                for c_va, c_txt in self._va_comments.items():
                    if c_txt == canonical_sel:
                        return c_va
                raise ValueError(f"Cannot resolve selector to VA: {t_clean}")

            for uva, uname in self._user_names.items():
                if uname == t_clean:
                    return uva

            norm_candidates = {t_clean, t_clean.replace(" ", "")}
            if (t_clean.startswith("-[") or t_clean.startswith("+[")) and t_clean.endswith("]"):
                no_brackets = t_clean[0] + t_clean[2:-1]
                norm_candidates.add(no_brackets)
                norm_candidates.add(no_brackets.replace(" ", ""))
            elif t_clean.startswith(("-", "+")) and "[" not in t_clean and " " in t_clean:
                bracketed = f"{t_clean[0]}[{t_clean[1:]}]"
                norm_candidates.add(bracketed)
                norm_candidates.add(bracketed.replace(" ", ""))

            for m in self.methods(t_clean):
                fn = m.get("fullname", "")
                if fn in norm_candidates or fn.replace(" ", "") in norm_candidates:
                    if m.get("va"):
                        return m["va"]

            syms = self.symbols(t_clean)
            exact_names = (t_clean, "_" + t_clean)
            for prefer_non_got in (True, False):
                for s in syms:
                    if s.get("va") and (s.get("name") in exact_names or s.get("demangled") in exact_names):
                        if not prefer_non_got or s.get("kind") != "GOT":
                            return s["va"]

            meth_matches = self.methods(t_clean)
            for m in meth_matches:
                if m.get("name") == t_clean and m.get("va"):
                    return m["va"]

            for prefer_non_got in (True, False):
                for s in syms:
                    if s.get("va"):
                        if not prefer_non_got or s.get("kind") != "GOT":
                            return s["va"]

            for m in meth_matches:
                if m.get("va"):
                    return m["va"]

            for s in self.strings(t_clean):
                if s.get("name") == t_clean and s.get("va"):
                    return s["va"]
            for s in self.strings(t_clean):
                if s.get("va"):
                    return s["va"]

        raise ValueError(f"Cannot resolve target to VA: {target}")

    def functions(self) -> List[int]:
        return list(self._func_starts)

    def func_at(self, target: Any) -> Function:
        va = self._resolve_va(target)
        if self._func_starts:
            idx = bisect_right(self._func_starts, va) - 1
            if idx >= 0:
                va = self._func_starts[idx]
        if va in self._func_cache:
            return self._func_cache[va]
        self._ensure_annotations()
        name = self._user_names.get(va) or self._va_labels.get(va, f"sub_{va:X}")
        fn = Function(self, va, name)
        if len(self._func_cache) >= 32:
            self._func_cache.pop(next(iter(self._func_cache)))
        self._func_cache[va] = fn
        return fn

    def disasm(self, target: Any, count: int = 20) -> None:
        va = self._resolve_va(target)
        self._ensure_annotations()
        off = self.va_to_offset(va)
        if off is None:
            raise ValueError(f"Invalid VA: 0x{va:X}")
        raw = self.read(va, count * 4)
        rows = Arm64Disassembler.disassemble_block(raw, va, off, va_annotations=self._va_comments)
        for r in rows:
            if r["va"] in self._va_labels:
                color_print(f"\n<{self._va_labels[r['va']]}>:", 'yellow')
            cmt = f"  ; {r['comment']}" if r["comment"] else ""
            body = f"{r['mnemonic']:<7} {r['operands']}".rstrip()
            print(f"  0x{r['va']:X} (0x{r['offset']:08X})  {body:<30}{cmt}")


class AppBundle:
    def __init__(self, app_dir: Optional[str]):
        self.app_dir = app_dir

    @property
    def plist(self) -> dict:
        if not self.app_dir:
            return {}
        p = os.path.join(self.app_dir, "Info.plist")
        if not os.path.isfile(p):
            return {}
        with open(p, 'rb') as f:
            return plistlib.load(f)

    def save_plist(self, data: dict) -> None:
        if not self.app_dir:
            raise RuntimeError("No .app directory attached")
        p = os.path.join(self.app_dir, "Info.plist")
        with open(p, 'wb') as f:
            plistlib.dump(data, f, fmt=plistlib.FMT_BINARY)

    def adhoc_sign(self) -> int:
        if not self.app_dir:
            raise RuntimeError("No .app directory attached")
        cnt = 0
        for root, _, files in os.walk(self.app_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                if os.path.isfile(fp) and is_macho_binary(fp):
                    if adhoc_sign_binary(fp, preserve_entitlements=True):
                        cnt += 1
        return cnt


def list_plugin_scripts() -> List[str]:
    os.makedirs(SCRIPTS_DIR, exist_ok=True)
    return sorted(
        os.path.join(SCRIPTS_DIR, f)
        for f in os.listdir(SCRIPTS_DIR)
        if f.endswith(".py") and not f.startswith("_")
    )


def execute_plugin_script(script_path: str, bv: BinaryView, app: AppBundle) -> None:
    if not os.path.isabs(script_path) and not os.path.isfile(script_path):
        cand = os.path.join(SCRIPTS_DIR, script_path)
        if os.path.isfile(cand):
            script_path = cand
    if not os.path.isfile(script_path):
        raise FileNotFoundError(f"Script not found: {script_path}")
    with open(script_path, 'r', encoding='utf-8') as f:
        src = f.read()
    ns = {
        "__name__": "__main__",
        "__file__": script_path,
        "bv": bv,
        "app": app,
        "BinaryView": BinaryView,
        "color_print": color_print,
    }
    exec(compile(src, script_path, 'exec'), ns)


def run_script_menu(binary_path: str, app_dir: Optional[str] = None, engine: Optional[PatchEngine] = None) -> bool:
    bv = BinaryView(binary_path, engine=engine)
    app = AppBundle(app_dir)
    os.makedirs(SCRIPTS_DIR, exist_ok=True)
    is_ru = (get_lang() == "ru")

    found = list_plugin_scripts()
    color_print(f"\n--- Python Scripts ({SCRIPTS_DIR}) ---", 'cyan')
    if found:
        for i, sp in enumerate(found, 1):
            print(f"  {i}) {os.path.basename(sp)}")
    else:
        empty_msg = "  (пока пусто — кидай .py плагины в IPA_Workspace/Scripts)" if is_ru else "  (empty — place .py plugins in IPA_Workspace/Scripts)"
        color_print(empty_msg, 'yellow')
    print("  p) Выбрать файл вручную / через Files" if is_ru else "  p) Pick file manually / via Files")
    print("  0) Назад" if is_ru else "  0) Back")

    ch = ask_input("Выбор" if is_ru else "Choice", "1" if found else "p").strip()
    if ch == "0":
        return False

    target = None
    if ch.lower() == "p":
        if PYTHONISTA:
            try:
                import dialogs
                target = dialogs.pick_document(types=["public.python-script", "public.plain-text", "public.item"])
            except Exception:
                target = None
        if not target:
            prompt = "Путь к .py скрипту" if is_ru else "Path to .py script"
            target = os.path.expanduser(ask_input(prompt, "").strip().strip('"'))
    elif ch.isdigit() and 1 <= int(ch) <= len(found):
        target = found[int(ch) - 1]
    else:
        color_print("Неверный выбор." if is_ru else "Invalid choice.", 'red')
        return False

    if not target or not os.path.isfile(target):
        color_print("Скрипт не найден." if is_ru else "Script not found.", 'red')
        return False

    color_print(f"\n[RUN] {os.path.basename(target)} -> {os.path.basename(binary_path)}", 'cyan')
    try:
        execute_plugin_script(target, bv, app)
        color_print("[DONE] Скрипт выполнен!" if is_ru else "[DONE] Script finished!", 'green')
    except Exception:
        color_print("[ERROR] Скрипт упал с ошибкой:" if is_ru else "[ERROR] Script raised an exception:", 'red')
        traceback.print_exc()

    return bv._dirty


def start_python_console(binary_path: str, app_dir: Optional[str] = None, engine: Optional[PatchEngine] = None) -> bool:
    bv = BinaryView(binary_path, engine=engine)
    app = AppBundle(app_dir)
    is_ru = (get_lang() == "ru")

    color_print(f"\n=== Mini Binary Ninja Console ({os.path.basename(binary_path)} | {bv.arch_name}) ===", 'cyan')
    color_print(f"Functions indexed (LC_FUNCTION_STARTS): {len(bv._func_starts)}", 'green')
    print("Objects: bv (BinaryView), app (AppBundle)")
    print("Helpers: scripts(), run_script('name.py'), reload()")
    print("Examples:")
    print("  bv.classes('Element'); bv.swift_types()[:5]")
    print("  bv.analyze_types(1000); bv.save_db()")
    print("  bv.export_ida_py(); bv.export_binja_py(); bv.export_ghidra_py()")
    print("  bv.gen_frida_hook('-[MWPhotoBrowser viewDidLoad]')")
    print("  bv.func_at('-[MWPhotoBrowser viewDidLoad]').pseudo()")
    print("  bv.func_at('-[MWPhotoBrowser viewDidLoad]').graph_html()")
    print("  bv.rename(0x100004000, 'initGrid'); bv.comment(0x100004000, 'note')")
    print("  bv.patch_asm(0x100400000, 'MOV W0, #1; RET')")
    print("Exit: q, 0, exit или [X]\n" if is_ru else "Exit: q, 0, exit or [X]\n")

    def _force_reload():
        for m in list(sys.modules.keys()):
            if m.startswith(("hex_patcher.scripting", "hex_patcher.analyzers")):
                del sys.modules[m]
        msg = "[OK] Кэш сброшен! Выйди по 'q' и зайди в пункт 9 или 10 заново." if is_ru else "[OK] Module cache cleared! Exit with 'q' and re-open option 9 or 10."
        color_print(msg, 'green')

    ns = {
        "bv": bv,
        "app": app,
        "BinaryView": BinaryView,
        "scripts": lambda: [os.path.basename(p) for p in list_plugin_scripts()],
        "run_script": lambda path: execute_plugin_script(path, bv, app),
        "reload": _force_reload,
        "exit_repl": lambda: (_ for _ in ()).throw(SystemExit),
    }

    repl = _SafeConsole(locals=ns)
    more = False
    while True:
        try:
            line = input("... " if more else ">>> ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not more and line.strip().lower() in ("q", "0", "exit", "quit", "exit()"):
            break
        try:
            more = repl.push(line)
        except SystemExit:
            break

    print("Exiting Python Console...")
    return bv._dirty
