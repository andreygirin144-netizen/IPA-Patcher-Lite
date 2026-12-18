# -*- coding: utf-8 -*-
import os
import re
import sys
import code
import mmap
import struct
import plistlib
import traceback
from array import array
from bisect import bisect_right
from typing import Dict, List, Optional, Tuple, Any

from ..analyzers.macho import MachOAnalyzer
from ..analyzers.arm64_disasm import Arm64Disassembler
from ..core.engine import PatchEngine
from ..utils.hex_utils import HexUtils
from core.macho import adhoc_sign_binary, is_macho_binary
from utils import color_print, ask_input, WORKSPACE_DIR, PYTHONISTA


SCRIPTS_DIR = os.path.join(WORKSPACE_DIR, "Scripts")

_COND_MAP = {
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
    """Return (reg_idx, ftype: 0=S/32-bit, 1=D/64-bit)."""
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


def _try_inline_ascii(val: int) -> Optional[str]:
    if val <= 0xFFFF:
        return None
    try:
        raw = (val & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little').rstrip(b'\x00')
        if len(raw) >= 3 and all(32 <= b <= 126 for b in raw):
            return raw.decode('ascii')
    except Exception:
        pass
    return None


def _fmt_mem_expr(mem_ops: str, rval_fn) -> str:
    s = mem_str = mem_ops.strip()
    if s.startswith("[") and "]" in s:
        inner = s[1:s.index("]")]
        post = s[s.index("]") + 1:].strip()
        parts = [p.strip() for p in inner.split(",")]
        base = rval_fn(parts[0])
        if len(parts) == 1:
            expr = base
        elif len(parts) == 2:
            off = parts[1].lstrip("#") if parts[1].startswith("#") else rval_fn(parts[1])
            expr = f"{base} + {off}"
        else:
            idx = parts[1].lstrip("#") if parts[1].startswith("#") else rval_fn(parts[1])
            expr = f"{base} + ({idx} {parts[2]})"
        if post and post.startswith(","):
            return f"*({expr}) /* post {post[1:].strip()} */"
        return f"*({expr})"
    return f"*({mem_str})"


def _clean_selector_expr(sel: str) -> str:
    if sel.startswith('@selector("') and sel.endswith('")'):
        return sel[11:-2]
    return sel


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
    __slots__ = ('bv', 'start', 'name', 'blocks', '_block_map')

    def __init__(self, bv: 'BinaryView', start: int, name: str):
        self.bv = bv
        self.start = start
        self.name = name
        self.blocks: List[BasicBlock] = []
        self._block_map: Dict[int, BasicBlock] = {}

    def _build_cfg(self, max_insns: int = 2000) -> None:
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

        uncond_terms = ("RET", "RETAB", "RETAA", "BR", "BRK")
        cond_branches = ("CBZ", "CBNZ", "TBZ", "TBNZ")

        with open(self.bv.path, 'rb') as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                while queue and len(visited) < max_insns:
                    cur = queue.pop(0)
                    adrp_pages: Dict[int, int] = {}

                    while self.start <= cur < end_va and cur not in visited and len(visited) < max_insns:
                        off = self.bv.va_to_offset(cur)
                        if off is None or off + 4 > len(mm):
                            break
                        visited.add(cur)
                        insn = struct.unpack_from('<I', mm, off)[0]
                        mnem, ops, _ = Arm64Disassembler.disassemble_one(
                            insn, cur, adrp_pages=adrp_pages, va_annotations=ann
                        )

                        if mnem in uncond_terms:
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
                                    if fallthrough not in visited:
                                        queue.append(fallthrough)
                            except ValueError:
                                pass
                            break
                        cur += 4

                sorted_leaders = sorted(leaders)
                for idx, b_start in enumerate(sorted_leaders):
                    b_limit = sorted_leaders[idx + 1] if idx + 1 < len(sorted_leaders) else end_va
                    bb = BasicBlock(b_start)
                    adrp_pages = {}
                    cur = b_start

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
                        bb.end = cur + 4

                        if mnem in uncond_terms:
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

    def pseudo(self) -> None:
        self._build_cfg()
        color_print(f"\n// Pseudo-C: {self.name} @ 0x{self.start:X}", 'cyan')
        print(f"uint64_t {self.name}(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3) {{")

        for bb in self.blocks:
            if bb.start != self.start:
                color_print(f"\nloc_{bb.start:X}:", 'yellow')

            regs: Dict[str, str] = {"X0": "x0", "X1": "x1", "X2": "x2", "X3": "x3", "XZR": "0", "WZR": "0"}
            const_regs: Dict[str, int] = {}
            cmp_expr = "cond"

            def _norm_x(reg_name: str) -> str:
                rn = reg_name.strip().upper()
                if rn.startswith("W") and rn[1:].isdigit():
                    return "X" + rn[1:]
                return rn

            def _rval(reg_name: str) -> str:
                rn = reg_name.strip().upper()
                if rn in ("XZR", "WZR"):
                    return "0"
                if rn in ("SP", "WSP"):
                    return "sp"
                xr = _norm_x(rn)
                return regs.get(rn, regs.get(xr, rn.lower()))

            def _set_reg(reg_name: str, expr: str, const_val: Optional[int] = None) -> None:
                rn = reg_name.strip().upper()
                if rn in ("XZR", "WZR"):
                    return
                xr = _norm_x(rn)
                if len(expr) > 72:
                    expr = rn.lower()
                regs[rn] = expr
                regs[xr] = expr
                if const_val is not None:
                    const_regs[xr] = const_val
                else:
                    const_regs.pop(xr, None)

            def _reset_caller_saved() -> None:
                for i in range(19):
                    regs.pop(f"X{i}", None)
                    regs.pop(f"W{i}", None)
                    const_regs.pop(f"X{i}", None)

            for ins in bb.insns:
                m, ops, cmt = ins["mnemonic"], ins["operands"], ins["comment"]
                parts = [p.strip() for p in ops.split(",")] if ops else []

                if m in ("NOP", "PACIBSP", "PACIASP", "AUTIBSP", "AUTIASP", "BTI"):
                    continue
                elif m == "ADRP" and len(parts) >= 2:
                    _set_reg(parts[0], f"page({parts[1]})")
                elif m == "ADR" and len(parts) >= 2:
                    val = cmt if cmt else parts[1]
                    _set_reg(parts[0], val)
                    print(f"    {parts[0].lower()} = {val};")
                elif m == "MOV" and len(parts) >= 2:
                    if parts[1].startswith("#"):
                        iv = int(parts[1].lstrip("#"), 0)
                        val = cmt if cmt else parts[1].lstrip("#")
                        _set_reg(parts[0], val, const_val=iv)
                    else:
                        val = _rval(parts[1])
                        _set_reg(parts[0], val, const_val=const_regs.get(_norm_x(parts[1])))
                    if parts[0].lower() != val:
                        print(f"    {parts[0].lower()} = {val};")
                elif m == "MOVZ" and len(parts) >= 2:
                    imm_v = int(parts[1].lstrip("#"), 0)
                    sh = int(parts[2].split("#")[1], 0) if (len(parts) >= 3 and "#" in parts[2]) else 0
                    cv = imm_v << sh
                    _set_reg(parts[0], f"0x{cv:X}", const_val=cv)
                    print(f"    {parts[0].lower()} = 0x{cv:X};")
                elif m == "MOVN" and len(parts) >= 2:
                    cv = int(cmt, 0) if cmt else ~int(parts[1].lstrip("#"), 0)
                    _set_reg(parts[0], str(cv), const_val=cv)
                    print(f"    {parts[0].lower()} = {cv};")
                elif m == "MOVK" and len(parts) >= 2:
                    imm_v = int(parts[1].lstrip("#"), 0)
                    sh = int(parts[2].split("#")[1], 0) if (len(parts) >= 3 and "#" in parts[2]) else 0
                    xr = _norm_x(parts[0])
                    if xr in const_regs:
                        cv = (const_regs[xr] & ~(0xFFFF << sh)) | ((imm_v & 0xFFFF) << sh)
                        _set_reg(parts[0], f"0x{cv:X}", const_val=cv)
                        ascii_s = _try_inline_ascii(cv)
                        note = f'  // "{ascii_s}"' if ascii_s else ""
                        print(f"    {parts[0].lower()} = 0x{cv:X};{note}")
                    else:
                        _set_reg(parts[0], parts[0].lower())
                        print(f"    {parts[0].lower()} = ({parts[0].lower()} & ~0x{0xFFFF << sh:X}) | 0x{imm_v << sh:X};")
                elif m in ("ADD", "ADDS", "SUB", "SUBS") and len(parts) >= 3:
                    if m == "ADD" and cmt and parts[2].startswith("#") and len(parts) == 3:
                        _set_reg(parts[0], cmt)
                        print(f"    {parts[0].lower()} = {cmt};")
                    else:
                        sym = "+" if m.startswith("ADD") else "-"
                        rhs = parts[2].lstrip("#") if parts[2].startswith("#") else _rval(parts[2])
                        ext = f" {parts[3]}" if len(parts) > 3 else ""
                        expr = f"{_rval(parts[1])} {sym} {rhs}{ext}"
                        _set_reg(parts[0], expr)
                        print(f"    {parts[0].lower()} = {expr};")
                elif m in ("AND", "ANDS", "ORR", "EOR") and len(parts) >= 3:
                    op_c = {"AND": "&", "ANDS": "&", "ORR": "|", "EOR": "^"}[m]
                    rhs = parts[2].lstrip("#") if parts[2].startswith("#") else _rval(parts[2])
                    expr = f"{_rval(parts[1])} {op_c} {rhs}"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m in ("LSL", "LSR", "ASR") and len(parts) >= 3:
                    op_c = {"LSL": "<<", "LSR": ">>", "ASR": ">>"}[m]
                    rhs = parts[2].lstrip("#") if parts[2].startswith("#") else _rval(parts[2])
                    expr = f"{_rval(parts[1])} {op_c} {rhs}"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m in ("MUL", "MNEG", "UDIV", "SDIV") and len(parts) >= 3:
                    op_c = "/" if "DIV" in m else "*"
                    expr = f"{_rval(parts[1])} {op_c} {_rval(parts[2])}"
                    if m == "MNEG":
                        expr = f"-({expr})"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m in ("UXTB", "UXTH", "SXTB", "SXTH", "SXTW") and len(parts) >= 2:
                    expr = f"({m.lower()}){_rval(parts[1])}"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m in ("CMP", "CMN", "FCMP") and len(parts) >= 2:
                    rhs = parts[1].lstrip("#") if parts[1].startswith("#") else _rval(parts[1])
                    cmp_expr = f"{_rval(parts[0])} + {rhs}" if m == "CMN" else f"{_rval(parts[0])} vs {rhs}"
                elif m == "TST" and len(parts) >= 2:
                    rhs = parts[1].lstrip("#") if parts[1].startswith("#") else _rval(parts[1])
                    cmp_expr = f"({_rval(parts[0])} & {rhs}) vs 0"
                elif m == "CSET" and len(parts) >= 2:
                    expr = f"({cmp_expr} [{parts[1]}])"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m == "CSEL" and len(parts) >= 4:
                    expr = f"({parts[3]} ? {_rval(parts[1])} : {_rval(parts[2])})"
                    _set_reg(parts[0], expr)
                    print(f"    {parts[0].lower()} = {expr};")
                elif m == "FMOV" and len(parts) >= 2:
                    val = _rval(parts[1])
                    _set_reg(parts[0], val, const_val=const_regs.get(_norm_x(parts[1])))
                    print(f"    {parts[0].lower()} = {val};")
                elif m in ("LDR", "LDRB", "LDRH", "LDRSW", "LDRSB", "LDRSH", "LDUR") and len(parts) >= 2:
                    if cmt:
                        _set_reg(parts[0], cmt)
                        print(f"    {parts[0].lower()} = {cmt};")
                    else:
                        mem = _fmt_mem_expr(", ".join(parts[1:]), _rval)
                        _set_reg(parts[0], mem)
                        print(f"    {parts[0].lower()} = {mem};")
                elif m in ("STR", "STRB", "STRH", "STUR", "STURB", "STURH") and len(parts) >= 2:
                    mem = _fmt_mem_expr(", ".join(parts[1:]), _rval)
                    print(f"    {mem} = {_rval(parts[0])};")
                elif m in ("LDP", "LDPSW") and len(parts) >= 3:
                    mem = _fmt_mem_expr(", ".join(parts[2:]), _rval)
                    _set_reg(parts[0], parts[0].lower())
                    _set_reg(parts[1], parts[1].lower())
                    print(f"    {parts[0].lower()}, {parts[1].lower()} = pair{mem[1:]};")
                elif m == "STP" and len(parts) >= 3:
                    if "SP" not in ", ".join(parts[2:]):
                        mem = _fmt_mem_expr(", ".join(parts[2:]), _rval)
                        print(f"    pair{mem[1:]} = ({_rval(parts[0])}, {_rval(parts[1])});")
                elif m == "BL":
                    target_name = cmt or parts[0]
                    a0, a1 = _rval("X0"), _rval("X1")
                    if "objc_msgSend$" in target_name:
                        sel = target_name.split("$", 1)[1]
                        call = f"[{a0} {sel}]"
                    elif "objc_msgSend" in target_name:
                        sel = _clean_selector_expr(regs.get("X1", "x1"))
                        call = f"[{a0} {sel}]"
                    else:
                        call = f"{target_name}({a0}, {a1})"
                    _reset_caller_saved()
                    color_print(f"    x0 = {call};", 'green')
                elif m == "BLR":
                    a0, a1 = _rval("X0"), _rval("X1")
                    fn_expr = _rval(parts[0])
                    _reset_caller_saved()
                    color_print(f"    x0 = (*{fn_expr})({a0}, {a1});", 'green')
                elif m == "B":
                    if cmt:
                        if "objc_msgSend$" in cmt:
                            sel = cmt.split("$", 1)[1]
                            color_print(f"    return [{_rval('X0')} {sel}];", 'magenta')
                        elif "objc_msgSend" in cmt:
                            sel = _clean_selector_expr(regs.get("X1", "x1"))
                            color_print(f"    return [{_rval('X0')} {sel}];", 'magenta')
                        else:
                            color_print(f"    return {cmt}({_rval('X0')}, {_rval('X1')});", 'magenta')
                    else:
                        print(f"    goto loc_{parts[0].replace('0x', '')};")
                elif m.startswith("B."):
                    cond = m[2:]
                    print(f"    if ({cmp_expr} [{cond}]) goto loc_{parts[0].replace('0x', '')};")
                elif m in ("CBZ", "CBNZ") and len(parts) >= 2:
                    op_s = "==" if m == "CBZ" else "!="
                    print(f"    if ({_rval(parts[0])} {op_s} 0) goto loc_{parts[1].replace('0x', '')};")
                elif m in ("TBZ", "TBNZ") and len(parts) >= 3:
                    op_s = "==" if m == "TBZ" else "!="
                    print(f"    if (({_rval(parts[0])} >> {parts[1].lstrip('#')}) & 1 {op_s} 0) goto loc_{parts[2].replace('0x', '')};")
                elif m in ("RET", "RETAB", "RETAA"):
                    color_print(f"    return {_rval('X0')};", 'magenta')
                else:
                    print(f"    /* {m} {ops} */")
        print("}")

    def __repr__(self):
        return f"<Function {self.name} @ 0x{self.start:X}>"


class BinaryView:
    __slots__ = (
        'path', 'engine', 'arch_name', 'arch_offset',
        '_text_vmaddr', '_text_end_va', '_func_starts',
        '_symbols_cache', '_strings_cache', '_classes_cache',
        '_va_comments', '_va_labels', '_func_cache', '_dirty'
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
        self._va_comments: Dict[int, str] = {}
        self._va_labels: Dict[int, str] = {}
        self._func_cache: Dict[int, Function] = {}
        self._dirty: bool = False

        self._parse_text_and_func_starts()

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
                if cmd == 0x19 and cmdsize >= 56:  # LC_SEGMENT_64
                    seg = f.read(48)
                    name = seg[:16].rstrip(b'\x00')
                    if name == b'__TEXT':
                        vmaddr, vmsize = struct.unpack_from(f'{endian}QQ', seg, 16)
                        self._text_vmaddr = vmaddr
                        self._text_end_va = vmaddr + vmsize
                elif cmd == 0x01 and cmdsize >= 40:  # LC_SEGMENT
                    seg = f.read(32)
                    name = seg[:16].rstrip(b'\x00')
                    if name == b'__TEXT':
                        vmaddr, vmsize = struct.unpack_from(f'{endian}II', seg, 16)
                        self._text_vmaddr = vmaddr
                        self._text_end_va = vmaddr + vmsize
                elif cmd == 0x26 and cmdsize >= 16:  # LC_FUNCTION_STARTS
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

    def _ensure_annotations(self) -> None:
        if not self._va_comments and not self._va_labels:
            self._va_comments, self._va_labels = MachOAnalyzer.build_va_annotations(self.path, self.arch_offset)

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

            elif mnem.startswith("B.") and mnem[2:] in _COND_MAP:
                cond = _COND_MAP[mnem[2:]]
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
        return [s for s in self._symbols_cache if fl in s.get("name", "").lower()]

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
        if not filter_str:
            return self._classes_cache
        fl = filter_str.lower()
        return [c for c in self._classes_cache if fl in c.get("name", "").lower() or fl in c.get("super", "").lower()]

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
                        xr["func"] = self._va_labels.get(f_va, f"sub_{f_va:X}")
        return res

    def _resolve_va(self, target: Any) -> int:
        if isinstance(target, int):
            return target
        if isinstance(target, str):
            t_clean = target.strip()
            if t_clean.lower().startswith("0x"):
                return int(t_clean, 16)

            # 1. Normalization of ObjC method fullnames: -[Class method] / +[Class method]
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

            # 2. Exact symbol matches (prefer non-GOT)
            syms = self.symbols(t_clean)
            exact_names = (t_clean, "_" + t_clean)
            for prefer_non_got in (True, False):
                for s in syms:
                    if s.get("va") and s.get("name") in exact_names:
                        if not prefer_non_got or s.get("kind") != "GOT":
                            return s["va"]

            # 3. Exact ObjC method selector name match (e.g. 'performAction')
            meth_matches = self.methods(t_clean)
            for m in meth_matches:
                if m.get("name") == t_clean and m.get("va"):
                    return m["va"]

            # 4. Fallback symbol substring match
            for prefer_non_got in (True, False):
                for s in syms:
                    if s.get("va"):
                        if not prefer_non_got or s.get("kind") != "GOT":
                            return s["va"]

            # 5. Fallback method substring match
            for m in meth_matches:
                if m.get("va"):
                    return m["va"]

            # 6. Fallback string match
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
        name = self._va_labels.get(va, f"sub_{va:X}")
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

    found = list_plugin_scripts()
    color_print(f"\n--- Python Scripts ({SCRIPTS_DIR}) ---", 'cyan')
    if found:
        for i, sp in enumerate(found, 1):
            print(f"  {i}) {os.path.basename(sp)}")
    else:
        color_print("  (пока пусто — кидай .py плагины в IPA_Workspace/Scripts)", 'yellow')
    print("  p) Выбрать файл вручную / через Files")
    print("  0) Назад")

    ch = ask_input("Выбор", "1" if found else "p").strip()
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
            target = os.path.expanduser(ask_input("Путь к .py скрипту", "").strip().strip('"'))
    elif ch.isdigit() and 1 <= int(ch) <= len(found):
        target = found[int(ch) - 1]
    else:
        color_print("Неверный выбор.", 'red')
        return False

    if not target or not os.path.isfile(target):
        color_print("Скрипт не найден.", 'red')
        return False

    color_print(f"\n[RUN] {os.path.basename(target)} -> {os.path.basename(binary_path)}", 'cyan')
    try:
        execute_plugin_script(target, bv, app)
        color_print("[DONE] Скрипт выполнен!", 'green')
    except Exception:
        color_print("[ERROR] Скрипт упал с ошибкой:", 'red')
        traceback.print_exc()

    return bv._dirty


def start_python_console(binary_path: str, app_dir: Optional[str] = None, engine: Optional[PatchEngine] = None) -> bool:
    bv = BinaryView(binary_path, engine=engine)
    app = AppBundle(app_dir)

    color_print(f"\n=== Mini Binary Ninja Console ({os.path.basename(binary_path)} | {bv.arch_name}) ===", 'cyan')
    color_print(f"Functions indexed (LC_FUNCTION_STARTS): {len(bv._func_starts)}", 'green')
    print("Objects: bv (BinaryView), app (AppBundle)")
    print("Helpers: scripts(), run_script('name.py'), reload()")
    print("Examples:")
    print("  bv.classes('Element')")
    print("  bv.methods('perform')")
    print("  bv.func_at('-[QElement performAction]').pseudo()")
    print("  bv.xrefs('objc_msgSend')[:5]")
    print("  bv.patch_asm(0x100400000, 'MOV W0, #1; RET')")
    print("  bv.undo()")
    print("Exit: q, 0, exit или [X]\n")

    def _force_reload():
        for m in list(sys.modules.keys()):
            if m.startswith(("hex_patcher.scripting", "hex_patcher.analyzers")):
                del sys.modules[m]
        color_print("[OK] Кэш сброшен! Выйди по 'q' и зайди в пункт 9 или 10 заново.", 'green')

    ns = {
        "bv": bv,
        "app": app,
        "BinaryView": BinaryView,
        "scripts": lambda: [os.path.basename(p) for p in list_plugin_scripts()],
        "run_script": lambda path: execute_plugin_script(path, bv, app),
        "reload": _force_reload,
        "exit_repl": lambda: (_ for _ in ()).throw(SystemExit),
    }

    repl = code.InteractiveConsole(locals=ns)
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
