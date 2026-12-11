# -*- coding: utf-8 -*-
import struct
from typing import Any, Dict, List, Optional, Tuple


_CONDS = (
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV",
)

_SHIFTS = ("LSL", "LSR", "ASR", "ROR")


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return val - (1 << bits) if (val & sign_bit) else val


def _reg(idx: int, is_64: bool = True, zr: bool = True) -> str:
    if idx == 31:
        if zr:
            return "XZR" if is_64 else "WZR"
        return "SP" if is_64 else "WSP"
    return f"{'X' if is_64 else 'W'}{idx}"


def _vreg(idx: int, size_code: int) -> str:
    prefixes = ("B", "H", "S", "D", "Q")
    p = prefixes[size_code] if 0 <= size_code < len(prefixes) else "D"
    return f"{p}{idx}"


def _fmt_simm(val: int) -> str:
    if val < 0:
        return f"-0x{-val:X}"
    return f"0x{val:X}"


def _format_mem_pair(rn: int, imm: int, mode: int) -> str:
    base = _reg(rn, True, zr=False)
    if mode == 1:
        return f"[{base}], #{_fmt_simm(imm)}"
    if mode == 3:
        return f"[{base}, #{_fmt_simm(imm)}]!"
    if imm == 0:
        return f"[{base}]"
    return f"[{base}, #{_fmt_simm(imm)}]"


class Arm64Disassembler:
    @staticmethod
    def disassemble_one(
        insn: int,
        va: int,
        adrp_pages: Optional[Dict[int, int]] = None,
        va_annotations: Optional[Dict[int, str]] = None,
    ) -> Tuple[str, str, str]:
        """Return (mnemonic, operands, comment)."""
        ann = va_annotations or {}
        pages = adrp_pages if adrp_pages is not None else {}

        if insn == 0xD503201F:
            return "NOP", "", ""
        if insn == 0xD503237F:
            return "PACIBSP", "", ""
        if insn == 0xD503233F:
            return "PACIASP", "", ""
        if insn == 0xD50323FF:
            return "AUTIBSP", "", ""
        if insn == 0xD50323BF:
            return "AUTIASP", "", ""
        if (insn & 0xFFFFFF3F) == 0xD503241F:
            return "BTI", "", ""
        if insn == 0xD65F0FFF:
            return "RETAB", "", ""
        if insn == 0xD65F0BFF:
            return "RETAA", "", ""
        if (insn & 0xFFFFFC1F) == 0xD65F0000:
            rn = (insn >> 5) & 0x1F
            return "RET", ("" if rn == 30 else _reg(rn, True)), ""
        if (insn & 0xFFFFFC1F) == 0xD61F0000:
            rn = (insn >> 5) & 0x1F
            return "BR", _reg(rn, True), ""
        if (insn & 0xFFFFFC1F) == 0xD63F0000:
            rn = (insn >> 5) & 0x1F
            return "BLR", _reg(rn, True), ""
        if (insn & 0xFFE0001F) == 0xD4200000:
            imm16 = (insn >> 5) & 0xFFFF
            return "BRK", f"#0x{imm16:X}", ""
        if (insn & 0xFFE0001F) == 0xD4000001:
            imm16 = (insn >> 5) & 0xFFFF
            return "SVC", f"#0x{imm16:X}", ""

        # B / BL
        if (insn & 0x7C000000) == 0x14000000:
            op = (insn >> 31) & 1
            imm26 = _sign_extend(insn & 0x03FFFFFF, 26) << 2
            target = va + imm26
            mnem = "BL" if op else "B"
            cmt = ann.get(target, "")
            return mnem, f"0x{target:X}", cmt

        # B.<cond>
        if (insn & 0xFF000010) == 0x54000000:
            cond = insn & 0xF
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            target = va + imm19
            cmt = ann.get(target, "")
            return f"B.{_CONDS[cond]}", f"0x{target:X}", cmt

        # CBZ / CBNZ
        if (insn & 0x7E000000) == 0x34000000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 24) & 1
            rt = insn & 0x1F
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            target = va + imm19
            mnem = "CBNZ" if op else "CBZ"
            cmt = ann.get(target, "")
            return mnem, f"{_reg(rt, sf)}, 0x{target:X}", cmt

        # TBZ / TBNZ
        if (insn & 0x7E000000) == 0x36000000:
            b5 = (insn >> 31) & 1
            op = (insn >> 24) & 1
            b40 = (insn >> 19) & 0x1F
            bit = (b5 << 5) | b40
            imm14 = _sign_extend((insn >> 5) & 0x3FFF, 14) << 2
            rt = insn & 0x1F
            target = va + imm14
            mnem = "TBNZ" if op else "TBZ"
            cmt = ann.get(target, "")
            return mnem, f"{_reg(rt, bool(b5))}, #{bit}, 0x{target:X}", cmt

        # ADR / ADRP
        if (insn & 0x1F000000) == 0x10000000:
            op = (insn >> 31) & 1
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = _sign_extend((immhi << 2) | immlo, 21)
            rd = insn & 0x1F
            if op:
                page = (va & ~0xFFF) + (imm << 12)
                if rd != 31:
                    pages[rd] = page
                return "ADRP", f"{_reg(rd, True)}, 0x{page:X}", ann.get(page, "")
            else:
                target = va + imm
                pages.pop(rd, None)
                return "ADR", f"{_reg(rd, True)}, 0x{target:X}", ann.get(target, "")

        # MOVN / MOVZ / MOVK
        if (insn & 0x1F800000) == 0x12800000:
            sf = bool((insn >> 31) & 1)
            opc = (insn >> 29) & 0x3
            hw = (insn >> 21) & 0x3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            if opc in (0, 2, 3) and (sf or hw < 2):
                pages.pop(rd, None)
                shift = hw * 16
                if opc == 2:
                    if hw == 0:
                        return "MOV", f"{_reg(rd, sf)}, #0x{imm16:X}", f"{imm16}" if imm16 > 9 else ""
                    return "MOVZ", f"{_reg(rd, sf)}, #0x{imm16:X}, LSL #{shift}", ""
                if opc == 0:
                    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                    val = (~(imm16 << shift)) & mask
                    sval = _sign_extend(val, 64 if sf else 32)
                    if hw == 0:
                        return "MOVN", f"{_reg(rd, sf)}, #0x{imm16:X}", f"{sval}"
                    return "MOVN", f"{_reg(rd, sf)}, #0x{imm16:X}, LSL #{shift}", f"{sval}"
                if opc == 3:
                    if shift == 0:
                        return "MOVK", f"{_reg(rd, sf)}, #0x{imm16:X}", ""
                    return "MOVK", f"{_reg(rd, sf)}, #0x{imm16:X}, LSL #{shift}", ""

        # ADD / ADDS / SUB / SUBS (immediate)
        if (insn & 0x1F000000) == 0x11000000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 30) & 1
            s_flag = (insn >> 29) & 1
            sh = (insn >> 22) & 0x3
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if sh in (0, 1):
                imm = (imm12 << 12) if sh == 1 else imm12
                cmt = ""
                if op == 0 and s_flag == 0 and sh == 0 and rn in pages:
                    resolved = pages[rn] + imm
                    cmt = ann.get(resolved, f"0x{resolved:X}")
                pages.pop(rd, None)

                if op == 0 and s_flag == 0 and imm == 0 and (rd == 31 or rn == 31):
                    return "MOV", f"{_reg(rd, sf, zr=False)}, {_reg(rn, sf, zr=False)}", cmt
                if s_flag == 1 and rd == 31:
                    mnem = "CMP" if op else "CMN"
                    return mnem, f"{_reg(rn, sf, zr=False)}, #0x{imm:X}", ""
                mnem = ("SUBS" if s_flag else "SUB") if op else ("ADDS" if s_flag else "ADD")
                return mnem, f"{_reg(rd, sf, zr=(s_flag == 1))}, {_reg(rn, sf, zr=False)}, #0x{imm:X}", cmt

        # Logical (shifted register)
        if (insn & 0x1F000000) == 0x0A000000:
            sf = bool((insn >> 31) & 1)
            opc = (insn >> 29) & 0x3
            shift = (insn >> 22) & 0x3
            n_bit = (insn >> 21) & 1
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if sf or imm6 < 32:
                pages.pop(rd, None)
                if opc == 1 and n_bit == 0 and rn == 31 and shift == 0 and imm6 == 0:
                    return "MOV", f"{_reg(rd, sf)}, {_reg(rm, sf)}", ""
                if opc == 1 and n_bit == 1 and rn == 31 and shift == 0 and imm6 == 0:
                    return "MVN", f"{_reg(rd, sf)}, {_reg(rm, sf)}", ""
                if opc == 3 and n_bit == 0 and rd == 31:
                    sh_part = f", {_SHIFTS[shift]} #{imm6}" if imm6 else ""
                    return "TST", f"{_reg(rn, sf)}, {_reg(rm, sf)}{sh_part}", ""
                mnem_map = {
                    (0, 0): "AND", (0, 1): "BIC",
                    (1, 0): "ORR", (1, 1): "ORN",
                    (2, 0): "EOR", (2, 1): "EON",
                    (3, 0): "ANDS", (3, 1): "BICS",
                }
                mnem = mnem_map[(opc, n_bit)]
                sh_part = f", {_SHIFTS[shift]} #{imm6}" if imm6 else ""
                return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}{sh_part}", ""

        # ADD / ADDS / SUB / SUBS (shifted register)
        if (insn & 0x1F200000) == 0x0B000000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 30) & 1
            s_flag = (insn >> 29) & 1
            shift = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if shift != 3 and (sf or imm6 < 32):
                pages.pop(rd, None)
                sh_part = f", {_SHIFTS[shift]} #{imm6}" if imm6 else ""
                if s_flag == 1 and rd == 31:
                    mnem = "CMP" if op else "CMN"
                    return mnem, f"{_reg(rn, sf)}, {_reg(rm, sf)}{sh_part}", ""
                if op == 1 and rn == 31:
                    mnem = "NEGS" if s_flag else "NEG"
                    return mnem, f"{_reg(rd, sf)}, {_reg(rm, sf)}{sh_part}", ""
                mnem = ("SUBS" if s_flag else "SUB") if op else ("ADDS" if s_flag else "ADD")
                return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}{sh_part}", ""

        # CSEL / CSINC (CSET) / CSINV / CSNEG
        if (insn & 0x3FE00000) == 0x1A800000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 30) & 1
            rm = (insn >> 16) & 0x1F
            cond = (insn >> 12) & 0xF
            o2 = (insn >> 10) & 0x3
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if o2 in (0, 1):
                pages.pop(rd, None)
                if op == 0 and o2 == 1 and rn == 31 and rm == 31 and (cond & 0xE) != 0xE:
                    return "CSET", f"{_reg(rd, sf)}, {_CONDS[cond ^ 1]}", ""
                if op == 1 and o2 == 0 and rn == 31 and rm == 31 and (cond & 0xE) != 0xE:
                    return "CSETM", f"{_reg(rd, sf)}, {_CONDS[cond ^ 1]}", ""
                mnem = ("CSINV" if o2 == 0 else "CSNEG") if op else ("CSEL" if o2 == 0 else "CSINC")
                return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}, {_CONDS[cond]}", ""

        # STP / LDP (GPR)
        if (insn & 0x3C000000) == 0x28000000:
            opc = (insn >> 30) & 0x3
            mode = (insn >> 23) & 0x7
            l_flag = (insn >> 22) & 1
            if opc in (0, 1, 2) and mode in (1, 2, 3):
                is_64 = (opc == 2)
                scale = 8 if opc in (1, 2) else 4
                imm7 = _sign_extend((insn >> 15) & 0x7F, 7) * scale
                rt2 = (insn >> 10) & 0x1F
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                if l_flag:
                    pages.pop(rt, None)
                    pages.pop(rt2, None)
                mnem = "LDPSW" if (l_flag and opc == 1) else ("LDP" if l_flag else "STP")
                reg_64 = True if (opc == 1) else is_64
                return mnem, f"{_reg(rt, reg_64)}, {_reg(rt2, reg_64)}, {_format_mem_pair(rn, imm7, mode)}", ""

        # STP / LDP (SIMD/FP)
        if (insn & 0x3C000000) == 0x2C000000:
            opc = (insn >> 30) & 0x3
            mode = (insn >> 23) & 0x7
            l_flag = (insn >> 22) & 1
            if opc in (0, 1, 2) and mode in (1, 2, 3):
                v_sz = opc + 2
                scale = 4 << opc
                imm7 = _sign_extend((insn >> 15) & 0x7F, 7) * scale
                rt2 = (insn >> 10) & 0x1F
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                mnem = "LDP" if l_flag else "STP"
                return mnem, f"{_vreg(rt, v_sz)}, {_vreg(rt2, v_sz)}, {_format_mem_pair(rn, imm7, mode)}", ""

        # LDR / STR (unsigned immediate, GPR)
        if (insn & 0x3F000000) == 0x39000000:
            size = (insn >> 30) & 0x3
            opc = (insn >> 22) & 0x3
            imm12 = ((insn >> 10) & 0xFFF) << size
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            table = {
                (0, 0): ("STRB", False), (0, 1): ("LDRB", False),
                (0, 2): ("LDRSB", True), (0, 3): ("LDRSB", False),
                (1, 0): ("STRH", False), (1, 1): ("LDRH", False),
                (1, 2): ("LDRSH", True), (1, 3): ("LDRSH", False),
                (2, 0): ("STR", False),  (2, 1): ("LDR", False),
                (2, 2): ("LDRSW", True),
                (3, 0): ("STR", True),   (3, 1): ("LDR", True),
            }
            if (size, opc) in table:
                mnem, is_64 = table[(size, opc)]
                cmt = ""
                if opc != 0:
                    if rn in pages and size == 3:
                        resolved = pages[rn] + imm12
                        cmt = ann.get(resolved, f"@0x{resolved:X}")
                    pages.pop(rt, None)
                base = _reg(rn, True, zr=False)
                mem = f"[{base}]" if imm12 == 0 else f"[{base}, #0x{imm12:X}]"
                return mnem, f"{_reg(rt, is_64)}, {mem}", cmt

        # LDR / STR (unsigned immediate, SIMD/FP)
        if (insn & 0x3F000000) == 0x3D000000:
            size = (insn >> 30) & 0x3
            opc = (insn >> 22) & 0x3
            v_sz = 4 if (opc >= 2 and size == 0) else size
            scale = 4 if v_sz == 4 else size
            imm12 = ((insn >> 10) & 0xFFF) << scale
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if opc in (0, 1) or (size == 0 and opc in (2, 3)):
                is_load = (opc & 1) == 1
                mnem = "LDR" if is_load else "STR"
                base = _reg(rn, True, zr=False)
                mem = f"[{base}]" if imm12 == 0 else f"[{base}, #0x{imm12:X}]"
                return mnem, f"{_vreg(rt, v_sz)}, {mem}", ""

        # LDUR / STUR & Pre/Post-index (GPR)
        if (insn & 0x3F200000) == 0x38000000:
            size = (insn >> 30) & 0x3
            opc = (insn >> 22) & 0x3
            op2 = (insn >> 10) & 0x3
            simm9 = _sign_extend((insn >> 12) & 0x1FF, 9)
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if op2 in (0, 1, 3):
                unscaled = (op2 == 0)
                table = {
                    (0, 0): ("STURB" if unscaled else "STRB", False),
                    (0, 1): ("LDURB" if unscaled else "LDRB", False),
                    (0, 2): ("LDURSB" if unscaled else "LDRSB", True),
                    (0, 3): ("LDURSB" if unscaled else "LDRSB", False),
                    (1, 0): ("STURH" if unscaled else "STRH", False),
                    (1, 1): ("LDURH" if unscaled else "LDRH", False),
                    (1, 2): ("LDURSH" if unscaled else "LDRSH", True),
                    (1, 3): ("LDURSH" if unscaled else "LDRSH", False),
                    (2, 0): ("STUR" if unscaled else "STR", False),
                    (2, 1): ("LDUR" if unscaled else "LDR", False),
                    (2, 2): ("LDURSW" if unscaled else "LDRSW", True),
                    (3, 0): ("STUR" if unscaled else "STR", True),
                    (3, 1): ("LDUR" if unscaled else "LDR", True),
                }
                if (size, opc) in table:
                    mnem, is_64 = table[(size, opc)]
                    if opc != 0:
                        pages.pop(rt, None)
                    base = _reg(rn, True, zr=False)
                    if op2 == 1:
                        mem = f"[{base}], #{_fmt_simm(simm9)}"
                    elif op2 == 3:
                        mem = f"[{base}, #{_fmt_simm(simm9)}]!"
                    elif simm9 == 0:
                        mem = f"[{base}]"
                    else:
                        mem = f"[{base}, #{_fmt_simm(simm9)}]"
                    return mnem, f"{_reg(rt, is_64)}, {mem}", ""

        # LDR literal
        if (insn & 0x3F000000) == 0x18000000:
            opc = (insn >> 30) & 0x3
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            rt = insn & 0x1F
            target = va + imm19
            if opc in (0, 1, 2):
                pages.pop(rt, None)
                mnem = "LDRSW" if opc == 2 else "LDR"
                is_64 = (opc != 0)
                return mnem, f"{_reg(rt, is_64)}, 0x{target:X}", ann.get(target, "")

        return ".word", f"0x{insn:08X}", ""

    @staticmethod
    def disassemble_block(
        raw_bytes: bytes,
        start_va: int,
        start_offset: int,
        va_annotations: Optional[Dict[int, str]] = None,
    ) -> List[Dict[str, Any]]:
        results = []
        adrp_pages: Dict[int, int] = {}
        limit = len(raw_bytes) - (len(raw_bytes) % 4)

        for rel in range(0, limit, 4):
            insn = struct.unpack_from('<I', raw_bytes, rel)[0]
            cur_va = start_va + rel
            cur_off = start_offset + rel
            mnem, ops, cmt = Arm64Disassembler.disassemble_one(
                insn, cur_va, adrp_pages=adrp_pages, va_annotations=va_annotations
            )
            results.append({
                "va": cur_va,
                "offset": cur_off,
                "bytes": raw_bytes[rel:rel + 4],
                "insn": insn,
                "mnemonic": mnem,
                "operands": ops,
                "comment": cmt,
            })
        return results
