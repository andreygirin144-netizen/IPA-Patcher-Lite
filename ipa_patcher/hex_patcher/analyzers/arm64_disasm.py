# -*- coding: utf-8 -*-
import struct
from typing import Any, Dict, List, Optional, Tuple


_CONDS = (
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV",
)

_SHIFTS = ("LSL", "LSR", "ASR", "ROR")
_EXTENDS = ("UXTB", "UXTH", "UXTW", "UXTX", "SXTB", "SXTH", "SXTW", "SXTX")
_FP_2SRC_OPS = {
    0x0: "FMUL", 0x1: "FDIV", 0x2: "FADD", 0x3: "FSUB",
    0x4: "FMAX", 0x5: "FMIN", 0x6: "FMAXNM", 0x7: "FMINNM",
    0x8: "FNMUL",
}
_FP_1SRC_OPS = {
    0x01: "FABS", 0x02: "FNEG", 0x03: "FSQRT",
    0x08: "FRINTN", 0x09: "FRINTP", 0x0A: "FRINTM", 0x0B: "FRINTZ",
    0x0C: "FRINTA", 0x0E: "FRINTX", 0x0F: "FRINTI",
}
_FP_INT_CONV_OPS = {
    (0, 0): ("FCVTNS", False), (0, 1): ("FCVTNU", False),
    (0, 2): ("SCVTF", True),   (0, 3): ("UCVTF", True),
    (0, 4): ("FCVTAS", False), (0, 5): ("FCVTAU", False),
    (1, 0): ("FCVTPS", False), (1, 1): ("FCVTPU", False),
    (2, 0): ("FCVTMS", False), (2, 1): ("FCVTMU", False),
    (3, 0): ("FCVTZS", False), (3, 1): ("FCVTZU", False),
}
_PAC_1SRC_2OP = (
    "PACIA", "PACIB", "PACDA", "PACDB",
    "AUTIA", "AUTIB", "AUTDA", "AUTDB",
)
_PAC_1SRC_1OP = (
    "PACIZA", "PACIZB", "PACDZA", "PACDZB",
    "AUTIZA", "AUTIZB", "AUTDZA", "AUTDZB",
    "XPACI", "XPACD",
)


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return val - (1 << bits) if (val & sign_bit) else val


def _decode_bitmasks(sf: bool, n_bit: int, imms: int, immr: int) -> Optional[int]:
    if not sf and n_bit == 1:
        return None
    val = (n_bit << 6) | ((~imms) & 0x3F)
    if val == 0:
        return None
    len_val = val.bit_length() - 1
    if len_val < 1:
        return None
    levels = (1 << len_val) - 1
    s_val = imms & levels
    r_val = immr & levels
    if s_val == levels:
        return None
    esize = 1 << len_val
    welem = (1 << (s_val + 1)) - 1
    mask_e = (1 << esize) - 1
    ror = ((welem >> r_val) | (welem << (esize - r_val))) & mask_e
    total_bits = 64 if sf else 32
    res = 0
    for shift in range(0, total_bits, esize):
        res |= (ror << shift)
    return res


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


def _clear_caller_saved_pages(pages: Dict[int, int]) -> None:
    for r in range(19):
        pages.pop(r, None)


class Arm64Disassembler:
    @staticmethod
    def _disassemble_simd(insn: int) -> Optional[Tuple[str, str, str]]:
        arr_int = {
            (0, 0): "8B", (1, 0): "16B",
            (0, 1): "4H", (1, 1): "8H",
            (0, 2): "2S", (1, 2): "4S",
            (1, 3): "2D",
        }
        arr_fp = {(0, 0): "2S", (1, 0): "4S", (1, 1): "2D"}

        # SIMD Three Same (integer, logic, float)
        if (insn & 0x9F200400) == 0x0E200400:
            q = (insn >> 30) & 1
            u = (insn >> 29) & 1
            size = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            op = (insn >> 11) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F

            if op == 0x03:
                arr = "16B" if q else "8B"
                logic_map = {
                    (0, 0): "AND", (0, 1): "BIC", (0, 2): "ORR", (0, 3): "ORN",
                    (1, 0): "EOR", (1, 1): "BSL", (1, 2): "BIT", (1, 3): "BIF",
                }
                mnem = logic_map.get((u, size))
                if mnem:
                    if mnem == "ORR" and rn == rm:
                        return "MOV", f"V{rd}.{arr}, V{rn}.{arr}", ""
                    return mnem, f"V{rd}.{arr}, V{rn}.{arr}, V{rm}.{arr}", ""

            int_ops = {
                (0, 0x10): "ADD", (1, 0x10): "SUB", (0, 0x13): "MUL",
                (1, 0x11): "CMEQ", (0, 0x06): "CMGT", (0, 0x07): "CMGE",
                (1, 0x06): "CMHI", (1, 0x07): "CMHS",
            }
            if (u, op) in int_ops and (q, size) in arr_int:
                if op == 0x13 and size == 3:
                    pass
                else:
                    arr = arr_int[(q, size)]
                    return int_ops[(u, op)], f"V{rd}.{arr}, V{rn}.{arr}, V{rm}.{arr}", ""

            sz = size & 1
            bit23 = (size >> 1) & 1
            fp_ops = {
                (0, 0, 0x1A): "FADD", (0, 1, 0x1A): "FSUB",
                (1, 0, 0x1B): "FMUL", (1, 0, 0x1F): "FDIV",
                (0, 0, 0x19): "FMLA", (0, 1, 0x19): "FMLS",
                (0, 0, 0x1C): "FCMEQ", (1, 0, 0x1C): "FCMGE", (1, 1, 0x1C): "FCMGT",
            }
            if (u, bit23, op) in fp_ops and (q, sz) in arr_fp:
                arr = arr_fp[(q, sz)]
                return fp_ops[(u, bit23, op)], f"V{rd}.{arr}, V{rn}.{arr}, V{rm}.{arr}", ""

        # SIMD Copy (DUP, INS, SMOV, UMOV)
        if (insn & 0x9FE08400) == 0x0E000400:
            q = (insn >> 30) & 1
            op = (insn >> 29) & 1
            imm5 = (insn >> 16) & 0x1F
            imm4 = (insn >> 11) & 0xF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if imm5:
                tz = (imm5 & -imm5).bit_length() - 1
                if tz <= 3:
                    ts = ("B", "H", "S", "D")[tz]
                    idx1 = imm5 >> (tz + 1)
                    arr = arr_int.get((q, tz))
                    if op == 0 and imm4 == 0 and arr:
                        return "DUP", f"V{rd}.{arr}, V{rn}.{ts}[{idx1}]", ""
                    if op == 0 and imm4 == 1 and arr:
                        return "DUP", f"V{rd}.{arr}, {_reg(rn, tz == 3)}", ""
                    if op == 0 and imm4 == 3 and q == 1:
                        return "INS", f"V{rd}.{ts}[{idx1}], {_reg(rn, tz == 3)}", ""
                    if op == 0 and imm4 == 5 and not (q == 1 and tz == 3) and not (q == 0 and tz == 2):
                        return "SMOV", f"{_reg(rd, q == 1)}, V{rn}.{ts}[{idx1}]", ""
                    if op == 0 and imm4 == 7 and ((q == 0 and tz < 3) or (q == 1 and tz == 3)):
                        return "UMOV", f"{_reg(rd, q == 1 and tz == 3)}, V{rn}.{ts}[{idx1}]", ""
                    if op == 1 and q == 1:
                        idx2 = imm4 >> tz
                        return "INS", f"V{rd}.{ts}[{idx1}], V{rn}.{ts}[{idx2}]", ""

        # SIMD Modified Immediate (MOVI, vector FMOV, ORR, BIC)
        if (insn & 0x9FF80400) == 0x0F000400:
            q = (insn >> 30) & 1
            op = (insn >> 29) & 1
            abc = (insn >> 16) & 0x7
            cmode = (insn >> 12) & 0xF
            defgh = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            imm8 = (abc << 5) | defgh

            if cmode == 0xE:
                if op == 0:
                    return "MOVI", f"V{rd}.{'16B' if q else '8B'}, #0x{imm8:X}", ""
                if op == 1 and q == 1:
                    val64 = 0
                    for b_i in range(8):
                        if (imm8 >> b_i) & 1:
                            val64 |= (0xFF << (b_i * 8))
                    return "MOVI", f"V{rd}.2D, #0x{val64:016X}", ""
            elif cmode == 0xF and (op == 0 or q == 1):
                arr = "2D" if op else ("4S" if q else "2S")
                return "FMOV", f"V{rd}.{arr}, #imm(0x{imm8:02X})", ""
            elif (cmode & 0x9) == 0x1:
                mnem = "BIC" if op else "ORR"
                arr = "4S" if q else "2S"
                sh = ((cmode >> 1) & 0x3) * 8
                sh_s = f", LSL #{sh}" if sh else ""
                return mnem, f"V{rd}.{arr}, #0x{imm8:X}{sh_s}", ""
            elif (cmode & 0x8) == 0 and op == 0:
                arr = "4S" if q else "2S"
                sh = ((cmode >> 1) & 0x3) * 8
                sh_s = f", LSL #{sh}" if sh else ""
                return "MOVI", f"V{rd}.{arr}, #0x{imm8:X}{sh_s}", ""

        # SIMD Two-Register Miscellaneous (CNT, NOT, REV, ABS, NEG, FABS, FNEG, FSQRT)
        if (insn & 0x9F3E0C00) == 0x0E200800:
            q = (insn >> 30) & 1
            u = (insn >> 29) & 1
            size = (insn >> 22) & 0x3
            op = (insn >> 12) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            arr = arr_int.get((q, size))
            if arr:
                if op == 0x05 and size == 0:
                    return ("NOT" if u else "CNT"), f"V{rd}.{arr}, V{rn}.{arr}", ""
                if op == 0x00 and u == 0 and size in (0, 1, 2):
                    return "REV64", f"V{rd}.{arr}, V{rn}.{arr}", ""
                if op == 0x00 and u == 1 and size in (0, 1):
                    return "REV32", f"V{rd}.{arr}, V{rn}.{arr}", ""
                if op == 0x01 and u == 0 and size == 0:
                    return "REV16", f"V{rd}.{arr}, V{rn}.{arr}", ""
                if op == 0x0B:
                    return ("NEG" if u else "ABS"), f"V{rd}.{arr}, V{rn}.{arr}", ""
            sz = size & 1
            bit23 = (size >> 1) & 1
            if (q, sz) in arr_fp:
                farr = arr_fp[(q, sz)]
                if (u, bit23, op) == (0, 1, 0x0F):
                    return "FABS", f"V{rd}.{farr}, V{rn}.{farr}", ""
                if (u, bit23, op) == (1, 1, 0x0F):
                    return "FNEG", f"V{rd}.{farr}, V{rn}.{farr}", ""
                if (u, bit23, op) == (1, 1, 0x1F):
                    return "FSQRT", f"V{rd}.{farr}, V{rn}.{farr}", ""

        return None

    @staticmethod
    def disassemble_one(
        insn: int,
        va: int,
        adrp_pages: Optional[Dict[int, int]] = None,
        va_annotations: Optional[Dict[int, str]] = None,
    ) -> Tuple[str, str, str]:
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
        if (insn & 0xFFFFF0FF) == 0xD503309F:
            return "DSB", f"#0x{(insn >> 8) & 0xF:X}", ""
        if (insn & 0xFFFFF0FF) == 0xD50330BF:
            return "DMB", f"#0x{(insn >> 8) & 0xF:X}", ""
        if (insn & 0xFFFFF0FF) == 0xD50330DF:
            return "ISB", "", ""
        if (insn & 0xFFFFFFE0) == 0xD53BD060:
            rd = insn & 0x1F
            pages.pop(rd, None)
            return "MRS", f"{_reg(rd, True)}, TPIDRRO_EL0", ""
        if (insn & 0xFFFFFFE0) == 0xD53BD040:
            rd = insn & 0x1F
            pages.pop(rd, None)
            return "MRS", f"{_reg(rd, True)}, TPIDR_EL0", ""
        if insn == 0xD65F0FFF:
            pages.clear()
            return "RETAB", "", ""
        if insn == 0xD65F0BFF:
            pages.clear()
            return "RETAA", "", ""
        if (insn & 0xFFFFFC1F) == 0xD65F0000:
            rn = (insn >> 5) & 0x1F
            pages.clear()
            return "RET", ("" if rn == 30 else _reg(rn, True)), ""
        if (insn & 0xFFFFFC1F) == 0xD61F0000:
            rn = (insn >> 5) & 0x1F
            pages.clear()
            return "BR", _reg(rn, True), ""
        if (insn & 0xFFFFFC1F) == 0xD63F0000:
            rn = (insn >> 5) & 0x1F
            _clear_caller_saved_pages(pages)
            return "BLR", _reg(rn, True), ""
        if (insn & 0xFFFFFBFF) == 0xD61F081F:
            rn = (insn >> 5) & 0x1F
            mnem = "BRABZ" if ((insn >> 10) & 1) else "BRAAZ"
            pages.clear()
            return mnem, _reg(rn, True), ""
        if (insn & 0xFFFFFBFF) == 0xD63F081F:
            rn = (insn >> 5) & 0x1F
            mnem = "BLRABZ" if ((insn >> 10) & 1) else "BLRAAZ"
            _clear_caller_saved_pages(pages)
            return mnem, _reg(rn, True), ""
        if (insn & 0xFFFFF800) == 0xD71F0800:
            rn = (insn >> 5) & 0x1F
            rm = insn & 0x1F
            mnem = "BRAB" if ((insn >> 10) & 1) else "BRAA"
            pages.clear()
            return mnem, f"{_reg(rn, True)}, {_reg(rm, True, zr=False)}", ""
        if (insn & 0xFFFFF800) == 0xD73F0800:
            rn = (insn >> 5) & 0x1F
            rm = insn & 0x1F
            mnem = "BLRAB" if ((insn >> 10) & 1) else "BLRAA"
            _clear_caller_saved_pages(pages)
            return mnem, f"{_reg(rn, True)}, {_reg(rm, True, zr=False)}", ""
        if (insn & 0xFFFF0000) == 0xDAC10000:
            opc = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if opc < 8:
                pages.pop(rd, None)
                return _PAC_1SRC_2OP[opc], f"{_reg(rd, True)}, {_reg(rn, True, zr=False)}", ""
            if 8 <= opc <= 17 and rn == 31:
                pages.pop(rd, None)
                return _PAC_1SRC_1OP[opc - 8], _reg(rd, True), ""
        if (insn & 0xFFE0001F) == 0xD4200000:
            imm16 = (insn >> 5) & 0xFFFF
            return "BRK", f"#0x{imm16:X}", ""
        if (insn & 0xFFE0001F) == 0xD4000001:
            imm16 = (insn >> 5) & 0xFFFF
            return "SVC", f"#0x{imm16:X}", ""

        if (insn & 0x7C000000) == 0x14000000:
            op = (insn >> 31) & 1
            imm26 = _sign_extend(insn & 0x03FFFFFF, 26) << 2
            target = va + imm26
            mnem = "BL" if op else "B"
            if op:
                _clear_caller_saved_pages(pages)
            else:
                pages.clear()
            cmt = ann.get(target, "")
            return mnem, f"0x{target:X}", cmt

        if (insn & 0xFF000010) == 0x54000000:
            cond = insn & 0xF
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            target = va + imm19
            cmt = ann.get(target, "")
            return f"B.{_CONDS[cond]}", f"0x{target:X}", cmt

        if (insn & 0x7E000000) == 0x34000000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 24) & 1
            rt = insn & 0x1F
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            target = va + imm19
            mnem = "CBNZ" if op else "CBZ"
            cmt = ann.get(target, "")
            return mnem, f"{_reg(rt, sf)}, 0x{target:X}", cmt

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

        if (insn & 0x1F800000) == 0x12000000:
            sf = bool((insn >> 31) & 1)
            opc = (insn >> 29) & 0x3
            n_bit = (insn >> 22) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            imm_val = _decode_bitmasks(sf, n_bit, imms, immr)
            if imm_val is not None:
                pages.pop(rd, None)
                if opc == 1 and rn == 31:
                    return "MOV", f"{_reg(rd, sf, zr=False)}, #0x{imm_val:X}", ""
                if opc == 3 and rd == 31:
                    return "TST", f"{_reg(rn, sf)}, #0x{imm_val:X}", ""
                mnem = ("AND", "ORR", "EOR", "ANDS")[opc]
                return mnem, f"{_reg(rd, sf, zr=(opc == 3))}, {_reg(rn, sf)}, #0x{imm_val:X}", ""

        if (insn & 0x1F800000) == 0x13000000:
            sf = bool((insn >> 31) & 1)
            opc = (insn >> 29) & 0x3
            n_bit = (insn >> 22) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            if opc in (0, 1, 2) and n_bit == (1 if sf else 0) and immr < width and imms < width:
                pages.pop(rd, None)
                if opc == 2:
                    if imms == width - 1:
                        return "LSR", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}", ""
                    if imms + 1 == immr:
                        return "LSL", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{width - immr}", ""
                    if immr == 0 and imms == 7:
                        return "UXTB", f"{_reg(rd, sf)}, {_reg(rn, False)}", ""
                    if immr == 0 and imms == 15:
                        return "UXTH", f"{_reg(rd, sf)}, {_reg(rn, False)}", ""
                    if imms >= immr:
                        return "UBFX", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}, #{imms - immr + 1}", ""
                    return "UBFM", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}, #{imms}", ""
                elif opc == 0:
                    if imms == width - 1:
                        return "ASR", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}", ""
                    if immr == 0 and imms == 7:
                        return "SXTB", f"{_reg(rd, sf)}, {_reg(rn, False)}", ""
                    if immr == 0 and imms == 15:
                        return "SXTH", f"{_reg(rd, sf)}, {_reg(rn, False)}", ""
                    if sf and immr == 0 and imms == 31:
                        return "SXTW", f"{_reg(rd, True)}, {_reg(rn, False)}", ""
                    if imms >= immr:
                        return "SBFX", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}, #{imms - immr + 1}", ""
                    return "SBFM", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}, #{imms}", ""
                else:
                    if imms < immr:
                        lsb = (width - immr) % width
                        w_bits = imms + 1
                        return "BFI", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{lsb}, #{w_bits}", ""
                    return "BFXIL", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{immr}, #{imms - immr + 1}", ""

        if (insn & 0x7FA00000) == 0x13800000:
            sf = bool((insn >> 31) & 1)
            n_bit = (insn >> 22) & 1
            rm = (insn >> 16) & 0x1F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            if n_bit == (1 if sf else 0) and imms < width:
                pages.pop(rd, None)
                if rn == rm:
                    return "ROR", f"{_reg(rd, sf)}, {_reg(rn, sf)}, #{imms}", ""
                return "EXTR", f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}, #{imms}", ""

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

        if (insn & 0x1FE00000) == 0x0B200000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 30) & 1
            s_flag = (insn >> 29) & 1
            rm = (insn >> 16) & 0x1F
            option = (insn >> 13) & 0x7
            imm3 = (insn >> 10) & 0x7
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if imm3 <= 4:
                pages.pop(rd, None)
                rm_64 = (option in (3, 7))
                is_lsl = (option == 3 if sf else option == 2) and (rn == 31 or (rd == 31 and s_flag == 0))
                if is_lsl:
                    ext_part = f", LSL #{imm3}" if imm3 else ""
                else:
                    ext_part = f", {_EXTENDS[option]}" + (f" #{imm3}" if imm3 else "")
                if s_flag == 1 and rd == 31:
                    mnem = "CMP" if op else "CMN"
                    return mnem, f"{_reg(rn, sf, zr=False)}, {_reg(rm, rm_64)}{ext_part}", ""
                mnem = ("SUBS" if s_flag else "SUB") if op else ("ADDS" if s_flag else "ADD")
                return mnem, f"{_reg(rd, sf, zr=(s_flag == 1))}, {_reg(rn, sf, zr=False)}, {_reg(rm, rm_64)}{ext_part}", ""

        if (insn & 0x7FFF0000) == 0x5AC00000:
            sf = bool((insn >> 31) & 1)
            opc = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            bit_ops = {
                0: "RBIT",
                1: "REV16",
                2: "REV32" if sf else "REV",
                4: "CLZ",
                5: "CLS",
            }
            if sf and opc == 3:
                pages.pop(rd, None)
                return "REV", f"{_reg(rd, True)}, {_reg(rn, True)}", ""
            if opc in bit_ops:
                pages.pop(rd, None)
                return bit_ops[opc], f"{_reg(rd, sf)}, {_reg(rn, sf)}", ""

        if (insn & 0x7FE0F800) == 0x1AC00800:
            sf = bool((insn >> 31) & 1)
            rm = (insn >> 16) & 0x1F
            is_signed = (insn >> 10) & 1
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            pages.pop(rd, None)
            mnem = "SDIV" if is_signed else "UDIV"
            return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}", ""

        if (insn & 0x7FE0F000) == 0x1AC02000:
            sf = bool((insn >> 31) & 1)
            rm = (insn >> 16) & 0x1F
            shift_op = (insn >> 10) & 0x3
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            pages.pop(rd, None)
            return _SHIFTS[shift_op], f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}", ""

        if (insn & 0x7F000000) == 0x1B000000:
            sf = bool((insn >> 31) & 1)
            op31 = (insn >> 21) & 0x7
            rm = (insn >> 16) & 0x1F
            o0 = (insn >> 15) & 1
            ra = (insn >> 10) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if op31 == 0:
                pages.pop(rd, None)
                if ra == 31:
                    mnem = "MNEG" if o0 else "MUL"
                    return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}", ""
                mnem = "MSUB" if o0 else "MADD"
                return mnem, f"{_reg(rd, sf)}, {_reg(rn, sf)}, {_reg(rm, sf)}, {_reg(ra, sf)}", ""
            if sf and op31 in (1, 5):
                pages.pop(rd, None)
                is_u = (op31 == 5)
                if ra == 31:
                    mnem = ("UMNEGL" if o0 else "UMULL") if is_u else ("SMNEGL" if o0 else "SMULL")
                    return mnem, f"{_reg(rd, True)}, {_reg(rn, False)}, {_reg(rm, False)}", ""
                mnem = ("UMSUBL" if o0 else "UMADDL") if is_u else ("SMSUBL" if o0 else "SMADDL")
                return mnem, f"{_reg(rd, True)}, {_reg(rn, False)}, {_reg(rm, False)}, {_reg(ra, True)}", ""
            if sf and op31 in (2, 6) and o0 == 0 and ra == 31:
                pages.pop(rd, None)
                mnem = "UMULH" if op31 == 6 else "SMULH"
                return mnem, f"{_reg(rd, True)}, {_reg(rn, True)}, {_reg(rm, True)}", ""

        if (insn & 0x3FE00410) == 0x3A400000:
            sf = bool((insn >> 31) & 1)
            op = (insn >> 30) & 1
            rm_or_imm = (insn >> 16) & 0x1F
            cond = (insn >> 12) & 0xF
            is_imm = (insn >> 11) & 1
            rn = (insn >> 5) & 0x1F
            nzcv = insn & 0xF
            mnem = "CCMP" if op else "CCMN"
            op2 = f"#0x{rm_or_imm:X}" if is_imm else _reg(rm_or_imm, sf)
            return mnem, f"{_reg(rn, sf)}, {op2}, #0x{nzcv:X}, {_CONDS[cond]}", ""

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

        if (insn & 0x7F3EFC00) == 0x1E260000:
            sf = bool((insn >> 31) & 1)
            ftype = (insn >> 22) & 0x3
            to_fp = (insn >> 16) & 1
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1):
                v_sz = 2 if ftype == 0 else 3
                if to_fp:
                    return "FMOV", f"{_vreg(rd, v_sz)}, {_reg(rn, sf)}", ""
                pages.pop(rd, None)
                return "FMOV", f"{_reg(rd, sf)}, {_vreg(rn, v_sz)}", ""

        if (insn & 0x7F20FC00) == 0x1E200000:
            sf = bool((insn >> 31) & 1)
            ftype = (insn >> 22) & 0x3
            rmode = (insn >> 19) & 0x3
            opcode = (insn >> 16) & 0x7
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3) and (rmode, opcode) in _FP_INT_CONV_OPS:
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                mnem, int_to_fp = _FP_INT_CONV_OPS[(rmode, opcode)]
                if int_to_fp:
                    return mnem, f"{_vreg(rd, v_sz)}, {_reg(rn, sf)}", ""
                pages.pop(rd, None)
                return mnem, f"{_reg(rd, sf)}, {_vreg(rn, v_sz)}", ""

        if (insn & 0xFF3FFC00) == 0x1E204000:
            ftype = (insn >> 22) & 0x3
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3):
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                return "FMOV", f"{_vreg(rd, v_sz)}, {_vreg(rn, v_sz)}", ""

        if (insn & 0xFF207C00) == 0x1E204000:
            ftype = (insn >> 22) & 0x3
            opc = (insn >> 15) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3):
                v_map = {0: 2, 1: 3, 3: 1}
                v_sz = v_map[ftype]
                if opc in (4, 5, 7) and (opc & 0x3) != ftype:
                    dst_sz = v_map[opc & 0x3]
                    return "FCVT", f"{_vreg(rd, dst_sz)}, {_vreg(rn, v_sz)}", ""
                if opc in _FP_1SRC_OPS:
                    return _FP_1SRC_OPS[opc], f"{_vreg(rd, v_sz)}, {_vreg(rn, v_sz)}", ""

        if (insn & 0xFF201FE0) == 0x1E201000:
            ftype = (insn >> 22) & 0x3
            imm8 = (insn >> 13) & 0xFF
            rd = insn & 0x1F
            if ftype in (0, 1, 3):
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                sign = -1.0 if (imm8 >> 7) & 1 else 1.0
                b = (imm8 >> 6) & 1
                exp = (4 if b == 0 else 0) + ((imm8 >> 4) & 0x3) - 3
                val = sign * (1.0 + (imm8 & 0xF) / 16.0) * (2.0 ** exp)
                return "FMOV", f"{_vreg(rd, v_sz)}, #{val:g}", ""

        if (insn & 0xFF20FC07) == 0x1E202000:
            ftype = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            rn = (insn >> 5) & 0x1F
            op_zero = (insn >> 3) & 1
            if ftype in (0, 1, 3):
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                rhs = "#0.0" if op_zero else _vreg(rm, v_sz)
                return "FCMP", f"{_vreg(rn, v_sz)}, {rhs}", ""

        if (insn & 0xFF200C00) == 0x1E200800:
            ftype = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            opc = (insn >> 12) & 0xF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3) and opc in _FP_2SRC_OPS:
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                return _FP_2SRC_OPS[opc], f"{_vreg(rd, v_sz)}, {_vreg(rn, v_sz)}, {_vreg(rm, v_sz)}", ""

        if (insn & 0xFF200C00) == 0x1E200C00:
            ftype = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            cond = (insn >> 12) & 0xF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3):
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                return "FCSEL", f"{_vreg(rd, v_sz)}, {_vreg(rn, v_sz)}, {_vreg(rm, v_sz)}, {_CONDS[cond]}", ""

        if (insn & 0xFF000000) == 0x1F000000:
            ftype = (insn >> 22) & 0x3
            o1 = (insn >> 21) & 1
            rm = (insn >> 16) & 0x1F
            o0 = (insn >> 15) & 1
            ra = (insn >> 10) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if ftype in (0, 1, 3):
                v_sz = {0: 2, 1: 3, 3: 1}[ftype]
                mnem = ("FNMSUB" if o0 else "FNMADD") if o1 else ("FMSUB" if o0 else "FMADD")
                return mnem, f"{_vreg(rd, v_sz)}, {_vreg(rn, v_sz)}, {_vreg(rm, v_sz)}, {_vreg(ra, v_sz)}", ""

        if (insn & 0x3C000000) == 0x28000000:
            opc = (insn >> 30) & 0x3
            mode = (insn >> 23) & 0x7
            l_flag = (insn >> 22) & 1
            if opc in (0, 1, 2) and mode in (0, 1, 2, 3):
                if mode == 0 and opc == 1:
                    pass
                else:
                    is_64 = (opc == 2)
                    scale = 8 if opc in (1, 2) else 4
                    imm7 = _sign_extend((insn >> 15) & 0x7F, 7) * scale
                    rt2 = (insn >> 10) & 0x1F
                    rn = (insn >> 5) & 0x1F
                    rt = insn & 0x1F
                    if l_flag:
                        pages.pop(rt, None)
                        pages.pop(rt2, None)
                    if mode in (1, 3):
                        pages.pop(rn, None)
                    if mode == 0:
                        mnem = "LDNP" if l_flag else "STNP"
                    else:
                        mnem = "LDPSW" if (l_flag and opc == 1) else ("LDP" if l_flag else "STP")
                    reg_64 = True if (opc == 1) else is_64
                    return mnem, f"{_reg(rt, reg_64)}, {_reg(rt2, reg_64)}, {_format_mem_pair(rn, imm7, mode)}", ""

        if (insn & 0x3C000000) == 0x2C000000:
            opc = (insn >> 30) & 0x3
            mode = (insn >> 23) & 0x7
            l_flag = (insn >> 22) & 1
            if opc in (0, 1, 2) and mode in (0, 1, 2, 3):
                v_sz = opc + 2
                scale = 4 << opc
                imm7 = _sign_extend((insn >> 15) & 0x7F, 7) * scale
                rt2 = (insn >> 10) & 0x1F
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                if mode in (1, 3):
                    pages.pop(rn, None)
                if mode == 0:
                    mnem = "LDNP" if l_flag else "STNP"
                else:
                    mnem = "LDP" if l_flag else "STP"
                return mnem, f"{_vreg(rt, v_sz)}, {_vreg(rt2, v_sz)}, {_format_mem_pair(rn, imm7, mode)}", ""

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
                    if rn in pages:
                        resolved = pages[rn] + imm12
                        if size == 3 or (size == 2 and opc == 2):
                            cmt = ann.get(resolved, f"@0x{resolved:X}")
                        elif resolved in ann:
                            cmt = ann[resolved]
                    pages.pop(rt, None)
                base = _reg(rn, True, zr=False)
                mem = f"[{base}]" if imm12 == 0 else f"[{base}, #0x{imm12:X}]"
                return mnem, f"{_reg(rt, is_64)}, {mem}", cmt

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

        if (insn & 0x3B200C00) == 0x38200800:
            size = (insn >> 30) & 0x3
            is_fp = bool((insn >> 26) & 1)
            opc = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            option = (insn >> 13) & 0x7
            s_bit = (insn >> 12) & 1
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if option in (2, 3, 6, 7):
                rm_64 = option in (3, 7)
                ext_name = _EXTENDS[option]
                if not is_fp:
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
                        if opc != 0:
                            pages.pop(rt, None)
                        shift = size if s_bit else 0
                        if option == 3:
                            idx_s = f"{_reg(rm, True)}, LSL #{shift}" if shift else _reg(rm, True)
                        else:
                            idx_s = f"{_reg(rm, rm_64)}, {ext_name} #{shift}" if shift else f"{_reg(rm, rm_64)}, {ext_name}"
                        return mnem, f"{_reg(rt, is_64)}, [{_reg(rn, True, zr=False)}, {idx_s}]", ""
                elif opc in (0, 1) or (size == 0 and opc in (2, 3)):
                    v_sz = 4 if (opc >= 2 and size == 0) else size
                    scale = 4 if v_sz == 4 else size
                    shift = scale if s_bit else 0
                    mnem = "LDR" if (opc & 1) else "STR"
                    if option == 3:
                        idx_s = f"{_reg(rm, True)}, LSL #{shift}" if shift else _reg(rm, True)
                    else:
                        idx_s = f"{_reg(rm, rm_64)}, {ext_name} #{shift}" if shift else f"{_reg(rm, rm_64)}, {ext_name}"
                    return mnem, f"{_vreg(rt, v_sz)}, [{_reg(rn, True, zr=False)}, {idx_s}]", ""

        if (insn & 0x3B200000) == 0x38000000:
            size = (insn >> 30) & 0x3
            is_fp = bool((insn >> 26) & 1)
            opc = (insn >> 22) & 0x3
            op2 = (insn >> 10) & 0x3
            simm9 = _sign_extend((insn >> 12) & 0x1FF, 9)
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            if op2 in (0, 1, 3):
                unscaled = (op2 == 0)
                base = _reg(rn, True, zr=False)
                if op2 == 1:
                    mem = f"[{base}], #{_fmt_simm(simm9)}"
                elif op2 == 3:
                    mem = f"[{base}, #{_fmt_simm(simm9)}]!"
                elif simm9 == 0:
                    mem = f"[{base}]"
                else:
                    mem = f"[{base}, #{_fmt_simm(simm9)}]"

                if not is_fp:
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
                        if op2 in (1, 3):
                            pages.pop(rn, None)
                        return mnem, f"{_reg(rt, is_64)}, {mem}", ""
                elif opc in (0, 1) or (size == 0 and opc in (2, 3)):
                    v_sz = 4 if (opc >= 2 and size == 0) else size
                    is_load = (opc & 1) == 1
                    mnem = ("LDUR" if unscaled else "LDR") if is_load else ("STUR" if unscaled else "STR")
                    if op2 in (1, 3):
                        pages.pop(rn, None)
                    return mnem, f"{_vreg(rt, v_sz)}, {mem}", ""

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

        if (insn & 0x3F000000) == 0x1C000000:
            opc = (insn >> 30) & 0x3
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            rt = insn & 0x1F
            target = va + imm19
            if opc in (0, 1, 2):
                return "LDR", f"{_vreg(rt, opc + 2)}, 0x{target:X}", ann.get(target, "")

        simd = Arm64Disassembler._disassemble_simd(insn)
        if simd is not None:
            return simd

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
