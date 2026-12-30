# -*- coding: utf-8 -*-
import html
import json
import math
import os
import re
import struct
from typing import Any, Dict, List, Optional, Set, Tuple

from utils import color_print, WORKSPACE_DIR

_COND_TO_C = {
    "EQ": "==", "NE": "!=", "LT": "<", "LE": "<=", "GT": ">", "GE": ">=",
    "CC": "<u", "LO": "<u", "CS": ">=u", "HS": ">=u", "HI": ">u", "LS": "<=u",
    "MI": "<0", "PL": ">=0",
}

_FLOAT_HINT_WORDS = (
    "duration", "delay", "alpha", "scale", "width", "height", "inset",
    "offset", "spacing", "progress", "time", "angle", "radius", "float",
    "size", "ratio", "speed", "interval",
)

_OBJC_RET_TYPES = {
    "view": "UIView *", "superview": "UIView *", "window": "UIWindow *",
    "navigationController": "UINavigationController *", "navigationBar": "UINavigationBar *",
    "navigationItem": "UINavigationItem *", "tabBarController": "UITabBarController *",
    "toolbar": "UIToolbar *", "delegate": "id", "dataSource": "id",
    "background": "UIColor *", "backgroundColor": "UIColor *", "tintColor": "UIColor *",
    "titleColor": "UIColor *", "image": "UIImage *", "imageNamed:": "UIImage *",
    "systemVersion": "NSString *", "stringWithFormat:": "NSString *",
    "description": "NSString *", "title": "NSString *", "text": "NSString *",
    "currentDevice": "UIDevice *", "defaultManager": "NSFileManager *",
    "sharedApplication": "UIApplication *", "standardUserDefaults": "NSUserDefaults *",
    "mainBundle": "NSBundle *", "defaultCenter": "NSNotificationCenter *",
    "frame": "CGRect", "bounds": "CGRect", "frameForPagingScrollView": "CGRect",
    "frameForToolbarAtOrientation:": "CGRect", "contentSizeForPagingScrollView": "CGSize",
    "size": "CGSize", "intrinsicContentSize": "CGSize",
    "isNavigationBarHidden": "BOOL", "respondsToSelector:": "BOOL",
    "displayNavArrows": "BOOL", "displayActionButton": "BOOL",
    "isAnimating": "BOOL", "isHidden": "BOOL", "enableGrid": "BOOL",
    "barStyle": "NSInteger", "compare:options:": "NSInteger", "count": "NSUInteger",
}

_FP_STRUCT_4_SETTERS = (
    "initwithframe:", "setframe:", "setbounds:",
    "setcontentinset:", "setscrollindicatorinsets:",
)
_FP_STRUCT_2_SETTERS = (
    "setcontentsize:", "setcontentoffset:", "setcenter:",
)


def _norm_x(reg: str) -> str:
    r = reg.strip().upper()
    if r.startswith("W") and r[1:].isdigit():
        return "X" + r[1:]
    if r == "WZR":
        return "XZR"
    if r == "WSP":
        return "SP"
    return r


def _is_ssa_trackable(reg: str) -> bool:
    r = _norm_x(reg)
    if r == "FLAGS":
        return True
    if r.startswith("X") and r[1:].isdigit() and 0 <= int(r[1:]) <= 30:
        return True
    if r.startswith(("D", "S")) and r[1:].isdigit() and 0 <= int(r[1:]) <= 31:
        return True
    return False


def _is_gpr(reg: str) -> bool:
    r = _norm_x(reg)
    return r.startswith("X") and r[1:].isdigit() and 0 <= int(r[1:]) <= 30


def _paren(expr: str) -> str:
    s = expr.strip()
    if not s:
        return s
    if (s.startswith("(") and s.endswith(")")) or (s.startswith("[") and s.endswith("]")):
        return s
    if " " in s or any(op in s for op in ("+", "-", "*", "/", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "?")):
        return f"({s})"
    return s


def _try_inline_ascii(val: int) -> Optional[str]:
    if val <= 0xFFFF:
        return None
    try:
        raw = (val & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little").rstrip(b"\x00")
        if len(raw) >= 3 and all(32 <= b <= 126 for b in raw):
            return raw.decode("ascii")
    except Exception:
        pass
    return None


def _clean_selector_expr(sel: str) -> str:
    if sel.startswith('@selector("') and sel.endswith('")'):
        return sel[11:-2]
    return sel


def _decode_objc_type(enc: str) -> Optional[str]:
    if not enc:
        return None
    if enc.startswith('@"') and enc.endswith('"') and len(enc) > 3:
        return f"{enc[2:-1]} *"
    tmap = {
        "@": "id", "#": "Class", ":": "SEL", "B": "BOOL", "c": "char",
        "i": "int32_t", "s": "int16_t", "q": "int64_t",
        "I": "uint32_t", "Q": "uint64_t", "f": "float", "d": "double", "v": "void",
    }
    if enc in tmap:
        return tmap[enc]
    if enc.startswith("{") and "=" in enc:
        return enc[1:enc.index("=")]
    return None


def _extract_regs_from_text(text: str) -> List[str]:
    seen = []
    for tok in re.findall(r"\b(?:[XW]\d{1,2}|SP|WSP)\b", text.upper()):
        nx = _norm_x(tok)
        if nx not in seen and nx not in ("XZR", "SP"):
            seen.append(nx)
    return seen


def _analyze_stack_frame(blocks) -> int:
    if not blocks:
        return 0
    frame_size = 0
    for ins in blocks[0].insns[:16]:
        m, ops = ins["mnemonic"], ins["operands"]
        if m == "SUB" and ops.upper().startswith("SP, SP, #"):
            try:
                frame_size = max(frame_size, int(ops.split("#", 1)[1], 0))
            except ValueError:
                pass
        elif m in ("STP", "STR") and "[SP, #-" in ops.upper():
            try:
                part = ops.split("#-", 1)[1].split("]", 1)[0]
                frame_size += int(part, 0)
            except ValueError:
                pass
    return frame_size


def _format_mem_operand(mem_str: str, reg_fn, frame_size: int) -> Tuple[str, List[str]]:
    s = mem_str.strip()
    uses = _extract_regs_from_text(s)
    if s.startswith("[") and "]" in s:
        inner = s[1:s.index("]")]
        parts = [p.strip() for p in inner.split(",")]
        b_raw = parts[0].upper()
        if len(parts) == 2 and parts[1].startswith("#"):
            try:
                off = int(parts[1].lstrip("#"), 0)
                if b_raw in ("SP", "WSP") and frame_size > 0 and 0 <= off < frame_size:
                    return f"var_{off:X}", []
                if b_raw == "X29" and off < 0:
                    return f"fp_var_{-off:X}", []
            except ValueError:
                pass

        base = reg_fn(parts[0])
        if len(parts) == 1:
            return f"*({base})", uses
        if len(parts) == 2:
            off_s = parts[1].lstrip("#") if parts[1].startswith("#") else reg_fn(parts[1])
            if isinstance(off_s, str) and off_s.startswith("ivar:"):
                iv_name = off_s.split("->", 1)[1] if "->" in off_s else off_s[5:]
                return f"{base}->{iv_name}", uses
            if isinstance(off_s, str) and off_s.startswith("-"):
                return f"*({base} - {off_s[1:]})", uses
            return f"*({base} + {off_s})", uses
        idx_s = parts[1].lstrip("#") if parts[1].startswith("#") else reg_fn(parts[1])
        return f"*({base} + ({idx_s} {parts[2]}))", uses
    return f"*({s})", uses


def _cond_to_expr(cond: str, flags_expr: Optional[Tuple[str, str]]) -> str:
    if not flags_expr:
        return f"cond({cond})"
    lhs, rhs = flags_expr
    op = _COND_TO_C.get(cond, cond)
    if op == "<0":
        return f"((int64_t){_paren(lhs)} < 0)"
    if op == ">=0":
        return f"((int64_t){_paren(lhs)} >= 0)"
    if op.endswith("u"):
        return f"((uint64_t){lhs} {op[:-1]} (uint64_t){rhs})"
    return f"{lhs} {op} {rhs}"


class _IRStmt:
    __slots__ = (
        "idx", "va", "kind", "dst", "ssa_dst", "uses", "ssa_uses",
        "side_effect", "mem_read", "is_ivar", "expr_fn", "const_val", "inferred_type",
        "target_va", "fall_va", "cond", "inlined", "dead", "raw_ins", "dep_epochs"
    )

    def __init__(self, va: int, kind: str, dst: Optional[str] = None,
                 uses: Optional[List[str]] = None, side_effect: bool = False,
                 mem_read: bool = False, is_ivar: bool = False, expr_fn=None,
                 const_val: Optional[int] = None, inferred_type: Optional[str] = None,
                 target_va: Optional[int] = None, fall_va: Optional[int] = None,
                 cond: Optional[str] = None, raw_ins: Optional[Dict[str, Any]] = None):
        self.idx = 0
        self.va = va
        self.kind = kind
        self.dst = _norm_x(dst) if dst and dst != "FLAGS" else dst
        self.ssa_dst: Optional[str] = None
        self.uses = [_norm_x(u) if u != "FLAGS" else "FLAGS" for u in (uses or [])]
        self.ssa_uses: Dict[str, str] = {}
        self.side_effect = side_effect
        self.mem_read = mem_read
        self.is_ivar = is_ivar
        self.expr_fn = expr_fn
        self.const_val = const_val
        self.inferred_type = inferred_type
        self.target_va = target_va
        self.fall_va = fall_va
        self.cond = cond
        self.inlined = False
        self.dead = False
        self.raw_ins = raw_ins
        self.dep_epochs: Dict[str, int] = {}


def _lift_block_to_ir(bb, frame_size: int, hide_arc: bool = True,
                      ivar_types: Optional[Dict[str, str]] = None,
                      func_ret_types: Optional[Dict[int, str]] = None,
                      jump_table: Optional[Tuple[str, Dict[int, List[int]], Optional[int]]] = None,
                      internal_targets: Optional[Set[int]] = None) -> List[_IRStmt]:
    stmts: List[_IRStmt] = []
    const_tracker: Dict[str, int] = {}
    written_since_call: Set[str] = set()
    pending_fp_ret: List[str] = []
    last_call_pending: bool = False
    iv_types = ivar_types or {}
    fn_ret_types = func_ret_types or {}
    internal_set = internal_targets or set()

    def _mark_w(reg: str) -> None:
        nonlocal last_call_pending
        nr = _norm_x(reg)
        written_since_call.add(nr)
        if nr in ("D0", "D1", "D2", "D3", "S0", "S1", "S2", "S3"):
            pending_fp_ret.clear()
            last_call_pending = False

    for ins in bb.insns:
        va = ins["va"]
        m, ops, cmt = ins["mnemonic"], ins["operands"], ins["comment"]
        parts = [p.strip() for p in ops.split(",")] if ops else []

        if m in ("NOP", "PACIBSP", "PACIASP", "AUTIBSP", "AUTIASP", "BTI"):
            continue

        elif m == "ADRP" and len(parts) >= 2:
            rd = parts[0]
            p_str = parts[1]
            _mark_w(rd)
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=[],
                expr_fn=lambda _r, ps=p_str: f"page({ps})", raw_ins=ins
            ))
            const_tracker.pop(_norm_x(rd), None)

        elif m == "ADR" and len(parts) >= 2:
            rd = parts[0]
            val = cmt if cmt else parts[1]
            _mark_w(rd)
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=[],
                expr_fn=lambda _r, v=val: v, raw_ins=ins
            ))
            const_tracker.pop(_norm_x(rd), None)

        elif m == "MOV" and len(parts) >= 2:
            rd, src = parts[0], parts[1]
            if _norm_x(rd) == "SP" or (_norm_x(rd) == "X29" and _norm_x(src) == "SP"):
                continue
            _mark_w(rd)
            if src.startswith("#"):
                iv = int(src.lstrip("#"), 0)
                val_s = cmt if cmt else src.lstrip("#")
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], const_val=iv,
                    expr_fn=lambda _r, v=val_s: v, raw_ins=ins
                ))
                const_tracker[_norm_x(rd)] = iv
            elif _norm_x(src) in ("XZR", "SP"):
                val_s = "0" if _norm_x(src) == "XZR" else "sp"
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[],
                    expr_fn=lambda _r, v=val_s: v, raw_ins=ins
                ))
                const_tracker.pop(_norm_x(rd), None)
            else:
                stmts.append(_IRStmt(
                    va, "copy", dst=rd, uses=[src],
                    expr_fn=lambda r, s=src: r(s), raw_ins=ins
                ))
                if _norm_x(src) in const_tracker:
                    const_tracker[_norm_x(rd)] = const_tracker[_norm_x(src)]
                else:
                    const_tracker.pop(_norm_x(rd), None)

        elif m == "MOVZ" and len(parts) >= 2:
            rd = parts[0]
            _mark_w(rd)
            imm_v = int(parts[1].lstrip("#"), 0)
            sh = int(parts[2].split("#")[1], 0) if (len(parts) >= 3 and "#" in parts[2]) else 0
            cv = imm_v << sh
            const_tracker[_norm_x(rd)] = cv
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=[], const_val=cv,
                expr_fn=lambda _r, v=cv: f"0x{v:X}", raw_ins=ins
            ))

        elif m == "MOVN" and len(parts) >= 2:
            rd = parts[0]
            _mark_w(rd)
            cv = int(cmt, 0) if cmt else ~int(parts[1].lstrip("#"), 0)
            const_tracker[_norm_x(rd)] = cv
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=[], const_val=cv,
                expr_fn=lambda _r, v=cv: str(v), raw_ins=ins
            ))

        elif m == "MOVK" and len(parts) >= 2:
            rd = parts[0]
            _mark_w(rd)
            imm_v = int(parts[1].lstrip("#"), 0)
            sh = int(parts[2].split("#")[1], 0) if (len(parts) >= 3 and "#" in parts[2]) else 0
            xr = _norm_x(rd)
            if xr in const_tracker:
                cv = (const_tracker[xr] & ~(0xFFFF << sh)) | ((imm_v & 0xFFFF) << sh)
                const_tracker[xr] = cv
                ascii_s = _try_inline_ascii(cv)
                note = f' /* "{ascii_s}" */' if ascii_s else ""
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], const_val=cv,
                    expr_fn=lambda _r, v=cv, n=note: f"0x{v:X}{n}", raw_ins=ins
                ))
            else:
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[rd],
                    expr_fn=lambda r, s=rd, iv=imm_v, shift=sh: f"({_paren(r(s))} & ~0x{0xFFFF << shift:X}) | 0x{iv << shift:X}",
                    raw_ins=ins
                ))

        elif m in ("ADD", "ADDS", "SUB", "SUBS") and len(parts) >= 3:
            rd, rn, op3 = parts[0], parts[1], parts[2]
            if _norm_x(rd) == "SP" or (_norm_x(rd) == "X29" and _norm_x(rn) == "SP"):
                continue
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            if m == "ADD" and cmt and op3.startswith("#") and len(parts) == 3:
                itp = "NSString *" if cmt.startswith('@"') else None
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], inferred_type=itp,
                    expr_fn=lambda _r, c=cmt: c, raw_ins=ins
                ))
            else:
                sym = "+" if m.startswith("ADD") else "-"
                is_imm = op3.startswith("#")
                uses = [rn] + ([] if is_imm else [op3])
                ext = f" {parts[3]}" if len(parts) > 3 else ""

                def _mk_bin(r, a=rn, b=op3, imm=is_imm, s=sym, ex=ext):
                    ra = r(a)
                    if not imm and s == "+":
                        rb = r(b)
                        if isinstance(rb, str) and rb.startswith("ivar:"):
                            iv_name = rb.split("->", 1)[1] if "->" in rb else rb[5:]
                            return f"&{ra}->{iv_name}"
                        return f"{_paren(ra)} + {_paren(rb)}{ex}"
                    rhs = b.lstrip("#") if imm else _paren(r(b))
                    return f"{_paren(ra)} {s} {rhs}{ex}"

                stmts.append(_IRStmt(va, "assign", dst=rd, uses=uses, expr_fn=_mk_bin, raw_ins=ins))
                if m.endswith("S"):
                    stmts.append(_IRStmt(
                        va, "cmp", dst="FLAGS", uses=[rd],
                        expr_fn=lambda r, d=rd: (r(d), "0"), raw_ins=ins
                    ))

        elif m in ("AND", "ANDS", "ORR", "EOR", "LSL", "LSR", "ASR", "MUL", "MNEG", "UDIV", "SDIV") and len(parts) >= 3:
            rd, rn, op3 = parts[0], parts[1], parts[2]
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            op_map = {
                "AND": "&", "ANDS": "&", "ORR": "|", "EOR": "^",
                "LSL": "<<", "LSR": ">>", "ASR": ">>",
                "MUL": "*", "MNEG": "*", "UDIV": "/", "SDIV": "/"
            }
            op_c = op_map[m]
            is_imm = op3.startswith("#")
            uses = [rn] + ([] if is_imm else [op3])

            def _mk_op(r, a=rn, b=op3, imm=is_imm, opc=op_c, mn=m):
                rhs = b.lstrip("#") if imm else _paren(r(b))
                expr = f"{_paren(r(a))} {opc} {rhs}"
                return f"-({expr})" if mn == "MNEG" else expr

            stmts.append(_IRStmt(va, "assign", dst=rd, uses=uses, expr_fn=_mk_op, raw_ins=ins))
            if m == "ANDS":
                stmts.append(_IRStmt(
                    va, "cmp", dst="FLAGS", uses=[rd],
                    expr_fn=lambda r, d=rd: (r(d), "0"), raw_ins=ins
                ))

        elif m in ("UXTB", "UXTH", "SXTB", "SXTH", "SXTW") and len(parts) >= 2:
            rd, rn = parts[0], parts[1]
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=[rn],
                expr_fn=lambda r, s=rn, cast=m.lower(): f"({cast}){_paren(r(s))}", raw_ins=ins
            ))

        elif m in ("CMP", "CMN", "FCMP", "TST") and len(parts) >= 2:
            rn, op2 = parts[0], parts[1]
            is_imm = op2.startswith("#")
            uses = [rn] + ([] if is_imm else [op2])

            def _mk_cmp(r, a=rn, b=op2, imm=is_imm, mn=m):
                rhs = b.lstrip("#") if imm else r(b)
                if mn == "TST":
                    return f"({r(a)} & {_paren(rhs)})", "0"
                if mn == "CMN":
                    return r(a), f"-{_paren(rhs)}"
                return r(a), rhs

            stmts.append(_IRStmt(va, "cmp", dst="FLAGS", uses=uses, expr_fn=_mk_cmp, raw_ins=ins))

        elif m == "CSET" and len(parts) >= 2:
            rd, cond = parts[0], parts[1]
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=["FLAGS"], inferred_type="BOOL",
                expr_fn=lambda r, c=cond: f"({_cond_to_expr(c, r('FLAGS'))} ? 1 : 0)",
                raw_ins=ins
            ))

        elif m == "CSEL" and len(parts) >= 4:
            rd, rn, rm, cond = parts[0], parts[1], parts[2], parts[3]
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            stmts.append(_IRStmt(
                va, "assign", dst=rd, uses=["FLAGS", rn, rm],
                expr_fn=lambda r, a=rn, b=rm, c=cond: f"({_cond_to_expr(c, r('FLAGS'))} ? {r(a)} : {r(b)})",
                raw_ins=ins
            ))

        elif m == "FMOV" and len(parts) >= 2:
            rd, rn = parts[0], parts[1]
            _mark_w(rd)
            itp = "double" if rd.upper().startswith("D") else ("float" if rd.upper().startswith("S") else None)
            if rn.startswith("#"):
                val_s = rn.lstrip("#")
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], inferred_type=itp,
                    expr_fn=lambda _r, v=val_s: v, raw_ins=ins
                ))
                continue
            if _norm_x(rn) == "XZR":
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], inferred_type=itp,
                    expr_fn=lambda _r: "0.0", raw_ins=ins
                ))
                continue
            rx = _norm_x(rn)
            if rd.upper().startswith(("D", "S")) and rx in const_tracker:
                bits = const_tracker[rx]
                try:
                    if rd.upper().startswith("D"):
                        fval = struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]
                    else:
                        fval = struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]
                    if math.isfinite(fval):
                        stmts.append(_IRStmt(
                            va, "assign", dst=rd, uses=[], inferred_type=itp,
                            expr_fn=lambda _r, v=fval: f"{v:g}", raw_ins=ins
                        ))
                        continue
                except Exception:
                    pass
            stmts.append(_IRStmt(
                va, "copy", dst=rd, uses=[rn], inferred_type=itp,
                expr_fn=lambda r, s=rn: r(s), raw_ins=ins
            ))

        elif m in ("LDR", "LDRB", "LDRH", "LDRSW", "LDRSB", "LDRSH", "LDUR") and len(parts) >= 2:
            rd = parts[0]
            _mark_w(rd)
            const_tracker.pop(_norm_x(rd), None)
            if cmt:
                itp = None
                is_iv = False
                if cmt.startswith("ivar:"):
                    is_iv = True
                    itp = _decode_objc_type(iv_types.get(cmt[5:], ""))
                elif cmt.startswith("class:"):
                    itp = f"Class<{cmt[6:]}>"
                elif cmt.startswith('@"'):
                    itp = "NSString *"
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=[], is_ivar=is_iv, inferred_type=itp,
                    expr_fn=lambda _r, c=cmt: c, raw_ins=ins
                ))
            else:
                mem_ops = ", ".join(parts[1:])
                _, mem_uses = _format_mem_operand(mem_ops, lambda x: x.lower(), frame_size)
                stmts.append(_IRStmt(
                    va, "assign", dst=rd, uses=mem_uses, mem_read=True,
                    expr_fn=lambda r, mo=mem_ops: _format_mem_operand(mo, r, frame_size)[0],
                    raw_ins=ins
                ))

        elif m in ("STR", "STRB", "STRH", "STUR", "STURB", "STURH") and len(parts) >= 2:
            rt = parts[0]
            mem_ops = ", ".join(parts[1:])
            _, mem_uses = _format_mem_operand(mem_ops, lambda x: x.lower(), frame_size)
            uses = list(dict.fromkeys(([rt] if _norm_x(rt) != "XZR" else []) + mem_uses))

            def _mk_str(r, src=rt, mo=mem_ops):
                rhs = "0" if _norm_x(src) == "XZR" else r(src)
                lhs = _format_mem_operand(mo, r, frame_size)[0]
                return f"{lhs} = {rhs};"

            stmts.append(_IRStmt(
                va, "store", uses=uses, side_effect=True, expr_fn=_mk_str, raw_ins=ins
            ))

        elif m in ("LDP", "LDPSW") and len(parts) >= 3:
            r1, r2 = parts[0], parts[1]
            mem_ops = ", ".join(parts[2:])
            if "SP" not in mem_ops.upper():
                _mark_w(r1)
                _mark_w(r2)
                _, mem_uses = _format_mem_operand(mem_ops, lambda x: x.lower(), frame_size)
                stmts.append(_IRStmt(
                    va, "assign", dst=r1, uses=mem_uses, mem_read=True,
                    expr_fn=lambda r, mo=mem_ops: f"pair_lo({_format_mem_operand(mo, r, frame_size)[0]})",
                    raw_ins=ins
                ))
                stmts.append(_IRStmt(
                    va, "assign", dst=r2, uses=mem_uses, mem_read=True,
                    expr_fn=lambda r, mo=mem_ops: f"pair_hi({_format_mem_operand(mo, r, frame_size)[0]})",
                    raw_ins=ins
                ))

        elif m == "STP" and len(parts) >= 3:
            mem_ops = ", ".join(parts[2:])
            if "SP" not in mem_ops.upper():
                r1, r2 = parts[0], parts[1]
                _, mem_uses = _format_mem_operand(mem_ops, lambda x: x.lower(), frame_size)
                uses = list(dict.fromkeys([r1, r2] + mem_uses))
                stmts.append(_IRStmt(
                    va, "store", uses=uses, side_effect=True,
                    expr_fn=lambda r, a=r1, b=r2, mo=mem_ops: f"pair({_format_mem_operand(mo, r, frame_size)[0]}) = ({r(a)}, {r(b)});",
                    raw_ins=ins
                ))

        elif m in ("BL", "BLR"):
            target_name = cmt or (parts[0] if parts else "sub_unknown")
            const_tracker.clear()

            if hide_arc and target_name in (
                "_objc_retainAutoreleasedReturnValue",
                "_objc_retainAutoreleaseReturnValue",
                "_objc_autoreleaseReturnValue",
                "_objc_retain",
            ):
                written_since_call.clear()
                _mark_w("X0")
                stmts.append(_IRStmt(
                    va, "copy", dst="X0", uses=["X0"],
                    expr_fn=lambda r: r("X0"), raw_ins=ins
                ))
                continue

            if hide_arc and target_name in ("_objc_release", "_objc_autorelease"):
                written_since_call.clear()
                pending_fp_ret.clear()
                last_call_pending = False
                continue

            x_written = [xr for xr in ("X2", "X3", "X4", "X5", "X6", "X7") if xr in written_since_call]
            fp_regs = [fr for fr in ("D0", "D1", "D2", "D3") if fr in written_since_call]
            if not fp_regs:
                fp_regs = [fr for fr in ("S0", "S1", "S2", "S3") if fr in written_since_call]

            is_objc = ("objc_msgSendSuper" in target_name or "objc_msgSend$" in target_name or "objc_msgSend" in target_name)
            itp = None
            sel_static = ""
            if is_objc:
                if "objc_msgSend$" in target_name:
                    sel_static = target_name.split("$", 1)[1]
                    colon_cnt = sel_static.count(":")
                    call_uses = ["X0"]
                    if sel_static in ("alloc", "new") and stmts:
                        for prev in reversed(stmts[-6:]):
                            if prev.dst == "X0" and prev.inferred_type and prev.inferred_type.startswith("Class<"):
                                itp = f"{prev.inferred_type[6:-1]} *"
                                break
                    elif sel_static in _OBJC_RET_TYPES:
                        itp = _OBJC_RET_TYPES[sel_static]
                else:
                    colon_cnt = 1
                    call_uses = ["X0", "X1"]

                if colon_cnt == 1:
                    if "X2" in x_written:
                        arg_kind = "x2"
                        call_uses.append("X2")
                    elif fp_regs:
                        arg_kind = "fp"
                        call_uses.extend(fp_regs)
                    elif pending_fp_ret:
                        arg_kind = "fp"
                        fp_regs = list(pending_fp_ret)
                        call_uses.extend(fp_regs)
                    elif last_call_pending and sel_static.lower() in _FP_STRUCT_4_SETTERS:
                        arg_kind = "fp"
                        fp_regs = ["D0", "D1", "D2", "D3"]
                        call_uses.extend(fp_regs)
                    elif last_call_pending and sel_static.lower() in _FP_STRUCT_2_SETTERS:
                        arg_kind = "fp"
                        fp_regs = ["D0", "D1"]
                        call_uses.extend(fp_regs)
                    else:
                        arg_kind = "none"
                elif colon_cnt >= 2:
                    arg_kind = "multi"
                    call_uses.extend(x_written)
                    call_uses.extend(fp_regs)
                else:
                    arg_kind = "none"
            else:
                arg_kind = "c"
                call_uses = [r for r in ("X0", "X1", "X2", "X3") if r in written_since_call or r in ("X0", "X1")]
                call_uses.extend(fp_regs)
                try:
                    t_va_call = int(parts[0], 16)
                    if t_va_call in fn_ret_types:
                        itp = fn_ret_types[t_va_call]
                except Exception:
                    pass

            if m == "BLR" and parts:
                call_uses.append(parts[0])
            written_since_call.clear()

            pending_fp_ret.clear()
            if itp in ("CGRect", "UIEdgeInsets"):
                pending_fp_ret = ["D0", "D1", "D2", "D3"]
            elif itp in ("CGSize", "CGPoint"):
                pending_fp_ret = ["D0", "D1"]
            elif itp == "double":
                pending_fp_ret = ["D0"]
            elif itp == "float":
                pending_fp_ret = ["S0"]
            last_call_pending = True

            def _format_objc_args(r, sel: str, ak: str, xw: List[str], fpl: List[str]) -> str:
                cc = sel.count(":")
                if cc == 0:
                    return f" {sel}"
                if cc == 1:
                    if ak == "x2":
                        return f" {sel}{r('X2')}"
                    if ak == "fp":
                        val = r(fpl[0]) if len(fpl) == 1 else "{" + ", ".join(r(fr) for fr in fpl) + "}"
                        return f" {sel}{val}"
                    return f" {sel}"
                parts_sel = sel.split(":")[:-1]
                if ak == "multi":
                    if len(xw) == cc and not fpl:
                        return "".join(f" {k}:{r(xr)}" for k, xr in zip(parts_sel, xw))
                    if len(xw) + len(fpl) == cc:
                        xq = list(xw)
                        fq = list(fpl)
                        chunks = []
                        for k in parts_sel:
                            kl = k.lower()
                            if fq and (not xq or any(hw in kl for hw in _FLOAT_HINT_WORDS)):
                                chunks.append(f" {k}:{r(fq.pop(0))}")
                            elif xq:
                                chunks.append(f" {k}:{r(xq.pop(0))}")
                            else:
                                chunks.append(f" {k}:?")
                        return "".join(chunks)
                return f" {sel}"

            def _mk_call(r, tn=target_name, mn=m, ps=parts, ak=arg_kind, xw=list(x_written), fpl=list(fp_regs)):
                a0, a1 = r("X0"), r("X1")
                if mn == "BLR":
                    return f"(*{r(ps[0])})({a0}, {a1})"
                if "objc_msgSendSuper" in tn:
                    sel = _clean_selector_expr(a1)
                    return f"[super{_format_objc_args(r, sel, ak, xw, fpl)}]"
                if "objc_msgSend$" in tn:
                    sel = tn.split("$", 1)[1]
                    return f"[{a0}{_format_objc_args(r, sel, ak, xw, fpl)}]"
                if "objc_msgSend" in tn:
                    sel = _clean_selector_expr(a1)
                    return f"[{a0}{_format_objc_args(r, sel, ak, xw, fpl)}]"
                c_args = [a0, a1] + [r(xr) for xr in xw[:2] if xr not in ("X0", "X1")]
                return f"{tn}({', '.join(c_args)})"

            stmts.append(_IRStmt(
                va, "call", dst="X0", uses=call_uses, side_effect=True,
                inferred_type=itp, expr_fn=_mk_call, raw_ins=ins
            ))

        elif m == "B":
            try:
                t_va = int(parts[0], 16)
            except Exception:
                t_va = None
            is_internal = (t_va is not None and t_va in internal_set)

            if cmt and not is_internal:
                x_written = [xr for xr in ("X2", "X3", "X4", "X5", "X6", "X7") if xr in written_since_call]
                fp_regs = [fr for fr in ("D0", "D1", "D2", "D3") if fr in written_since_call]
                if not fp_regs:
                    fp_regs = [fr for fr in ("S0", "S1", "S2", "S3") if fr in written_since_call]

                is_objc = ("objc_msgSendSuper" in cmt or "objc_msgSend$" in cmt or "objc_msgSend" in cmt)
                if is_objc:
                    if "objc_msgSend$" in cmt:
                        sel_tail = cmt.split("$", 1)[1]
                        colon_cnt = sel_tail.count(":")
                        t_uses = ["X0"]
                    else:
                        sel_tail = ""
                        colon_cnt = 1
                        t_uses = ["X0", "X1"]
                    if colon_cnt == 1:
                        if "X2" in x_written:
                            arg_kind = "x2"
                            t_uses.append("X2")
                        elif fp_regs:
                            arg_kind = "fp"
                            t_uses.extend(fp_regs)
                        elif pending_fp_ret:
                            arg_kind = "fp"
                            fp_regs = list(pending_fp_ret)
                            t_uses.extend(fp_regs)
                        elif last_call_pending and sel_tail.lower() in _FP_STRUCT_4_SETTERS:
                            arg_kind = "fp"
                            fp_regs = ["D0", "D1", "D2", "D3"]
                            t_uses.extend(fp_regs)
                        elif last_call_pending and sel_tail.lower() in _FP_STRUCT_2_SETTERS:
                            arg_kind = "fp"
                            fp_regs = ["D0", "D1"]
                            t_uses.extend(fp_regs)
                        else:
                            arg_kind = "none"
                    elif colon_cnt >= 2:
                        arg_kind = "multi"
                        t_uses.extend(x_written)
                        t_uses.extend(fp_regs)
                    else:
                        arg_kind = "none"
                else:
                    arg_kind = "c"
                    t_uses = [r for r in ("X0", "X1", "X2", "X3") if r in written_since_call or r in ("X0", "X1")]
                    t_uses.extend(fp_regs)

                written_since_call.clear()
                pending_fp_ret.clear()
                last_call_pending = False

                def _mk_tail(r, tn=cmt, ak=arg_kind, xw=list(x_written), fpl=list(fp_regs)):
                    a0, a1 = r("X0"), r("X1")
                    if "objc_msgSendSuper" in tn:
                        sel = _clean_selector_expr(a1)
                        arg_part = f" {sel}{r('X2')}" if (sel.count(":") == 1 and ak == "x2") else f" {sel}"
                        return f"return [super{arg_part}];"
                    if "objc_msgSend$" in tn:
                        sel = tn.split("$", 1)[1]
                        if sel.count(":") == 1 and ak == "x2":
                            return f"return [{a0} {sel}{r('X2')}];"
                        if sel.count(":") == 1 and ak == "fp":
                            val = r(fpl[0]) if len(fpl) == 1 else "{" + ", ".join(r(fr) for fr in fpl) + "}"
                            return f"return [{a0} {sel}{val}];"
                        if sel.count(":") >= 2 and ak == "multi" and len(xw) == sel.count(":"):
                            parts_s = sel.split(":")[:-1]
                            return f"return [{a0}" + "".join(f" {k}:{r(xr)}" for k, xr in zip(parts_s, xw)) + "];"
                        return f"return [{a0} {sel}];"
                    if "objc_msgSend" in tn:
                        sel = _clean_selector_expr(a1)
                        arg_part = f" {sel}{r('X2')}" if (sel.count(":") == 1 and ak == "x2") else f" {sel}"
                        return f"return [{a0}{arg_part}];"
                    return f"return {tn}({a0}, {a1});"

                stmts.append(_IRStmt(
                    va, "tailcall", uses=t_uses,
                    side_effect=True, expr_fn=_mk_tail, raw_ins=ins
                ))
            else:
                stmts.append(_IRStmt(va, "branch", target_va=t_va, side_effect=True, raw_ins=ins))

        elif m == "BR" and jump_table is not None:
            idx_reg = jump_table[0]
            stmts.append(_IRStmt(
                va, "switch", uses=[idx_reg], side_effect=True,
                expr_fn=lambda r, ir=idx_reg: r(ir), raw_ins=ins
            ))

        elif m.startswith("B.") and len(parts) >= 1:
            cond = m[2:]
            try:
                t_va = int(parts[0], 16)
            except Exception:
                t_va = None
            stmts.append(_IRStmt(
                va, "cbranch", uses=["FLAGS"], side_effect=True,
                target_va=t_va, fall_va=va + 4, cond=cond,
                expr_fn=lambda r, c=cond: _cond_to_expr(c, r("FLAGS")),
                raw_ins=ins
            ))

        elif m in ("CBZ", "CBNZ") and len(parts) >= 2:
            reg = parts[0]
            op_s = "==" if m == "CBZ" else "!="
            try:
                t_va = int(parts[1], 16)
            except Exception:
                t_va = None
            stmts.append(_IRStmt(
                va, "cbranch", uses=[reg], side_effect=True,
                target_va=t_va, fall_va=va + 4,
                expr_fn=lambda r, s=reg, op=op_s: f"{r(s)} {op} 0",
                raw_ins=ins
            ))

        elif m in ("TBZ", "TBNZ") and len(parts) >= 3:
            reg, bit = parts[0], parts[1].lstrip("#")
            op_s = "==" if m == "TBZ" else "!="
            try:
                t_va = int(parts[2], 16)
            except Exception:
                t_va = None
            stmts.append(_IRStmt(
                va, "cbranch", uses=[reg], side_effect=True,
                target_va=t_va, fall_va=va + 4,
                expr_fn=lambda r, s=reg, b=bit, op=op_s: f"(({r(s)} >> {b}) & 1) {op} 0",
                raw_ins=ins
            ))

        elif m in ("RET", "RETAB", "RETAA"):
            stmts.append(_IRStmt(
                va, "ret", uses=["X0"], side_effect=True,
                expr_fn=lambda r: f"return {r('X0')};", raw_ins=ins
            ))

        else:
            stmts.append(_IRStmt(
                va, "asm", side_effect=True,
                expr_fn=lambda _r, mn=m, op=ops: f"/* {mn} {op} */", raw_ins=ins
            ))

    for i, st in enumerate(stmts):
        st.idx = i
    return stmts


def _compute_rpo(blocks, block_map) -> List[int]:
    if not blocks:
        return []
    visited: Set[int] = set()
    post: List[int] = []

    def dfs(va: int):
        stack = [(va, 0)]
        visited.add(va)
        while stack:
            cur, idx = stack[-1]
            bb = block_map.get(cur)
            if bb and idx < len(bb.succs):
                stack[-1] = (cur, idx + 1)
                s = bb.succs[idx]
                if s in block_map and s not in visited:
                    visited.add(s)
                    stack.append((s, 0))
            else:
                stack.pop()
                post.append(cur)

    dfs(blocks[0].start)
    return list(reversed(post))


def _compute_dominators(rpo: List[int], block_map) -> Dict[int, Set[int]]:
    if not rpo:
        return {}
    entry = rpo[0]
    all_nodes = set(rpo)
    dom: Dict[int, Set[int]] = {n: set(all_nodes) for n in rpo}
    dom[entry] = {entry}

    changed = True
    while changed:
        changed = False
        for n in rpo[1:]:
            preds = [p for p in block_map[n].preds if p in dom]
            if not preds:
                continue
            new_d = set(dom[preds[0]])
            for p in preds[1:]:
                new_d &= dom[p]
            new_d.add(n)
            if new_d != dom[n]:
                dom[n] = new_d
                changed = True
    return dom


def _compute_idom(rpo: List[int], dom: Dict[int, Set[int]]) -> Dict[int, Optional[int]]:
    idom: Dict[int, Optional[int]] = {}
    for n in rpo:
        if n == rpo[0]:
            idom[n] = None
            continue
        target_len = len(dom[n]) - 1
        found = None
        for cand in dom[n]:
            if cand != n and len(dom[cand]) == target_len:
                found = cand
                break
        idom[n] = found
    return idom


def _compute_post_dominators(rpo: List[int], block_map) -> Dict[int, Optional[int]]:
    if not rpo:
        return {}
    VEXIT = -1
    exits = [n for n in rpo if not [s for s in block_map[n].succs if s in block_map]]
    if not exits:
        return {}

    rev_adj: Dict[int, List[int]] = {n: [s for s in block_map[n].succs if s in block_map] for n in rpo}
    for ex in exits:
        rev_adj[ex].append(VEXIT)

    rev_preds: Dict[int, List[int]] = {VEXIT: exits}
    for n in rpo:
        rev_preds[n] = [p for p in block_map[n].preds if p in block_map]

    vis: Set[int] = {VEXIT}
    post: List[int] = []

    def rdfs(u: int):
        st = [(u, 0)]
        while st:
            cur, idx = st[-1]
            ps = rev_preds.get(cur, [])
            if idx < len(ps):
                st[-1] = (cur, idx + 1)
                p = ps[idx]
                if p not in vis:
                    vis.add(p)
                    st.append((p, 0))
            else:
                st.pop()
                post.append(cur)

    rdfs(VEXIT)
    rrpo = list(reversed(post))
    all_nodes = set(rrpo)
    pdom: Dict[int, Set[int]] = {n: set(all_nodes) for n in rrpo}
    pdom[VEXIT] = {VEXIT}

    changed = True
    while changed:
        changed = False
        for n in rrpo[1:]:
            succs = [s for s in rev_adj.get(n, []) if s in pdom]
            if not succs:
                continue
            nd = set(pdom[succs[0]])
            for s in succs[1:]:
                nd &= pdom[s]
            nd.add(n)
            if nd != pdom[n]:
                pdom[n] = nd
                changed = True

    ipdom: Dict[int, Optional[int]] = {}
    for n in rpo:
        if n not in pdom:
            ipdom[n] = None
            continue
        target_len = len(pdom[n]) - 1
        found = None
        for cand in pdom[n]:
            if cand != n and cand != VEXIT and len(pdom[cand]) == target_len:
                found = cand
                break
        ipdom[n] = found
    return ipdom


def _find_natural_loops(rpo: List[int], block_map, dom: Dict[int, Set[int]]) -> Dict[int, Set[int]]:
    loops: Dict[int, Set[int]] = {}
    for u in rpo:
        for h in block_map[u].succs:
            if h in dom.get(u, ()):
                body = loops.setdefault(h, {h})
                if u not in body:
                    body.add(u)
                    stack = [u]
                    while stack:
                        cur = stack.pop()
                        for p in block_map[cur].preds:
                            if p in dom and p not in body:
                                body.add(p)
                                stack.append(p)
    return loops


def _compute_liveness(rpo: List[int], block_map, block_ir: Dict[int, List[_IRStmt]]) -> Tuple[Dict[int, Set[str]], Dict[int, Set[str]]]:
    ue_var: Dict[int, Set[str]] = {}
    var_kill: Dict[int, Set[str]] = {}
    live_in: Dict[int, Set[str]] = {b: set() for b in rpo}
    live_out: Dict[int, Set[str]] = {b: set() for b in rpo}

    for b in rpo:
        ue: Set[str] = set()
        kill: Set[str] = set()
        for st in block_ir[b]:
            for u in st.uses:
                if _is_ssa_trackable(u) and u not in kill:
                    ue.add(u)
            if st.dst and _is_ssa_trackable(st.dst):
                kill.add(st.dst)
            if st.kind == "call":
                for r in range(1, 19):
                    kill.add(f"X{r}")
                for r in range(8):
                    kill.add(f"D{r}")
                    kill.add(f"S{r}")
        ue_var[b] = ue
        var_kill[b] = kill

    changed = True
    while changed:
        changed = False
        for b in reversed(rpo):
            lo: Set[str] = set()
            for s in block_map[b].succs:
                if s in live_in:
                    lo |= live_in[s]
            li = ue_var[b] | (lo - var_kill[b])
            if lo != live_out[b] or li != live_in[b]:
                live_out[b] = lo
                live_in[b] = li
                changed = True
    return live_in, live_out


def _negate_expr(expr: str) -> str:
    s = expr.strip()
    swaps = [(" == ", " != "), (" != ", " == "), (" < ", " >= "), (" >= ", " < "), (" <= ", " > "), (" > ", " <= ")]
    for a, b in swaps:
        if a in s and s.count(a) == 1:
            return s.replace(a, b)
    return f"!({_paren(s)})"


class _PhiNode:
    __slots__ = ("reg", "ssa_dst", "inputs", "dead")

    def __init__(self, reg: str):
        self.reg = reg
        self.ssa_dst = ""
        self.inputs: Dict[int, str] = {}
        self.dead = False


class MicroDecompiler:
    def __init__(self, func, hide_arc: bool = True):
        self.func = func
        self.hide_arc = hide_arc
        self.func._build_cfg()
        self.blocks = self.func.blocks
        self.block_map = self.func._block_map
        self.jump_tables = getattr(self.func, "_jump_tables", {})
        self.frame_size = _analyze_stack_frame(self.blocks)
        self.ivar_types = getattr(self.func.bv, "_ivar_types", {})
        self.func_ret_types = getattr(self.func.bv, "_func_ret_types", {})
        self.is_objc_method = self.func.name.startswith(("-[", "+["))
        internal_targets = set(self.block_map.keys())

        self.block_ir: Dict[int, List[_IRStmt]] = {
            bb.start: _lift_block_to_ir(
                bb, self.frame_size, hide_arc=hide_arc, ivar_types=self.ivar_types,
                func_ret_types=self.func_ret_types, jump_table=self.jump_tables.get(bb.start),
                internal_targets=internal_targets,
            )
            for bb in self.blocks
        }

        self.rpo = _compute_rpo(self.blocks, self.block_map)
        self.dom = _compute_dominators(self.rpo, self.block_map)
        self.idom = _compute_idom(self.rpo, self.dom)
        self.ipdom = _compute_post_dominators(self.rpo, self.block_map)
        self.loops = _find_natural_loops(self.rpo, self.block_map, self.dom)

        self.ssa_defs: Dict[str, Tuple[int, Optional[_IRStmt]]] = {}
        self.ssa_types: Dict[str, str] = {}
        self.phis: Dict[int, List[_PhiNode]] = {b: [] for b in self.rpo}
        self.rendered: Dict[int, Tuple[List[str], Optional[str]]] = {}
        self.edge_copies: Dict[Tuple[int, int], List[str]] = {}
        self.local_decls: List[Tuple[str, str]] = []
        self.inferred_ret_type: Optional[str] = None

        if self.rpo:
            self._run_ssa_and_optimize()

    def _run_ssa_and_optimize(self) -> None:
        rpo_set = set(self.rpo)
        live_in, _ = _compute_liveness(self.rpo, self.block_map, self.block_ir)

        df: Dict[int, Set[int]] = {b: set() for b in self.rpo}
        for b in self.rpo:
            preds = [p for p in self.block_map[b].preds if p in rpo_set]
            if len(preds) >= 2:
                for p in preds:
                    runner = p
                    while runner is not None and runner != self.idom.get(b):
                        df[runner].add(b)
                        runner = self.idom.get(runner)

        def_blocks: Dict[str, Set[int]] = {}
        all_regs: Set[str] = set()
        for b in self.rpo:
            for st in self.block_ir[b]:
                if st.dst and _is_ssa_trackable(st.dst):
                    def_blocks.setdefault(st.dst, set()).add(b)
                    all_regs.add(st.dst)
                for u in st.uses:
                    if _is_ssa_trackable(u):
                        all_regs.add(u)
                if st.kind == "call":
                    for r in range(1, 19):
                        rx = f"X{r}"
                        if rx in live_in.get(b, set()):
                            def_blocks.setdefault(rx, set()).add(b)

        for reg, dblocks in def_blocks.items():
            if reg == "FLAGS":
                continue
            has_already: Set[int] = set()
            work = list(dblocks)
            while work:
                x = work.pop()
                for y in df.get(x, ()):
                    if y not in has_already and reg in live_in[y]:
                        self.phis[y].append(_PhiNode(reg))
                        has_already.add(y)
                        if y not in dblocks:
                            work.append(y)

        dom_children: Dict[int, List[int]] = {b: [] for b in self.rpo}
        for b in self.rpo[1:]:
            p = self.idom.get(b)
            if p in dom_children:
                dom_children[p].append(b)

        init_names: Dict[str, str] = {}
        if self.is_objc_method:
            init_names["X0"] = "self"
            init_names["X1"] = "_cmd"
            init_names["X2"] = "arg1"
            init_names["X3"] = "arg2"
        else:
            init_names["X0"] = "arg0"
            init_names["X1"] = "arg1"
            init_names["X2"] = "arg2"
            init_names["X3"] = "arg3"

        stacks: Dict[str, List[str]] = {}
        for r in all_regs:
            stacks[r] = [init_names.get(r, r.lower())]

        var_counter = [0]

        def _new_ssa(reg: str) -> str:
            var_counter[0] += 1
            if reg == "FLAGS":
                return f"flags_{var_counter[0]}"
            return f"v{var_counter[0]}"

        def _rename(b: int):
            pushed: List[str] = []

            for phi in self.phis[b]:
                nv = _new_ssa(phi.reg)
                phi.ssa_dst = nv
                stacks[phi.reg].append(nv)
                pushed.append(phi.reg)
                self.ssa_defs[nv] = (b, None)

            for st in self.block_ir[b]:
                for u in st.uses:
                    if u in stacks:
                        st.ssa_uses[u] = stacks[u][-1]
                if st.kind == "call":
                    for r in range(1, 19):
                        rx = f"X{r}"
                        if rx in stacks:
                            stacks[rx].append(rx.lower())
                            pushed.append(rx)
                    for r in range(8):
                        for fp in (f"D{r}", f"S{r}"):
                            if fp in stacks:
                                stacks[fp].append(fp.lower())
                                pushed.append(fp)
                if st.dst and st.dst in stacks:
                    nv = _new_ssa(st.dst)
                    st.ssa_dst = nv
                    stacks[st.dst].append(nv)
                    pushed.append(st.dst)
                    self.ssa_defs[nv] = (b, st)
                    if st.inferred_type:
                        self.ssa_types[nv] = st.inferred_type

            for s in self.block_map[b].succs:
                if s in self.phis:
                    for phi in self.phis[s]:
                        phi.inputs[b] = stacks[phi.reg][-1]

            for child in dom_children.get(b, ()):
                _rename(child)

            for r in reversed(pushed):
                stacks[r].pop()

        _rename(self.rpo[0])

        alias_map: Dict[str, str] = {}

        def _canon(v: str) -> str:
            vis: Set[str] = set()
            cur = v
            while cur in alias_map and cur not in vis:
                vis.add(cur)
                cur = alias_map[cur]
            return cur

        changed = True
        while changed:
            changed = False
            for b in self.rpo:
                for phi in self.phis[b]:
                    if phi.dead:
                        continue
                    vals = {_canon(v) for v in phi.inputs.values() if _canon(v) != phi.ssa_dst}
                    if len(vals) == 1:
                        target = next(iter(vals))
                        alias_map[phi.ssa_dst] = target
                        phi.dead = True
                        changed = True
                for st in self.block_ir[b]:
                    if st.dead or st.kind != "copy" or not st.ssa_dst:
                        continue
                    src_u = st.uses[0]
                    src_ssa = _canon(st.ssa_uses.get(src_u, src_u.lower()))
                    if st.ssa_dst != src_ssa:
                        alias_map[st.ssa_dst] = src_ssa
                        if st.inferred_type and src_ssa not in self.ssa_types:
                            self.ssa_types[src_ssa] = st.inferred_type
                        st.dead = True
                        changed = True

        for b in self.rpo:
            for phi in self.phis[b]:
                if not phi.dead:
                    for pred_b, iv in list(phi.inputs.items()):
                        phi.inputs[pred_b] = _canon(iv)
            for st in self.block_ir[b]:
                for u, sv in list(st.ssa_uses.items()):
                    st.ssa_uses[u] = _canon(sv)

        use_counts: Dict[str, int] = {}
        users_of: Dict[str, List[Tuple[int, Optional[_IRStmt]]]] = {}

        def _add_use(sv: str, blk: int, st_obj: Optional[_IRStmt]):
            use_counts[sv] = use_counts.get(sv, 0) + 1
            users_of.setdefault(sv, []).append((blk, st_obj))

        for b in self.rpo:
            for phi in self.phis[b]:
                if not phi.dead:
                    for iv in phi.inputs.values():
                        if iv != phi.ssa_dst:
                            _add_use(iv, b, None)
            for st in self.block_ir[b]:
                if st.dead:
                    continue
                for sv in st.ssa_uses.values():
                    _add_use(sv, b, st)

        for b in self.rpo:
            for st in self.block_ir[b]:
                if st.dead or not st.ssa_dst:
                    continue
                if st.kind == "call" and "X0" in st.ssa_uses:
                    recv_s = st.ssa_uses["X0"]
                    if not st.inferred_type and recv_s in self.ssa_types:
                        raw_txt = st.raw_ins["comment"] if st.raw_ins else ""
                        if "init" in raw_txt:
                            st.inferred_type = self.ssa_types[recv_s]
                            self.ssa_types[st.ssa_dst] = st.inferred_type

        mem_epochs: Dict[Tuple[int, int], int] = {}
        for b in self.rpo:
            ep = 0
            for st in self.block_ir[b]:
                mem_epochs[(b, st.idx)] = ep
                if not st.dead and st.kind in ("store", "call"):
                    ep += 1

        fold_changed = True
        while fold_changed:
            fold_changed = False
            for b in self.rpo:
                for st in self.block_ir[b]:
                    if st.dead or st.inlined or not st.ssa_dst:
                        continue
                    sv = st.ssa_dst
                    cnt = use_counts.get(sv, 0)
                    if cnt == 0 and not st.side_effect:
                        st.dead = True
                        for u_sv in st.ssa_uses.values():
                            use_counts[u_sv] = max(0, use_counts.get(u_sv, 0) - 1)
                        fold_changed = True
                        continue

                    if st.is_ivar and cnt >= 1:
                        st.inlined = True
                        continue

                    if cnt == 1:
                        u_blk, u_st = users_of[sv][0]
                        if not st.side_effect and not st.mem_read:
                            st.inlined = True
                            continue
                        if st.mem_read and u_st is not None and u_blk == b:
                            if mem_epochs.get((b, st.idx)) == mem_epochs.get((u_blk, u_st.idx)):
                                st.inlined = True
                                continue
                        if st.kind == "call" and u_st is not None and u_blk == b:
                            if u_st.idx == st.idx + 1 or (
                                mem_epochs.get((b, st.idx)) + 1 == mem_epochs.get((u_blk, u_st.idx))
                                and not any(
                                    not x.dead and x.kind in ("call", "store")
                                    for x in self.block_ir[b][st.idx + 1:u_st.idx]
                                )
                            ):
                                if u_st.kind in ("call", "cbranch", "ret", "store", "tailcall"):
                                    preview = self._eval_ssa_expr(sv, set())
                                    if len(preview) <= 95:
                                        st.inlined = True

        for b in self.rpo:
            lines: List[str] = []
            bcond: Optional[str] = None
            for st in self.block_ir[b]:
                if st.dead or st.inlined:
                    continue
                rfn = lambda reg, s=st: self._resolve_use_in_stmt(s, reg)
                if st.kind == "assign":
                    val_s = st.expr_fn(rfn)
                    if st.ssa_dst and st.ssa_dst != val_s:
                        lines.append(f"{st.ssa_dst} = {val_s};")
                elif st.kind == "cmp":
                    lhs, rhs = st.expr_fn(rfn)
                    lines.append(f"/* cmp: {lhs} vs {rhs} */")
                elif st.kind == "call":
                    call_s = st.expr_fn(rfn)
                    if st.ssa_dst and use_counts.get(st.ssa_dst, 0) > 0:
                        lines.append(f"{st.ssa_dst} = {call_s};")
                    else:
                        lines.append(f"{call_s};")
                elif st.kind in ("store", "ret", "tailcall", "asm"):
                    lines.append(st.expr_fn(rfn))
                    if st.kind == "ret" and "X0" in st.ssa_uses:
                        rsv = st.ssa_uses["X0"]
                        if rsv in self.ssa_types and not self.inferred_ret_type:
                            self.inferred_ret_type = self.ssa_types[rsv]
                elif st.kind in ("cbranch", "switch"):
                    bcond = st.expr_fn(rfn)
            self.rendered[b] = (lines, bcond)

        if self.inferred_ret_type:
            self.func_ret_types[self.func.start] = self.inferred_ret_type

        for b in self.rpo:
            for s in self.block_map[b].succs:
                if s not in self.phis:
                    continue
                copies = []
                for phi in self.phis[s]:
                    if phi.dead:
                        continue
                    inc = phi.inputs.get(b)
                    if inc and inc != phi.ssa_dst:
                        rhs = self._eval_ssa_expr(inc, set())
                        copies.append((phi.ssa_dst, rhs))
                if copies:
                    self.edge_copies[(b, s)] = self._emit_parallel_copies(copies)

        emitted_vars: Set[str] = set()
        for b in self.rpo:
            for phi in self.phis[b]:
                if not phi.dead:
                    emitted_vars.add(phi.ssa_dst)
            for st in self.block_ir[b]:
                if not st.dead and not st.inlined and st.ssa_dst and st.ssa_dst != "FLAGS":
                    if st.kind == "call" and use_counts.get(st.ssa_dst, 0) == 0:
                        continue
                    emitted_vars.add(st.ssa_dst)

        def _var_sort_key(vn: str):
            return (0, int(vn[1:])) if vn.startswith("v") and vn[1:].isdigit() else (1, vn)

        for vn in sorted(emitted_vars, key=_var_sort_key):
            tp = self.ssa_types.get(vn, "uint64_t")
            self.local_decls.append((tp, vn))

    def _emit_parallel_copies(self, pairs: List[Tuple[str, str]]) -> List[str]:
        out: List[str] = []
        dsts = [d for d, _ in pairs]
        need_tmp = any(
            re.search(r'\b' + re.escape(d) + r'\b', rhs)
            for _, rhs in pairs for d in dsts
        )
        if not need_tmp or len(pairs) == 1:
            for d, rhs in pairs:
                out.append(f"{d} = {rhs};")
            return out
        tmps = []
        for idx, (d, rhs) in enumerate(pairs):
            tname = f"tmp_phi_{idx}"
            out.append(f"{tname} = {rhs};")
            tmps.append((d, tname))
        for d, tname in tmps:
            out.append(f"{d} = {tname};")
        return out

    def _eval_ssa_expr(self, ssa_var: str, visiting: Set[str]) -> Any:
        if ssa_var in visiting:
            return ssa_var
        info = self.ssa_defs.get(ssa_var)
        if not info:
            return ssa_var
        _, st = info
        if st is None or st.dead or not st.inlined:
            return ssa_var
        visiting.add(ssa_var)
        try:
            rfn = lambda reg, s=st, vis=visiting: self._resolve_use_in_stmt(s, reg, vis)
            return st.expr_fn(rfn)
        finally:
            visiting.discard(ssa_var)

    def _resolve_use_in_stmt(self, st: _IRStmt, reg: str, visiting: Optional[Set[str]] = None) -> Any:
        nu = _norm_x(reg) if reg != "FLAGS" else "FLAGS"
        if nu in ("XZR", "WZR"):
            return "0"
        if nu in ("SP", "WSP"):
            return "sp"
        sv = st.ssa_uses.get(nu)
        if not sv:
            return None if nu == "FLAGS" else nu.lower()
        vis = visiting if visiting is not None else set()
        res = self._eval_ssa_expr(sv, vis)
        if nu == "FLAGS" and isinstance(res, str):
            return None
        return res

    def print_il(self) -> None:
        color_print(f"\n// Micro-IL (SSA): {self.func.name} @ 0x{self.func.start:X} (frame=0x{self.frame_size:X})", "cyan")
        for bb in self.blocks:
            if bb.start not in self.rendered:
                continue
            preds_s = ", ".join(f"0x{p:X}" for p in bb.preds) or "ENTRY"
            succs_s = ", ".join(f"0x{s:X}" for s in bb.succs) or "EXIT"
            color_print(f"\n[bb_0x{bb.start:X}]  // preds=[{preds_s}] -> succs=[{succs_s}]", "yellow")
            for phi in self.phis.get(bb.start, ()):
                if not phi.dead:
                    ins_s = ", ".join(f"0x{p:X}:{v}" for p, v in phi.inputs.items())
                    print(f"    {phi.ssa_dst} = phi({ins_s})")
            lines, bcond = self.rendered[bb.start]
            for ln in lines:
                print(f"    {ln}")
            if bb.start in self.jump_tables and bcond is not None:
                color_print(f"    switch ({bcond}) -> {len(self.jump_tables[bb.start][1])} targets", "cyan")
            elif bcond is not None and len(bb.succs) == 2:
                color_print(f"    if ({bcond}) -> 0x{bb.succs[0]:X} else -> 0x{bb.succs[1]:X}", "cyan")
            elif len(bb.succs) == 1:
                print(f"    goto 0x{bb.succs[0]:X}")

    def get_pseudo_lines(self, structured: bool = True) -> List[Tuple[str, Optional[str]]]:
        out: List[Tuple[str, Optional[str]]] = []

        def emit_line(text: str, indent: int, color: Optional[str] = None):
            pad = "    " * indent
            out.append((f"{pad}{text}", color))

        mode_name = "Structured" if structured else "Linear"
        out.append((f"// Pseudo-C (SSA {mode_name}): {self.func.name} @ 0x{self.func.start:X}", "cyan"))
        ret_t = self.inferred_ret_type or ("id" if self.is_objc_method else "uint64_t")
        if self.is_objc_method:
            sig = f"{ret_t} {self.func.name}(id self, SEL _cmd, uint64_t arg1, uint64_t arg2)"
        else:
            sig = f"{ret_t} {self.func.name}(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3)"
        out.append((f"{sig} {{", None))

        if self.local_decls:
            by_type: Dict[str, List[str]] = {}
            for tp, vn in self.local_decls:
                by_type.setdefault(tp, []).append(vn)
            for tp, vns in by_type.items():
                sep = "" if tp.endswith("*") else " "
                out.append((f"    {tp}{sep}{', '.join(vns)};", None))
            out.append(("", None))

        def emit_block_body(va: int, indent: int):
            lines, _ = self.rendered[va]
            for ln in lines:
                if " = [" in ln or ln.startswith("[") or " = _" in ln:
                    emit_line(ln, indent, "green")
                elif ln.startswith("return "):
                    emit_line(ln, indent, "magenta")
                elif ln.startswith("/*"):
                    emit_line(ln, indent, "muted")
                else:
                    emit_line(ln, indent)

        if not structured or not self.rpo:
            for bb in self.blocks:
                if bb.start not in self.rendered:
                    continue
                if bb.start != self.func.start:
                    out.append(("", None))
                    out.append((f"loc_{bb.start:X}:", "yellow"))
                emit_block_body(bb.start, 1)
                _, bcond = self.rendered[bb.start]
                if bcond is not None and len(bb.succs) == 2:
                    emit_line(f"if ({bcond}) goto loc_{bb.succs[0]:X};", 1)
                    emit_line(f"goto loc_{bb.succs[1]:X};", 1)
            out.append(("}", None))
            return out

        emitted: Set[int] = set()
        active_loops: Set[int] = set()

        def emit_edge_copies(u: int, v: int, indent: int):
            for cl in self.edge_copies.get((u, v), ()):
                emit_line(cl, indent)

        def structure_region(va: Optional[int], stop_set: Set[int], loop_hdr: Optional[int],
                             loop_exit: Optional[int], indent: int):
            cur = va
            while cur is not None and cur not in stop_set and cur in self.rendered:
                if cur == loop_hdr:
                    emit_line("continue;", indent, "cyan")
                    return
                if cur == loop_exit:
                    emit_line("break;", indent, "cyan")
                    return
                if cur in emitted:
                    emit_line(f"goto loc_{cur:X};", indent, "yellow")
                    return

                bb = self.block_map[cur]

                if cur in self.loops and cur not in active_loops:
                    active_loops.add(cur)
                    body = self.loops[cur]
                    _, bcond = self.rendered[cur]
                    if len(bb.succs) == 2 and bcond is not None:
                        t_s, f_s = bb.succs[0], bb.succs[1]
                        t_in, f_in = t_s in body, f_s in body
                        if t_in != f_in:
                            in_s = t_s if t_in else f_s
                            out_s = f_s if t_in else t_s
                            cond_s = bcond if t_in else _negate_expr(bcond)
                            emitted.add(cur)
                            emit_block_body(cur, indent)
                            emit_line(f"while ({cond_s}) {{", indent, "yellow")
                            emit_edge_copies(cur, in_s, indent + 1)
                            structure_region(in_s, stop_set | {out_s}, cur, out_s, indent + 1)
                            emit_line("}", indent, "yellow")
                            emit_edge_copies(cur, out_s, indent)
                            active_loops.discard(cur)
                            cur = out_s
                            continue

                    emitted.add(cur)
                    emit_line("while (1) {", indent, "yellow")
                    emit_block_body(cur, indent + 1)
                    if len(bb.succs) == 2 and bcond is not None:
                        emit_line(f"if ({bcond}) {{", indent + 1, "yellow")
                        emit_edge_copies(cur, bb.succs[0], indent + 2)
                        structure_region(bb.succs[0], stop_set | {bb.succs[1]}, cur, None, indent + 2)
                        emit_line("}", indent + 1, "yellow")
                        cur_next = bb.succs[1]
                    elif len(bb.succs) == 1:
                        cur_next = bb.succs[0]
                    else:
                        cur_next = None
                    if cur_next and cur_next in body:
                        emit_edge_copies(cur, cur_next, indent + 1)
                        structure_region(cur_next, stop_set, cur, None, indent + 1)
                        emit_line("}", indent, "yellow")
                        active_loops.discard(cur)
                        return
                    emit_line("break;", indent + 1, "cyan")
                    emit_line("}", indent, "yellow")
                    if cur_next:
                        emit_edge_copies(cur, cur_next, indent)
                    active_loops.discard(cur)
                    cur = cur_next
                    continue

                emitted.add(cur)
                emit_block_body(cur, indent)
                _, bcond = self.rendered[cur]

                if cur in self.jump_tables:
                    _, case_map, _ = self.jump_tables[cur]
                    merge = self.ipdom.get(cur)
                    sw_expr = bcond or "idx"
                    emit_line(f"switch ({sw_expr}) {{", indent, "yellow")
                    for target_va, case_nums in case_map.items():
                        for cn in case_nums:
                            emit_line(f"case {cn}:", indent + 1, "cyan")
                        emit_edge_copies(cur, target_va, indent + 2)
                        if target_va != merge:
                            structure_region(target_va, stop_set | ({merge} if merge else set()), loop_hdr, loop_exit, indent + 2)
                        emit_line("break;", indent + 2, "cyan")
                    emit_line("}", indent, "yellow")
                    cur = merge
                    continue

                if not bb.succs:
                    return
                if len(bb.succs) == 1:
                    nxt = bb.succs[0]
                    emit_edge_copies(cur, nxt, indent)
                    if nxt == loop_hdr:
                        emit_line("continue;", indent, "cyan")
                        return
                    if nxt == loop_exit:
                        emit_line("break;", indent, "cyan")
                        return
                    cur = nxt
                    continue

                t_va, f_va = bb.succs[0], bb.succs[1]
                cond_s = bcond or "cond"
                merge = self.ipdom.get(cur)

                if merge == f_va:
                    emit_line(f"if ({cond_s}) {{", indent, "yellow")
                    emit_edge_copies(cur, t_va, indent + 1)
                    structure_region(t_va, stop_set | {merge}, loop_hdr, loop_exit, indent + 1)
                    if self.edge_copies.get((cur, f_va)):
                        emit_line("} else {", indent, "yellow")
                        emit_edge_copies(cur, f_va, indent + 1)
                    emit_line("}", indent, "yellow")
                    cur = merge
                elif merge == t_va:
                    emit_line(f"if ({_negate_expr(cond_s)}) {{", indent, "yellow")
                    emit_edge_copies(cur, f_va, indent + 1)
                    structure_region(f_va, stop_set | {merge}, loop_hdr, loop_exit, indent + 1)
                    if self.edge_copies.get((cur, t_va)):
                        emit_line("} else {", indent, "yellow")
                        emit_edge_copies(cur, t_va, indent + 1)
                    emit_line("}", indent, "yellow")
                    cur = merge
                elif merge is not None and merge not in stop_set:
                    emit_line(f"if ({cond_s}) {{", indent, "yellow")
                    emit_edge_copies(cur, t_va, indent + 1)
                    structure_region(t_va, stop_set | {merge}, loop_hdr, loop_exit, indent + 1)
                    emit_line("} else {", indent, "yellow")
                    emit_edge_copies(cur, f_va, indent + 1)
                    structure_region(f_va, stop_set | {merge}, loop_hdr, loop_exit, indent + 1)
                    emit_line("}", indent, "yellow")
                    cur = merge
                else:
                    t_bb = self.block_map.get(t_va)
                    f_bb = self.block_map.get(f_va)
                    if t_bb and not t_bb.succs and f_bb and f_bb.succs:
                        emit_line(f"if ({cond_s}) {{", indent, "yellow")
                        emit_edge_copies(cur, t_va, indent + 1)
                        structure_region(t_va, stop_set, loop_hdr, loop_exit, indent + 1)
                        if self.edge_copies.get((cur, f_va)):
                            emit_line("} else {", indent, "yellow")
                            emit_edge_copies(cur, f_va, indent + 1)
                        emit_line("}", indent, "yellow")
                        cur = f_va
                    elif f_bb and not f_bb.succs and t_bb and t_bb.succs:
                        emit_line(f"if ({_negate_expr(cond_s)}) {{", indent, "yellow")
                        emit_edge_copies(cur, f_va, indent + 1)
                        structure_region(f_va, stop_set, loop_hdr, loop_exit, indent + 1)
                        if self.edge_copies.get((cur, t_va)):
                            emit_line("} else {", indent, "yellow")
                            emit_edge_copies(cur, t_va, indent + 1)
                        emit_line("}", indent, "yellow")
                        cur = t_va
                    else:
                        emit_line(f"if ({cond_s}) {{", indent, "yellow")
                        emit_edge_copies(cur, t_va, indent + 1)
                        structure_region(t_va, stop_set, loop_hdr, loop_exit, indent + 1)
                        emit_line("} else {", indent, "yellow")
                        emit_edge_copies(cur, f_va, indent + 1)
                        structure_region(f_va, stop_set, loop_hdr, loop_exit, indent + 1)
                        emit_line("}", indent, "yellow")
                        return

        structure_region(self.rpo[0], set(), None, None, 1)

        for bb in self.blocks:
            if bb.start in self.rendered and bb.start not in emitted:
                out.append(("", None))
                out.append((f"loc_{bb.start:X}:", "yellow"))
                structure_region(bb.start, set(), None, None, 1)

        out.append(("}", None))
        return out

    def print_pseudo(self, structured: bool = True) -> None:
        lines = self.get_pseudo_lines(structured=structured)
        print("")
        for text, color in lines:
            if color == "muted":
                color_print(text, "white")
            elif color:
                color_print(text, color)
            else:
                print(text)


def render_cfg_html(func, out_path: Optional[str] = None, structured: bool = True, hide_arc: bool = True) -> str:
    func._build_cfg()
    blocks = func.blocks
    bmap = func._block_map

    if not out_path:
        cfg_dir = os.path.join(WORKSPACE_DIR, "Temp_ipa")
        os.makedirs(cfg_dir, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", func.name)[:48]
        out_path = os.path.join(cfg_dir, f"{safe_name}_cfg.html")

    rpo = _compute_rpo(blocks, bmap)
    dom = _compute_dominators(rpo, bmap)
    back_edges: Set[Tuple[int, int]] = set()
    for u in rpo:
        for v in bmap[u].succs:
            if v in dom.get(u, ()):
                back_edges.add((u, v))

    layer: Dict[int, int] = {n: 0 for n in rpo}
    for _ in range(len(rpo)):
        changed = False
        for u in rpo:
            for v in bmap[u].succs:
                if (u, v) in back_edges or v not in layer:
                    continue
                if layer[v] < layer[u] + 1:
                    layer[v] = layer[u] + 1
                    changed = True
        if not changed:
            break

    layers: Dict[int, List[int]] = {}
    for n in rpo:
        layers.setdefault(layer[n], []).append(n)

    box_w: Dict[int, int] = {}
    box_h: Dict[int, int] = {}
    box_lines: Dict[int, List[Tuple[str, str, str, str]]] = {}

    for bb in blocks:
        rows = []
        max_chars = 24
        for ins in bb.insns:
            addr = f"0x{ins['va']:X}"
            mnem = ins["mnemonic"]
            ops = ins["operands"]
            cmt = f"; {ins['comment']}" if ins["comment"] else ""
            row_len = len(addr) + 2 + len(mnem) + 1 + len(ops) + (2 + len(cmt) if cmt else 0)
            if row_len > max_chars:
                max_chars = row_len
            rows.append((addr, mnem, ops, cmt))
        box_lines[bb.start] = rows
        box_w[bb.start] = min(980, max(280, int(max_chars * 7.6) + 28))
        box_h[bb.start] = 34 + len(rows) * 18 + 12

    row_widths: Dict[int, int] = {}
    max_row_w = 0
    for l_idx, nodes in layers.items():
        rw = sum(box_w[n] for n in nodes) + max(0, len(nodes) - 1) * 40
        row_widths[l_idx] = rw
        if rw > max_row_w:
            max_row_w = rw

    canvas_w = max(800, max_row_w + 80)

    pos_x: Dict[int, int] = {}
    pos_y: Dict[int, int] = {}
    cur_y = 40

    for l_idx in sorted(layers.keys()):
        nodes = layers[l_idx]
        row_w = row_widths[l_idx]
        cur_x = (canvas_w - row_w) // 2
        row_max_h = 0
        for n in nodes:
            pos_x[n] = cur_x
            pos_y[n] = cur_y
            cur_x += box_w[n] + 40
            row_max_h = max(row_max_h, box_h[n])
        cur_y += row_max_h + 70

    total_h = cur_y + 60
    svg_edges = []
    svg_nodes = []

    for bb in blocks:
        u = bb.start
        if u not in pos_x:
            continue
        x1 = pos_x[u] + box_w[u] / 2
        y1 = pos_y[u] + box_h[u]
        for idx, v in enumerate(bb.succs):
            if v not in pos_x:
                continue
            x2 = pos_x[v] + box_w[v] / 2
            y2 = pos_y[v]
            if (u, v) in back_edges:
                color = "#ff9f0a"
                ox = min(pos_x[u], pos_x[v]) - 36
                d = f"M {x1:.1f} {y1:.1f} C {ox:.1f} {y1 + 25:.1f}, {ox:.1f} {y2 - 25:.1f}, {x2:.1f} {y2:.1f}"
            else:
                if len(bb.succs) == 2:
                    color = "#30d158" if idx == 0 else "#ff453a"
                    sx = pos_x[u] + box_w[u] * (0.33 if idx == 0 else 0.67)
                else:
                    color = "#0a84ff"
                    sx = x1
                dy = max(30.0, abs(y2 - y1) * 0.45)
                d = f"M {sx:.1f} {y1:.1f} C {sx:.1f} {y1 + dy:.1f}, {x2:.1f} {y2 - dy:.1f}, {x2:.1f} {y2:.1f}"
            svg_edges.append(
                f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2" marker-end="url(#arr_{color[1:]})"/>'
            )

    for bb in blocks:
        u = bb.start
        if u not in pos_x:
            continue
        x, y, w, h = pos_x[u], pos_y[u], box_w[u], box_h[u]
        blk_va = f"0x{u:X}"
        lines_svg = []
        ty = y + 50
        for addr, mnem, ops, cmt in box_lines[u]:
            lines_svg.append(
                f'<text class="insn" data-va="{addr}" x="{x + 12}" y="{ty}" font-family="Menlo,monospace" font-size="12">'
                f'<tspan fill="#8e8e93">{html.escape(addr)} </tspan>'
                f'<tspan fill="#64d2ff" font-weight="bold">{html.escape(mnem)} </tspan>'
                f'<tspan fill="#f2f2f7">{html.escape(ops)}</tspan>'
                f'<tspan fill="#30d158"> {html.escape(cmt)}</tspan>'
                f'</text>'
            )
            ty += 18

        svg_nodes.append(
            f'<g class="bb">'
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="#1c1c1e" stroke="#3a3a3c" stroke-width="1.5"/>'
            f'<rect x="{x}" y="{y}" width="{w}" height="28" rx="8" fill="#2c2c2e"/>'
            f'<text class="insn" data-va="{blk_va}" x="{x + 12}" y="{y + 19}" font-family="Menlo,monospace" font-size="12" font-weight="bold" fill="#ffd60a">loc_{blk_va}</text>'
            + "".join(lines_svg) +
            f'</g>'
        )

    try:
        pseudo_lines = MicroDecompiler(func, hide_arc=hide_arc).get_pseudo_lines(structured=structured)
    except Exception as e:
        pseudo_lines = [(f"// Pseudo-C error: {e}", "magenta")]

    color_cls_map = {
        "cyan": "c-cyan",
        "yellow": "c-yellow",
        "green": "c-green",
        "magenta": "c-mag",
        "muted": "c-muted",
    }
    pseudo_rows_html = []
    pseudo_plain_lines = []
    for ln_idx, (ln_text, ln_color) in enumerate(pseudo_lines, 1):
        pseudo_plain_lines.append(ln_text)
        cls = color_cls_map.get(ln_color, "c-def")
        esc = html.escape(ln_text) if ln_text else " "
        pseudo_rows_html.append(
            f'<div class="cl"><span class="ln">{ln_idx}</span><span class="{cls}">{esc}</span></div>'
        )
    pseudo_html = "".join(pseudo_rows_html)
    pseudo_plain_json = json.dumps("\n".join(pseudo_plain_lines), ensure_ascii=False).replace("</", "<\\/")

    title_esc = html.escape(func.name)
    html_doc = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=5,user-scalable=yes">
<title>CFG: {title_esc}</title>
<style>
  body {{ margin:0; background:#000; color:#fff; font-family:-apple-system,monospace; overflow:hidden; }}
  #bar {{ position:fixed; top:0; left:0; right:0; height:44px; background:rgba(28,28,30,0.95);
          border-bottom:1px solid #3a3a3c; display:flex; align-items:center; padding:0 10px;
          font-size:12px; z-index:20; justify-content:space-between; gap:8px; }}
  #title {{ overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; flex:1; }}
  #controls {{ display:flex; align-items:center; gap:5px; flex-shrink:0; }}
  .tabs {{ display:inline-flex; background:#2c2c2e; border-radius:7px; padding:2px; gap:2px; }}
  .tbtn {{ background:transparent; color:#aeaeb2; border:none; border-radius:5px; padding:4px 9px; font-size:11px; font-weight:700; cursor:pointer; }}
  .tbtn.active {{ background:#0a84ff; color:#fff; }}
  .zbtn {{ background:#3a3a3c; color:#fff; border:none; border-radius:6px; padding:4px 8px; font-size:12px; font-weight:600; cursor:pointer; }}
  .badge {{ background:#0a84ff; padding:4px 7px; border-radius:6px; font-size:11px; font-weight:700; }}
  #graphCtrls, #pseudoCtrls {{ display:flex; align-items:center; gap:5px; }}
  #pseudoCtrls {{ display:none; }}
  #wrap {{ position:fixed; top:44px; left:0; right:0; bottom:0; overflow:auto; -webkit-overflow-scrolling:touch; cursor:grab; }}
  #wrap.dragging {{ cursor:grabbing; user-select:none; -webkit-user-select:none; }}
  svg text.insn {{ cursor:pointer; }}
  svg text.insn:hover {{ opacity:0.8; }}
  #pseudoView {{ display:none; position:fixed; top:44px; left:0; right:0; bottom:0; overflow:auto; -webkit-overflow-scrolling:touch;
                 background:#0d0d0f; padding:12px 0 28px; box-sizing:border-box; }}
  .code-wrap {{ font-family:Menlo,ui-monospace,monospace; font-size:12px; line-height:1.55; min-width:max-content; }}
  .cl {{ display:flex; padding:0 14px 0 0; white-space:pre; }}
  .cl:hover {{ background:rgba(255,255,255,0.04); }}
  .ln {{ display:inline-block; min-width:38px; text-align:right; padding-right:12px; margin-right:10px;
         color:#5a5a60; border-right:1px solid #242428; user-select:none; -webkit-user-select:none; }}
  .c-def {{ color:#f2f2f7; }}
  .c-cyan {{ color:#64d2ff; font-weight:600; }}
  .c-yellow {{ color:#ffd60a; font-weight:600; }}
  .c-green {{ color:#30d158; }}
  .c-mag {{ color:#ff6482; font-weight:600; }}
  .c-muted {{ color:#8e8e93; font-style:italic; }}
  #toast {{ position:fixed; left:50%; bottom:18px; transform:translateX(-50%); background:rgba(44,44,46,0.96);
            color:#fff; border:1px solid #48484a; border-radius:10px; padding:7px 14px; font-size:12px;
            font-family:Menlo,monospace; z-index:40; opacity:0; pointer-events:none; transition:opacity 0.18s; }}
  #toast.show {{ opacity:1; }}
</style>
</head>
<body>
<div id="bar">
  <span id="title"><b>{title_esc}</b> (0x{func.start:X})</span>
  <div id="controls">
    <div class="tabs">
      <button class="tbtn active" id="tabGraph" onclick="setTab('graph')">Graph</button>
      <button class="tbtn" id="tabPseudo" onclick="setTab('pseudo')">Pseudo-C</button>
    </div>
    <div id="graphCtrls">
      <button class="zbtn" onclick="zoomBy(0.8)">-</button>
      <button class="zbtn" id="zlbl" onclick="fitW()">Fit</button>
      <button class="zbtn" onclick="zoomBy(1.25)">+</button>
      <button class="zbtn" onclick="setScale(1)">100%</button>
      <span class="badge">{len(blocks)}</span>
    </div>
    <div id="pseudoCtrls">
      <button class="zbtn" onclick="copyPseudo()">Copy</button>
    </div>
  </div>
</div>
<div id="wrap">
  <svg id="cfg" width="{canvas_w}" height="{total_h}" viewBox="0 0 {canvas_w} {total_h}" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <marker id="arr_30d158" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#30d158"/></marker>
      <marker id="arr_ff453a" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#ff453a"/></marker>
      <marker id="arr_0a84ff" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#0a84ff"/></marker>
      <marker id="arr_ff9f0a" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#ff9f0a"/></marker>
    </defs>
    {''.join(svg_edges)}
    {''.join(svg_nodes)}
  </svg>
</div>
<div id="pseudoView">
  <div class="code-wrap">{pseudo_html}</div>
</div>
<div id="toast"></div>
<script>
  const BASE_W = {canvas_w}, BASE_H = {total_h};
  const PSEUDO_PLAIN = {pseudo_plain_json};
  const svg = document.getElementById('cfg');
  const wrap = document.getElementById('wrap');
  const pseudoView = document.getElementById('pseudoView');
  const graphCtrls = document.getElementById('graphCtrls');
  const pseudoCtrls = document.getElementById('pseudoCtrls');
  const tabGraph = document.getElementById('tabGraph');
  const tabPseudo = document.getElementById('tabPseudo');
  const zlbl = document.getElementById('zlbl');
  const toastEl = document.getElementById('toast');
  let curTab = 'graph';
  let scale = 1.0;
  let toastTimer = null;

  function showToast(msg) {{
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('show'), 1400);
  }}

  function copyText(txt, label) {{
    const done = () => showToast(label || ('Copied ' + txt));
    if (navigator.clipboard && window.isSecureContext) {{
      navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
    }} else {{
      fallbackCopy(txt, done);
    }}
  }}

  function fallbackCopy(txt, onDone) {{
    try {{
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, ta.value.length);
      document.execCommand('copy');
      document.body.removeChild(ta);
      if (onDone) onDone();
    }} catch (e) {{}}
  }}

  function copyPseudo() {{
    copyText(PSEUDO_PLAIN, 'Pseudo-C copied');
  }}

  function setTab(tab) {{
    curTab = tab;
    const isGraph = (tab === 'graph');
    wrap.style.display = isGraph ? 'block' : 'none';
    pseudoView.style.display = isGraph ? 'none' : 'block';
    graphCtrls.style.display = isGraph ? 'flex' : 'none';
    pseudoCtrls.style.display = isGraph ? 'none' : 'flex';
    tabGraph.classList.toggle('active', isGraph);
    tabPseudo.classList.toggle('active', !isGraph);
  }}

  function setScale(s) {{
    scale = Math.max(0.2, Math.min(2.5, s));
    svg.style.width = Math.round(BASE_W * scale) + 'px';
    svg.style.height = Math.round(BASE_H * scale) + 'px';
    zlbl.textContent = Math.round(scale * 100) + '%';
  }}
  function zoomBy(f) {{ setScale(scale * f); }}
  function fitW() {{
    if (wrap.clientWidth > 0) setScale(Math.min(1.0, (wrap.clientWidth - 8) / BASE_W));
  }}

  let isDown = false, startX = 0, startY = 0, scrollL = 0, scrollT = 0, moved = 0;
  wrap.addEventListener('mousedown', (e) => {{
    if (e.button !== 0) return;
    isDown = true;
    moved = 0;
    startX = e.clientX;
    startY = e.clientY;
    scrollL = wrap.scrollLeft;
    scrollT = wrap.scrollTop;
    wrap.classList.add('dragging');
  }});
  window.addEventListener('mousemove', (e) => {{
    if (!isDown) return;
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    moved = Math.max(moved, Math.abs(dx) + Math.abs(dy));
    wrap.scrollLeft = scrollL - dx;
    wrap.scrollTop = scrollT - dy;
  }});
  window.addEventListener('mouseup', () => {{
    isDown = false;
    wrap.classList.remove('dragging');
  }});

  svg.addEventListener('click', (e) => {{
    if (moved > 5) return;
    const node = e.target.closest('text[data-va]');
    if (node) copyText(node.getAttribute('data-va'));
  }});

  window.addEventListener('keydown', (e) => {{
    if (e.key === 'Tab' || e.key === ' ' || e.key === 'F5') {{
      e.preventDefault();
      setTab(curTab === 'graph' ? 'pseudo' : 'graph');
    }} else if (curTab === 'graph') {{
      if (e.key === '+' || e.key === '=') zoomBy(1.25);
      else if (e.key === '-') zoomBy(0.8);
      else if (e.key === '0') fitW();
    }}
  }});

  fitW();
  window.addEventListener('load', fitW);
</script>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return out_path
