# -*- coding: utf-8 -*-
from typing import Dict, List, Optional, Tuple


_CPP_BUILTIN = {
    "v": "void", "w": "wchar_t", "b": "bool", "c": "char",
    "a": "signed char", "h": "unsigned char", "s": "short",
    "t": "unsigned short", "i": "int", "j": "unsigned int",
    "l": "long", "m": "unsigned long", "x": "long long",
    "y": "unsigned long long", "n": "__int128", "o": "unsigned __int128",
    "f": "float", "d": "double", "e": "long double", "g": "__float128",
    "z": "...",
    "Dn": "std::nullptr_t", "Ds": "char16_t", "Di": "char32_t",
    "Du": "char8_t", "Dh": "_Float16", "Da": "auto", "Dc": "decltype(auto)",
}

_CPP_STD_SUBS = {
    "St": "std",
    "Sa": "std::allocator",
    "Sb": "std::basic_string",
    "Ss": "std::string",
    "Si": "std::istream",
    "So": "std::ostream",
    "Sd": "std::iostream",
}

_CPP_OPS = {
    "nw": "operator new", "na": "operator new[]",
    "dl": "operator delete", "da": "operator delete[]",
    "eq": "operator==", "ne": "operator!=", "lt": "operator<",
    "gt": "operator>", "le": "operator<=", "ge": "operator>=",
    "pl": "operator+", "mi": "operator-", "ml": "operator*",
    "dv": "operator/", "rm": "operator%", "an": "operator&",
    "or": "operator|", "eo": "operator^", "aS": "operator=",
    "pL": "operator+=", "mI": "operator-=", "mL": "operator*=",
    "dV": "operator/=", "ls": "operator<<", "rs": "operator>>",
    "ix": "operator[]", "cl": "operator()", "pt": "operator->",
    "de": "operator*", "ad": "operator&", "pp": "operator++",
    "mm": "operator--", "nt": "operator!", "co": "operator~",
    "ss": "operator<=>",
}

_CPP_RTTI_PREFIXES = {
    "TV": "vtable for ",
    "TT": "VTT for ",
    "TI": "typeinfo for ",
    "TS": "typeinfo name for ",
    "GV": "guard variable for ",
}

_SWIFT_STD_2 = {
    "SS": "String", "Si": "Int", "Su": "UInt", "Sb": "Bool",
    "Sf": "Float", "Sd": "Double", "Sc": "UnicodeScalar",
    "SV": "UnsafeRawPointer", "Sv": "UnsafeMutableRawPointer",
    "SL": "Comparable", "SQ": "Equatable", "SH": "Hashable",
    "SE": "Encodable", "Se": "Decodable", "ST": "Sequence",
    "Sl": "Collection", "SM": "MutableCollection", "SY": "RawRepresentable",
}

_SWIFT_GENERIC_WRAPPERS = {
    "Say": ("[", "]"),
    "SD": ("[", "]"),
    "Sh": ("Set<", ">"),
    "SP": ("UnsafePointer<", ">"),
    "Sp": ("UnsafeMutablePointer<", ">"),
    "SR": ("UnsafeBufferPointer<", ">"),
    "Sr": ("UnsafeMutableBufferPointer<", ">"),
}


class _CppParser:
    def __init__(self, s: str):
        self.s = s
        self.pos = 0
        self.subs: List[str] = []
        self.targs: List[str] = []
        self.last_was_template = False

    def _eof(self) -> bool:
        return self.pos >= len(self.s)

    def _peek(self, n: int = 1) -> str:
        return self.s[self.pos:self.pos + n]

    def _add_sub(self, val: str) -> None:
        if val:
            self.subs.append(val)

    def _read_num(self) -> Optional[int]:
        start = self.pos
        while not self._eof() and self.s[self.pos].isdigit():
            self.pos += 1
        if self.pos == start:
            return None
        return int(self.s[start:self.pos])

    def _read_ident(self) -> Optional[str]:
        n = self._read_num()
        if n is None or n <= 0 or self.pos + n > len(self.s):
            return None
        val = self.s[self.pos:self.pos + n]
        self.pos += n
        return val

    def _read_sub(self) -> Optional[str]:
        for k, v in _CPP_STD_SUBS.items():
            if self.s.startswith(k, self.pos):
                self.pos += len(k)
                return v
        if self._peek() != "S":
            return None
        self.pos += 1
        if self._peek() == "_":
            self.pos += 1
            return self.subs[0] if self.subs else "S_"
        idx_str = ""
        while not self._eof() and self.s[self.pos] != "_":
            idx_str += self.s[self.pos]
            self.pos += 1
        if self._peek() != "_":
            return None
        self.pos += 1
        try:
            idx = int(idx_str, 36) + 1
            return self.subs[idx] if 0 <= idx < len(self.subs) else "S?"
        except Exception:
            return "S?"

    def _read_tparam(self) -> Optional[str]:
        if self._peek() != "T":
            return None
        self.pos += 1
        if self._peek() == "_":
            self.pos += 1
            return self.targs[0] if self.targs else "T0"
        idx_str = ""
        while not self._eof() and self.s[self.pos] != "_":
            idx_str += self.s[self.pos]
            self.pos += 1
        if self._peek() != "_":
            return None
        self.pos += 1
        try:
            idx = int(idx_str, 36) + 1
            return self.targs[idx] if 0 <= idx < len(self.targs) else f"T{idx}"
        except Exception:
            return "T?"

    def _read_nested(self, depth: int = 0) -> Tuple[str, str, bool]:
        if depth > 20 or self._eof():
            return "", "", False
        self.pos += 1
        qual = ""
        while self._peek() in ("K", "V", "r"):
            if self._peek() == "K":
                qual = " const"
            elif self._peek() == "V":
                qual += " volatile"
            self.pos += 1

        parts: List[str] = []
        last_tmpl = False
        while not self._eof() and self._peek() != "E":
            if self._peek(2) == "St":
                self.pos += 2
                parts.append("std")
                last_tmpl = False
                continue
            if self._peek() == "S":
                sub = self._read_sub()
                if sub:
                    parts.append(sub)
                    last_tmpl = False
                    continue
                break
            if self._peek() == "T":
                tp = self._read_tparam()
                if tp:
                    parts.append(tp)
                    last_tmpl = False
                    continue
                break
            if self._peek().isdigit():
                ident = self._read_ident()
                if ident:
                    parts.append(ident)
                    self._add_sub("::".join(parts))
                    last_tmpl = False
                    continue
                break
            if self._peek(2) in ("C1", "C2", "C3"):
                self.pos += 2
                if parts:
                    parts.append(parts[-1])
                last_tmpl = False
                continue
            if self._peek(2) in ("D0", "D1", "D2"):
                self.pos += 2
                if parts:
                    parts.append("~" + parts[-1].split("<", 1)[0])
                last_tmpl = False
                continue
            if self._peek(2) in _CPP_OPS:
                parts.append(_CPP_OPS[self._peek(2)])
                self.pos += 2
                last_tmpl = False
                continue
            if self._peek() == "I":
                targs = self._read_template_args(depth + 1)
                if parts:
                    parts[-1] += f"<{targs}>"
                    self._add_sub("::".join(parts))
                last_tmpl = True
                continue
            if self._peek() == "L":
                self.pos += 1
                continue
            break

        if self._peek() == "E":
            self.pos += 1
        return "::".join(parts), qual, last_tmpl

    def _read_template_args(self, depth: int) -> str:
        self.pos += 1
        args = []
        while not self._eof() and self._peek() != "E":
            if self._peek() == "L":
                self.pos += 1
                lt = self._read_type(depth + 1)
                val = ""
                while not self._eof() and self._peek() != "E":
                    val += self.s[self.pos]
                    self.pos += 1
                if self._peek() == "E":
                    self.pos += 1
                if val.startswith("n"):
                    val = "-" + val[1:]
                args.append(val if (lt and val) else (lt or val or "0"))
                continue
            tp = self._read_type(depth + 1)
            if not tp:
                break
            args.append(tp)
        if self._peek() == "E":
            self.pos += 1
        if not self.targs:
            self.targs = list(args)
        return ", ".join(args)

    def _read_type(self, depth: int = 0) -> Optional[str]:
        if depth > 24 or self._eof():
            return None
        c = self._peek()

        if c == "P":
            self.pos += 1
            if self._peek() == "F":
                fn_sig = self._read_func_type(depth + 1)
                if fn_sig:
                    ret_t, arg_t = fn_sig
                    res = f"{ret_t} (*)({arg_t})"
                    self._add_sub(res)
                    return res
                return "void (*)()"
            inner = self._read_type(depth + 1)
            res = f"{inner}*" if inner else "void*"
            self._add_sub(res)
            return res

        if c == "R":
            self.pos += 1
            inner = self._read_type(depth + 1)
            res = f"{inner}&" if inner else "void&"
            self._add_sub(res)
            return res

        if c == "O":
            self.pos += 1
            inner = self._read_type(depth + 1)
            res = f"{inner}&&" if inner else "void&&"
            self._add_sub(res)
            return res

        if c == "K":
            self.pos += 1
            inner = self._read_type(depth + 1)
            res = f"const {inner}" if inner else "const"
            self._add_sub(res)
            return res

        if c == "V":
            self.pos += 1
            inner = self._read_type(depth + 1)
            res = f"volatile {inner}" if inner else "volatile"
            self._add_sub(res)
            return res

        if c == "r":
            self.pos += 1
            inner = self._read_type(depth + 1)
            res = f"{inner} __restrict" if inner else "__restrict"
            self._add_sub(res)
            return res

        if c == "A":
            self.pos += 1
            dim = self._read_num()
            if self._peek() == "_":
                self.pos += 1
            elem = self._read_type(depth + 1)
            if elem:
                res = f"{elem}[{dim if dim is not None else ''}]"
                self._add_sub(res)
                return res
            return None

        if c == "F":
            fn_sig = self._read_func_type(depth + 1)
            if fn_sig:
                ret_t, arg_t = fn_sig
                res = f"{ret_t}({arg_t})"
                self._add_sub(res)
                return res
            return None

        if c == "N":
            name, _, _ = self._read_nested(depth + 1)
            return name or None

        if c == "S":
            sub = self._read_sub()
            if sub and self._peek() == "I":
                sub += f"<{self._read_template_args(depth + 1)}>"
                self._add_sub(sub)
            return sub

        if c == "T":
            tp = self._read_tparam()
            if tp and self._peek() == "I":
                tp += f"<{self._read_template_args(depth + 1)}>"
                self._add_sub(tp)
            return tp

        if self._peek(2) in _CPP_BUILTIN:
            self.pos += 2
            return _CPP_BUILTIN[self.s[self.pos - 2:self.pos]]

        if c in _CPP_BUILTIN:
            self.pos += 1
            return _CPP_BUILTIN[c]

        if c.isdigit():
            ident = self._read_ident()
            if ident:
                self._add_sub(ident)
                if self._peek() == "I":
                    ident += f"<{self._read_template_args(depth + 1)}>"
                    self._add_sub(ident)
            return ident

        return None

    def _read_func_type(self, depth: int) -> Optional[Tuple[str, str]]:
        if self._peek() != "F":
            return None
        self.pos += 1
        if self._peek() == "Y":
            self.pos += 1
        ret_t = self._read_type(depth + 1)
        if not ret_t:
            return None
        params = []
        while not self._eof() and self._peek() != "E":
            tp = self._read_type(depth + 1)
            if not tp:
                break
            params.append(tp)
        if self._peek() == "E":
            self.pos += 1
        if params == ["void"]:
            params = []
        return ret_t, ", ".join(params)

    def _read_unqualified_name(self) -> Optional[str]:
        if self._peek().isdigit():
            return self._read_ident()
        if self._peek(2) in _CPP_OPS:
            op = _CPP_OPS[self._peek(2)]
            self.pos += 2
            return op
        return None

    def parse(self) -> Optional[str]:
        if not self.s:
            return None

        for pref, label in _CPP_RTTI_PREFIXES.items():
            if self.s.startswith(pref):
                self.pos += len(pref)
                tp = self._read_type()
                return f"{label}{tp}" if tp else None

        if self.s.startswith("Th"):
            self.pos += 2
            if self._peek() == "n":
                self.pos += 1
            self._read_num()
            if self._peek() == "_":
                self.pos += 1
                sub_res = _CppParser(self.s[self.pos:]).parse()
                return f"non-virtual thunk to {sub_res}" if sub_res else None

        qual = ""
        func_is_template = False

        if self._peek() == "N":
            name, qual, func_is_template = self._read_nested()
        elif self._peek(2) == "St":
            self.pos += 2
            unq = self._read_unqualified_name()
            if not unq:
                return None
            name = f"std::{unq}"
            if self._peek() == "I":
                self._add_sub(name)
                name += f"<{self._read_template_args(0)}>"
                func_is_template = True
        elif self._peek().isdigit():
            name = self._read_ident() or ""
            if name and self._peek() == "I":
                self._add_sub(name)
                name += f"<{self._read_template_args(0)}>"
                func_is_template = True
        elif self._peek(2) in _CPP_OPS:
            name = _CPP_OPS[self._peek(2)]
            self.pos += 2
            if self._peek() == "I":
                self._add_sub(name)
                name += f"<{self._read_template_args(0)}>"
                func_is_template = True
        elif self._peek() == "S":
            name = self._read_sub() or ""
        else:
            return None

        if not name:
            return None
        if self._eof():
            return name + qual

        params = []
        while not self._eof():
            tp = self._read_type()
            if not tp:
                break
            params.append(tp)

        if not params:
            return name + qual

        ret_prefix = ""
        if func_is_template and len(params) >= 2:
            ret_prefix = params[0] + " "
            params = params[1:]
        if params == ["void"]:
            params = []
        return f"{ret_prefix}{name}({', '.join(params)}){qual}"


def demangle_cpp(name: str) -> str:
    if name.startswith("__Z"):
        body = name[3:]
    elif name.startswith("_Z"):
        body = name[2:]
    else:
        return name
    try:
        res = _CppParser(body).parse()
        return res if res else name
    except Exception:
        return name


class _SwiftParser:
    def __init__(self, s: str):
        self.s = s
        self.pos = 0
        self.nlen = len(s)
        self.subs: List[str] = []

    def _eof(self) -> bool:
        return self.pos >= self.nlen

    def _peek(self, n: int = 1) -> str:
        return self.s[self.pos:self.pos + n]

    def _read_ident(self) -> Optional[str]:
        if self._eof() or not self.s[self.pos].isdigit():
            return None
        st = self.pos
        while not self._eof() and self.s[self.pos].isdigit():
            self.pos += 1
        cnt = int(self.s[st:self.pos])
        if cnt <= 0 or self.pos + cnt > self.nlen:
            self.pos = st
            return None
        val = self.s[self.pos:self.pos + cnt]
        self.pos += cnt
        return val

    def _read_sub(self) -> Optional[str]:
        if self._peek() != "S":
            return None
        st = self.pos
        self.pos += 1
        if self._peek() == "_":
            self.pos += 1
            return self.subs[0] if self.subs else None
        if self._peek().isdigit():
            num_st = self.pos
            while not self._eof() and self.s[self.pos].isdigit():
                self.pos += 1
            if self._peek() == "_":
                idx = int(self.s[num_st:self.pos]) + 1
                self.pos += 1
                return self.subs[idx] if 0 <= idx < len(self.subs) else None
        self.pos = st
        return None

    def _has_matching_G_before_sig_end(self) -> bool:
        depth = 0
        for ch in self.s[self.pos + 1:]:
            if ch == "y":
                depth += 1
            elif ch == "G":
                if depth == 0:
                    return True
                depth -= 1
            elif ch in ("F",):
                return False
        return False

    def _read_type(self, depth: int = 0) -> Optional[str]:
        if depth > 20 or self._eof():
            return None

        res: Optional[str] = None
        ch = self._peek()

        if ch == "y":
            self.pos += 1
            res = "()"

        elif self._peek(3) in _SWIFT_GENERIC_WRAPPERS:
            tag = self._peek(3)
            pre, post = _SWIFT_GENERIC_WRAPPERS[tag]
            self.pos += 3
            elem = self._read_type(depth + 1) or "Any"
            if self._peek() == "G":
                self.pos += 1
            res = f"{pre}{elem}{post}"

        elif self._peek(2) == "SD":
            self.pos += 2
            k_t = self._read_type(depth + 1) or "AnyHashable"
            v_t = self._read_type(depth + 1) or "Any"
            if self._peek() == "G":
                self.pos += 1
            res = f"[{k_t}: {v_t}]"

        elif self._peek(2) in _SWIFT_GENERIC_WRAPPERS:
            tag = self._peek(2)
            pre, post = _SWIFT_GENERIC_WRAPPERS[tag]
            self.pos += 2
            elem = self._read_type(depth + 1) or "Any"
            if self._peek() == "G":
                self.pos += 1
            res = f"{pre}{elem}{post}"

        elif self._peek(2) == "So":
            self.pos += 2
            ident = self._read_ident()
            if ident:
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                self.subs.append(ident)
                res = ident

        elif self._peek(2) in _SWIFT_STD_2:
            res = _SWIFT_STD_2[self._peek(2)]
            self.pos += 2

        elif ch == "s" and self.pos + 1 < self.nlen and self.s[self.pos + 1].isdigit():
            self.pos += 1
            ident = self._read_ident()
            if ident:
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                full = f"Swift.{ident}"
                self.subs.append(full)
                res = ident

        elif ch == "S":
            sub = self._read_sub()
            if sub:
                res = sub

        elif ch == "A" and self.pos + 1 < self.nlen and "A" <= self.s[self.pos + 1] <= "Z":
            nx = self.s[self.pos + 1]
            self.pos += 2
            idx = ord(nx) - ord("A")
            if 0 <= idx < len(self.subs):
                res = self.subs[idx]
            elif self.subs:
                res = self.subs[-1]
            else:
                res = "Self"

        elif ch.isdigit():
            parts = []
            while not self._eof() and self._peek().isdigit():
                ident = self._read_ident()
                if not ident:
                    break
                parts.append(ident)
                self.subs.append(ident)
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                    break
                if not self._peek().isdigit():
                    break
            if parts:
                res = ".".join(parts)
                self.subs.append(res)

        elif ch == "x":
            self.pos += 1
            res = "Self"

        elif ch == "q" and self.pos + 1 < self.nlen and self.s[self.pos + 1] in ("_", "d", "x", "z"):
            self.pos += 2
            res = "T"

        if res is None:
            return None

        if self._peek() == "y" and self._has_matching_G_before_sig_end():
            self.pos += 1
            g_args = []
            while not self._eof() and self._peek() != "G":
                if self._peek() in ("_", "t"):
                    self.pos += 1
                    continue
                gt = self._read_type(depth + 1)
                if not gt:
                    break
                g_args.append(gt)
            if self._peek() == "G":
                self.pos += 1
            if g_args:
                res = f"{res}<{', '.join(g_args)}>"

        while not self._eof():
            if self._peek(2) == "Sg":
                self.pos += 2
                res += "?"
            elif self._peek(2) == "SQ":
                self.pos += 2
                res += "!"
            elif self._peek(2) == "_p":
                self.pos += 2
            else:
                break

        return res

    def _read_param_list(self) -> List[str]:
        if self._peek() == "y":
            self.pos += 1
            return []
        params: List[str] = []
        guard = 0
        while not self._eof() and guard < 32:
            guard += 1
            ch = self._peek()
            if ch in ("F", "K", "t", "c", "C"):
                if ch == "t":
                    self.pos += 1
                break
            if ch == "_":
                self.pos += 1
                continue
            if self._peek(2) in ("Ya", "Tu"):
                break
            tp = self._read_type()
            if not tp:
                break
            params.append(tp)
        return params

    def parse(self) -> Optional[str]:
        if not self.s:
            return None

        chain: List[str] = []
        bare_after_nominal: List[str] = []
        seen_nominal = False
        meta_prefix = ""
        prop_tag = ""
        is_throws = False
        is_async = False
        is_init = False
        is_deinit = False
        is_func = False

        guard = 0
        while not self._eof() and guard < 64:
            guard += 1
            ch = self._peek()

            if ch == "E" and chain:
                self.pos += 1
                bare_after_nominal.clear()
                continue

            if ch == "s" and self.pos + 1 < self.nlen and self.s[self.pos + 1].isdigit():
                self.pos += 1
                ident = self._read_ident()
                if not ident:
                    break
                self.subs.append(ident)
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                    seen_nominal = True
                    bare_after_nominal.clear()
                elif seen_nominal:
                    bare_after_nominal.append(ident)
                chain.append(ident)
                continue

            if self._peek(2) == "So":
                self.pos += 2
                ident = self._read_ident()
                if not ident:
                    break
                self.subs.append(ident)
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                    seen_nominal = True
                    bare_after_nominal.clear()
                chain.append(ident)
                continue

            if ch.isdigit():
                ident = self._read_ident()
                if not ident:
                    break
                self.subs.append(ident)
                if self._peek() in ("C", "V", "O", "P"):
                    self.pos += 1
                    seen_nominal = True
                    bare_after_nominal.clear()
                    chain.append(ident)
                else:
                    if not chain:
                        chain.append(ident)
                    else:
                        bare_after_nominal.append(ident)
                        if len(bare_after_nominal) == 1:
                            chain.append(ident)
                continue

            if self._peek(2) == "Ma":
                self.pos += 2
                meta_prefix = "type metadata accessor for "
                break
            if self._peek(2) == "Mn":
                self.pos += 2
                meta_prefix = "nominal type descriptor for "
                break
            if self._peek(2) == "Mm":
                self.pos += 2
                meta_prefix = "metaclass for "
                break
            if self._peek(2) == "Mc":
                self.pos += 2
                meta_prefix = "protocol conformance descriptor for "
                break
            if self._peek(2) == "Mp":
                self.pos += 2
                meta_prefix = "protocol descriptor for "
                break
            if self._peek(2) == "WV":
                self.pos += 2
                meta_prefix = "value witness table for "
                break
            if self._peek(2) == "WZ":
                self.pos += 2
                meta_prefix = "one-time initialization for "
                break

            if self._peek(2) in ("fc", "fC"):
                self.pos += 2
                is_init = True
                chain.append("init")
                is_func = True
                break
            if self._peek(2) in ("fd", "fD"):
                self.pos += 2
                is_deinit = True
                chain.append("deinit")
                break

            if ch in ("y", "A", "S") or self._peek(3) in _SWIFT_GENERIC_WRAPPERS:
                saved_pos = self.pos
                ret_t = self._read_type()
                if ret_t is None:
                    self.pos = saved_pos + 1
                    continue

                if self._peek(2) == "vg":
                    self.pos += 2
                    prop_tag = "getter"
                    return f"{'.'.join(chain)}.{prop_tag} : {ret_t}" if chain else ret_t
                if self._peek(2) == "vs":
                    self.pos += 2
                    prop_tag = "setter"
                    return f"{'.'.join(chain)}.{prop_tag} : {ret_t}" if chain else ret_t
                if self._peek(2) == "vM":
                    self.pos += 2
                    prop_tag = "modify"
                    return f"{'.'.join(chain)}.{prop_tag} : {ret_t}" if chain else ret_t
                if self._peek(2) == "vp":
                    self.pos += 2
                    return f"{'.'.join(chain)} : {ret_t}" if chain else ret_t
                if self._peek(3) == "vau":
                    self.pos += 3
                    return f"{'.'.join(chain)}.unsafeMutableAddressor : {ret_t}" if chain else ret_t

                params = self._read_param_list()
                while not self._eof():
                    if self._peek() == "K":
                        is_throws = True
                        self.pos += 1
                    elif self._peek(2) in ("Ya", "Tu"):
                        is_async = True
                        self.pos += 2
                    elif self._peek(2) in ("cf", "c "):
                        self.pos += 1
                    elif self._peek(2) in ("fc", "fC"):
                        self.pos += 2
                        is_init = True
                        is_func = True
                        chain.append("init")
                        break
                    elif self._peek() in ("F", "C"):
                        self.pos += 1
                        is_func = True
                        break
                    else:
                        self.pos += 1

                if not chain:
                    return None

                if is_init:
                    labels = bare_after_nominal
                else:
                    labels = bare_after_nominal[1:] if len(bare_after_nominal) > 1 else []

                if labels and len(labels) == len(params):
                    arg_s = ", ".join(f"{lbl}: {tp}" for lbl, tp in zip(labels, params))
                else:
                    arg_s = ", ".join(params)

                qual = ""
                if is_async:
                    qual += " async"
                if is_throws:
                    qual += " throws"
                head = ".".join(chain)
                if is_func or is_init:
                    return f"{head}({arg_s}){qual} -> {ret_t}"
                return f"{head} : {ret_t}"

            self.pos += 1

        if not chain:
            return None

        head = ".".join(chain)
        if meta_prefix:
            return f"{meta_prefix}{head}"
        if is_deinit:
            return f"{head}()"
        if prop_tag:
            return f"{head}.{prop_tag}"
        return head


def demangle_swift(name: str) -> str:
    s = name
    for pref in ("_$s", "$s", "_$S", "$S"):
        if s.startswith(pref):
            s = s[len(pref):]
            break
    else:
        return name

    if not s:
        return name

    try:
        res = _SwiftParser(s).parse()
        return res if res else name
    except Exception:
        return name


def demangle(name: str) -> str:
    if not name:
        return name
    if name.startswith(("_$s", "$s", "_$S", "$S")):
        return demangle_swift(name)
    if name.startswith(("__Z", "_Z")):
        return demangle_cpp(name)
    return name
