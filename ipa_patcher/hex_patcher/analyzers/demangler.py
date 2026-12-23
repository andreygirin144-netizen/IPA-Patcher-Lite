# -*- coding: utf-8 -*-
from typing import Dict, List, Optional, Tuple


_CPP_BUILTIN = {
    "v": "void", "w": "wchar_t", "b": "bool", "c": "char",
    "a": "signed char", "h": "unsigned char", "s": "short",
    "t": "unsigned short", "i": "int", "j": "unsigned int",
    "l": "long", "m": "unsigned long", "x": "long long",
    "y": "unsigned long long", "f": "float", "d": "double",
    "e": "long double", "z": "...", "Dn": "std::nullptr_t",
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
    "dv": "operator/", "aS": "operator=", "ix": "operator[]",
    "cl": "operator()", "pt": "operator->", "de": "operator*",
    "ad": "operator&", "pp": "operator++", "mm": "operator--",
}

_SWIFT_STD = {
    "SS": "String", "Si": "Int", "Su": "UInt", "Sb": "Bool",
    "Sf": "Float", "Sd": "Double", "Sc": "UnicodeScalar",
    "s": "Swift", "Say": "Array", "SD": "Dictionary", "Sh": "Set",
    "So": "__C", "SP": "UnsafePointer", "Sp": "UnsafeMutablePointer",
    "SV": "UnsafeRawPointer", "Sv": "UnsafeMutableRawPointer",
}


class _CppParser:
    def __init__(self, s: str):
        self.s = s
        self.pos = 0
        self.subs: List[str] = []

    def _eof(self) -> bool:
        return self.pos >= len(self.s)

    def _peek(self, n: int = 1) -> str:
        return self.s[self.pos:self.pos + n]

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
        if self._peek() == "_":
            self.pos += 1
        try:
            idx = int(idx_str, 36) + 1
            return self.subs[idx] if 0 <= idx < len(self.subs) else "S?"
        except Exception:
            return "S?"

    def _read_nested(self, depth: int = 0) -> Tuple[str, str]:
        if depth > 16 or self._eof():
            return "", ""
        self.pos += 1
        qual = ""
        while self._peek() in ("K", "V", "r"):
            if self._peek() == "K":
                qual = " const"
            self.pos += 1
        parts: List[str] = []
        while not self._eof() and self._peek() != "E":
            if self._peek() == "S":
                sub = self._read_sub()
                if sub:
                    parts.append(sub)
                    continue
                break
            if self._peek().isdigit():
                ident = self._read_ident()
                if ident:
                    parts.append(ident)
                    self.subs.append("::".join(parts))
                    continue
                break
            if self._peek(2) in ("C1", "C2", "C3"):
                self.pos += 2
                if parts:
                    parts.append(parts[-1])
                continue
            if self._peek(2) in ("D0", "D1", "D2"):
                self.pos += 2
                if parts:
                    parts.append("~" + parts[-1])
                continue
            if self._peek(2) in _CPP_OPS:
                parts.append(_CPP_OPS[self._peek(2)])
                self.pos += 2
                continue
            if self._peek() == "I":
                targs = self._read_template_args(depth + 1)
                if parts:
                    parts[-1] += f"<{targs}>"
                continue
            break
        if self._peek() == "E":
            self.pos += 1
        return "::".join(parts), qual

    def _read_template_args(self, depth: int) -> str:
        self.pos += 1
        args = []
        while not self._eof() and self._peek() != "E":
            tp = self._read_type(depth + 1)
            if not tp:
                break
            args.append(tp)
        if self._peek() == "E":
            self.pos += 1
        return ", ".join(args)

    def _read_type(self, depth: int = 0) -> Optional[str]:
        if depth > 16 or self._eof():
            return None
        c = self._peek()
        if c == "P":
            self.pos += 1
            inner = self._read_type(depth + 1)
            return f"{inner}*" if inner else "void*"
        if c == "R":
            self.pos += 1
            inner = self._read_type(depth + 1)
            return f"{inner}&" if inner else "void&"
        if c == "O":
            self.pos += 1
            inner = self._read_type(depth + 1)
            return f"{inner}&&" if inner else "void&&"
        if c == "K":
            self.pos += 1
            inner = self._read_type(depth + 1)
            return f"const {inner}" if inner else "const"
        if c == "N":
            name, _ = self._read_nested(depth + 1)
            return name or None
        if c == "S":
            sub = self._read_sub()
            if sub and self._peek() == "I":
                sub += f"<{self._read_template_args(depth + 1)}>"
            return sub
        if self._peek(2) in _CPP_BUILTIN:
            self.pos += 2
            return _CPP_BUILTIN[self.s[self.pos - 2:self.pos]]
        if c in _CPP_BUILTIN:
            self.pos += 1
            return _CPP_BUILTIN[c]
        if c.isdigit():
            ident = self._read_ident()
            if ident:
                self.subs.append(ident)
                if self._peek() == "I":
                    ident += f"<{self._read_template_args(depth + 1)}>"
                    self.subs.append(ident)
            return ident
        return None

    def parse(self) -> Optional[str]:
        if not self.s:
            return None
        qual = ""
        if self._peek() == "N":
            name, qual = self._read_nested()
        elif self._peek().isdigit():
            name = self._read_ident() or ""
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
        if params == ["void"]:
            params = []
        return f"{name}({', '.join(params)}){qual}"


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

    pos = 0
    nlen = len(s)
    subs: List[str] = []
    chain: List[str] = []
    types: List[str] = []
    suffix_tags: List[str] = []
    guard = 0

    while pos < nlen and guard < 64:
        guard += 1
        ch = s[pos]

        if ch.isdigit():
            st = pos
            while pos < nlen and s[pos].isdigit():
                pos += 1
            cnt = int(s[st:pos])
            if cnt <= 0 or pos + cnt > nlen:
                break
            ident = s[pos:pos + cnt]
            pos += cnt
            subs.append(ident)
            if pos < nlen and s[pos] in ("C", "V", "O", "P"):
                pos += 1
            chain.append(ident)
            continue

        if s[pos:pos + 3] in _SWIFT_STD:
            tp = _SWIFT_STD[s[pos:pos + 3]]
            pos += 3
            types.append(tp)
            continue

        if s[pos:pos + 2] in _SWIFT_STD:
            tp = _SWIFT_STD[s[pos:pos + 2]]
            pos += 2
            if tp in ("Swift", "__C"):
                chain.append(tp)
            else:
                types.append(tp)
            continue

        if ch == "y":
            pos += 1
            types.append("()")
            continue

        if ch == "S" and pos + 1 < nlen:
            nx = s[pos + 1]
            if "A" <= nx <= "Z":
                idx = ord(nx) - ord("A")
                pos += 2
                if 0 <= idx < len(subs):
                    chain.append(subs[idx])
                continue
            if nx == "g":
                pos += 2
                if types:
                    types[-1] = types[-1] + "?"
                continue
            if nx == "Q":
                pos += 2
                if types:
                    types[-1] = types[-1] + "!"
                continue

        if ch in ("C", "V", "O", "P", "t", "_"):
            pos += 1
            continue

        if s[pos:pos + 2] == "vg":
            pos += 2
            suffix_tags.append("getter")
            continue
        if s[pos:pos + 2] == "vs":
            pos += 2
            suffix_tags.append("setter")
            continue
        if s[pos:pos + 2] == "vM":
            pos += 2
            suffix_tags.append("modify")
            continue
        if s[pos:pos + 2] == "vp":
            pos += 2
            suffix_tags.append("prop")
            continue
        if s[pos:pos + 2] in ("fc", "fC"):
            pos += 2
            chain.append("init")
            continue
        if s[pos:pos + 2] in ("fd", "fD"):
            pos += 2
            chain.append("deinit")
            continue
        if s[pos:pos + 2] == "To":
            pos += 2
            suffix_tags.append("@objc")
            continue
        if s[pos:pos + 2] in ("Tw", "TW"):
            pos += 2
            suffix_tags.append("witness")
            continue
        if ch == "F":
            pos += 1
            suffix_tags.append("func")
            continue

        pos += 1

    if not chain:
        return name

    head = ".".join(chain)
    tags = [t for t in suffix_tags if t != "func"]
    if tags:
        head += "." + ".".join(tags)

    if "func" in suffix_tags or "init" in chain:
        if len(types) >= 2:
            ret_t = types[-2] if types[-1] == "()" else types[0]
            arg_t = ", ".join(t for t in types[1:] if t != "()")
            if len(types) == 2 and types[0] == "()" and types[1] == "()":
                return f"{head}() -> ()"
            return f"{head}({arg_t}) -> {ret_t}"
        return f"{head}()"
    if types:
        return f"{head} : {types[-1]}"
    return head


def demangle(name: str) -> str:
    if not name:
        return name
    if name.startswith(("_$s", "$s", "_$S", "$S")):
        return demangle_swift(name)
    if name.startswith(("__Z", "_Z")):
        return demangle_cpp(name)
    return name
