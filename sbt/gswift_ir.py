"""Pure Swift LLVM-IR signature parser and shorthand spec helpers shared by gswift.py and gswift_iface.py.
Keeps Swift IR parsing in a leaf module with zero local imports so sbt/ remains strictly acyclic.
Library; imported by sbt/gswift.py and sbt/gswift_iface.py."""
###############
# imports and constants
###############
from __future__ import annotations
import re
from typing import Any

SCALARS = {"i1": ("bool", 1), "i8": ("uint8_t", 1), "i16": ("uint16_t", 2), "i32": ("uint32_t", 4), "i64": ("uint64_t", 8),
           "ptr": ("void*", 8), "float": ("float", 4), "double": ("double", 8)}
PRE_WORDS = {"declare", "define", "internal", "hidden", "private", "linkonce_odr", "weak_odr", "extern_weak", "dso_local",
             "protected", "local_unnamed_addr", "unnamed_addr", "noundef", "noalias", "nonnull", "zeroext", "signext", "swiftcc",
             "swifttailcc", "available_externally", "external", "weak", "linkonce", "inreg"}
RET_EXT = {"zeroext": "z", "signext": "s"}
ABI_SIGS = {"_swift_deletedMethodError": "swift||",                    # no parameters, never returns: every convention agrees
            "_swift_bridgeObjectRelease_n": "c||ptr,i32",              # optimized ARC can combine multiple releases into one call
            "_swift_getKeyPath": "c|ptr|ptr,ptr"}                      # runtime entry point (pattern, arguments) -> key path
CORO_RE = re.compile(r"[vi][rM](?:TW|Tj)?$")                           # read / modify accessor of a var or subscript (yield-once)

###############
# LLVM IR parsing
###############
def split_top(s: str) -> list[str]:
    """Comma-separated items at bracket depth 0 (brackets and commas inside a quoted LLVM name do not count)."""
    out, depth, cur, quoted = [], 0, "", False
    for ch in s:
        quoted ^= ch == '"'                                            # LLVM escapes a quote inside a name as \22
        if not quoted: depth += ch in "({[<"; depth -= ch in ")}]>"
        if ch == "," and depth == 0 and not quoted: out.append(cur.strip()); cur = ""
        else: cur += ch
    return out + ([cur.strip()] if cur.strip() else [])

def matching(s: str, i: int) -> int:
    """Index of the parenthesis closing the one at s[i] (parentheses inside a quoted LLVM name do not count)."""
    depth, quoted = 0, False
    for j in range(i, len(s)):
        quoted ^= s[j] == '"'
        if quoted: continue
        depth += s[j] == "("; depth -= s[j] == ")"
        if depth == 0: return j
    raise ValueError("unbalanced: " + s[:120])

def named_types(ll: str) -> dict[str, str]:
    """LLVM named struct aliases in `ll`."""
    return dict(re.findall(r'^(%[\w.$"<>]+) = type (\{.*\})$', ll, re.M))

def ret_types(t: str, named: dict[str, str]) -> list[str] | None:
    """IR return type -> scalar list ([] for void), None when not expressible."""
    t = named.get(t, t).strip()
    if t == "void": return []
    if t.startswith("{"):
        parts = [p.strip() for p in split_top(t.strip("{} "))]
        return parts if all(p in SCALARS for p in parts) else None
    return [t] if t in SCALARS else None

def param_of(p: str) -> dict[str, str] | None:
    """Parse one LLVM IR parameter into {'t', 'a', 'x'} or None if non-scalar."""
    t = p.split()[0]
    if t not in SCALARS: return None
    a = "sret" if "sret(" in p else "self" if "swiftself" in p else "error" if "swifterror" in p else "async" if "swiftasync" in p else ""
    return {"t": t, "a": a, "x": "s" if " signext" in " " + p else "z" if " zeroext" in " " + p else ""}

def ir_functions(ll: str) -> dict[str, dict[str, Any]]:
    """'_symbol' -> {cc, ret, rx, params} for every declare / define whose types are all scalars."""
    named, out = named_types(ll), {}
    for ln in ll.splitlines():
        if not ln.startswith(("declare ", "define ")): continue
        at = ln.find(" @")
        m = re.match(r'@"([^"]+)"\(|@([\w$.]+)\(', ln[at + 1:])
        if not m: continue
        name = m.group(1) or m.group(2)
        if name.startswith("llvm."): continue
        lp = at + 1 + m.end() - 1
        raw_params = [param_of(p) for p in split_top(ln[lp + 1:matching(ln, lp)])]
        pre = ln[:at]
        brace = pre.find("{")
        rt = pre[brace:pre.rfind("}") + 1] if brace >= 0 else next((w for w in reversed(pre.split()) if w not in PRE_WORDS and not w.startswith(("dereferenceable", "range(", "align"))), "")
        ret = ret_types(rt, named)
        if ret is None or any(p is None for p in raw_params) or "..." in ln[lp:matching(ln, lp)]: continue
        params = [p for p in raw_params if p is not None]
        rx = next((RET_EXT[w] for w in pre.split() if w in RET_EXT), "")
        sig: dict[str, Any] = {"cc": "swift" if " swiftcc " in " " + pre + " " else "c", "ret": ret, "rx": rx, "params": params}
        if CORO_RE.search(name) and ret[:1] == ["ptr"] and params[:1] and params[0]["t"] == "ptr":
            sig["coro"] = True                                         # yield-once ramp: buffer in, (continuation, yielded...) out
        out["_" + name] = sig
    return out

def witness_pairs(ll: str) -> dict[str, str]:
    """Requirement method descriptor ('_$s...Tq') -> witness thunk ('_$s...TW') from every conformance descriptor (Mc)."""
    out: dict[str, str] = {}
    for ln in ll.splitlines():
        if not re.match(r'^@"\$s[^"]*Mc" = ', ln): continue
        refs = re.findall(r'ptrtoint \(ptr @"(?:got\.)?(\$s[^"]+)"', ln)
        for i, r in enumerate(refs):
            if r.endswith("Tq"):
                tw = next((x for x in refs[i + 1:i + 2] if x.endswith("TW")), None)
                if tw: out["_" + r] = "_" + tw
    return out

def swiftc_flags(src: str) -> list[str]:
    """Extra swiftc flags named on a source's first line ('// swiftc: ...')."""
    first = open(src).readline()
    return first.split("swiftc:", 1)[1].split() if "swiftc:" in first else []

def closure_args(ll: str, funcs: dict[str, dict[str, Any]]) -> dict[str, dict[int, dict[str, Any]]]:
    """Import -> {IR parameter index: signature of the function passed there} from every call whose argument is a function of this module (a closure, thunk or partial-application forwarder): how the host will call it back. A Swift function value always carries its context in the self register, so a signature without one gets it appended."""
    defined = set(re.findall(r'^define [^@]*@"?([\w$.]+)"?\(', ll, re.M))
    out: dict[str, dict[int, dict[str, Any]]] = {}
    for ln in ll.splitlines():
        m = re.search(r'\bcall [^@]*@"?([\w$.]+)"?\(', ln)
        if not m or m.group(1) in defined or "_" + m.group(1) not in funcs: continue
        lp = m.end() - 1
        for i, a in enumerate(split_top(ln[lp + 1:matching(ln, lp)])):
            r = re.search(r'ptr(?: [\w()]+)* @"?([\w$.]+)"?(?: to i64\))?$', a)
            if not r or r.group(1) not in defined or "_" + r.group(1) not in funcs: continue
            s = funcs["_" + r.group(1)]
            if s["cc"] == "swift" and not any(p["a"] == "self" for p in s["params"]):
                s = {**s, "params": s["params"] + [{"t": "ptr", "a": "self", "x": ""}]}
            out.setdefault("_" + m.group(1), {})[i] = s
    return out

def parse_spec(spec: str) -> dict[str, Any]:
    """'cc|ret,ret|t:attr,t' -> signature dict (the CORE / HOOKS shorthand)."""
    cc, ret, ps = spec.split("|")
    return {"cc": cc, "ret": [r for r in ret.split(",") if r], "rx": "",
            "params": [{"t": p.split(":")[0], "a": (p.split(":") + [""])[1], "x": ""} for p in ps.split(",") if p]}
