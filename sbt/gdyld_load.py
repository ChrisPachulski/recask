"""Mach-O parsing, guest load-graph resolution, dyld fixups/interposing, and unwind/LSDA
exception-table extraction for sbt/gdyld.py. Imports only sbt/macho.py."""
###############
# imports and constants
###############
from __future__ import annotations
import bisect, os, struct
from typing import Any
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import macho

HERE = os.path.dirname(os.path.abspath(__file__))
GUESTRT = os.environ.get("GDYLD_GUESTRT") or os.path.join(os.path.dirname(HERE), "guestrt", "lib")   # guestrt/build.sh output
RUNTIME = {"/usr/lib/libunwind.1.dylib": "libunwind.1.dylib", "/usr/lib/libc++abi.1.dylib": "libc++abi.1.dylib",
           "/usr/lib/libc++abi.dylib": "libc++abi.1.dylib", "/usr/lib/libc++.1.dylib": "libc++.1.dylib"}   # install name -> guest file
RUNTIME_LOAD = {"/usr/lib/libunwind.1.dylib": 0x400000000, "/usr/lib/libc++abi.1.dylib": 0x410000000,
                "/usr/lib/libc++.1.dylib": 0x420000000}               # fixed bases: runtime chunks are identical in every program
LIBSYSTEM, LIBUNWIND = "/usr/lib/libSystem.B.dylib", "/usr/lib/libunwind.1.dylib"   # libSystem re-exports the unwinder
LC_SYMTAB, N_TYPE, N_SECT, N_STAB, N_EXT = 0x2, 0x0E, 0x0E, 0xE0, 0x01
# Host mappings near 0x202000000 can occupy the second image's old slot at startup.
# Leave headroom in both instrumented and ordinary builds. The runtime still checks each address.
GUEST_BASE = 0x240000000
IMAGE_ALIGN = 0x1000000
MH_MAGIC_64, CPU_ARM64, MH_DYLIB, MH_BUNDLE, MH_WEAK_DEFINES = 0xFEEDFACF, 0x0100000C, 6, 8, 0x8000
CPU_X86_64, FAT_MAGIC, FAT_MAGIC_64 = 0x01000007, 0xCAFEBABE, 0xCAFEBABF
LC_SEGMENT_64, LC_ID_DYLIB, LC_RPATH, LC_MAIN, LC_ROUTINES_64 = 0x19, 0xD, 0x8000001C, 0x80000028, 0x1A
LC_FUNCTION_STARTS, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE = 0x26, 0x80000034, 0x80000033
LC_DYLD_INFO, LC_DYLD_INFO_ONLY = 0x22, 0x80000022
DYLIB_CMDS = {0xC: "load", 0x80000018: "weak", 0x8000001F: "reexport", 0x20: "load", 0x80000023: "upward"}
S_SYMBOL_STUBS, S_MOD_INIT_FUNC_POINTERS, S_INTERPOSING = 0x8, 0x9, 0xD
S_ATTR_INSTRUCTIONS = 0x80000400                                       # pure | some instructions
VM_PROT_WRITE = 2
SG_READ_ONLY = 0x10                                                    # dyld makes the segment read-only once its fixups are applied
S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_THREAD_LOCAL_VARIABLES, S_INIT_FUNC_OFFSETS = 0x11, 0x12, 0x13, 0x16
CHAINED_PTR_64, CHAINED_PTR_64_OFFSET = 2, 6
EXPORT_KIND_MASK, EXPORT_ABSOLUTE, EXPORT_WEAK, EXPORT_REEXPORT, EXPORT_RESOLVER = 0x3, 0x2, 0x4, 0x8, 0x10
BIND_FLAT, BIND_WEAK = -2, -3                                          # special library ordinals
SYSTEM_PREFIXES = ("/usr/lib/", "/System/")
OBJC_SECTS = ("__objc_classlist", "__objc_catlist", "__objc_protolist", "__objc_selrefs", "__objc_nlclslist", "__objc_nlcatlist",
              "__objc_protorefs")                                      # order of the per-image OCI row (gobjc.hpp)
LIBOBJC, LIBCXXABI = "/usr/lib/libobjc.A.dylib", "/usr/lib/libc++abi.dylib"   # ObjC exceptions run in the guest libc++abi
MASK64 = 2 ** 64 - 1

###############
# Mach-O parsing
###############
def cstr(b: bytes, i: int) -> str:
    return b[i:b.index(b"\0", i)].decode()

def parse_image(path: str) -> dict:
    """Load commands of one thin arm64 Mach-O: segments, sections (with flags), dylib deps, rpaths, LC_MAIN, fixup info."""
    data = open(path, "rb").read()
    if len(data) < 32: raise ValueError("%s: truncated Mach-O header" % path)
    magic, cpu, _, filetype, ncmds = struct.unpack_from("<5I", data, 0)
    if magic != MH_MAGIC_64 or cpu != CPU_ARM64:
        raise ValueError("%s: not a thin arm64 Mach-O" % path)
    m = {"path": os.path.realpath(path), "data": data, "filetype": filetype, "segs": [], "sects": [], "deps": [],
         "rpaths": [], "main_off": None, "chained": None, "dyld_info": None, "exports_lc": None, "fstarts_lc": None,
         "flags": struct.unpack_from("<I", data, 24)[0], "routines": None, "id": None, "symtab": None, "sect_align": {}, "ro_segs": set(), "fixed_segs": set()}
    i = 32
    end = i + struct.unpack_from("<I", data, 20)[0]
    if end > len(data) or ncmds > (end - i) // 8:
        raise ValueError("%s: invalid load command table" % path)
    minimum = {LC_SEGMENT_64: 72, LC_MAIN: 24, LC_SYMTAB: 24, LC_ID_DYLIB: 24, LC_RPATH: 12,
               LC_DYLD_INFO: 48, LC_DYLD_INFO_ONLY: 48, LC_ROUTINES_64: 72, LC_FUNCTION_STARTS: 16,
               LC_DYLD_CHAINED_FIXUPS: 16, LC_DYLD_EXPORTS_TRIE: 16}
    for _ in range(ncmds):
        if i + 8 > end: raise ValueError("%s: truncated load command" % path)
        cmd, sz = struct.unpack_from("<II", data, i)
        if sz < minimum.get(cmd, 24 if cmd in DYLIB_CMDS else 8) or sz % 8 or i + sz > end:
            raise ValueError("%s: invalid load command size at %d" % (path, i))
        if cmd in DYLIB_CMDS or cmd in (LC_ID_DYLIB, LC_RPATH):
            start = struct.unpack_from("<I", data, i + 8)[0]
            if start < (12 if cmd == LC_RPATH else 24) or data.find(b"\0", i + start, i + sz) == -1:
                raise ValueError("%s: invalid load command string" % path)
        if cmd == LC_ID_DYLIB:
            m["id"] = cstr(data, i + struct.unpack_from("<I", data, i + 8)[0])
        elif cmd == LC_SYMTAB:
            m["symtab"] = struct.unpack_from("<4I", data, i + 8)
            symoff, count, stroff, strsize = m["symtab"]
            if symoff + count * 16 > len(data) or stroff + strsize > len(data):
                raise ValueError("%s: symbol table outside image" % path)
        elif cmd == LC_SEGMENT_64:
            m["segs"].append((cstr(data[i + 8:i + 24] + b"\0", 0),) + struct.unpack_from("<4Q", data, i + 24))
            _, _, vmsize, fileoff, filesize = m["segs"][-1]
            if filesize > vmsize or fileoff + filesize > len(data):
                raise ValueError("%s: segment outside image" % path)
            if not struct.unpack_from("<I", data, i + 60)[0] & VM_PROT_WRITE: m["ro_segs"].add(m["segs"][-1][0])   # initprot
            if struct.unpack_from("<I", data, i + 68)[0] & SG_READ_ONLY: m["fixed_segs"].add(m["segs"][-1][0])
            count = struct.unpack_from("<I", data, i + 64)[0]
            if 72 + count * 80 > sz: raise ValueError("%s: truncated section table" % path)
            for k in range(count):
                s = i + 72 + 80 * k
                addr, size, off, align = struct.unpack_from("<QQII", data, s + 32)
                if align > 31: raise ValueError("%s: invalid section alignment" % path)
                vmaddr = m["segs"][-1][1]
                if addr < vmaddr or addr + size > vmaddr + vmsize:
                    raise ValueError("%s: section outside segment" % path)
                flags, _r1, r2 = struct.unpack_from("<3I", data, s + 64)
                m["sects"].append((cstr(data[s + 16:s + 32] + b"\0", 0), cstr(data[s:s + 16] + b"\0", 0), addr, size, off, flags, r2))
                m["sect_align"][m["sects"][-1][:2]] = 1 << align       # (segment, section) -> bytes
        elif cmd in DYLIB_CMDS:
            m["deps"].append((cstr(data, i + struct.unpack_from("<I", data, i + 8)[0]), DYLIB_CMDS[cmd]))
        elif cmd == LC_RPATH:
            m["rpaths"].append(cstr(data, i + struct.unpack_from("<I", data, i + 8)[0]))
        elif cmd == LC_MAIN:
            m["main_off"] = struct.unpack_from("<Q", data, i + 8)[0]
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            m["chained"] = struct.unpack_from("<II", data, i + 8)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            m["dyld_info"] = struct.unpack_from("<10I", data, i + 8)
        elif cmd == LC_DYLD_EXPORTS_TRIE:
            m["exports_lc"] = struct.unpack_from("<II", data, i + 8)
        elif cmd == LC_FUNCTION_STARTS:
            m["fstarts_lc"] = struct.unpack_from("<II", data, i + 8)
        elif cmd == LC_ROUTINES_64:
            m["routines"] = struct.unpack_from("<Q", data, i + 8)[0]   # -init function, unslid vmaddr
        i += sz
    m["segs"] = [s for s in m["segs"] if s[0] != "__PAGEZERO"]
    if i != end or not any(s[0] == "__TEXT" for s in m["segs"]):
        raise ValueError("%s: invalid command table or missing __TEXT" % path)
    m["vm_base"] = next(s[1] for s in m["segs"] if s[0] == "__TEXT")
    if any(s[1] < m["vm_base"] for s in m["segs"]):
        raise ValueError("%s: segment below __TEXT" % path)
    for table in (m["chained"], m["exports_lc"], m["fstarts_lc"]):
        if table and sum(table) > len(data): raise ValueError("%s: linkedit table outside file" % path)
    m["vm_size"] = max(s[1] + s[2] for s in m["segs"]) - m["vm_base"]
    return m

def section_symbols(m: dict) -> dict[str, int]:
    """LC_SYMTAB section symbols (local ones too) -> vmaddr; for intrinsics that the export trie does not list."""
    if not m["symtab"]: return {}
    symoff, nsyms, stroff, _strsize = m["symtab"]
    out: dict[str, int] = {}
    for k in range(nsyms):
        strx, ntype, _sect, _desc, value = struct.unpack_from("<IBBHQ", m["data"], symoff + 16 * k)
        if ntype & N_TYPE == N_SECT and not ntype & N_STAB: out.setdefault(cstr(m["data"], stroff + strx), value)
    return out

def local_text_symbols(m: dict) -> list[tuple[str, int]]:
    """LC_SYMTAB's local (not external) section symbols in code sections: (name, vmaddr); none in an image stripped of them (strip -x)."""
    if not m["symtab"]: return []
    symoff, nsyms, stroff, _strsize = m["symtab"]
    code, out = code_sections(m), []
    for k in range(nsyms):
        strx, ntype, _sect, _desc, value = struct.unpack_from("<IBBHQ", m["data"], symoff + 16 * k)
        if ntype & N_TYPE == N_SECT and not ntype & (N_STAB | N_EXT) and any(a <= value < a + size for a, size, _o in code):
            out.append((cstr(m["data"], stroff + strx), value))
    return out

def all_segments(data: bytes) -> list:
    """Every LC_SEGMENT_64 incl. __PAGEZERO, in load order (segment indexes used by fixup encodings)."""
    ncmds = struct.unpack_from("<I", data, 16)[0]
    i, out = 32, []
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", data, i)
        if cmd == LC_SEGMENT_64: out.append(struct.unpack_from("<4Q", data, i + 24))
        i += sz
    return out

def function_starts(m: dict) -> list[int]:
    off, size = m["fstarts_lc"]
    b, a, j, out = m["data"][off:off + size], m["vm_base"], 0, []
    while j < len(b):
        d, j = macho.uleb(b, j)
        if d == 0: break
        a += d; out.append(a)
    return out

def chained_fixups(m: dict) -> tuple[list, list]:
    """LC_DYLD_CHAINED_FIXUPS -> ([(vmaddr, target_vmaddr)], [(vmaddr, ordinal, name, weak, addend)]), import formats 1-3."""
    data, (off, size) = m["data"], m["chained"]
    cf = data[off:off + size]
    _, starts_off, imports_off, syms_off, count, fmt, _ = struct.unpack_from("<7I", cf, 0)
    imports = []
    for k in range(count):
        if fmt == 1:
            v = struct.unpack_from("<I", cf, imports_off + 4 * k)[0]; ordv, weak, name_off, add = v & 0xFF, (v >> 8) & 1, v >> 9, 0
            ordv = ordv - 0x100 if ordv > 0xF0 else ordv
        elif fmt == 2:
            v, add = struct.unpack_from("<Ii", cf, imports_off + 8 * k); ordv, weak, name_off = v & 0xFF, (v >> 8) & 1, v >> 9
            ordv = ordv - 0x100 if ordv > 0xF0 else ordv
        elif fmt == 3:
            v, name_off, add = struct.unpack_from("<IIq", cf, imports_off + 16 * k); ordv, weak = v & 0xFFFF, (v >> 16) & 1
            ordv = ordv - 0x10000 if ordv > 0xFFF0 else ordv
        else:
            raise NotImplementedError("chained import format %d" % fmt)
        imports.append((ordv, cstr(cf, syms_off + name_off), weak, add))
    segs = all_segments(data)
    rebases, binds = [], []
    for si in range(struct.unpack_from("<I", cf, starts_off)[0]):
        so = struct.unpack_from("<I", cf, starts_off + 4 + 4 * si)[0]
        if so == 0: continue
        p = starts_off + so
        _, page_size, pfmt = struct.unpack_from("<IHH", cf, p)
        page_count = struct.unpack_from("<H", cf, p + 20)[0]
        if pfmt not in (CHAINED_PTR_64, CHAINED_PTR_64_OFFSET):
            raise NotImplementedError("chained pointer format %d" % pfmt)
        vmaddr, _, fileoff, filesize = segs[si]
        for pi, ps in enumerate(struct.unpack_from("<%dH" % page_count, cf, p + 22)):
            if ps == macho.PAGE_NO_FIXUPS: continue
            o = pi * page_size + ps
            while True:
                if o + 8 > min(filesize, (pi + 1) * page_size):
                    raise ValueError("chained fixup outside its page")
                v = struct.unpack_from("<Q", data, fileoff + o)[0]
                if v >> 63:
                    ordv, name, weak, add = imports[v & 0xFFFFFF]
                    binds.append((vmaddr + o, ordv, name, weak, add + ((v >> 24) & 0xFF)))
                else:
                    high8 = (v >> 36) & 0xFF                                   # top byte, e.g. the non-unique RTTI name bit
                    rebases.append((vmaddr + o, (v & 0xFFFFFFFFF) + (m["vm_base"] if pfmt == CHAINED_PTR_64_OFFSET else 0) + (high8 << 56)))
                nxt = (v >> 51) & 0xFFF
                if nxt == 0: break
                o += nxt * 4
    return rebases, binds

def sleb(b: bytes, i: int) -> tuple[int, int]:
    r = s = 0
    while True:
        if i < 0 or i >= len(b) or s > 63 or (s == 63 and b[i] not in (0, 127)):
            raise ValueError("truncated or overflowing SLEB128")
        c = b[i]; i += 1; r |= (c & 0x7F) << s; s += 7
        if c < 0x80: return (r - (1 << s) if c & 0x40 else r), i

def seg_word(data: bytes, segs: list, a: int) -> int:
    """The 8 file bytes backing vmaddr a."""
    seg = next(s for s in segs if s[0] <= a < s[0] + s[1])
    return struct.unpack_from("<Q", data, seg[2] + a - seg[0])[0]

def classic_rebases(m: dict, segs: list) -> list:
    """LC_DYLD_INFO rebase opcodes -> [(vmaddr, target_vmaddr)] (target = unslid pointer stored in the file)."""
    data = m["data"]; off, size = m["dyld_info"][0:2]
    b, i, out, addr = data[off:off + size], 0, [], 0
    while i < len(b):
        op, imm = b[i] & 0xF0, b[i] & 0x0F; i += 1
        if op == 0x00: break
        elif op == 0x10: pass
        elif op == 0x20: v, i = macho.uleb(b, i); addr = segs[imm][0] + v
        elif op == 0x30: v, i = macho.uleb(b, i); addr = (addr + v) & MASK64
        elif op == 0x40: addr += imm * 8
        elif op in (0x50, 0x60):
            n = imm
            if op == 0x60: n, i = macho.uleb(b, i)
            for _ in range(n): out.append((addr, seg_word(data, segs, addr))); addr += 8
        elif op == 0x70: v, i = macho.uleb(b, i); out.append((addr, seg_word(data, segs, addr))); addr = (addr + 8 + v) & MASK64
        elif op == 0x80:
            n, i = macho.uleb(b, i); skip, i = macho.uleb(b, i)
            for _ in range(n): out.append((addr, seg_word(data, segs, addr))); addr += 8 + skip
        else: raise NotImplementedError("rebase opcode 0x%x" % op)
    return out

def classic_binds(stream: bytes, segs: list, lazy: bool, ordv0: int = 0) -> list:
    """Bind opcodes -> [(vmaddr, ordinal, name, weak, addend)]; a lazy stream keeps going past BIND_OPCODE_DONE; the weak stream (ordv0 = BIND_WEAK) carries no ordinals and names without a bind are strong-definition markers."""
    i, out, addr, ordv, name, weak, add = 0, [], 0, ordv0, "", 0, 0
    while i < len(stream):
        op, imm = stream[i] & 0xF0, stream[i] & 0x0F; i += 1
        if op == 0x00:
            if not lazy: break
        elif op == 0x10: ordv = imm
        elif op == 0x20: ordv, i = macho.uleb(stream, i)
        elif op == 0x30: ordv = imm - 16 if imm else 0
        elif op == 0x40: weak = imm & 1; name = cstr(stream, i); i += len(name.encode()) + 1
        elif op == 0x50: pass
        elif op == 0x60: add, i = sleb(stream, i)
        elif op == 0x70: v, i = macho.uleb(stream, i); addr = segs[imm][0] + v
        elif op == 0x80: v, i = macho.uleb(stream, i); addr = (addr + v) & MASK64      # uleb deltas wrap: negative steps
        elif op == 0x90: out.append((addr, ordv, name, weak, add)); addr += 8
        elif op == 0xA0: v, i = macho.uleb(stream, i); out.append((addr, ordv, name, weak, add)); addr = (addr + 8 + v) & MASK64
        elif op == 0xB0: out.append((addr, ordv, name, weak, add)); addr += 8 + imm * 8
        elif op == 0xC0:
            n, i = macho.uleb(stream, i); skip, i = macho.uleb(stream, i)
            if n and not any(a <= addr and addr + (n - 1) * (8 + skip) + 8 <= a + size for a, size, _, _ in segs):
                raise ValueError("bind run outside segment")
            for _ in range(n): out.append((addr, ordv, name, weak, add)); addr += 8 + skip
        else: raise NotImplementedError("bind opcode 0x%x" % op)
    return out

def fixups(m: dict) -> tuple[list, list]:
    if m["chained"]: return chained_fixups(m)
    if not m["dyld_info"]: return [], []
    segs, data, d = all_segments(m["data"]), m["data"], m["dyld_info"]
    binds = (classic_binds(data[d[2]:d[2] + d[3]], segs, False) + classic_binds(data[d[6]:d[6] + d[7]], segs, True)
             + classic_binds(data[d[4]:d[4] + d[5]], segs, False, BIND_WEAK))   # weak binds apply last, as in dyld
    return classic_rebases(m, segs), binds

def export_trie(m: dict) -> dict:
    """name -> (kind, value, reexport_name, weak_def) from LC_DYLD_EXPORTS_TRIE or LC_DYLD_INFO's export trie."""
    off, size = m["exports_lc"] or ((m["dyld_info"][8], m["dyld_info"][9]) if m["dyld_info"] else (0, 0))
    b, out, stack = m["data"][off:off + size], {}, [(0, "")]
    if len(b) != size: raise ValueError("export trie outside image")
    seen: set[int] = set()
    while stack and size:
        node, prefix = stack.pop()
        if node in seen: raise ValueError("repeated node in export trie")
        seen.add(node)
        term, j = macho.uleb(b, node)
        if j + term >= size: raise ValueError("truncated export node")
        if term:
            flags, k = macho.uleb(b, j)
            if flags & EXPORT_REEXPORT:
                ordv, k = macho.uleb(b, k); out[prefix] = ("reexport", ordv, cstr(b, k) or prefix, False)
            elif flags & EXPORT_RESOLVER:
                v, k = macho.uleb(b, k); out[prefix] = ("resolver", v, "", False)
            else:
                v, k = macho.uleb(b, k)
                out[prefix] = ("absolute" if flags & EXPORT_KIND_MASK == EXPORT_ABSOLUTE else "regular", v, "", bool(flags & EXPORT_WEAK))
        j += term
        n, j = b[j], j + 1
        for _ in range(n):
            edge = cstr(b, j); j += len(edge.encode()) + 1
            child, j = macho.uleb(b, j)
            stack.append((child, prefix + edge))
    return out

###############
# load graph and symbol resolution
###############
def expand(path: str, loader: dict, exe: dict) -> str:
    return path.replace("@executable_path", os.path.dirname(exe["path"])).replace("@loader_path", os.path.dirname(loader["path"]))

def locate(name: str, images: list, chain: list[int]) -> str | None:
    """Guest file for a dylib load name requested by images[chain[-1]]; @rpath walks the LC_RPATHs of the load chain innermost first, each expanded against the image that declares it (dyld's rpath stack)."""
    if name.startswith(SYSTEM_PREFIXES): return None
    exe, loader = images[0], images[chain[-1]]
    if name.startswith("@rpath/"):
        cands = [os.path.join(expand(rp, images[j], exe), name[len("@rpath/"):]) for j in reversed(chain) for rp in images[j]["rpaths"]]
    else:
        cands = [expand(name, loader, exe)]
    return next((os.path.realpath(c) for c in cands if os.path.isfile(c)), None)

def loaded_as(name: str, images: list) -> int | None:
    """Index of the first loaded image whose install name is this @rpath name: dyld's last resort when no LC_RPATH leads to a file."""
    return next((k for k, img in enumerate(images) if img["id"] == name), None) if name.startswith("@rpath/") else None

def host_slice(path: str) -> bool:
    """True for a file with an x86_64 slice (universal or thin): a host image, bound and run natively, never translated."""
    with open(path, "rb") as f: head = f.read(4096)
    if len(head) < 8: return False
    if struct.unpack_from("<II", head, 0) == (MH_MAGIC_64, CPU_X86_64): return True
    magic, n = struct.unpack_from(">II", head, 0)
    step = {FAT_MAGIC: 20, FAT_MAGIC_64: 32}.get(magic)
    if step and 8 + step * min(n, 64) > len(head): raise ValueError("%s: truncated universal header" % path)
    return step is not None and any(struct.unpack_from(">I", head, 8 + step * i)[0] == CPU_X86_64 for i in range(min(n, 64)))

def is_arm64_only_dylib(path: str) -> bool:
    """True for a thin arm64 MH_DYLIB or MH_BUNDLE file (suitable for bundle-wide plugin translation)."""
    try:
        with open(path, "rb") as f: head = f.read(32)
    except OSError:
        return False
    if len(head) < 16: return False
    magic, cpu, _sub, filetype = struct.unpack_from("<4I", head, 0)
    return magic == MH_MAGIC_64 and cpu == CPU_ARM64 and filetype in (MH_DYLIB, MH_BUNDLE)

def scan_bundle(exe_path: str) -> list[str]:
    """Arm64-only dylibs and MH_BUNDLE plugins inside the enclosing .app/Contents/{Frameworks,PlugIns,XPCServices,MacOS}."""
    real_exe = os.path.realpath(exe_path)
    cur = os.path.dirname(real_exe)
    contents = ""
    while cur and cur != os.path.dirname(cur):
        if os.path.basename(cur) == "Contents" and os.path.dirname(cur).endswith(".app"):
            contents = cur; break
        cur = os.path.dirname(cur)
    if not contents: return []
    seen, found = {real_exe}, []
    for sub in ("Frameworks", "PlugIns", "XPCServices", "MacOS"):
        root = os.path.join(contents, sub)
        if not os.path.isdir(root): continue
        for dirpath, _dirs, names in os.walk(root, followlinks=False):
            for nm in sorted(names):
                p = os.path.join(dirpath, nm)
                if not os.path.isfile(p) or os.path.islink(p): continue
                rp = os.path.realpath(p)
                if rp in seen: continue
                seen.add(rp)
                if is_arm64_only_dylib(rp): found.append(rp)
    return sorted(found)

def _drain_deps(images: list[dict], by_path: dict[str, int], done: set[int], stack: list[tuple[int, list[int]]],
                host_names: frozenset) -> None:
    """Resolve and load every guest dependency reachable from stack into images."""
    while stack:
        i, chain = stack.pop()
        if i in done: continue
        done.add(i)
        img, resolved = images[i], []
        if any(d[0] == LIBOBJC for d in img["deps"]) and not any(d[0] in RUNTIME for d in img["deps"]):
            img["deps"] = img["deps"] + [(LIBCXXABI, "load")]           # appended: existing library ordinals keep their index
        for name, kind in img["deps"]:
            rt = os.path.realpath(os.path.join(GUESTRT, RUNTIME[name])) if name in RUNTIME else None
            if rt is None and (name.startswith(SYSTEM_PREFIXES) or name in host_names):
                resolved.append(("host", name)); continue
            f = rt or locate(name, images, chain)
            if f is None and (k := loaded_as(name, images)) is not None:
                resolved.append(("guest", k)); continue
            if f is None:
                if kind != "weak": raise FileNotFoundError("%s: required dylib %s not found" % (img["path"], name))
                resolved.append(("missing", name)); continue
            if rt is None and host_slice(f):
                images[0]["host_files"].setdefault(name, f); resolved.append(("host", name)); continue
            if f not in by_path:
                by_path[f] = len(images); images.append(parse_image(f))
            resolved.append(("guest", by_path[f]))
        img["resolved"] = resolved
        stack += [(d[1], chain + [d[1]]) for d in reversed(resolved) if d[0] == "guest" and d[1] not in done]

def extra_order(exe: dict, extras: list[dict]) -> list[dict]:
    """The dlopen plugins in the given order, except that one bound only by install name (loaded_as) follows the plugin of that name, the only order in which dyld can open both."""
    named = {img["id"]: k for k, img in reversed(list(enumerate(extras))) if img["id"]}
    needs = [[named[n] for n, _kind in img["deps"] if n.startswith("@rpath/") and n in named and locate(n, [exe, img], [0, 1]) is None] for img in extras]
    out: list[int] = []
    seen: set[int] = set()
    for first in range(len(extras)):
        stack = [first]
        while stack:
            k = stack[-1]
            seen.add(k)
            ahead = next((d for d in needs[k] if d not in seen), None)
            if ahead is not None: stack.append(ahead); continue
            stack.pop()
            if k not in out: out.append(k)
    return [extras[k] for k in out]

def load_images(exe_path: str, host_names: frozenset = frozenset(), extra_dylibs: list[str] | None = None) -> list[dict]:
    """Main executable then guest dylibs in dyld's load order, plus optional extra_dylibs (dlopen plugins) and their deps."""
    images = [parse_image(exe_path)]
    images[0]["host_files"] = {}
    by_path: dict[str, int] = {images[0]["path"]: 0}
    done: set[int] = set()
    _drain_deps(images, by_path, done, [(0, [0])], host_names)
    extras = [parse_image(p) for p in dict.fromkeys(os.path.realpath(p) for p in extra_dylibs or ()) if p not in by_path and not host_slice(p)]
    for img in extra_order(images[0], extras):
        if img["path"] in by_path: continue
        idx = len(images)
        by_path[img["path"]] = idx; images.append(img)
        _drain_deps(images, by_path, done, [(idx, [0, idx])], host_names)
    base, rt_dir = GUEST_BASE, os.path.realpath(GUESTRT)
    for img in images:
        img["runtime"] = os.path.dirname(img["path"]) == rt_dir and img["id"] in RUNTIME_LOAD
        img["load"] = RUNTIME_LOAD[img["id"]] if img["runtime"] else base
        img["slide"] = (img["load"] - img["vm_base"]) & (2 ** 64 - 1)
        try:
            img["exports"] = export_trie(img)
            img["rebases"], img["binds"] = fixups(img)
        except (struct.error, IndexError, StopIteration) as exc:
            raise ValueError("%s: malformed exports or fixups" % img["path"]) from exc
        img["fstarts"] = sorted(set(function_starts(img) if img["fstarts_lc"] else []) | set(objc_stub_starts(img)))
        if not img["runtime"]: base = (base + img["vm_size"] + IMAGE_ALIGN - 1) // IMAGE_ALIGN * IMAGE_ALIGN + IMAGE_ALIGN
    if base > min(RUNTIME_LOAD.values()): raise MemoryError("guest images reach the fixed runtime bases at 0x%x" % base)
    return images

def find_export(images: list, j: int, name: str, shallow: bool = False, depth: int = 0) -> tuple | None:
    """('guest', abs, weak_def) | ('host', (install name, name), False) for `name` exported by guest image j; the host install name is '' when no single library is named (flat, weak). Explicit re-export entries are followed; whole re-exported dylibs only in a deep (two-level) lookup, never in a shallow (flat/weak) one."""
    if depth > 16: raise RecursionError("re-export cycle for %s" % name)
    img = images[j]
    e = img["exports"].get(name)
    if e:
        kind, val, other, weak = e
        if kind == "reexport": return lookup_dep(images, img["resolved"][val - 1], other, shallow and other == name, depth + 1)
        if kind == "resolver": raise NotImplementedError("stub-and-resolver export %s" % name)
        return ("guest", val if kind == "absolute" else img["load"] + val, weak)
    if shallow: return None
    for dep, (_, kind) in zip(img["resolved"], img["deps"]):
        if kind == "reexport":
            r = lookup_dep(images, dep, name, False, depth + 1)
            if r: return r
    return None

def lookup_dep(images: list, dep: tuple, name: str, shallow: bool, depth: int) -> tuple | None:
    """A libSystem bind that the loaded guest libunwind exports goes to it (Apple's libSystem re-exports libunwind)."""
    if dep[0] == "guest": return find_export(images, dep[1], name, shallow, depth)
    if dep[0] == "host" and dep[1] == LIBSYSTEM:
        u = next((j for j, img in enumerate(images) if img["runtime"] and img["id"] == LIBUNWIND), None)
        r = find_export(images, u, name, True) if u is not None else None
        if r: return r
    if dep[0] == "host": return ("host", (dep[1], name), False)        # two-level: the library stays with the name
    return None

def weak_lookup(images: list, name: str) -> tuple:
    """Ordinal -3 (weak-def coalescing): over guest images with MH_WEAK_DEFINES in load order, the first definition, replaced by the first non-weak one if that comes later (dyld Loader::resolveSymbol). Host definitions live in a different ABI realm and never coalesce with guest ones; a symbol no guest defines resolves to the host."""
    found = [r for j, img in enumerate(images) if img["flags"] & MH_WEAK_DEFINES for r in [find_export(images, j, name, True)] if r]
    return next((r for r in found if not r[2]), found[0]) if found else ("host", ("", name), False)

def resolve_bind(images: list, i: int, ordv: int, name: str) -> tuple | None:
    """Two-level (ordinal > 0), self (0), main executable (-1), flat (-2: shallow, load order, host last), weak (-3)."""
    if ordv > 0: return lookup_dep(images, images[i]["resolved"][ordv - 1], name, False, 0)
    if ordv == 0: return find_export(images, i, name)
    if ordv == -1: return find_export(images, 0, name)
    if ordv == BIND_FLAT:
        return next((r for j in range(len(images)) for r in [find_export(images, j, name, True)] if r), ("host", ("", name), False))
    if ordv == BIND_WEAK: return weak_lookup(images, name)
    raise ValueError("%s: unknown library ordinal %d binding %s" % (images[i]["path"], ordv, name))

def ikey(r: tuple) -> tuple:
    """Interposing key of a resolution: a guest address, or a host symbol by name (a flat-namespace interposer names no library, and its replacee is the one every two-level bind of that name reaches)."""
    return r[:2] if r[0] == "guest" else ("host", r[1][1])

def sections_of(img: dict, stype: int) -> list:
    return [s for s in img["sects"] if s[5] & 0xFF == stype]

def interposes(images: list) -> tuple[dict, dict]:
    """dyld's interposing tables from the __interpose sections of dylibs, in load order: generic {replacee: replacement} for every image, specific {(interposer, replacee): next} so each interposer calls through to the previous one and the first to the original. Keys are resolutions without the weak flag."""
    generic: dict[Any, Any] = {}
    specific: dict[Any, Any] = {}
    for j, img in enumerate(images):
        if img["filetype"] != MH_DYLIB: continue
        rb = dict(img["rebases"]); bd = {a: (o, n) for a, o, n, _w, _ad in img["binds"]}
        tuples = [s for s in img["sects"] if s[5] & 0xFF == S_INTERPOSING or (s[1] == "__interpose" and s[0].startswith("__DATA"))]
        for _seg, _sec, addr, size, _off, _fl, _r2 in tuples:                    # dyld also matches by name
            for t in range(addr, addr + size, 16):
                orig = resolve_bind(images, j, *bd[t + 8]) if t in rb and t + 8 in bd else None
                if orig is None: continue
                prev = generic.get(ikey(orig))
                generic[ikey(orig)] = ("guest", rb[t] - img["vm_base"] + img["load"], False)
                specific[(j, ikey(orig))] = prev or orig
    return generic, specific

def link(images: list) -> tuple[list, list, list]:
    """Flat images with rebases + guest binds applied; host binds [(abs, name, addend, weak)]; resolution report lines. The last bind to an address wins (weak binds come last), as when dyld applies them in order. Each image gets img["gbinds"]: bind vmaddr -> the absolute guest address it holds (abi_plan)."""
    flats, host_binds, report = [], [], []
    generic, specific = interposes(images)
    for i, img in enumerate(images):
        flat = bytearray(img["vm_size"])
        for _n, vmaddr, _vs, fileoff, filesize in img["segs"]:
            flat[vmaddr - img["vm_base"]:vmaddr - img["vm_base"] + filesize] = img["data"][fileoff:fileoff + filesize]
        for a, tgt in img["rebases"]:
            struct.pack_into("<Q", flat, a - img["vm_base"], (tgt + img["slide"]) & (2 ** 64 - 1))
        final = {}
        for a, ordv, name, weak, add in img["binds"]:
            r = resolve_bind(images, i, ordv, name)
            r = r and specific.get((i, ikey(r)), generic.get(ikey(r), r))
            if r is None and not weak:
                raise LookupError("%s: symbol %s (ordinal %d) not found" % (os.path.basename(img["path"]), name, ordv))
            final[a] = (r, name, add, weak)
        img["gbinds"] = {a: r[1] + add for a, (r, _n, add, _w) in final.items() if r is not None and r[0] == "guest"}
        for a, (r, _name, add, weak) in final.items():
            if r is None: struct.pack_into("<Q", flat, a - img["vm_base"], 0)
            elif r[0] == "guest": struct.pack_into("<Q", flat, a - img["vm_base"], (r[1] + add) & (2 ** 64 - 1))
            else: host_binds.append((a - img["vm_base"] + img["load"], r[1], add, weak))
        flats.append(bytes(flat))
        report.append("%s @0x%x: %d rebases, %d binds (%d host), %d exports, deps %s" % (
            os.path.basename(img["path"]), img["load"], len(img["rebases"]), len(img["binds"]),
            sum(1 for b in host_binds if img["load"] <= b[0] < img["load"] + img["vm_size"]), len(img["exports"]),
            [d[0] + ":" + (os.path.basename(images[d[1]]["path"]) if d[0] == "guest" else os.path.basename(d[1])) for d in img["resolved"]]))
    report += ["interpose: %s replaces %s for every image but its interposers" % (rep, orig) for orig, rep in generic.items()]
    return flats, host_binds, report

def bottom_up(images: list, root: int, seen: frozenset) -> tuple[list, list, frozenset]:
    """dyld runInitializersBottomUp from root: (images in initializer order, upward-linked danglers, visited)."""
    if root in seen: return [], [], seen
    visited, order, dangling, stack = set(seen) | {root}, [], [], [(root, 0)]
    while stack:
        i, k = stack.pop()
        deps = [(d, kind) for d, (_n, kind) in zip(images[i]["resolved"], images[i]["deps"]) if d[0] == "guest"]
        if k == len(deps): order.append(i); continue
        stack.append((i, k + 1))
        (_g, child), kind = deps[k]
        if kind == "upward": dangling += [] if child in dangling else [child]
        elif child not in visited: visited.add(child); stack.append((child, 0))
    return order, dangling, frozenset(visited)

def init_order(images: list) -> list[int]:
    """Initializer order of dyld's runInitializersBottomUpPlusUpwardLinks: dependencies before dependents, upward links skipped, then the dangling upward-linked images (and their danglers once more)."""
    order, dangling, seen = bottom_up(images, 0, frozenset())
    extra = []
    for d in dangling:
        o, x, seen = bottom_up(images, d, seen); order += o; extra += [e for e in x if e not in extra]
    for d in extra:
        o, _x, seen = bottom_up(images, d, seen); order += o
    return order

def initializers(img: dict, flat: bytes) -> list[int]:
    """LC_ROUTINES_64 (-init) first, then __mod_init_func pointers and __init_offsets, in section order."""
    out = [img["load"] + img["routines"] - img["vm_base"]] if img["routines"] is not None else []
    for _seg, _sec, addr, size, _off, flags, _r2 in img["sects"]:
        o = addr - img["vm_base"]
        if flags & 0xFF == S_MOD_INIT_FUNC_POINTERS:
            out += [struct.unpack_from("<Q", flat, o + 8 * k)[0] for k in range(size // 8)]
        elif flags & 0xFF == S_INIT_FUNC_OFFSETS:
            out += [img["load"] + struct.unpack_from("<I", flat, o + 4 * k)[0] for k in range(size // 4)]
    return out

def tlv_info(img: dict) -> tuple | None:
    """(template abs, initialised bytes, total bytes, [descriptor abs], alignment) or None; every thread's block is allocated at the template's alignment (the largest of its sections', at least 16)."""
    regs = sections_of(img, S_THREAD_LOCAL_REGULAR); zf = sections_of(img, S_THREAD_LOCAL_ZEROFILL)
    descs = [img["load"] + a - img["vm_base"] + 24 * k for _g, _s, a, size, _o, _f, _r in sections_of(img, S_THREAD_LOCAL_VARIABLES)
             for k in range(size // 24)]
    if not descs: return None
    tsects = regs + zf
    start = min(s[2] for s in tsects) if tsects else 0
    init = (max(s[2] + s[3] for s in regs) - start) if regs else 0
    total = (max(s[2] + s[3] for s in tsects) - start) if tsects else 0
    align = max([16] + [img["sect_align"][s[:2]] for s in tsects])
    return (img["load"] + start - img["vm_base"], init, total, descs, align)

def stub_gots(img: dict) -> dict[int, int]:
    """__stubs entry vmaddr -> GOT/lazy-pointer vmaddr, decoded from each adrp/ldr/br stub."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
    out = {}
    for _seg, _sec, addr, size, off, _fl, r2 in sections_of(img, S_SYMBOL_STUBS):
        step = r2 or macho.STUB_SIZE
        for a in range(addr, addr + size, step):
            ins = list(md.disasm(img["data"][off + a - addr:off + a - addr + step], a))
            if [x.mnemonic for x in ins[:3]] != ["adrp", "ldr", "br"]:
                raise NotImplementedError("stub shape at 0x%x: %s" % (a, [x.mnemonic for x in ins]))
            out[a] = ins[0].operands[1].imm + ins[1].operands[1].mem.disp
    return out

###############
# exception tables: LSDAs from __unwind_info and __eh_frame, landing pads from their call-site tables
###############
def section(img: dict, seg: str, name: str) -> tuple | None:
    """(vmaddr, size, fileoff) of one section or None."""
    return next(((s[2], s[3], s[4]) for s in img["sects"] if s[0] == seg and s[1] == name), None)

def objc_stub_starts(img: dict) -> list[int]:
    """Entry of every __objc_stubs selector stub (each starts with adrp x1; LC_FUNCTION_STARTS does not list them)."""
    s = section(img, "__TEXT", "__objc_stubs")
    if not s: return []
    addr, size, off = s
    words = struct.unpack_from("<%dI" % (size // 4), img["data"], off)
    return [addr + 4 * i for i, w in enumerate(words) if w & 0x9F00001F == 0x90000001]

def objc_info(images: list) -> list:
    """Per image, (absolute address, entry count) of each OBJC_SECTS pointer-list section, (0, 0) when absent."""
    return [[next(((img["load"] + s[2] - img["vm_base"], s[3] // 8) for s in img["sects"] if s[1] == n and s[0].startswith("__DATA")), (0, 0))
             for n in OBJC_SECTS] for img in images]

def read_enc(b: bytes, i: int, enc: int, here: int) -> tuple[int, int]:
    """One DW_EH_PE-encoded value at b[i] whose vmaddr is `here` -> (value, next index). Indirect values are left as the address of the pointer (only personality pointers use it; they are skipped)."""
    fmt, app = enc & 0x0F, enc & 0x70
    if fmt == 0x1: v, j = macho.uleb(b, i)
    elif fmt == 0x9: v, j = sleb(b, i)
    else:
        f = {0x0: "<Q", 0x2: "<H", 0x3: "<I", 0x4: "<Q", 0xA: "<h", 0xB: "<i", 0xC: "<q"}.get(fmt)
        if f is None: raise NotImplementedError("DW_EH_PE format 0x%x" % fmt)
        v, j = struct.unpack_from(f, b, i)[0], i + struct.calcsize(f)
    if app == 0x10: v += here
    elif app: raise NotImplementedError("DW_EH_PE application 0x%x" % app)
    return v & MASK64, j

def eh_frame_lsdas(img: dict) -> dict[int, int]:
    """FDE pc_begin -> LSDA vmaddr for FDEs whose CIE has an 'L' augmentation."""
    s = section(img, "__TEXT", "__eh_frame")
    if not s: return {}
    addr, size, off = s
    b, i, cies, out = img["data"][off:off + size], 0, {}, {}
    while i + 4 <= size:
        ln = struct.unpack_from("<I", b, i)[0]
        if ln == 0: break
        if ln == 0xFFFFFFFF: raise NotImplementedError("64-bit DWARF eh_frame record")
        start, end = i + 4, i + 4 + ln
        cid = struct.unpack_from("<I", b, start)[0]
        if cid == 0:
            j = start + 5; aug = cstr(b, j); j += len(aug) + 1
            _, j = macho.uleb(b, j); _, j = sleb(b, j)
            j = j + 1 if b[start + 4] == 1 else macho.uleb(b, j)[1]
            fde_enc, lsda_enc = 0, None
            if aug.startswith("z"):
                _, j = macho.uleb(b, j)
                for ch in aug[1:]:
                    if ch == "P": _, j = read_enc(b, j + 1, b[j] & 0x7F, addr + j + 1)
                    elif ch == "L": lsda_enc = b[j]; j += 1
                    elif ch == "R": fde_enc = b[j]; j += 1
                    elif ch != "S": break
            cies[i] = (fde_enc, lsda_enc, aug)
        else:
            fde_enc, lsda_enc, aug = cies[start - cid]
            pc, j = read_enc(b, start + 4, fde_enc, addr + start + 4)
            _, j = read_enc(b, j, fde_enc & 0x0F, addr + j)
            if aug.startswith("z") and lsda_enc is not None and lsda_enc != 0xFF:
                alen, j = macho.uleb(b, j)
                lsda = read_enc(b, j, lsda_enc, addr + j)[0] if alen else 0
                if lsda: out[pc] = lsda
        i = end
    return out

def unwind_info_lsdas(img: dict) -> dict[int, int]:
    """Compact unwind LSDA index: function vmaddr -> LSDA vmaddr."""
    s = section(img, "__TEXT", "__unwind_info")
    if not s: return {}
    b = img["data"][s[2]:s[2] + s[1]]
    _v, _ce, _cc, _po, _pc, idx_off, idx_cnt = struct.unpack_from("<7I", b, 0)
    if idx_cnt < 2: return {}
    first = struct.unpack_from("<I", b, idx_off + 8)[0]
    last = struct.unpack_from("<I", b, idx_off + 12 * (idx_cnt - 1) + 8)[0]
    pairs = (struct.unpack_from("<II", b, o) for o in range(first, last, 8))
    return {img["vm_base"] + f: img["vm_base"] + l for f, l in pairs}

def vm_bytes(img: dict, a: int) -> tuple[bytes, int]:
    """(file bytes, index) backing vmaddr a."""
    seg = next(s for s in img["segs"] if s[1] <= a < s[1] + s[4])
    return img["data"], seg[3] + a - seg[1]

def landing_pads(img: dict, lsda: int, fstart: int) -> list[int]:
    """Non-zero landing pads of one LSDA's call-site table (lpStart defaults to the function start)."""
    b, i = vm_bytes(img, lsda)
    i0 = i
    lp_enc = b[i]; i += 1
    lp_start = fstart
    if lp_enc != 0xFF: lp_start, i = read_enc(b, i, lp_enc, lsda + i - i0)
    tt_enc = b[i]; i += 1
    if tt_enc != 0xFF: _, i = macho.uleb(b, i)
    cs_enc = b[i]; i += 1
    cs_len, i = macho.uleb(b, i)
    end, pads = i + cs_len, set()
    while i < end:
        _, i = read_enc(b, i, cs_enc, lsda + i - i0)
        _, i = read_enc(b, i, cs_enc, lsda + i - i0)
        lp, i = read_enc(b, i, cs_enc, lsda + i - i0)
        _, i = macho.uleb(b, i)
        if lp: pads.add(lp_start + lp)
    return sorted(pads)

def code_sections(img: dict) -> list[tuple[int, int, int]]:
    """(vmaddr, size, fileoff) of every instruction section but the stubs (__text, __lcxx_override, ...)."""
    return [(s[2], s[3], s[4]) for s in img["sects"] if s[5] & S_ATTR_INSTRUCTIONS and s[5] & 0xFF != S_SYMBOL_STUBS and s[3]]

def function_bounds(img: dict) -> list[tuple[int, int]]:
    """(start, end) of every LC_FUNCTION_STARTS function, each ending at the next start or at its section's end."""
    out = []
    for addr, size, _off in code_sections(img):
        starts = sorted(a for a in img["fstarts"] if addr <= a < addr + size)
        out += list(zip(starts, starts[1:] + [addr + size]))
    return sorted(out)

def eh_resume_points(img: dict, bounds: list[tuple[int, int]]) -> dict[int, list[int]]:
    """Lifted function start -> landing pads of every LSDA whose function lies in it (pads must stay inside)."""
    out: dict[int, list[int]] = {}
    starts = [b[0] for b in bounds]
    for fn, lsda in sorted({**eh_frame_lsdas(img), **unwind_info_lsdas(img)}.items()):
        k = bisect.bisect_right(starts, fn) - 1
        if k < 0 or fn >= bounds[k][1]: raise LookupError("%s: LSDA for 0x%x outside every function" % (os.path.basename(img["path"]), fn))
        lo, hi = bounds[k]
        pads = landing_pads(img, lsda, fn)
        if any(not lo <= p < hi for p in pads):
            raise LookupError("%s: landing pad of 0x%x outside its function [0x%x,0x%x): %s" % (
                os.path.basename(img["path"]), fn, lo, hi, [hex(p) for p in pads]))
        out[lo] = sorted(set(out.get(lo, [])) | set(pads))
    return out

