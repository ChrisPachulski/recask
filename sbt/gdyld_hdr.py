"""SDK header scanning and libclang Objective-C/C declaration extraction for sbt/gdyld.py:
framework umbrella discovery, C prototypes, availability filtering, variadic ObjC methods,
typed function-pointer/block parameters, and SIMD record methods. Pure leaf module."""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, hashlib, os, re, subprocess
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
CLANG, CLANGXX = "/usr/bin/clang", "/usr/bin/clang++"
BUILD_JOBS = int(os.environ.get("GDYLD_BUILD_JOBS") or 8)
NORETURN_RE = re.compile(r"\s*__attribute__\(\(noreturn\)\)$")        # not valid in an alias; the cast drops it implicitly
BASE_HEADERS = ["stdio.h", "stdlib.h", "string.h", "strings.h", "math.h", "pthread.h", "unistd.h", "time.h",
                "sys/utsname.h", "netdb.h", "spawn.h", "execinfo.h", "fenv.h", "crt_externs.h", "sys/clonefile.h", "libproc.h",
                "mach/mach.h", "zlib.h",
                "errno.h", "fcntl.h", "signal.h", "setjmp.h", "ctype.h", "wchar.h", "locale.h", "dlfcn.h",
                "sys/socket.h", "sys/select.h", "sys/mman.h", "sys/stat.h", "sys/time.h", "arpa/inet.h",
                "netinet/in.h", "dispatch/dispatch.h", "xlocale.h", "wctype.h", "nl_types.h", "dirent.h",
                "sys/statvfs.h", "copyfile.h", "objc/runtime.h", "objc/message.h", "objc/objc-sync.h", "objc/objc-exception.h",
                "Block.h", "CommonCrypto/CommonDigest.h", "CommonCrypto/CommonCryptor.h", "CommonCrypto/CommonRandom.h",
                "mach-o/dyld.h", "aio.h", "libgen.h", "fnmatch.h", "ifaddrs.h", "sys/mount.h", "fts.h", "pwd.h", "iconv.h",
                "net/if.h", "sys/event.h", "malloc/malloc.h", "poll.h", "sys/sysctl.h", "termios.h",
                "IOKit/ps/IOPowerSources.h", "IOKit/pwr_mgt/IOPMLib.h", "mach/mach_time.h", "sys/uio.h", "sys/random.h",
                "mach-o/getsect.h", "CoreAudio/AudioHardwareTapping.h", "CoreAudio/CATapDescription.h",
                "grp.h", "glob.h", "regex.h", "utime.h", "sys/times.h", "sys/xattr.h", "util.h", "langinfo.h", "ndbm.h", "semaphore.h",
                "syslog.h", "mach/clock.h", "libkern/OSCacheControl.h"]   # prototypes of imports no other base header declares
C_HEADERS = ["complex.h", "curses.h", "panel.h", "term.h", "editline/readline.h", "IOKit/graphics/IOGraphicsLib.h"]   # read in a C view only when an
                                                                       # import needs them: their macros (I, echo, clear) or types break host.cpp
EXTRA_DECLS = ('extern "C" int __cxa_atexit(void (*)(void *), void *, void *);\n'
               'extern "C" { id objc_retain(id); void objc_release(id); id objc_autorelease(id); id objc_retainAutorelease(id);\n'
               'id objc_retainAutoreleasedReturnValue(id); id objc_autoreleaseReturnValue(id); id objc_retainAutoreleaseReturnValue(id);\n'
               'id objc_unsafeClaimAutoreleasedReturnValue(id); id objc_claimAutoreleasedReturnValue(id); void objc_storeStrong(id*, id);\n'
               'id objc_alloc(Class); id objc_alloc_init(Class); id objc_allocWithZone(Class); id objc_opt_new(Class); id objc_opt_self(id);\n'
               'Class objc_opt_class(id); BOOL objc_opt_isKindOfClass(id, Class); BOOL objc_opt_respondsToSelector(id, SEL);\n'
               'void* objc_autoreleasePoolPush(void); void objc_autoreleasePoolPop(void*); id objc_retainBlock(id);\n'
               'id objc_getProperty(id, SEL, ptrdiff_t, BOOL); void objc_setProperty(id, SEL, ptrdiff_t, id, BOOL, signed char);\n'
               'void objc_setProperty_atomic(id, SEL, id, ptrdiff_t); void objc_setProperty_nonatomic(id, SEL, id, ptrdiff_t);\n'
               'void objc_setProperty_atomic_copy(id, SEL, id, ptrdiff_t); void objc_setProperty_nonatomic_copy(id, SEL, id, ptrdiff_t);\n'
               'void objc_copyStruct(void*, const void*, ptrdiff_t, BOOL, BOOL); id objc_initWeak(id*, id); id objc_storeWeak(id*, id);\n'
               'id objc_loadWeakRetained(id*); id objc_loadWeak(id*); void objc_destroyWeak(id*); void objc_copyWeak(id*, id*);\n'
               'void objc_moveWeak(id*, id*); int __ulock_wait(uint32_t, void*, uint64_t, uint32_t); int __ulock_wake(uint32_t, void*, uint64_t);\n'
               'void* __memcpy_chk(void*, const void*, size_t, size_t); void* __memmove_chk(void*, const void*, size_t, size_t);\n'
               'void* __memset_chk(void*, int, size_t, size_t); char* __strcpy_chk(char*, const char*, size_t);\n'
               'char* __stpcpy_chk(char*, const char*, size_t); char* __strcat_chk(char*, const char*, size_t);\n'
               'char* __strncpy_chk(char*, const char*, size_t, size_t); char* __stpncpy_chk(char*, const char*, size_t, size_t);\n'
               'char* __strncat_chk(char*, const char*, size_t, size_t); size_t __strlcpy_chk(char*, const char*, size_t, size_t);\n'
               'size_t __strlcat_chk(char*, const char*, size_t, size_t);\n'
               'void* voucher_adopt(void*); bool _availability_version_check(uint32_t, const void*);\n'
               'int CGSMainConnectionID(void); int CGSSetWindowBackgroundBlurRadius(int, int, int);\n'
               'int TCCAccessPreflight(const void*, const void*); void TCCAccessRequest(const void*, const void*, void (^)(unsigned char));\n'
               'bool MRMediaRemoteSendCommand(uint32_t, const void*); double _Complex __muldc3(double, double, double, double);\n'
               'float _Complex __mulsc3(float, float, float, float); int __isfinited(double); }\n')
# fortified string functions; libdispatch's voucher_adopt (voucher_t in, retained voucher_t out), libSystem's
# _availability_version_check (count, dyld_build_version_t[]: @available), CoreGraphics' window-server connection and
# window blur (connection, window number, radius), and the private TCC (service, options[, completion(granted)]) and
# MediaRemote (command, options) entry points programs dlsym, and compiler-rt's complex products; none in a public header
HOST_LANG = "objective-c++"                                      # host.cpp: ObjC runtime, blocks, Foundation headers
NOESCAPE = "__attribute__((noescape))"                           # a parameter attribute the bridge templates cannot match
TRAIL_ATTR_RE = re.compile(r"(\s*__attribute__\(\(\w+\)\))+$")   # nothrow etc.: not valid at the end of an alias
VK = {"nil": 1, "fmt": 2, "valist": 3, "unknown": 4}             # gobjc.hpp VK_* (variadic host method kinds)

###############
# header inspection
###############
def run(cmd: list) -> subprocess.CompletedProcess:
    """Run a subprocess capturing UTF-8 text output."""
    return subprocess.run(cmd, capture_output=True, text=True)

def host_libs(images: list) -> list[str]:
    return sorted({d[1] for img in images for d in img["resolved"] if d[0] == "host"})

def framework_headers(sdk: str, libs: list, extra: dict) -> tuple[list, list]:
    """(umbrella headers usable from C++, link flags) for the host frameworks/libraries the guest loads; `extra` maps an install name to (header path, x86-64 dylib path) for a host library outside the SDK."""
    headers, flags = [], []
    for lib in libs:
        fw = re.search(r"/([^/]+)\.framework/", lib)
        if lib in extra:                                               # header None: a host image (C++ API bridged separately)
            headers += [extra[lib][0]] if extra[lib][0] else []
            flags += [extra[lib][1], "-Wl,-rpath," + os.path.dirname(extra[lib][1])]
        elif fw:
            flags += ["-framework", fw.group(1)]
            h = "%s/%s.h" % (fw.group(1), fw.group(1))
            if os.path.isfile(os.path.join(sdk, "System", "Library", "Frameworks", fw.group(1) + ".framework", "Headers", fw.group(1) + ".h")):
                headers.append(h)
        else:
            base = os.path.basename(lib).split(".")[0]
            if base not in ("libSystem", "libc++", "libc++abi"): flags.append("-l" + base[3:])
    return headers, flags

def include_lines(headers: list) -> list[str]:
    """#include lines as host.cpp has them: an extra host library's header (absolute path) gets C linkage."""
    return [('extern "C" {\n#include "%s"\n}' if os.path.isabs(h) else "#include <%s>") % h for h in headers]

def host_clang(sdk: str, headers: list, mode: str) -> subprocess.CompletedProcess:
    """The headers in host.cpp's C++ dialect: mode -E preprocesses, -fsyntax-only parses."""
    src = "\n".join(include_lines(headers)) + "\n" + EXTRA_DECLS
    return subprocess.run([CLANGXX, mode] + (["-P"] if mode == "-E" else []) + ["-x", HOST_LANG, "-std=c++17", "-nostdinc++", "-isysroot",
                          sdk, "-arch", "x86_64", "-"], input=src, capture_output=True, text=True)

SIMD_DECL_RE = re.compile(r"^extern simd_\w+ (_simd_\w+|__\w+_[fd]\d+)\([^;]*\);$", re.M)   # simd/math.h: extern C math over vectors

def simd_math_header(sdk: str, imported: set) -> list:
    """[a generated header: simd/vector_types.h and simd/math.h's own extern declarations] when the guest imports one of those functions, else []: simd/math.h itself needs libc++ in a C++ view."""
    path = os.path.join(sdk, "usr", "include", "simd", "math.h")
    decls = [m for m in SIMD_DECL_RE.finditer(open(path).read())] if os.path.isfile(path) else []
    if not any(m.group(1) in imported for m in decls): return []
    body = "#include <simd/vector_types.h>\n" + "".join(m.group(0) + "\n" for m in decls)
    out = os.path.join(HERE, "build", "simd_math_%s.h" % hashlib.sha256(body.encode()).hexdigest()[:16])
    if not os.path.isfile(out):
        os.makedirs(os.path.dirname(out), exist_ok=True)
        open(out + ".tmp%d" % os.getpid(), "w").write(body); os.replace(out + ".tmp%d" % os.getpid(), out)
    return [out]

def declared_names(sdk: str, headers: list) -> tuple[set, list]:
    """C identifiers declared as functions or extern data by the umbrella headers (x86-64 view); usable headers: those that parse as C++ next to the base headers (an Objective-C umbrella such as Foundation.h preprocesses but does not)."""
    with concurrent.futures.ThreadPoolExecutor(BUILD_JOBS) as pool:
        ok = list(pool.map(lambda h: h in BASE_HEADERS or host_clang(sdk, BASE_HEADERS + [h], "-fsyntax-only").returncode == 0, headers))
    usable = [h for h, good in zip(headers, ok) if good]
    r = host_clang(sdk, BASE_HEADERS + [h for h in usable if h not in BASE_HEADERS], "-E")
    if r.returncode: raise RuntimeError("umbrella headers do not preprocess: " + r.stderr[-800:])
    fn = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", r.stdout))
    data = set(re.findall(r"\bextern\b[^;(){}]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:__attribute__|__asm|;)", r.stdout))
    return fn | data, usable

def abi_spelling(t: Any, ci: Any) -> str | None:
    """A C type spelled as its x86-64 ABI equivalent (same-width integer, void*, float, double, a _Complex of them, a pointer to a function of such types), else None: a struct or union by value, a block pointer (it needs a typed bridge), a pointer to a function without a prototype or with one this cannot spell, long double, a vector."""
    K = ci.TypeKind; t = t.get_canonical()
    if t.kind == K.ENUM: t = t.get_declaration().enum_type.get_canonical()
    if t.kind == K.VOID: return "void"
    if t.kind == K.BOOL: return "bool"
    if t.kind in (K.FLOAT, K.DOUBLE): return t.spelling
    if t.kind in (K.CHAR_S, K.SCHAR, K.SHORT, K.INT, K.LONG, K.LONGLONG): return "int%d_t" % (8 * t.get_size())
    if t.kind in (K.CHAR_U, K.UCHAR, K.USHORT, K.UINT, K.ULONG, K.ULONGLONG): return "uint%d_t" % (8 * t.get_size())
    if t.kind == K.POINTER:
        f = t.get_pointee().get_canonical()
        if f.kind != K.FUNCTIONPROTO: return None if f.kind == K.FUNCTIONNOPROTO else "void*"
        sp = [abi_spelling(a, ci) for a in [f.get_result(), *f.argument_types()]]
        if f.is_function_variadic() or None in sp or "(*)" in str(sp[0]): return None
        return "%s (*)(%s)" % (sp[0], ", ".join(str(s) for s in sp[1:]) or "void")
    if t.kind == K.COMPLEX: return {K.FLOAT: "float _Complex", K.DOUBLE: "double _Complex"}.get(t.element_type.get_canonical().kind)
    return None

def c_view_header(sdk: str, headers: list, wanted: set, defines: list) -> list:
    """[a generated header] declaring the wanted functions that headers declare in a C view only (a C++ view needs libc++, such as Accelerate's <complex>), each type spelled by abi_spelling, under its C name and under the symbol it links to without a $ suffix (LAPACK's dgesv_ is _dgesv$NEWLAPACK); a function abi_spelling cannot spell stays undeclared. [] when none."""
    import clang.cindex as ci
    res = run([CLANG, "-print-resource-dir"]).stdout.strip()
    decls: dict[str, str] = {}
    for h in headers:
        tu = ci.Index.create().parse("cview.c", args=["-x", "c", "-isysroot", sdk, "-target", "x86_64-apple-macos11", "-resource-dir", res] + defines,
                                     unsaved_files=[("cview.c", "#include <%s>\n" % h)], options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
        if any(d.severity >= ci.Diagnostic.Error for d in tu.diagnostics): continue   # not C (an Objective-C umbrella)
        for c in tu.cursor.get_children():
            if c.kind != ci.CursorKind.FUNCTION_DECL or c.type.kind != ci.TypeKind.FUNCTIONPROTO or c.type.is_function_variadic(): continue
            new = ({c.spelling, c.mangled_name[1:].partition("$")[0]} & wanted) - decls.keys()
            if not new: continue
            sp = [abi_spelling(c.type.get_result(), ci)] + [abi_spelling(a, ci) for a in c.type.argument_types()]
            if None in sp or "(*)" in str(sp[0]): continue
            decls.update({n: "%s %s(%s);" % (sp[0], n, ", ".join(str(s) for s in sp[1:]) or "void") for n in new})
    if not decls: return []
    body = "#include <stdint.h>\n" + "".join(decls[n] + "\n" for n in sorted(decls))
    out = os.path.join(HERE, "build", "cview_%s.h" % hashlib.sha256(body.encode()).hexdigest()[:16])
    if not os.path.isfile(out):
        os.makedirs(os.path.dirname(out), exist_ok=True)
        open(out + ".tmp%d" % os.getpid(), "w").write(body); os.replace(out + ".tmp%d" % os.getpid(), out)
    return [out]

def header_facts(sdk: str, headers: list) -> tuple[dict[str, str], set[str]]:
    """Collect C prototypes and unavailable functions or data from one Objective-C++ translation unit."""
    import clang.cindex as ci
    src = "".join("#include <%s>\n" % h for h in headers) + EXTRA_DECLS
    res = run([CLANG, "-print-resource-dir"]).stdout.strip()
    tu = ci.Index.create().parse("protos.cpp", args=["-x", HOST_LANG, "-std=c++17", "-nostdinc++", "-isysroot", sdk, "-target", "x86_64-apple-macos11",
                                                     "-resource-dir", res], unsaved_files=[("protos.cpp", src)],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    out: dict[str, str] = {}
    gone: set[str] = set()
    todo = list(tu.cursor.get_children())[::-1]
    while todo:
        c = todo.pop()
        if c.kind == ci.CursorKind.LINKAGE_SPEC:
            todo.extend(reversed(list(c.get_children())))
        elif c.kind in (ci.CursorKind.FUNCTION_DECL, ci.CursorKind.VAR_DECL):
            if c.kind == ci.CursorKind.FUNCTION_DECL:
                out.setdefault(c.spelling, NORETURN_RE.sub("", c.type.spelling))
            if c.availability == ci.AvailabilityKind.NOT_AVAILABLE: gone.add(c.spelling)
    return out, gone

def c_prototypes(sdk: str, headers: list) -> dict[str, str]:
    """C function type spellings for tools that only need the declaration map."""
    return header_facts(sdk, headers)[0]

def unavailable_names(sdk: str, headers: list) -> set[str]:
    """Function and data declarations unavailable on macOS."""
    return header_facts(sdk, headers)[1]

def method_variadic(m: Any, owner: str, cmeth: int) -> tuple | None:
    """(class, selector, class method?, VK kind, format index, va_list index) of a variadic or va_list ObjC method cursor, else None; indexes count parameters from 1."""
    params = [(c.spelling, c.type.spelling) for c in m.get_children() if c._kind_id == 10]     # PARM_DECL
    toks = [t.spelling for t in m.get_tokens()]
    va = next((i + 1 for i, (_n, t) in enumerate(params) if "va_list" in t), 0)
    if "..." not in toks and not va: return None
    fmt = next((int(toks[i + 2]) for i in range(len(toks) - 5) if toks[i] in ("NS_FORMAT_FUNCTION", "CF_FORMAT_FUNCTION")
                and toks[i + 1] == "(" and toks[i + 2].isdigit()), 0)
    fmt = fmt or next((i + 1 for i, (n, _t) in enumerate(params) if "format" in n.lower()), 0)
    nil = any(t in ("NS_REQUIRES_NIL_TERMINATION", "sentinel") for t in toks)
    kind = "valist" if va and fmt else "nil" if nil and not va else "fmt" if fmt and not va else "unknown"
    return (owner, m.spelling, cmeth, VK[kind], fmt, va)

def objc_variadics(sdk: str, headers: list) -> list[tuple]:
    """Variadic and va_list methods the SDK's ObjC headers declare (libclang, x86-64 view), sorted by selector: the runtime's type encodings name only the fixed parameters."""
    import clang.cindex as ci
    if not headers: return []
    res = run([CLANG, "-print-resource-dir"]).stdout.strip()
    tu = ci.Index.create().parse("vmeth.m", args=["-x", "objective-c", "-isysroot", sdk, "-target", "x86_64-apple-macos11", "-resource-dir", res],
                                 unsaved_files=[("vmeth.m", "".join("#import <%s>\n" % h for h in headers))],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    out = set()
    for c in tu.cursor.get_children():
        if c._kind_id not in (11, 12, 13): continue                    # @interface, category, @protocol
        owner = "" if c._kind_id == 13 else c.spelling if c._kind_id == 11 else next((k.spelling for k in c.get_children() if k._kind_id == 42), "")
        if c._kind_id == 12 and not owner: continue                    # a category without its class reference
        for m in c.get_children():
            if m._kind_id in (16, 17):                                 # instance / class method
                v = method_variadic(m, owner, int(m._kind_id == 17))
                if v: out.add(v)
    return sorted(out, key=lambda v: (v[1], v[0], v[2]))

def fn_pointer(t: Any) -> bool:
    """True for a libclang type that is (a typedef of) a pointer to a function."""
    import clang.cindex as ci
    c = t.get_canonical()
    return c.kind == ci.TypeKind.POINTER and c.get_pointee().kind in (ci.TypeKind.FUNCTIONPROTO, ci.TypeKind.FUNCTIONNOPROTO)

def blk_pointer(t: Any) -> bool:
    """True for a libclang type that is (a typedef of) a block pointer with a fixed parameter list."""
    import clang.cindex as ci
    c = t.get_canonical()
    return c.kind == ci.TypeKind.BLOCKPOINTER and c.get_pointee().kind == ci.TypeKind.FUNCTIONPROTO and not c.get_pointee().is_function_variadic()

def prop_setter(p: Any) -> str | None:
    """Setter selector of an ObjC property cursor (setter= attribute or set<Name>:), None when readonly."""
    toks = [t.spelling for t in p.get_tokens()]
    if "readonly" in toks: return None
    i = next((i for i in range(len(toks) - 3) if toks[i] == "setter" and toks[i + 1] == "="), None)
    return toks[i + 2] + ":" if i is not None else "set%s%s:" % (p.spelling[:1].upper(), p.spelling[1:])

def vec_record(t: Any, depth: int = 0) -> bool:
    """True for a libclang type that is a struct/union (or array of them) holding a SIMD vector anywhere inside: ObjC type encodings drop the vector, so the encoded record is smaller than the real one."""
    import clang.cindex as ci
    c = t.get_canonical()
    if depth > 16: return False
    if c.kind in (ci.TypeKind.VECTOR, ci.TypeKind.EXTVECTOR): return depth > 0   # a bare vector encodes as nothing: its parse refuses it
    if c.kind == ci.TypeKind.CONSTANTARRAY: return vec_record(c.element_type, depth + 1)
    if c.kind != ci.TypeKind.RECORD: return False
    return any(vec_record(f.type, depth + 1) for f in c.get_fields())

def enc_key(enc: str) -> str:
    """An ObjC method encoding without offsets and qualifiers (gobjc.hpp enc_key() is the same): the header's and the runtime's spelling of one method agree on it."""
    return "".join(ch for ch in enc if not ch.isdigit() and ch not in "rnNoORV+")

def vec_rows(m: Any) -> set[tuple]:
    """(selector, enc_key) of an ObjC method or property cursor whose return or parameter type is a record holding a SIMD vector; empty otherwise."""
    if m._kind_id in (16, 17):                                         # method: its encoding names every type in order
        parms = [p.type for p in m.get_children() if p._kind_id == 10]
        return {(m.spelling, enc_key(m.objc_type_encoding))} if any(vec_record(t) for t in [m.result_type] + parms) else set()
    if m._kind_id != 14 or not vec_record(m.type): return set()   # property: its getter and setter
    t = m.objc_type_encoding[1:].split(",")[0]                    # attribute string "T<type>,R,N,..."
    toks = [x.spelling for x in m.get_tokens()]
    g = next((toks[i + 2] for i in range(len(toks) - 3) if toks[i] == "getter" and toks[i + 1] == "="), m.spelling)
    s = prop_setter(m)
    return {(g, enc_key(t + "@:"))} | ({(s, enc_key("v@:" + t))} if s else set())

def objc_vecrecs(sdk: str, headers: list) -> list[tuple]:
    """Sorted (selector, enc_key) rows of vec_rows() for every ObjC method and property the framework umbrellas and extra host headers (absolute paths) declare (libclang, objective-c x86-64 view: in C no extern "C" block hides an @interface and simd needs no libc++)."""
    import clang.cindex as ci
    if not headers: return []
    res = run([CLANG, "-print-resource-dir"]).stdout.strip()
    tu = ci.Index.create().parse("vecrec.m", args=["-x", "objective-c", "-isysroot", sdk, "-target", "x86_64-apple-macos11", "-resource-dir", res],
                                 unsaved_files=[("vecrec.m", "".join(('#import "%s"\n' if os.path.isabs(h) else "#import <%s>\n") % h for h in headers))],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    fatal = [str(d) for d in tu.diagnostics if d.severity >= ci.Diagnostic.Fatal]
    if fatal: raise LookupError("SIMD record scan: the framework headers do not parse: %s" % fatal[0])
    return sorted({r for c in tu.cursor.get_children() if c._kind_id in (11, 12, 13) for m in c.get_children() for r in vec_rows(m)})

def objc_fnparams(sdk: str, headers: list) -> list[tuple]:
    """(class, selector, class method?, parameter index, C++ type) of every ObjC method or property setter the SDK headers declare with a function-pointer or block parameter (libclang, host.cpp's objective-c++ x86-64 view), sorted by selector: the runtime's encoding calls them an untyped ^? and @?."""
    import clang.cindex as ci
    if not headers: return []
    res = run([CLANG, "-print-resource-dir"]).stdout.strip()
    tu = ci.Index.create().parse("fparam.mm", args=["-x", HOST_LANG, "-std=c++17", "-nostdinc++", "-isysroot", sdk, "-target", "x86_64-apple-macos11",
                                                    "-resource-dir", res], unsaved_files=[("fparam.mm", "".join("#import <%s>\n" % h for h in headers))],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    out = set()
    for c in tu.cursor.get_children():
        if c._kind_id not in (11, 12, 13): continue                    # @interface, category, @protocol
        owner = "" if c._kind_id == 13 else c.spelling if c._kind_id == 11 else next((k.spelling for k in c.get_children() if k._kind_id == 42), "")
        if c._kind_id == 12 and not owner: continue
        for m in c.get_children():
            if m._kind_id in (16, 17):                                 # instance / class method: PARM_DECL children
                parms = [p for p in m.get_children() if p._kind_id == 10]
                out |= {(owner, m.spelling, int(m._kind_id == 17), i, p.type.get_canonical().spelling) for i, p in enumerate(parms)
                        if fn_pointer(p.type) or blk_pointer(p.type)}
            elif m._kind_id == 14 and (fn_pointer(m.type) or blk_pointer(m.type)) and prop_setter(m):   # property: its setter's only parameter
                out.add((owner, prop_setter(m), int("class" in [t.spelling for t in m.get_tokens()]), 0, m.type.get_canonical().spelling))
    generic = ("void (*)()", "void (*)(void)")                         # IMP-like: the real type comes from elsewhere, stays loud
    return sorted((v for v in out if v[4] not in generic), key=lambda v: (v[1], v[0], *v[2:]))

def compiling_types(sdk: str, headers: list, types: list[str]) -> set[str]:
    """The C++ type spellings that compile after host.cpp's headers (one alias per line; a failing line drops its type)."""
    head = "\n".join(include_lines(headers)) + "\n" + EXTRA_DECLS + "\n"
    src = head + "".join("using gd_fpt_%d = %s;\n" % (i, t) for i, t in enumerate(types))
    r = subprocess.run([CLANGXX, "-fsyntax-only", "-x", HOST_LANG, "-std=c++17", "-nostdinc++", "-isysroot", sdk, "-arch", "x86_64", "-"],
                       input=src, capture_output=True, text=True)
    first = head.count("\n") + 1                                       # 1-based line of gd_fpt_0
    bad = {int(n) - first for n in re.findall(r"^<stdin>:(\d+):\d+: error", r.stderr, re.M)}
    return {t for i, t in enumerate(types) if i not in bad}

