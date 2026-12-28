"""Regression checks for build diagnostics, output isolation and test verdicts.
Run with sbtenv/bin/python tests/stabilization/run_checks.py."""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, contextlib, io, os, struct, subprocess, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "sbt"), str(ROOT / "tools")]
import cases_fp16  # noqa: E402
import macho  # noqa: E402
import gate  # noqa: E402
import gdyld  # noqa: E402
import native_link  # noqa: E402
import bundle_paths  # noqa: E402
import gswift  # noqa: E402
import recompile  # noqa: E402
import capstone  # noqa: E402

###############
# checks
###############
def gate_status(rows: list[tuple[str, str]]) -> int:
    """Get the real gate status without swallowing a failed assertion."""
    with contextlib.redirect_stdout(io.StringIO()):
        try: gate.finish(rows)
        except SystemExit as e: return int(str(e.code))
    raise AssertionError("gate did not exit")

def rejected(fn: object, *args: object) -> None:
    """Expect an input refusal."""
    try:
        assert callable(fn)
        fn(*args)
    except (ValueError, OSError, SystemExit):
        return
    raise AssertionError("operation accepted invalid inputs")

def cross_chunk(tmp: Path) -> None:
    """A load-exclusive in C and a store-exclusive in C++ must observe the same TLS reservation."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    def lift(word: int) -> str:
        ins = next(md.disasm(word.to_bytes(4, "little"), 0x1000))
        return recompile.lift(ins, set(), set())
    assert "GD_SPW" in lift(0x110043FF)  # add wsp, wsp, #16 can wrap downwards
    prelude = "\n".join(gdyld.chunk_prelude({"slide": 0}, 0))
    load = prelude + "\nvoid load(CPU*c)" + lift(0xC85F7C01)
    store = '#define restrict __restrict\nextern "C" {\n' + prelude + "\nvoid store(CPU*c)" + lift(0xC8027C01) + "\n}"
    driver = recompile.C_PRELUDE + """
void load(CPU*); void store(CPU*);
int main(void) {
    CPU state={0}, *c=&state;
    """ + lift(0xD53BE003) + """
    if (c->X[3]!=24000000) return 3;
    uint64_t value=10;
    c->X[0]=(uintptr_t)&value;
    load(c); c->X[1]++; store(c);
    if (value!=11 || c->X[2]) return 1;
    load(c); c->X[1]++;
    """ + lift(0xD5033F5F) + """
    store(c);
    return !(value==11 && c->X[2]==1);
}
"""
    objects = []
    for name, text in (("driver.c", driver), ("load.c", load), ("store.cc", store)):
        path = tmp / name
        path.write_text(text)
        cmd = gdyld.c_compile_cmd(str(path))
        subprocess.run(cmd, check=True)
        objects.append(cmd[-1])
    exe = tmp / "exclusive"
    subprocess.run(["clang++", "-arch", "x86_64", *objects, "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)

def darwin_thread_self(tmp: Path) -> None:
    """Compare Darwin's inline thread lookup on two threads and reject other TSD slots."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    raw = struct.pack("<4I", 0xd53bd068, 0x927df108, 0xf9400108, 0xd65f03c0)
    insns = list(md.disasm(raw, 0x1000))
    lifted, unsupported, *_ = recompile.lift_function(insns, set(), "thread_self")
    assert not unsupported and "%%gs:0" in lifted
    for entry in (0x1004, 0x1008):
        assert recompile.lift_function(insns, set(), "resume", [entry])[1]
    for word in (0xf9400508, 0xf9400500, 0xf9400120, 0xb9400100, 0xf940011f):   # slot 1 (twice), another base, 32 bits, xzr
        other = list(md.disasm(raw[:8] + struct.pack("<I", word) + raw[12:], 0x1000))
        assert recompile.lift_function(other, set(), "escape")[1]
    # mimalloc's outlined helper loads into x0 and leaves the slot array's address in x8.
    split = list(md.disasm(raw[:8] + struct.pack("<I", 0xf9400100) + raw[12:], 0x1000))
    pair, unsupported, *_ = recompile.lift_function(split, set(), "thread_base")
    assert not unsupported
    for entry in (0x1004, 0x1008):
        assert recompile.lift_function(split, set(), "resume", [entry])[1]
    src = tmp / "thread_self.c"
    src.write_text(recompile.C_PRELUDE + lifted + pair + """
#include <errno.h>
#include <pthread.h>
void gd_die(const char *what, uint64_t a) { (void)what; (void)a; __builtin_trap(); }
static pthread_key_t key;
static void *verify(void *unused) {
    CPU c={0};
    thread_self(&c);
    if (c.X[8] != (uintptr_t)pthread_self()) return (void *)1;
    c.X[8] = 0;
    thread_base(&c);
    void **slots = (void **)c.X[8];
    pthread_setspecific(key, &c);
    return (void *)(uintptr_t)(c.X[0] != (uintptr_t)pthread_self() || slots[key] != &c || slots[1] != (void *)&errno);
}
int main(void) {
    pthread_t t;
    if (pthread_key_create(&key, NULL)) return 2;
    void *result=NULL;
    return verify(NULL)!=NULL || pthread_create(&t,NULL,verify,NULL) || pthread_join(t,&result) || result!=NULL;
}
""")
    exe = tmp / "thread_self"
    subprocess.run(["clang", "-arch", "x86_64", *gdyld.CHUNK_CFLAGS, str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)

def wait_for_event(tmp: Path) -> None:
    """Run a contended WFE spin lock on two threads. A WFE that blocks hangs and a lost store changes the count."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    asm = tmp / "wfe.s"
    asm.write_text("""mov w3, #1
again: mov w2, wzr
casa w2, w3, [x0]
cbz w2, locked
wfe
b again
locked: ldr x4, [x1]
add x4, x4, #1
str x4, [x1]
stlr wzr, [x0]
ret
""")
    obj = tmp / "wfe.o"
    subprocess.run(["clang", "-arch", "arm64", "-c", str(asm), "-o", str(obj)], check=True)
    dump = subprocess.run(["otool", "-t", "-X", str(obj)], check=True, capture_output=True, text=True).stdout
    raw = b"".join(struct.pack("<I", int(w, 16)) for line in dump.splitlines() for w in line.split() if len(w) == 8)
    insns = list(md.disasm(raw, 0x1000))
    assert "wfe" in [i.mnemonic for i in insns] and len(insns) == 11
    lifted, unsupported, *_ = recompile.lift_function(insns, set(), "locked_add")
    assert not unsupported
    src = tmp / "wfe.c"
    src.write_text(recompile.C_PRELUDE + lifted + """
#include <pthread.h>
static uint32_t lock;
static uint64_t count;
static void *work(void *unused) {
    for (int i=0; i<200000; i++) {
        CPU c={0};
        c.X[0] = (uintptr_t)&lock;
        c.X[1] = (uintptr_t)&count;
        locked_add(&c);
    }
    return unused;
}
int main(void) {
    pthread_t t[2];
    for (int i=0; i<2; i++) if (pthread_create(&t[i], NULL, work, NULL)) return 2;
    for (int i=0; i<2; i++) if (pthread_join(t[i], NULL)) return 3;
    return lock || count != 400000;
}
""")
    exe = tmp / "wfe"
    subprocess.run(["clang", "-arch", "x86_64", *gdyld.CHUNK_CFLAGS, str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=60)

def objc_header_scan(tmp: Path) -> None:
    """Scan original ObjC headers before adding generated C declarations for the host."""
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    api = tmp / "Declarations.h"
    api.write_text('extern "C" { int available(int); void removed(void) __attribute__((unavailable)); '
                   'extern int old_value __attribute__((unavailable)); }\n')
    types, unavailable = gdyld.header_facts(sdk, [str(api)])
    assert types["available"] == "int (int)" and "removed" in types
    assert unavailable == {"removed", "old_value"}
    header = tmp / "Vectors.h"
    header.write_text("typedef float V __attribute__((ext_vector_type(4)));\n"
                      "typedef struct { V v; } Box;\n@interface Probe\n- (Box)vectorBox;\n@end\n")
    image = {"main_off": 1, "host_files": {}, "resolved": [("host", gdyld.LIBOBJC), ("host", "probe")]}
    with patch.object(gdyld, "load_images", return_value=[image]), patch.object(gdyld, "link", return_value=([], [], [])), \
         patch.object(gdyld, "objc_vecrecs", wraps=gdyld.objc_vecrecs) as scan, \
         patch.object(gdyld, "simd_math_header", return_value=["generated.h"]), \
         patch.object(gdyld, "declared_names", side_effect=StopIteration) as host:
        with contextlib.suppress(StopIteration):
            gdyld.translate("probe", str(tmp / "headers"), sdk, {"probe": (str(header), "probe.dylib")})
        scan.assert_called_once_with(sdk, [str(header)])
        host.assert_called_once_with(sdk, [str(header), "generated.h"])
    assert "vectorBox" in {name for name, _ in gdyld.objc_vecrecs(sdk, [str(header)])}

def swift_cache(tmp: Path) -> None:
    """Parallel signature writers retain the union, and SDK changes invalidate the snapshot."""
    with patch.object(gswift, "DERIVED", str(tmp / "derived")), patch.object(gswift.gswift_iface, "toolchain_id", side_effect=str):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda i: gswift.merge_derived("sdk", {str(i): i}, {}), range(16)))
        assert len(gswift.read_derived("sdk")["funcs"]) == 16
        assert not gswift.read_derived("new")["funcs"]
        gswift.merge_derived("new", {"other": 123}, {})
        assert len(gswift.read_derived("sdk")["funcs"]) == 16
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    with patch.object(gswift.gswift_iface, "CACHE", str(tmp / "probes")):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            probes = list(pool.map(lambda _: gswift.gswift_iface.compile_ir("public func same() {}", "arm64", sdk), range(8)))
        assert probes[0][0] and len(set(probes)) == 1, probes[0][1]

def leaf_dispatch(tmp: Path) -> None:
    """A dirty x19 survives an inline call and reaches both redirected and instrumented calls."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    # mov x19, x1 / bl stub / add x0, x19, x0 / ret
    insns = list(md.disasm(struct.pack("<4I", 0xaa0103f3, 0x9400003f, 0x8b000260, 0xd65f03c0), 0))
    body, unsupported, *_ = recompile.lift_function_x(insns, {0}, "probe", ic=True, abi=True, stubs={256: 16})
    assert not unsupported
    src = tmp / "dispatch.c"
    src.write_text(recompile.C_PRELUDE + """
#undef GUEST_BASE
#define GUEST_BASE ((uintptr_t)&slot - 16)
static uint64_t slot;
const GPair gd_nopair = {1, 0};
int gd_imp_slow;
void gd_icall_slow(CPU *c, uint64_t t, const GPair **ic) {
    if (c->X[19] != 41) __builtin_trap();
    c->X[19] += t;
    c->X[0] = 10;
}
""" + body + """
int main(void) {
    CPU c = {0};
    c.X[1] = 41;
    for (int i=0; i<3; i++) {
        c.X[0] = (uintptr_t)"abc";
        c.X[19] = 0;
        slot = i == 1 ? 5 : 3;
        gd_imp_slow = i == 2;
        probe(&c);
        if (c.X[19] != (i ? 41 + slot : 41) || c.X[0] != (i ? 51 + slot : 44)) return 1+i;
    }
    return 0;
}
""")
    exe = tmp / "dispatch"
    flags = gdyld.leaf_flags(str(src), {16: (3, "_strlen")})
    subprocess.run(["clang", "-arch", "x86_64", *gdyld.CHUNK_CFLAGS, *flags, str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)

def cache_dependencies(tmp: Path) -> None:
    """Unused slots and inactive register masks share objects. Active changes require recompilation."""
    assert gdyld.flags_header(False, set(), set(), abi=False, xd={42}) == gdyld.flags_header(False, set(), set(), abi=False)
    assert gdyld.flags_header(False, set(), set(), abi=True, xd={42}) != gdyld.flags_header(False, set(), set(), abi=True)
    src = tmp / "leaf.c"
    src.write_text("#define GD_LEAF(addr, body) addr\n#ifdef GDL_10\nunsigned long f(void) { return GDL_10; }\n#endif\n")
    for slot, unrelated, hit in ((1, 3, False), (1, 4, True), (2, 4, False)):
        args = gdyld.leaf_flags(str(src), {16: (slot, "_strlen"), 32: (unrelated, "_strcmp")})
        result = gdyld.cached_compile(gdyld.c_compile_cmd(str(src), args))
        assert result.returncode == 0 and (result.rss == 0) == hit, result.stderr
        driver = tmp / "caller.c"
        driver.write_text("unsigned long f(void); int main(void) {return f() != %d;}" % slot)
        exe = tmp / "caller"
        subprocess.run(["clang", "-arch", "x86_64", str(driver), str(src) + ".o", "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)

def checks(tmp: Path) -> None:
    """Run regressions in an isolated directory."""
    for index in range(32):
        encoded = struct.pack("<I", 0xd51b4400 | index)
        with patch.object(gdyld, "code_sections", return_value=[(4096, 8, 4)]):
            assert gdyld.dynamic_rounding([{"data": bytes(8) + encoded}], set())
            assert not gdyld.dynamic_rounding([{"data": bytes(7) + encoded + b"X"}], set())
            assert not gdyld.dynamic_rounding([{"data": encoded + bytes(8)}], set())
    assert gdyld.dynamic_rounding([], {"_fesetround"})
    assert not gdyld.dynamic_rounding([], {"_strlen"})
    objects = [tmp / n for n in ("image0_0.cc.o", "image1_t.c.o", "image0_1.cc.o", "image1_0_eh.cpp.o", "host.cpp.o")]
    for obj in objects: obj.write_bytes(b"a")
    parts = native_link.groups(list(map(str, objects)), limit=2)
    assert parts == [{0: [str(objects[0]), str(objects[2])]}, {1: [str(objects[1]), str(objects[3])]}]
    link = ["clang++", "-arch", "x86_64", *map(str, objects), "-o", str(tmp / "translated")]
    overflow = SimpleNamespace(returncode=1, stderr="32-bit RIP-relative reference out of range", secs=1, rss=1)
    ok = SimpleNamespace(returncode=0, stderr="", secs=1, rss=1)
    with patch.dict(os.environ, GDYLD_LINK_MODE="auto"), patch.object(gdyld, "run_timed", side_effect=[overflow, ok, ok, ok]):
        err, stats = gdyld.link_objects(str(tmp), [], link)
        assert not err and [s[0] for s in stats] == ["link-before-split", "gd_loader.c.o", "RecaskCode0.dylib", "link"]
    # More object paths than one command line may hold, with a space and a quote in the folder.
    many = tmp / ('many "objects" ' + "x" * 180)
    many.mkdir()
    for name, text in (("main", "int main(void) { return 0; }"), ("empty", "")):
        subprocess.run(["/usr/bin/clang", "-arch", "x86_64", "-x", "c", "-c", "-", "-o", str(many / (name + ".o"))], input=text.encode(), check=True)
    paths = [str(many / "main.o")]
    while sum(map(len, paths)) <= os.sysconf("SC_ARG_MAX"):
        paths.append(str(many / f"empty{len(paths)}.o"))
        os.link(many / "empty.o", paths[-1])
    linked = gdyld.run_link(["/usr/bin/clang", "-arch", "x86_64", *paths, "-o", str(many / "linked")], str(many))
    assert not linked.returncode and not subprocess.run([str(many / "linked")]).returncode, linked.stderr
    assert gate_status([("x", "FAIL"), ("x", "PASS")]) == 1
    assert gate_status([("x", "PASS")]) == 0
    for old in ("LIMIT", "LIMIT-FIXED"):
        assert gate_status([("abi", old)]) == 1
    state = ([0] * 31, 0, 0, [(0, 0)] * 32, b"")
    changed = (*state[:3], [(1, 0)] + state[3][1:], b"")
    assert cases_fp16.CASES and all(not gate.diff_case(c, state, changed)[0] for c in cases_fp16.CASES)
    rejected(macho.uleb, b"\x80", 0)
    rejected(macho.uleb, b"\xff" * 10 + b"\0", 0)
    assert macho.uleb(b"\xff" * 9 + b"\x01", 0)[0] == 2**64 - 1
    rejected(gdyld.export_trie, {"exports_lc": (0, 5), "data": b"\x00\x01x\x00\x00"})
    rejected(gdyld.export_trie, {"exports_lc": (0, 2), "data": b"\x00"})
    for arg, msg in (("missing_bed", b"unknown beds"), ("--typo", b"unknown option"), ("--jobs=0", b"positive integer"),
                     ("--max-seconds=nan", b"finite"), ("--max-seconds=0", b"positive")):
        p = subprocess.run([sys.executable, str(ROOT / "tools/run_beds.py"), "--log=" + str(tmp), arg, "static"], capture_output=True)
        assert p.returncode != 0 and msg in p.stderr
    with patch.object(gdyld, "run_timed", return_value=SimpleNamespace(returncode=1, stderr="", secs=0, rss=0)):
        assert gdyld.compile_all(str(tmp), ["host.cpp"], [], "unused")[0]
        assert gdyld.compile_all(str(tmp), [], [], "unused")[0]
    # Deep build paths and template notes can push the primary diagnostic out of the display tail.
    for units, message, expected in (
        (["host.cpp"], "static assertion failed due to requirement 'false': GDYLD_LINK_ERROR: invalid ABI", "invalid ABI"),
        ([], '"_missing_symbol", referenced from', "_missing_symbol"),
    ):
        failure = SimpleNamespace(returncode=1, stderr=message + "\n" + "note: template expansion\n" * 200, secs=0, rss=0)
        with patch.object(gdyld, "run_timed", return_value=failure):
            err, _ = gdyld.compile_all(str(tmp), units, [], "unused")
            assert expected in gdyld.link_errors(err), expected
    with patch.object(gdyld, "OBJ_CACHE", str(tmp / "objects")):
        cache_dependencies(tmp)
        for folder, value, hit in (("first", 1, False), ("second", 1, True), ("third", 2, False)):
            d = tmp / folder
            d.mkdir()
            header = d / "gd_flags_0.h"
            header.write_text("#define VALUE %d\n" % value)
            source = d / "chunk.c"
            source.write_text("int f(void) { return VALUE; }\n")
            cmd = gdyld.c_compile_cmd(str(source), ["-include", str(header), "-DGDF_H=%016x" % value])
            result = gdyld.cached_compile(cmd)
            assert result.returncode == 0 and (result.rss == 0) == hit, (folder, result.stderr)
    empty = tmp / "empty"
    empty.touch()
    rejected(gdyld.parse_image, str(empty))
    app, out, work = tmp / "A.app", tmp / "B.app", tmp / "work"
    for d in (app, out, work): d.mkdir()
    sentinel = out / "keep"
    sentinel.write_text("safe")
    for dest in (tmp, app, app / "Nested.app", out):
        rejected(bundle_paths.validate_paths, str(app), str(dest), None)
    rejected(bundle_paths.validate_paths, str(app), str(tmp / "new.app"), str(app / "work"))
    assert sentinel.read_text() == "safe"
    for name in ("../keep", "/absolute", "a/../../keep", "keep", "host_link_cmds.json", "Translated", "image1_0.cc.o"):
        rejected(gdyld.link_host_file, str(out), name, str(empty))
    (work / "image0.bin").symlink_to(sentinel)
    rejected(gdyld.check_outputs, str(work))
    (out / "alias").symlink_to(work)
    rejected(gdyld.link_host_file, str(out), "alias/escape", str(empty))
    assert not (work / "escape").exists() and sentinel.read_text() == "safe"
    for _ in range(2): gdyld.link_host_file(str(out), "lib.dylib", str(empty))
    assert (out / "lib.dylib").resolve() == empty.resolve()
    staged = tmp / "stage"
    staged.mkdir()
    rejected(bundle_paths.publish, str(staged), str(work))
    assert staged.exists() and work.is_dir()
    bundle_paths.publish(str(staged), str(tmp / "Published.app"))
    assert (tmp / "Published.app").is_dir()
    exe = tmp / "varargs"
    subprocess.run(["clang", "-O1", str(Path(__file__).with_name("varargs.c")), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    leaf_dispatch(tmp)
    cross_chunk(tmp)
    darwin_thread_self(tmp)
    wait_for_event(tmp)
    subprocess.run([sys.executable, str(Path(__file__).with_name("run_i8mm.py"))], check=True)
    subprocess.run([sys.executable, str(Path(__file__).with_name("run_fcvtxn.py"))], check=True)
    subprocess.run([sys.executable, str(Path(__file__).with_name("run_incremental.py"))], check=True)
    subprocess.run([sys.executable, str(ROOT / "tests/perf/check_perf_gate.py")], check=True)
    objc_header_scan(tmp)
    swift_cache(tmp)

###############
# run
###############
if not __debug__: raise SystemExit("stabilization checks require assertions")
with tempfile.TemporaryDirectory() as folder: checks(Path(folder))
print("stabilization checks PASS")
