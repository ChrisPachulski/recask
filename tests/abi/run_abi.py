"""ABI-route bed: each program is built for x86_64 (the native oracle) and arm64 (translated by gdyld), and the two must MATCH.
abi_main.c: SecureTransport cipher-suite arrays (2-byte elements on arm64 macOS, 4 on x86_64), plain and with every small guest
block guarded (GDYLD_HEAP_GUARD=1-3072). Darwin fenv conversion. Current-thread pthread stack bounds, with dlsym-only lookup, a
foreign-thread loud stop and an unrouted negative control. ffi.c: libffi calls and closures, as ctypes makes them. hostlibs.c:
LAPACK, curses, libedit, ndbm and others. Prints one line per run and a summary. Run bare: sbtenv/bin/python tests/abi/run_abi.py"""
###############
# imports and constants
###############
from __future__ import annotations
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LANE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(LANE, "sbt"))
import gdyld  # noqa: E402  (library under test)
import gate  # noqa: E402

SDK = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True).stdout.strip()
BUILD = os.path.join(HERE, "build")
RUN_TIMEOUT = 60                                               # seconds per run
GUARD = {"GDYLD_HEAP_GUARD": "1-3072", "GDYLD_CRASH_TRACE": "1"}

###############
# functions
###############
def build(arch: str, name: str = "abi_main", libs: tuple[str, ...] = ("-framework", "Security", "-framework", "CoreFoundation")) -> tuple[str, str]:
    """(executable, clang errors) for one arch in BUILD/<arch>."""
    d = os.path.join(BUILD, arch)
    os.makedirs(d, exist_ok=True)
    exe = os.path.join(d, name)
    r = subprocess.run(["clang", "-isysroot", SDK, "-mmacosx-version-min=13.3", "-O1", "-w", "-arch", arch, os.path.join(HERE, name + ".c"),
                        *libs, "-o", exe], capture_output=True, text=True, timeout=300)
    return exe, r.stderr[-1500:] if r.returncode else ""

def run_exe(argv: list[str], extra: dict[str, str]) -> tuple[int, str, str]:
    """(exit, stdout, stderr) of one bounded run with extra environment; exit -999 on timeout."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT, errors="replace", env=dict(os.environ, **extra))
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -999, "", "TIMEOUT"

def native_and_translated(name: str, libs: tuple[str, ...]) -> tuple[str, str]:
    """(match line, translated executable) for one program built with these libraries."""
    (fx, ex), (fa, ea) = build("x86_64", name, libs), build("arm64", name, libs)
    if ex or ea: raise SystemExit(ex + ea)
    res = gdyld.translate(fa, os.path.join(BUILD, "gdyld_" + name), SDK)
    if res["error"] or res["unsupported"]: raise SystemExit(res["error"] or str(res["unsupported"]))
    want = run_exe([fx], {})
    if want[0]: raise SystemExit("%s oracle failed: %s" % (name, want))
    return match_line(name, want, run_exe([res["exe"]], {})), res["exe"]

def stop_line(name: str, got: tuple[int, str, str], message: str) -> str:
    """'PASS|FAIL name' for a translated run that must stop with exit 70 and this message."""
    return "%s %s exit %d%s" % ("PASS" if got[0] == 70 and message in got[2] else "FAIL", name, got[0], "" if message in got[2] else " | stderr %s" % got[2][-900:])

def match_line(name: str, want: tuple[int, str, str], got: tuple[int, str, str]) -> str:
    """'PASS|FAIL name ...' for a translated run against the native oracle."""
    ok = gate.same(got, want)
    return "%s %s exit %d%s" % ("PASS" if ok else "FAIL", name, got[0], "" if ok else " | got %r | want %r | stderr %s" % (got[1], want[1], got[2][-900:]))

###############
# run
###############
NATIVE, ERR_X = build("x86_64")
GUEST, ERR_A = build("arm64")
print("build: %s" % (ERR_X + ERR_A or "ok"))
RES = gdyld.translate(GUEST, os.path.join(BUILD, "gdyld"), SDK)
print("translate: error %r" % RES["error"][-500:])
WANT = run_exe([NATIVE], {})
print("native: exit %d, %s" % (WANT[0], WANT[1].splitlines()[0] if WANT[1] else "(no output)"))
ROWS = [match_line("plain", WANT, run_exe([RES["exe"]], {})), match_line("guarded 1-3072", WANT, run_exe([RES["exe"]], GUARD))]
FX, EX = build("x86_64", "fenv")
FA, EA = build("arm64", "fenv")
if EX or EA: raise SystemExit(EX + EA)
FLOAT = gdyld.translate(FA, os.path.join(BUILD, "gdyld_fenv"), SDK)
if FLOAT["error"] or FLOAT["unsupported"]: raise SystemExit(FLOAT["error"] or str(FLOAT["unsupported"]))
ORACLE = run_exe([FX], {})
if ORACLE[0] or "four rounding modes" not in ORACLE[1]: raise SystemExit(f"fenv oracle failed: {ORACLE}")
ROWS.append(match_line("fenv", ORACLE, run_exe([FLOAT["exe"]], {})))
REJECT = run_exe([FLOAT["exe"], "invalid"], {})
ROWS.append(("PASS" if REJECT[0] == 70 and "unsupported arm64 FPCR bits" in REJECT[2] else "FAIL") + " unsupported FPCR control")
PX, EPX = build("x86_64", "pthread_stack")
PA, EPA = build("arm64", "pthread_stack")
if EPX or EPA: raise SystemExit(EPX + EPA)
PSTACK = gdyld.translate(PA, os.path.join(BUILD, "gdyld_pthread_stack"), SDK)
if PSTACK["error"] or PSTACK["unsupported"]: raise SystemExit(PSTACK["error"] or str(PSTACK["unsupported"]))
PS_ORACLE = run_exe([PX], {})
if PS_ORACLE[0] or "pthread_stack:" not in PS_ORACLE[1]: raise SystemExit(f"pthread_stack oracle failed: {PS_ORACLE}")
ROWS.append(match_line("pthread_stack", PS_ORACLE, run_exe([PSTACK["exe"]], {})))
for _mode in ("foreign_addr", "foreign_size"):
    _f = run_exe([PSTACK["exe"], _mode], {})
    _ok = _f[0] == 70 and "only pthread_self() is supported" in _f[2]
    ROWS.append(("%s pthread_stack %s loud stop exit %d%s" % (
        "PASS" if _ok else "FAIL", _mode, _f[0], "" if _ok else f" | stdout {_f[1]!r} | stderr {_f[2][-400:]!r}")))
DX, EDX = build("x86_64", "pthread_stack_dlsym")
DA, EDA = build("arm64", "pthread_stack_dlsym")
if EDX or EDA: raise SystemExit(EDX + EDA)
PDLSYM = gdyld.translate(DA, os.path.join(BUILD, "gdyld_pthread_stack_dlsym"), SDK)
if PDLSYM["error"] or PDLSYM["unsupported"]: raise SystemExit(PDLSYM["error"] or str(PDLSYM["unsupported"]))
PD_ORACLE = run_exe([DX], {})
if PD_ORACLE[0] or "pthread_stack_dlsym:" not in PD_ORACLE[1]: raise SystemExit(f"pthread_stack_dlsym oracle failed: {PD_ORACLE}")
ROWS.append(match_line("pthread_stack_dlsym", PD_ORACLE, run_exe([PDLSYM["exe"]], {})))
QUAL_DECL = {"pthread_get_stackaddr_np", "pthread_get_stacksize_np", "fegetenv"}
QUAL_LIB = "/usr/lib/libSystem.B.dylib"
QUAL_CHECKS = [
    (gdyld.bridge_entry((QUAL_LIB, "_pthread_get_stackaddr_np"), QUAL_DECL, 0, QUAL_LIB, False),
     ('GD_QR(gd_pthread_get_stackaddr_np, pthread_get_stackaddr_np, "_pthread_get_stackaddr_np", "/usr/lib/libSystem.B.dylib")', "per-library", "")),
    (gdyld.bridge_entry((QUAL_LIB, "_pthread_get_stacksize_np"), QUAL_DECL, 1, QUAL_LIB, False),
     ('GD_QR(gd_pthread_get_stacksize_np, pthread_get_stacksize_np, "_pthread_get_stacksize_np", "/usr/lib/libSystem.B.dylib")', "per-library", "")),
    (gdyld.bridge_entry((QUAL_LIB, "_fegetenv"), QUAL_DECL, 2, QUAL_LIB, False),
     ('GD_Q(fegetenv, "_fegetenv", "/usr/lib/libSystem.B.dylib")', "per-library", "")),
    (gdyld.bridge_entry(("", "_pthread_get_stackaddr_np"), QUAL_DECL, 3, "", False),
     ('GD_ER(gd_pthread_get_stackaddr_np, pthread_get_stackaddr_np, "_pthread_get_stackaddr_np")', "prototype", "")),
]
QUAL_BAD = [(g, w) for g, w in QUAL_CHECKS if g != w]
ROWS.append("%s pthread_stack qualified routing%s" % ("PASS" if not QUAL_BAD else "FAIL", "" if not QUAL_BAD else f" | mismatch {QUAL_BAD!r}"))
SAVED_DARWIN_ROUTE = dict(gdyld.DARWIN_ROUTE)
try:                                                           # negative control: unrouted host stack bounds must miss guest locals
    for _sym in ("_pthread_get_stackaddr_np", "_pthread_get_stacksize_np"):
        gdyld.DARWIN_ROUTE.pop(_sym, None)
    PS_OFF = gdyld.translate(PA, os.path.join(BUILD, "gdyld_pthread_noroute"), SDK)
finally:
    gdyld.DARWIN_ROUTE = SAVED_DARWIN_ROUTE
if PS_OFF["error"] or PS_OFF["unsupported"]: raise SystemExit(PS_OFF["error"] or str(PS_OFF["unsupported"]))
PS_GOT = run_exe([PS_OFF["exe"]], {})
PS_CAUGHT = PS_GOT[0] != 0 and "local outside [low, top)" in PS_GOT[1]
ROWS.append("%s pthread_stack negative control (routes off) exit %d%s" % (
    "PASS" if PS_CAUGHT else "FAIL", PS_GOT[0], "" if PS_CAUGHT else f" | stdout {PS_GOT[1]!r} | stderr {PS_GOT[2][-400:]!r}"))
LINE, FFI = native_and_translated("ffi", ("-lffi",))
ROWS += [LINE, stop_line("ffi host long double", run_exe([FFI, "ldbl"], {}), "ffi_call to a host long double function"),
         stop_line("ffi untyped guest code", run_exe([FFI, "code"], {}), "guest code passed to native code through libffi")]
ROWS.append(native_and_translated("hostlibs", ("-framework", "Accelerate", "-lcurses", "-lpanel", "-ledit"))[0])
gdyld.ABI_ROUTE = {}                                           # negative control: the guarded run must stop at the overflow
OFF = gdyld.translate(GUEST, os.path.join(BUILD, "gdyld_noroute"), SDK)
GOT = run_exe([OFF["exe"]], GUARD)
CAUGHT = GOT[0] == 71 and "inaccessible page after the data page" in GOT[2]
ROWS.append("%s negative control (routes off, guarded): exit %d%s" % ("PASS" if CAUGHT else "FAIL", GOT[0],
            " | " + next((l for l in GOT[2].splitlines() if "GDYLD_HEAP_GUARD: the fault" in l), "")[:200]))
CLASSES = os.path.join(BUILD, "classes.json")
with open(CLASSES, "w") as output: json.dump(RES["classes"], output)
for _folder, _expected in (("gdyld", "ROUTED"), ("gdyld_noroute", "OPEN")):
    _audit = subprocess.check_output([sys.executable, os.path.join(LANE, "tools", "abi_audit.py"),
                                      os.path.join(BUILD, _folder), CLASSES], text=True)
    _names = {line.split()[1] for line in _audit.splitlines() if line.startswith(_expected + " ")}
    _targets = {"SSLGetEnabledCiphers", "SSLGetSupportedCiphers", "SSLSetEnabledCiphers", "SSLGetNegotiatedCipher"}
    ROWS.append(("PASS" if _targets <= _names else "FAIL") + " audit " + _expected + " " + str(sorted(_names)))
for _r in ROWS: print(_r)
print("summary: %d/%d PASS" % (sum(r.startswith("PASS") for r in ROWS), len(ROWS)))
gate.finish([(r.split(None, 1)[1].split(" exit ")[0], r) for r in ROWS])
