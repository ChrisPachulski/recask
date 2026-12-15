"""Adversarial callback bed: each tests/m5b_adv/cb/c*.m / c*.mm (or the names given) built x86_64 (oracle, 3 runs) and arm64,
the arm64 build translated by gdyld; MATCH when stdout + exit equal the oracle's, else the diff and the translated stderr tail.
ARGV_CASES adds extra runs with an argument."""
###############
# imports and constants
###############
from __future__ import annotations
import difflib, glob, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
LANE = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(LANE, "sbt"))
import gdyld  # noqa: E402  (library under test)
import gate  # noqa: E402

SDK = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True).stdout.strip()
CC = ["clang", "-isysroot", SDK, "-mmacosx-version-min=13", "-O1", "-w", "-fobjc-arc", "-framework", "Foundation"]
CXX = ["-std=c++17", "-nostdinc++", "-isystem", os.path.join(SDK, "usr", "include", "c++", "v1"), "-lc++"]
EXTRA = {"c4_coretext": ["-framework", "CoreText"]}
ARGV_CASES = {"c3_exc": [["uncaught"]], "c5_fts": [["nocmp"]], "c6_exit_flush": [["fopen"], ["funopen"]]}
RUN_TIMEOUT = 120                                              # seconds per run
SRCS = sorted(glob.glob(os.path.join(HERE, "c*.m")) + glob.glob(os.path.join(HERE, "c*.mm")))
NAMES = sys.argv[1:] or [os.path.splitext(os.path.basename(p))[0] for p in SRCS]

###############
# functions
###############
def build(name: str, arch: str) -> tuple[str, str]:
    """(executable, error text) for one arch."""
    d = os.path.join(HERE, "build", name, arch)
    os.makedirs(d, exist_ok=True)
    src = next(p for p in SRCS if os.path.splitext(os.path.basename(p))[0] == name)
    exe = os.path.join(d, name)
    asan = ["-fsanitize=address"] if arch == "x86_64" and name == "c3_exc" and os.environ.get("GDYLD_SANITIZE") == "asan" else []
    r = subprocess.run(CC + (CXX if src.endswith(".mm") else []) + EXTRA.get(name, []) + asan + ["-arch", arch, src, "-o", exe],
                       capture_output=True, text=True, timeout=300)
    return exe, r.stderr[-1500:] if r.returncode else ""

def run_exe(argv: list[str]) -> tuple[int, str, str]:
    """(exit, stdout, stderr); exit -999 on timeout."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT, errors="replace", cwd=os.path.dirname(argv[0]))
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -999, "", "TIMEOUT"

def compare(native: str, translated: str, extra: list[str]) -> str:
    """One verdict for one argument list."""
    oracle = [run_exe([native] + extra) for _ in range(3)]
    if len({(r[0], r[1]) for r in oracle}) != 1: return "UNSTABLE-ORACLE %s" % [(r[0], r[1][-200:], r[2][-500:]) for r in oracle]
    if os.path.basename(native) == "c1_cfuncs":
        rc, out, err = oracle[0]
        if rc or "dispatch finalizer 31, specific destructors 11\n" not in out or not out.endswith("run loop source: schedule 1 perform 3 cancel 1\n"):
            return "ORACLE-FAIL exit %d %s %s" % (rc, out[-400:], err[-500:])
    got = run_exe([translated] + extra)
    if gate.same(got, oracle[0]): return "MATCH (exit %d, %d lines)" % (got[0], len(got[1].splitlines()))
    diff = "".join(difflib.unified_diff(oracle[0][1].splitlines(True), got[1].splitlines(True), "native", "translated", n=0))
    return "MISMATCH native exit %d translated %d\n%s  translated stderr tail: %s" % (oracle[0][0], got[0], diff[-3500:], got[2].strip()[-1500:])

def verdict(name: str) -> list[tuple[str, str]]:
    """(case, verdict) for each argument list of one program: the case is the name plus its arguments."""
    x86, ex = build(name, "x86_64")
    arm, ea = build(name, "arm64")
    if ex or ea: return [(name, "BUILD-FAIL %s" % (ex + ea))]
    try:
        res = gdyld.translate(arm, os.path.join(HERE, "build", name, "gdyld"), SDK)
    except Exception as e:
        return [(name, "TRANSLATE-FAIL %s: %s" % (type(e).__name__, str(e)[-2000:]))]
    if res["error"]: return [(name, "TRANSLATE-FAIL build error: %s" % res["error"][-2500:])]
    return [(" ".join([name] + a), compare(x86, res["exe"], a)) for a in [[]] + ARGV_CASES.get(name, [])]

###############
# run
###############
VERDICTS = []
for n in NAMES:
    t = time.time()
    v = verdict(n)
    print("== %s (%.0f s): %s" % (n, time.time() - t, "\n".join("[%s] " % c[len(n) + 1:] * (c != n) + r for c, r in v)), flush=True)
    VERDICTS += v
gate.finish(VERDICTS)
