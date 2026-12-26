"""Speed bed for translated code: builds every tests/perf benchmark at -O2 for x86_64 (native) and arm64, translates the
arm64 build with sbt/gdyld.py, checks that the translated stdout equals the native one, times the kernel (PERF_NS on
stderr) RUNS times on each side, prints median, spread and slowdown per benchmark and saves a unique JSON report.
Exit nonzero for incorrect output, an invalid timing, a failed build or an exceeded budget."""
###############
# imports and constants
###############
from __future__ import annotations
import argparse, hashlib, json, math, os, platform, statistics, subprocess, sys, time

PERF = os.path.dirname(os.path.abspath(__file__))
LANE = os.path.dirname(os.path.dirname(PERF))
SBT = os.path.join(LANE, "sbt")
sys.path.insert(0, SBT)
import gdyld  # noqa: E402  (lane translator under test)

BUILD = os.path.join(PERF, "build")
RESULTS = os.path.join(PERF, "results")
RUNS = 5                                                               # timed runs per side; the median is reported
RUN_TIMEOUT = 600                                                      # s per program run
BENCH = ["b01_int.c", "b02_nbody.c", "b03_spectral.c", "b04_matmul.c", "b05_vecmem.c", "b06_dot.c", "b07_filter.c",
         "b08_sort.cpp", "b09_umap.cpp", "b10_string.cpp", "b11_vcall.cpp", "b12_libc.c", "b13_exc.cpp", "b14_threads.cpp",
         "b15_objc.m", "b16_calls.c", "b17_interp.c", "b18_alias.c"]
EXTRA_FLAGS = {"b18_alias.c": ["-fno-strict-aliasing"]}               # source-level aliasing made legal on both arches
PERF_RE = "PERF_NS "

###############
# functions
###############
def run(cmd: list[str], cwd: str | None = None, timeout: float = 900) -> subprocess.CompletedProcess:
    """Run a command, capturing text output."""
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout)

def compile_cmd(src: str, arch: str, sdk: str, out: str) -> list[str]:
    """clang / clang++ at -O2 for one arch; C++ against the SDK's libc++ headers, ObjC with Foundation."""
    base = ["-O2", "-isysroot", sdk, "-arch", arch, "-I", PERF] + EXTRA_FLAGS.get(src, []) + ["-o", out, os.path.join(PERF, src)]
    if src.endswith(".cpp"):
        return ["/usr/bin/clang++", "-std=c++17", "-nostdinc++", "-isystem", sdk + "/usr/include/c++/v1"] + base
    if src.endswith(".m"):
        return ["/usr/bin/clang", "-framework", "Foundation"] + base
    return ["/usr/bin/clang"] + base

def build(src: str, arch: str, sdk: str) -> tuple[str, str]:
    """(executable, error text or '') for one benchmark and arch."""
    name = os.path.splitext(src)[0]
    out = os.path.join(BUILD, arch, name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    r = run(compile_cmd(src, arch, sdk, out))
    return out, (r.stderr.strip()[-600:] if r.returncode else "")

def timed_run(exe: str) -> tuple[str, float, float, str]:
    """(stdout + exit line, kernel seconds from PERF_NS or nan, process wall seconds, stderr tail) of one run."""
    t0 = time.monotonic()
    try:
        r = run([exe], cwd=os.path.dirname(exe), timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "TIMEOUT\n", math.nan, time.monotonic() - t0, "timeout"
    wall = time.monotonic() - t0
    ns = [ln[len(PERF_RE):] for ln in r.stderr.splitlines() if ln.startswith(PERF_RE)]
    elapsed = int(ns[0]) / 1e9 if len(ns) == 1 and ns[0].isdecimal() else math.nan
    return r.stdout + "EXIT %d\n" % r.returncode, elapsed, wall, r.stderr.strip()[-400:]

def series(native: str, translated: str, n: int) -> tuple[dict, dict]:
    """Validate warmups too. Alternate order to distribute load and thermal drift."""
    sides = (native, translated)
    samples: dict[str, list] = {exe: [] for exe in sides}
    for i in range(n + 1):
        for exe in (sides if i % 2 else sides[::-1]):
            samples[exe].append(timed_run(exe))
    def collect(rs: list) -> dict:
        return {"outs": sorted({r[0] for r in rs}), "kernel": [r[1] for r in rs[1:]], "wall": [r[2] for r in rs[1:]],
                "err": rs[-1][3], "valid": all(math.isfinite(r[1]) and r[1] > 0 for r in rs)}
    return collect(samples[native]), collect(samples[translated])

def spread(xs: list[float]) -> float:
    """(max - min) / median, as a fraction."""
    m = statistics.median(xs)
    return (max(xs) - min(xs)) / m if m else math.nan

def label() -> str:
    """Short git commit of the lane plus '+<hash of the sbt/ diff>' when sbt/ has uncommitted changes."""
    head = run(["git", "-C", LANE, "rev-parse", "--short", "HEAD"]).stdout.strip() or "nogit"
    diff = run(["git", "-C", LANE, "diff", "HEAD", "--", "sbt"]).stdout
    return head + ("+" + hashlib.sha1(diff.encode()).hexdigest()[:8] if diff else "")

def bench(src: str, sdk: str) -> dict:
    """Build, run native, translate, run translated; timings and the match verdict for one benchmark."""
    name = os.path.splitext(src)[0]
    (nexe, nerr), (aexe, aerr) = build(src, "x86_64", sdk), build(src, "arm64", sdk)
    if nerr or aerr: return {"name": name, "status": "BUILD FAIL: " + (nerr or aerr)}
    t0 = time.monotonic()
    try:
        res = gdyld.translate(aexe, os.path.join(BUILD, "gdyld", name), sdk)
    except (OSError, ValueError, LookupError, NotImplementedError, RuntimeError, MemoryError) as e:
        return {"name": name, "status": "TRANSLATE BLOCKED: %s: %s" % (type(e).__name__, str(e)[:300])}
    if res["error"]: return {"name": name, "status": "TRANSLATED BUILD FAIL: " + res["error"][-400:]}
    secs = time.monotonic() - t0
    nat, tr = series(nexe, res["exe"], RUNS)
    if not nat["valid"] or not tr["valid"]:
        return {"name": name, "status": "INVALID TIMING", "error": [nat["err"], tr["err"]]}
    ok = len(nat["outs"]) == 1 and tr["outs"] == nat["outs"] and nat["outs"][0].endswith("EXIT 0\n")
    return {"name": name, "status": "MATCH" if ok else "DIFF", "native": nat, "translated": tr, "translate_secs": secs,
            "exe_mb": (os.path.getsize(res["exe"]) + sum(os.path.getsize(os.path.join(os.path.dirname(res["exe"]), lib))
                       for lib in res.get("libraries", []))) / 2 ** 20,
            "nzcv": [ln for ln in res["report"] if "NZCV" in ln]}

def row(r: dict, base: dict) -> str:
    """One table line: native and translated kernel medians (ms) with spread, slowdown, ratio to the baseline run."""
    if "native" not in r: return "%-12s %s %s" % (r["name"], r["status"], r.get("error", ""))
    nm, tm = statistics.median(r["native"]["kernel"]), statistics.median(r["translated"]["kernel"])
    b = base.get(r["name"])
    vs = "%6.2fx" % (b / tm) if b and tm == tm else "     -"
    detail = "" if r["status"] == "MATCH" else "  native %r translated %r err %r" % (
        r["native"]["outs"][:1], r["translated"]["outs"][:1], r["translated"]["err"][-200:])
    return "%-12s %-5s native %9.1f ms (+-%4.1f%%)  translated %10.1f ms (+-%4.1f%%)  slowdown %7.2fx  speedup-vs-base %s%s" % (
        r["name"], r["status"], nm * 1e3, 50 * spread(r["native"]["kernel"]), tm * 1e3, 50 * spread(r["translated"]["kernel"]),
        tm / nm, vs, detail)

def workload_id(src: str) -> str:
    """Fingerprint both halves of a benchmark's source and its extra compiler flags."""
    h = hashlib.sha256()
    for name in (src, "perf.h"):
        with open(os.path.join(PERF, name), "rb") as f: h.update(hashlib.sha256(f.read()).digest())
    h.update(json.dumps(EXTRA_FLAGS.get(src, [])).encode())
    return h.hexdigest()

def baseline(path: str, required: dict, environment: dict) -> dict:
    """Only accept matching workloads with recorded, finite, positive kernel times."""
    with open(path) as f: previous = json.load(f)
    if previous.get("passed") is False: raise ValueError("baseline did not pass")
    if required:
        if previous.get("passed") is not True or previous.get("environment") != environment:
            raise ValueError("a regression budget requires a passing report from a matching environment")
        for name, signature in required.items():
            if previous.get("workloads", {}).get(name) != signature:
                raise ValueError("missing or changed workload: " + name)
    medians: dict[str, float] = {}
    for r in previous["results"]:
        if r["status"] != "MATCH" or r["name"] in medians: raise ValueError("invalid baseline verdict or duplicate")
        times = r["translated"]["kernel"]
        if not times or not all(0 < t < math.inf for t in times): raise ValueError("invalid baseline timings")
        medians[r["name"]] = statistics.median(times)
    return medians

def geomean(results: list[dict]) -> float:
    """Geometric mean of the slowdowns of the matching benchmarks."""
    xs = [statistics.median(r["translated"]["kernel"]) / statistics.median(r["native"]["kernel"]) for r in results if r["status"] == "MATCH"]
    return math.exp(sum(math.log(x) for x in xs) / len(xs)) if xs else math.nan

###############
# run
###############
PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument("names", nargs="*")
PARSER.add_argument("--max-slowdown", type=float, help="maximum translated/native geometric mean")
PARSER.add_argument("--baseline", type=str, help="prior passing JSON report from the same host and workload")
PARSER.add_argument("--max-regression", type=float, help="maximum per-kernel increase in percent vs baseline")
ARGS = PARSER.parse_args()
if ARGS.max_slowdown is not None and not 0 < ARGS.max_slowdown < math.inf: PARSER.error("expected a finite positive ratio")
if set(ARGS.names) - {os.path.splitext(src)[0] for src in BENCH}: PARSER.error("unknown benchmark")
if ARGS.max_regression is not None and not 0 <= ARGS.max_regression < math.inf: PARSER.error("expected a finite nonnegative percentage")
WORKLOADS = {os.path.splitext(s)[0]: workload_id(s) for s in BENCH if not ARGS.names or os.path.splitext(s)[0] in ARGS.names}
ENVIRONMENT = {"platform": platform.platform(), "sdk": run(["xcrun", "--show-sdk-build-version"]).stdout.strip(),
               "compiler": run(["/usr/bin/clang", "--version"]).stdout.strip(), "link_mode": os.environ.get("GDYLD_LINK_MODE", "auto"),
               "sanitizer": os.environ.get("GDYLD_SANITIZE", ""), "runs": RUNS}
PREVIOUS = ARGS.baseline or os.path.join(RESULTS, "baseline.json")
try:
    BASE = baseline(PREVIOUS, WORKLOADS if ARGS.max_regression is not None else {}, ENVIRONMENT) if ARGS.baseline or os.path.isfile(PREVIOUS) else {}
except (ValueError, OSError, KeyError, TypeError) as exc: PARSER.error(f"invalid baseline: {exc}")
if ARGS.max_regression is not None:
    MISSING = set(ARGS.names or [os.path.splitext(s)[0] for s in BENCH]) - BASE.keys()
    if MISSING: PARSER.error(f"missing baseline for {sorted(MISSING)}")
SDK = run(["xcrun", "--show-sdk-path"]).stdout.strip()
LABEL = label()
T0 = time.monotonic()
RES = []
for _src in BENCH:
    if ARGS.names and os.path.splitext(_src)[0] not in ARGS.names: continue
    print("Checking", _src, flush=True)
    RES.append(bench(_src, SDK))
    print(row(RES[-1], BASE), flush=True)
os.makedirs(RESULTS, exist_ok=True)
MEAN = geomean(RES)
FAILED = not RES or any(r["status"] != "MATCH" for r in RES)
REGRESSIONS = [r["name"] for r in RES if ARGS.max_regression is not None and r["status"] == "MATCH"
               and statistics.median(r["translated"]["kernel"]) > BASE[r["name"]] * (1 + ARGS.max_regression / 100)]
OVER = bool(REGRESSIONS) or (ARGS.max_slowdown is not None and MEAN > ARGS.max_slowdown)
DEST = os.path.join(RESULTS, LABEL + ("-partial" if ARGS.names else "") + "-" + str(time.time_ns()) + ".json")
with open(DEST, "x") as _file:
    json.dump({"label": LABEL, "runs": RUNS, "results": RES, "environment": ENVIRONMENT, "workloads": WORKLOADS,
               "max_slowdown": ARGS.max_slowdown, "over_budget": OVER, "passed": not FAILED and not OVER,
               "baseline": PREVIOUS if BASE else None, "max_regression": ARGS.max_regression, "regressions": REGRESSIONS,
               "wall_seconds": time.monotonic() - T0,
               "geomean": None if FAILED else MEAN}, _file, indent=1, allow_nan=False)
print("Report", DEST)
print("label %s, %d runs per side, kernel time median (+- half the max-min spread)" % (LABEL, RUNS))
print("NZCV stored at every call and return (a flag use gdyld could not place) in: %s" % (
    [r["name"] for r in RES if any(ln.endswith("everywhere") for ln in r.get("nzcv", []))] or "none"))
print("matching %d/%d, geomean slowdown %.2fx, translate secs total %.0f, bed %.0f s" % (
    sum(r["status"] == "MATCH" for r in RES), len(RES), geomean(RES), sum(r.get("translate_secs", 0) for r in RES), time.monotonic() - T0))
if REGRESSIONS: print(f"Kernel regressions above {ARGS.max_regression}%: {REGRESSIONS}")
if ARGS.max_slowdown is not None and MEAN > ARGS.max_slowdown: print(f"Slowdown {MEAN:.3f}x exceeds {ARGS.max_slowdown}x budget")
sys.exit(1 if FAILED or OVER else 0)
