"""Runs the main bed list in parallel workers (GPU beds afterwards, one at a time), one log per bed, and prints each
bed's exit, seconds and summary line. Use --fast=<group> for one CI group. Extra beds (tools/beds_local.txt, optional) run after the
built-in ones. Usage: run_beds.py [--fast|--asan] [--jobs=N] [--log=<dir>] [--max-seconds=N] [bed names ...] (default: all, 4 jobs).
Every runner exits 1 when a case fails (sbt/gate.py; known gaps are listed in the runner); exit 1 if any bed exited nonzero."""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, json, math, os, re, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
PUBLIC_BEDS = [
    ("static", ["tools/check_static.py"]),
    ("stabilization", ["tests/stabilization/run_checks.py"]),
    ("microtest_forms", ["sbt/microtest.py", "cases_m3a2_forms"]),                    # case sets split ~1526/1367/971/700
    ("microtest_core", ["sbt/microtest.py", "cases_scalar", "cases_neon", "cases_scalar_adv1", "cases_neon_adv1", "cases_neon_adv2"]),
    ("microtest_m45", ["sbt/microtest.py", "cases_m4a", "cases_m5a_fuse", "cases_m5a_adv1"]),
    ("microtest_m67", ["sbt/microtest.py", "cases_m6c_adv_fp", "cases_m7a", "cases_m7b", "cases_coverage"]),
    ("fuzz_lift", ["tools/fuzz_lift.py", "--count=256"]),
    ("formal_z3", ["tests/formal/verify_lifter_z3.py"]),
    ("formal_send_cache", ["tests/formal/verify_send_cache_model.py"]),
    ("mutate_lifter", ["tools/mutate_lifter.py"]),
    ("check_ab_exit", ["tests/perf/check_ab_exit.py"]),
    ("m3a2_cf", ["sbt/cases_m3a2_cf.py"]),
    ("adv", ["tests/adv/run_adv.py"]),
    ("cxx", ["tests/cxx/run_cxx.py"]),
    ("cxx_adv", ["tests/cxx_adv/run_cxx_adv.py"]),
    ("objc", ["tests/objc/run_objc.py"]),
    ("objc_adv", ["tests/objc_adv/run_objc_adv.py"]),
    ("m6c_objc_cache", ["tests/m6c/run_objc_cache.py"]),
    ("m6c_flags", ["tests/m6c/run_flags.py"]),
    ("swift", ["tests/swift/run_swift.py"]),
    ("swift_adv", ["tests/swift_adv/run_swift_adv.py"]),
    ("swift_adv_corpus", ["tests/swift_adv/run_swift_adv.py", "--corpus"]),
    ("swift_link", ["tests/swift_adv/run_link_checks.py"]),
    ("uiguard", ["tests/uiguard/run_uiguard.py"]),
    ("dl", ["tests/dl/run_dl.py"]),
    ("bundle_portable", ["tests/dl/run_bundle_portable.py"]),
    ("m5b_cb", ["tests/m5b_adv/cb/run_m5b_cb.py"]),
    ("m5b_dl", ["tests/m5b_adv/dl/run_m5b_dl.py"]),
    ("fp16", ["tests/fp16/run_fp16_loud.py"]),
    ("msglookup", ["tests/m7b/run_msglookup.py"]),
    ("send_cache", ["tests/m7b/run_send_cache.py"]),
    ("heapguard", ["tests/heapguard/run_heapguard.py"]),
    ("abi", ["tests/abi/run_abi.py"]),
    ("guestrt_layout", ["guestrt/verify_layout.py"]),
    ("m4a_ix", ["tests/m4a_adv/run_ix.py"]),
    ("m4a_ui2", ["tests/m4a_adv/run_ui2.py"]),
]
FAST_GROUPS = {
    "instructions": {"static", "microtest_forms", "microtest_core", "microtest_m45", "microtest_m67", "fuzz_lift", "fp16"},
    "verification": {"formal_z3", "formal_send_cache", "mutate_lifter", "check_ab_exit"},
    "runtime": {"stabilization", "guestrt_layout", "m3a2_cf", "m6c_flags", "abi", "bundle_portable"},
}
FAST_BEDS = set().union(*FAST_GROUPS.values())
ASAN_BEDS = {"adv", "cxx", "cxx_adv", "objc", "objc_adv", "swift", "swift_adv", "m5b_cb", "m5b_dl",
             "dl", "bundle_portable", "msglookup", "send_cache", "uiguard"}               # host-runtime beds compatible with AddressSanitizer
LOCAL_FILE = os.path.join(ROOT, "tools", "beds_local.txt")             # optional, one per line: cpu|gpu|after <name> <args ...>
LOCAL = [l.split() for l in (open(LOCAL_FILE) if os.path.exists(LOCAL_FILE) else []) if l.strip() and not l.lstrip().startswith("#")]
BEDS = PUBLIC_BEDS + [(r[1], r[2:]) for r in LOCAL if r[0] == "cpu"]
GPU_BEDS = [(r[1], r[2:]) for r in LOCAL if r[0] == "gpu"]             # run one at a time after the CPU beds
AFTER = {r[1]: r[2:] for r in LOCAL if r[0] == "after"}                # a follow-on step that needs its bed's build
SUMMARY = re.compile(r"^gate:|summary|RESULT|ALL PASS|ALL \d+|failed|byte-identical|PASS$|\d+/\d+")

###############
# functions
###############
def options(argv: list[str]) -> tuple[int, str, list[str], bool, bool]:
    """(jobs, log dir, selected bed names, fast preset, asan preset) from the command line."""
    for arg in argv:
        if arg.startswith("--") and arg not in ("--fast", "--asan") and not arg.startswith(("--jobs=", "--log=")):
            raise SystemExit("unknown option: " + arg)
    try: jobs = next((int(a.split("=", 1)[1]) for a in argv if a.startswith("--jobs=")), 4)
    except ValueError: raise SystemExit("--jobs must be a positive integer") from None
    if jobs < 1: raise SystemExit("--jobs must be a positive integer")
    log = next((a.split("=", 1)[1]) for a in argv if a.startswith("--log=")) if any(a.startswith("--log=") for a in argv) else os.path.join(ROOT, "tests", "beds_logs")
    fast = "--fast" in argv
    asan = "--asan" in argv
    if fast and asan: raise SystemExit("choose one preset: --fast or --asan")
    pick = [a for a in argv if not a.startswith("--")]
    unknown = set(pick) - {name for name, _ in BEDS + GPU_BEDS}
    if unknown: raise SystemExit("unknown beds: " + ", ".join(sorted(unknown)))
    return jobs, log, pick, fast, asan

def run_env(asan: bool) -> dict[str, str]:
    """Child process environment (enables ASan with handle_sigbus=0 when asan is set)."""
    env = dict(os.environ)
    if asan:
        env["GDYLD_SANITIZE"] = "asan"
        opts = env.get("ASAN_OPTIONS", "")
        if "handle_sigbus=" not in opts:
            env["ASAN_OPTIONS"] = (opts + ":" if opts else "") + "handle_sigbus=0"
    return env

def run_one(name: str, args: list[str], log: str, env: dict[str, str]) -> tuple[str, int, float]:
    """(name, exit status, seconds) for one bed (plus its follow-on step), output in <log>/<name>.log."""
    t0 = time.monotonic()
    with open(os.path.join(log, name + ".log"), "w") as out:
        rc = subprocess.run([PY] + args, cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT).returncode
        if rc == 0 and name in AFTER:
            out.flush()
            rc = subprocess.run([PY] + AFTER[name], cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT).returncode
    return name, rc, time.monotonic() - t0

def summary_line(name: str, log: str) -> str:
    """Last summary-looking line of a bed's log, or '(no summary line)'."""
    lines = [l.rstrip() for l in open(os.path.join(log, name + ".log"), errors="replace") if SUMMARY.search(l)]
    return lines[-1][:160] if lines else "(no summary line)"

def run_all(beds: list, gpu: list, jobs: int, log: str, env: dict[str, str]) -> list[tuple[str, int, float]]:
    """Results of the CPU beds in a pool of `jobs` workers, then the GPU beds one at a time."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        done = list(pool.map(lambda b: run_one(b[0], b[1], log, env), beds))
    return done + [run_one(n, a, log, env) for n, a in gpu]

###############
# run
###############
GROUPS = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--fast=")]
if GROUPS and (len(GROUPS) != 1 or GROUPS[0] not in FAST_GROUPS or "--fast" in sys.argv[1:]):
    raise SystemExit("choose one --fast group: " + ", ".join(FAST_GROUPS))
LIMITS = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--max-seconds=")]
try: LIMIT = float(LIMITS[0]) if LIMITS else None
except ValueError: raise SystemExit("--max-seconds requires a positive number") from None
if len(LIMITS) > 1 or (LIMIT is not None and not 0 < LIMIT < math.inf):
    raise SystemExit("supply one positive finite --max-seconds limit")
JOBS, LOG, PICK, FAST, ASAN = options(["--fast" if a.startswith("--fast=") else a for a in sys.argv[1:] if not a.startswith("--max-seconds=")])
if GROUPS and PICK: raise SystemExit("cannot combine a fast group with explicit beds")
ENV = run_env(ASAN)
PRESET = FAST_GROUPS[GROUPS[0]] if GROUPS else FAST_BEDS if FAST else ASAN_BEDS if ASAN else None
CPU_SEL = [b for b in BEDS if (not PICK and (PRESET is None or b[0] in PRESET)) or b[0] in PICK]
GPU_SEL = [] if PRESET is not None and not PICK else [b for b in GPU_BEDS if not PICK or b[0] in PICK]
if ASAN and (GROUP := os.environ.get("RECASK_ASAN_GROUP")):
    # Pair long ASan beds by hosted timings. Reject drift from the complete local preset.
    ASAN_GROUPS = {
        "adv": {"adv", "swift", "dl", "m5b_dl"},
        "cxx": {"cxx", "swift_adv"},
        "callbacks": {"cxx_adv", "m5b_cb", "bundle_portable", "uiguard", "msglookup", "send_cache"},
        "objc": {"objc", "objc_adv"},
    }
    ALL_NAMES = [name for group in ASAN_GROUPS.values() for name in group]
    if sorted(ALL_NAMES) != sorted(ASAN_BEDS): raise SystemExit("ASan groups must cover the preset exactly once")
    if GROUP not in ASAN_GROUPS or PICK: raise SystemExit("choose one RECASK_ASAN_GROUP without explicit beds")
    CPU_SEL = [bed for bed in CPU_SEL if bed[0] in ASAN_GROUPS[GROUP]]
if not CPU_SEL and not GPU_SEL: raise SystemExit("no beds selected")
os.makedirs(LOG, exist_ok=True)
T0 = time.monotonic()
RESULTS = run_all(CPU_SEL, GPU_SEL, JOBS, LOG, ENV)
WALL = time.monotonic() - T0
for _n, _rc, _s in RESULTS: print("%-18s exit %d %5.0f s | %s" % (_n, _rc, _s, summary_line(_n, LOG)))
BAD = [n for n, rc, _ in RESULTS if rc != 0]
print("beds %d, wall %.0f s, sum %.0f s, %d jobs, nonzero exits: %s" % (len(RESULTS), WALL, sum(s for _, _, s in RESULTS), JOBS, BAD or "none"))
OVER = LIMIT is not None and WALL > LIMIT
if OVER: print(f"wall time {WALL:.2f}s exceeds budget {LIMIT}s")
with tempfile.NamedTemporaryFile(mode="w", dir=LOG, delete=False) as _report:
    json.dump({"wall_seconds": WALL, "jobs": JOBS, "limit_seconds": LIMIT, "over_budget": OVER,
               "sanitizer": ENV.get("GDYLD_SANITIZE", ""), "link_mode": ENV.get("GDYLD_LINK_MODE", "auto"),
               "beds": [{"name": n, "exit": rc, "seconds": s} for n, rc, s in RESULTS]}, _report, indent=2)
os.replace(_report.name, os.path.join(LOG, "timings.json"))
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as _summary:
        print(f"### {len(RESULTS)} beds in {WALL:.1f}s\n\nBed | Exit | Seconds\n---|---:|---:", file=_summary)
        for _n, _rc, _s in sorted(RESULTS, key=lambda row: -row[2]):
            print(f"{_n} | {_rc} | {_s:.1f}", file=_summary)
sys.exit(1 if BAD or OVER else 0)
