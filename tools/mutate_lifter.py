"""Mutation testing harness for recask's AArch64 lifter: injects 16 targeted semantic bugs into
sandboxed temporary copies of sbt/ (never touching the working tree), validates an unmutated
sandbox baseline passes, and runs the differential microtest and Z3 formal proof suites
to prove a 100% genuine semantic kill rate (harness tracebacks never count as kills).
Run bare: sbtenv/bin/python tools/mutate_lifter.py"""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBT_DIR = os.path.join(ROOT, "sbt")
PY = sys.executable
sys.path.insert(0, SBT_DIR)
import gate  # noqa: E402

JOBS = 8                                                               # parallel mutant workers
KILL_RE = re.compile(r" FAIL (?:\[\('(?:x[0-9]+|sp|NZCV|q[0-9]+|mem)',|counterexample: \[)")
# (name, rel_file_in_sbt, target, replacement, oracle_cmd)
MUTANTS: list[tuple[str, str, str, str, list[str]]] = [
    ("flags_add_l_drop_ci", "recompile.py",
     "static inline void flags_add_l(uint32_t*N,uint32_t*Z,uint32_t*C,uint32_t*V,int w,uint64_t a,uint64_t b,uint64_t ci){\n  unsigned __int128 full=(unsigned __int128)a+(unsigned __int128)b+ci;",
     "static inline void flags_add_l(uint32_t*N,uint32_t*Z,uint32_t*C,uint32_t*V,int w,uint64_t a,uint64_t b,uint64_t ci){\n  unsigned __int128 full=(unsigned __int128)a+(unsigned __int128)b;",
     ["sbt/microtest.py"]),
    ("flags_add_l_flip_vf", "recompile.py",
     "*V=(sa==sb)&&(sr!=sa);",
     "*V=(sa==sb)&&(sr==sa);",
     ["sbt/microtest.py"]),
    ("fused_sub_lt_le", "recompile.py",
     '12: "(S)gf_a<(S)gf_b"',
     '12: "(S)gf_a<=(S)gf_b"',
     ["tests/formal/verify_lifter_z3.py", "--group=fused_int"]),
    ("fused_fp_eq_ne", "recompile.py",
     '1: "gf_fa==gf_fb"',
     '1: "!(gf_fa==gf_fb)"',
     ["tests/formal/verify_lifter_z3.py", "--group=fused_fp"]),
    ("rev32_swap_halves_z3", "recompile.py",
     "((uint64_t)__builtin_bswap32((uint32_t)(x>>32))<<32)|__builtin_bswap32((uint32_t)x)",
     "((uint64_t)__builtin_bswap32((uint32_t)x)<<32)|__builtin_bswap32((uint32_t)(x>>32))",
     ["tests/formal/verify_lifter_z3.py", "--group=scalar_bitops"]),
    ("rev32_swap_halves_uc", "recompile.py",
     "((uint64_t)__builtin_bswap32((uint32_t)(x>>32))<<32)|__builtin_bswap32((uint32_t)x)",
     "((uint64_t)__builtin_bswap32((uint32_t)x)<<32)|__builtin_bswap32((uint32_t)(x>>32))",
     ["sbt/microtest.py", "cases_coverage"]),
    ("div_s32_drop_guard", "recompile.py",
     "if(b==-1&&a==INT32_MIN)return a;",
     "if(0&&b==-1&&a==INT32_MIN)return a;",
     ["sbt/microtest.py", "cases_coverage"]),
    ("sbfx_drop_signext", "recompile.py",
     'return wr(dk, di, dw, "((int%d_t)(%s<<%d)>>%d)" % (dw, sh, dw - width, dw - width))',
     'return wr(dk, di, dw, sh)',
     ["sbt/microtest.py"]),
    ("bfi_drop_keep_mask", "recompile.py",
     '        keep = ~(((1 << width) - 1) << lsb) & ((1 << dw) - 1)\n        return wr(dk, di, dw, "((%s & 0x%xULL) | %s)" % (cur, keep, field))',
     '        keep = ~(((1 << width) - 1) << lsb) & ((1 << dw) - 1)\n        return wr(dk, di, dw, "(%s | %s)" % (cur, field))',
     ["sbt/microtest.py"]),
    ("cls64_off_by_one", "recompile.py",
     "return clz64(x^(((int64_t)x)>>63))-1;",
     "return clz64(x^(((int64_t)x)>>63));",
     ["sbt/microtest.py", "cases_coverage"]),
    ("cgen_cc_hi_drop_nz", "cgen.py",
     '9: "(c->CF&&!c->ZF)"',
     '9: "(c->CF)"',
     ["sbt/microtest.py", "cases_coverage"]),
    ("cgen_wr32_drop_zero_hi", "cgen.py",
     '"%s = (uint64_t)(uint32_t)(%s);" % (base, val)',
     '"%s = (uint64_t)(%s);" % (base, val)',
     ["sbt/microtest.py", "cases_coverage"]),
    ("scalar_fmaxnm_qnan", "lift_scalar.py",
     "if(s_isqnan##N(a)&&!s_isqnan##N(b))a=lim;",
     "if(0&&s_isqnan##N(a)&&!s_isqnan##N(b))a=lim;",
     ["sbt/microtest.py", "cases_scalar"]),
    ("scalar_f2i_nan_ret", "lift_scalar.py",
     "if(v!=v)return 0;",
     "if(v!=v)return 1;",
     ["sbt/microtest.py", "cases_scalar"]),
    ("neon_sqshl_drop_sat", "lift_neon.py",
     "return n_sats((__int128)((unsigned __int128)(__int128)a<<s),e);",
     "return (uint64_t)((unsigned __int128)(__int128)a<<s);",
     ["sbt/microtest.py", "cases_coverage"]),
    ("neon_sqdmulh_drop_rnd", "lift_neon.py",
     "__int128 p=(__int128)a*b*2+(rnd?((__int128)1<<(e-1)):0);",
     "__int128 p=(__int128)a*b*2;",
     ["sbt/microtest.py", "cases_coverage"]),
]

###############
# mutant runner
###############
def copy_sbt(td: str, dst: str) -> None:
    """Copy sbt/ Python modules and symlink read-only support assets into a clean temp sandbox."""
    os.makedirs(dst, exist_ok=True)
    for fn in os.listdir(SBT_DIR):
        if fn in ("build", "__pycache__"): continue
        src = os.path.join(SBT_DIR, fn)
        out = os.path.join(dst, fn)
        if fn.endswith(".py"): shutil.copy2(src, out)
        else: os.symlink(src, out)
    os.makedirs(os.path.join(td, "tests"), exist_ok=True)
    os.symlink(os.path.join(ROOT, "tests", "swift"), os.path.join(td, "tests", "swift"))

def exec_oracle(td: str, sandbox_sbt: str, cmd: list[str]) -> subprocess.CompletedProcess:
    """Run one oracle command against the sandboxed sbt/ directory."""
    env = dict(os.environ)
    env["PYTHONPATH"] = sandbox_sbt + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if cmd[0].startswith("sbt/"):
        argv = [PY, os.path.join(sandbox_sbt, os.path.basename(cmd[0]))] + cmd[1:]
    else:
        rel_dir = os.path.dirname(cmd[0])
        dst_dir = os.path.join(td, rel_dir)
        os.makedirs(dst_dir, exist_ok=True)
        dst_script = os.path.join(dst_dir, os.path.basename(cmd[0]))
        shutil.copy2(os.path.join(ROOT, cmd[0]), dst_script)
        argv = [PY, dst_script] + cmd[1:]
    # A deliberately faulting batch retries each snippet standalone on the shared Intel runner.
    return subprocess.run(argv, cwd=td, env=env, capture_output=True, text=True, timeout=300)

def check_baseline() -> tuple[str, str]:
    """Confirm each distinct oracle succeeds before attributing a failure to a mutation."""
    with tempfile.TemporaryDirectory(prefix="recask_mut_base_") as td:
        sb = os.path.join(td, "sbt")
        copy_sbt(td, sb)
        for cmd in sorted({tuple(spec[-1]) for spec in MUTANTS}):
            r = exec_oracle(td, sb, list(cmd))
            if r.returncode != 0:
                return "baseline_unmutated", "FAIL %s exited %d: %s" % (" ".join(cmd), r.returncode, (r.stderr or r.stdout)[-300:])
        return "baseline_unmutated", "PASS (sandbox verified clean)"

def run_mutant(spec: tuple[str, str, str, str, list[str]]) -> tuple[str, str]:
    """Apply one mutation in an isolated sandbox and verify its oracle kills it semantically."""
    name, rel, target, repl, cmd = spec
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="recask_mut_") as td:
        sandbox_sbt = os.path.join(td, "sbt")
        copy_sbt(td, sandbox_sbt)
        fpath = os.path.join(sandbox_sbt, rel)
        src = open(fpath).read()
        count = src.count(target)
        if count != 1:
            return name, "FAIL bad mutant target (matched %d times in sbt/%s)" % (count, rel)
        open(fpath, "w").write(src.replace(target, repl, 1))
        r = exec_oracle(td, sandbox_sbt, cmd)
        dt = time.time() - t0
        combined = r.stdout + "\n" + r.stderr
        if r.returncode == 0:
            return name, "FAIL SURVIVED (%.1fs, oracle %s exited 0)" % (dt, " ".join(cmd))
        div_trap = name == "div_s32_drop_guard" and "  sdiv w INT_MIN/-1 FAIL translated SIGFPE" in r.stdout.splitlines()
        if r.returncode != 1 or "Traceback" in r.stderr or "oracle faulted" in combined or not (div_trap or KILL_RE.search(r.stdout)):
            return name, "FAIL HARNESS-ERROR (%.1fs, rc=%d): %s" % (dt, r.returncode, combined.strip()[-250:])
        return name, "PASS (KILLED in %.1fs, rc=%d)" % (dt, r.returncode)

###############
# run
###############
T0 = time.time()
BASE = check_baseline()
print("%-26s %s" % BASE)
if not BASE[1].startswith("PASS"): gate.finish([BASE])
with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
    MUT_VERDICTS = list(pool.map(run_mutant, MUTANTS))
for _name, _v in MUT_VERDICTS:
    print("%-26s %s" % (_name, _v))
KILLED = sum(1 for _, v in MUT_VERDICTS if v.startswith("PASS"))
print("mutation score: %d/%d killed (%.1f%%) in %.1fs" % (KILLED, len(MUT_VERDICTS), 100.0 * KILLED / len(MUT_VERDICTS), time.time() - T0))
gate.finish([BASE] + MUT_VERDICTS)
