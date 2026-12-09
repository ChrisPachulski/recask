"""Batched differential fuzzer for the AArch64->C->x86-64 lifter against Unicorn: generates random multi-instruction
scalar, flag/fusion, bitfield, and NEON sequences with edge-case register values, diffs x0..x30, sp, NZCV, and V0..V31
against Unicorn, and delta-shrinks any mismatch into a minimal reproducer.
Run bare: sbtenv/bin/python tools/fuzz_lift.py [--count=N] [--seed=S]"""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, os, random, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError, UC_PROT_ALL
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
                                 UC_ARM64_REG_NZCV, UC_ARM64_REG_Q0, UC_CPU_ARM64_MAX)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gdyld  # noqa: E402
import recompile as R  # noqa: E402

GUEST_BASE, STOP = 0x200000000, 0x300000000
CFLAGS = gdyld.CHUNK_CFLAGS + ["-DGD_FLAGS_ALL=0", "-DGDF_RET_%x=1" % GUEST_BASE]
X_OFF, SP_OFF, FLAG_OFF, V_OFF = 0, 31 * 8, 256, 272
STATE_BYTES = V_OFF + 32 * 16
BATCH, JOBS, TIMEOUT = 64, 4, 60
EDGES = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
         0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE]
F32_EDGES = [0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x40200000, 0xC0200000,
             0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0x00000001, 0x7F7FFFFF]
CCS = ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
RUNTIME = R.C_PRELUDE + """
void extern_stub(CPU*c,uint64_t a){ c->fault=2; c->fpc=a; }
void unsupported(CPU*c,uint64_t a){ c->fault=3; c->fpc=a; }
void dispatch(CPU*c,uint64_t a){ (void)a; c->fault=4; }
void gd_die(const char*w,uint64_t a){ (void)w; (void)a; __builtin_trap(); }
"""
BATCH_MAIN = """
#include <stdio.h>
typedef void (*Sfn)(CPU*);
static Sfn const FNS[] = { %s };
int main(int argc,char**argv){
  (void)argc;
  FILE*in=fopen(argv[1],"rb"),*out=fopen(argv[2],"wb");
  uint32_t n=0; if(!in||!out||fread(&n,4,1,in)!=1) return 2;
  for(uint32_t i=0;i<n;i++){
    CPU c; memset(&c,0,sizeof c);
    if(fread(&c,1,%d,in)!=%d) return 3;
    FNS[i](&c);
    fwrite(&c,1,%d,out);
  }
  fclose(in); fclose(out);
  return 0;
}
"""

###############
# generator
###############
def pick_val(rng: random.Random) -> int:
    """Choose an edge-case or random 64-bit integer."""
    return rng.choice(EDGES) if rng.random() < 0.6 else rng.getrandbits(64)

def pick_vval(rng: random.Random) -> tuple[int, int]:
    """Choose an edge-case FP/int or random 128-bit vector value."""
    if rng.random() < 0.4:
        a, b, c, d = (rng.choice(F32_EDGES) for _ in range(4))
        return (a | (b << 32), c | (d << 32))
    return (pick_val(rng), pick_val(rng))

def rand_insn(rng: random.Random) -> str:
    """One valid AArch64 instruction exercising ALU, flags, bitfields, shifts, or NEON."""
    p = "x" if rng.random() < 0.5 else "w"
    w = 64 if p == "x" else 32
    d, a, b, c = (rng.randint(0, 5) for _ in range(4))
    r = lambda i: "%s%d" % (p, i)
    kind = rng.randint(0, 11)
    if kind == 0:
        op = rng.choice(("add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "bic", "bics", "orn", "eon"))
        sft = rng.choice(("", ", lsl #%d" % rng.randint(0, w - 1), ", lsr #%d" % rng.randint(0, w - 1), ", asr #%d" % rng.randint(0, w - 1)))
        return "%s %s, %s, %s%s" % (op, r(d), r(a), r(b), sft)
    if kind == 1:
        op = rng.choice(("adc", "adcs", "sbc", "sbcs", "lsl", "lsr", "asr", "ror", "sdiv", "udiv"))
        return "%s %s, %s, %s" % (op, r(d), r(a), r(b))
    if kind == 2:
        op = rng.choice(("csel", "csinc", "csinv", "csneg"))
        return "%s %s, %s, %s, %s" % (op, r(d), r(a), r(b), rng.choice(CCS))
    if kind == 3:
        op = rng.choice(("ccmp", "ccmn"))
        return "%s %s, %s, #%d, %s" % (op, r(a), r(b), rng.randint(0, 15), rng.choice(CCS))
    if kind == 4:
        lsb = rng.randint(0, w - 1)
        width = rng.randint(1, w - lsb)
        op = rng.choice(("ubfx", "sbfx", "bfi", "bfxil"))
        return "%s %s, %s, #%d, #%d" % (op, r(d), r(a), lsb, width)
    if kind == 5:
        return "extr %s, %s, %s, #%d" % (r(d), r(a), r(b), rng.randint(0, w - 1))
    if kind == 6:
        return "%s %s, %s, %s, %s" % (rng.choice(("madd", "msub")), r(d), r(a), r(b), r(c))
    if kind == 7:
        return "%s %s, %s" % (rng.choice(("rbit", "rev", "rev16", "clz", "cls")), r(d), r(a))
    if kind == 8:
        return "%s x%d, x%d, x%d" % (rng.choice(("smulh", "umulh")), d, a, b)
    if kind == 9:
        vd, va, vb = (rng.randint(0, 3) for _ in range(3))
        op = rng.choice(("add", "sub", "sqadd", "sqsub", "uqadd", "uqsub", "sqshl", "srshl", "urshl", "eor", "orr", "and"))
        arr = rng.choice(("8b", "16b")) if op in ("eor", "orr", "and") else rng.choice(("8b", "16b", "4h", "8h", "2s", "4s", "2d"))
        return "%s v%d.%s, v%d.%s, v%d.%s" % (op, vd, arr, va, arr, vb, arr)
    if kind == 10:
        vd, va, vb = (rng.randint(0, 3) for _ in range(3))
        arr = rng.choice(("4h", "8h", "2s", "4s"))
        op = rng.choice(("sqdmulh", "sqrdmulh", "mul"))
        return "%s v%d.%s, v%d.%s, v%d.%s" % (op, vd, arr, va, arr, vb, arr)
    vd, va, vb = (rng.randint(0, 3) for _ in range(3))
    arr = rng.choice(("2s", "4s", "2d"))
    op = rng.choice(("fadd", "fsub", "fmul", "fmax", "fmin", "fmaxnm", "fminnm"))
    return "%s v%d.%s, v%d.%s, v%d.%s" % (op, vd, arr, va, arr, vb, arr)

def gen_cases(count: int, seed: int) -> list[dict]:
    """Generate `count` deterministic random multi-instruction cases."""
    rng = random.Random(seed)
    out = []
    for k in range(count):
        insns = [rand_insn(rng) for _ in range(rng.randint(2, 5))]
        regs = {i: pick_val(rng) for i in range(6)}
        vregs = {i: pick_vval(rng) for i in range(4)}
        out.append({"name": "fuzz_%04d" % k, "insns": insns, "asm": "\n".join(insns + ["ret"]),
                    "regs": regs, "vregs": vregs})
    return out

###############
# oracle and native execution
###############
def xreg(i: int) -> int:
    """Unicorn register id of Xi."""
    return {29: UC_ARM64_REG_X29, 30: UC_ARM64_REG_X30}.get(i, UC_ARM64_REG_X0 + i)

def pack_state(regs: dict, vregs: dict) -> bytes:
    """Pack X, SP, and V registers into the C CPU struct prefix."""
    buf = bytearray(STATE_BYTES)
    for i, v in regs.items():
        struct.pack_into("<Q", buf, SP_OFF if i == "sp" else i * 8, v & 0xFFFFFFFFFFFFFFFF)
    for i, (lo, hi) in vregs.items():
        struct.pack_into("<2Q", buf, V_OFF + i * 16, lo & 0xFFFFFFFFFFFFFFFF, hi & 0xFFFFFFFFFFFFFFFF)
    return bytes(buf)

def unpack_state(raw: bytes) -> tuple[list[int], int, tuple[int, int, int, int], list[tuple[int, int]]]:
    """Unpack X0..X30, SP, NZCV, and V0..V31 from the C CPU struct prefix."""
    xs = list(struct.unpack_from("<31Q", raw, X_OFF))
    sp = struct.unpack_from("<Q", raw, SP_OFF)[0]
    nf, zf, cf, vf = struct.unpack_from("<4I", raw, FLAG_OFF)
    vs = [struct.unpack_from("<2Q", raw, V_OFF + i * 16) for i in range(32)]
    return xs, sp, (nf, zf, cf, vf), vs

def parse_otool(raw: str) -> bytes:
    """Decode little-endian 32-bit words from otool -s __TEXT __text."""
    by = bytearray()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) > 1 and len(parts[0]) in (8, 16) and all(len(p) == 8 and all(ch in "0123456789abcdef" for ch in p) for p in parts[1:]):
            for word in parts[1:]:
                by += bytes(int(word[i:i + 2], 16) for i in (6, 4, 2, 0))
    return bytes(by)

def assemble_batch(asms: list[str]) -> list[bytes]:
    """Assemble arm64 snippets in one clang + nm + otool pass."""
    lines = [".text"]
    for i, a in enumerate(asms):
        lines += [".globl _s%d" % i, "_s%d:" % i, a]
    lines += [".globl _s%d" % len(asms), "_s%d:" % len(asms)]
    with tempfile.TemporaryDirectory() as d:
        s, o = os.path.join(d, "b.s"), os.path.join(d, "b.o")
        open(s, "w").write("\n".join(lines) + "\n")
        subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-c", s, "-o", o], check=True, capture_output=True)
        nm = subprocess.run(["/usr/bin/nm", "-n", o], check=True, capture_output=True, text=True).stdout
        raw = parse_otool(subprocess.run(["/usr/bin/otool", "-arch", "arm64", "-s", "__TEXT", "__text", o],
                                         check=True, capture_output=True, text=True).stdout)
    offs = {p[2]: int(p[0], 16) for p in (ln.split() for ln in nm.splitlines()) if len(p) == 3 and p[2].startswith("_s")}
    return [raw[offs["_s%d" % i]:offs["_s%d" % (i + 1)]] for i in range(len(asms))]

def run_oracle(raw: bytes, regs: dict, vregs: dict) -> tuple[list[int], int, tuple[int, int, int, int], list[tuple[int, int]]] | None:
    """Execute arm64 bytes in Unicorn and return full state, or None on UcError."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    mu.mem_map(GUEST_BASE, 0x10000, UC_PROT_ALL)
    mu.mem_write(GUEST_BASE, raw)
    for i, v in regs.items():
        mu.reg_write(UC_ARM64_REG_SP if i == "sp" else xreg(i), v)
    for i, (lo, hi) in vregs.items():
        mu.reg_write(UC_ARM64_REG_Q0 + i, ((hi & 0xFFFFFFFFFFFFFFFF) << 64) | (lo & 0xFFFFFFFFFFFFFFFF))
    mu.reg_write(UC_ARM64_REG_NZCV, 0)
    try:
        mu.emu_start(GUEST_BASE, STOP, count=2000)
    except UcError:
        return None
    xs = [mu.reg_read(xreg(i)) for i in range(31)]
    nz = mu.reg_read(UC_ARM64_REG_NZCV)
    flags = ((nz >> 31) & 1, (nz >> 30) & 1, (nz >> 29) & 1, (nz >> 28) & 1)
    vs = [(q & 0xFFFFFFFFFFFFFFFF, (q >> 64) & 0xFFFFFFFFFFFFFFFF) for q in (mu.reg_read(UC_ARM64_REG_Q0 + i) for i in range(32))]
    return xs, mu.reg_read(UC_ARM64_REG_SP), flags, vs

def run_native_batch(srcs: list[str], cases: list[dict]) -> list[tuple] | str:
    """Compile and run a batch of lifted functions; returns states or an error message."""
    n = len(srcs)
    main_c = BATCH_MAIN % (", ".join("snippet_%d" % i for i in range(n)), STATE_BYTES, STATE_BYTES, STATE_BYTES)
    payload = bytearray(struct.pack("<I", n))
    for c in cases:
        payload += pack_state({**c["regs"], 30: STOP}, c["vregs"])
    with tempfile.TemporaryDirectory() as d:
        cpath, bpath = os.path.join(d, "b.c"), os.path.join(d, "b")
        inp, outp = os.path.join(d, "in"), os.path.join(d, "out")
        open(cpath, "w").write(RUNTIME + "\n".join(srcs) + main_c)
        cr = subprocess.run(["/usr/bin/clang", "-arch", "x86_64", "-w"] + CFLAGS + [cpath, "-o", bpath, "-lm"], capture_output=True, text=True)
        if cr.returncode: return "compile error: " + cr.stderr[-600:]
        open(inp, "wb").write(payload)
        rr = subprocess.run([bpath, inp, outp], capture_output=True, text=True, timeout=TIMEOUT)
        if rr.returncode: return "native exit %d: %s" % (rr.returncode, rr.stderr[-600:])
        raw = open(outp, "rb").read()
    return [unpack_state(raw[i * STATE_BYTES:(i + 1) * STATE_BYTES]) for i in range(n)]

def diff_one(ora: tuple | None, nat: tuple) -> list[tuple[str, str, str]]:
    """List of differing architectural state fields between Unicorn and lifted x86-64."""
    if ora is None: return [("oracle", "faulted", "ok")]
    oxs, osp, ofl, ov = ora
    nxs, nsp, nfl, nv = nat
    diffs = [("x%d" % i, hex(oxs[i]), hex(nxs[i])) for i in range(31) if oxs[i] != nxs[i]]
    if osp != nsp: diffs.append(("sp", hex(osp), hex(nsp)))
    if ofl != nfl: diffs.append(("NZCV", str(ofl), str(nfl)))
    for i in range(32):
        if ov[i] != nv[i]: diffs.append(("q%d" % i, str(ov[i]), str(nv[i])))
    return diffs

def check_batch(cases: list[dict]) -> list[tuple[dict, str]]:
    """Run one batch of fuzz cases; returns list of (case, failure description) for mismatches."""
    raws = assemble_batch([c["asm"] for c in cases])
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
    srcs = []
    for i, raw in enumerate(raws):
        src, unsup, _calls, _kind = R.lift_function(list(md.disasm(raw, GUEST_BASE)), set(), "snippet_%d" % i)
        if unsup: return [(cases[i], "unsupported: %s" % unsup)]
        srcs.append(src)
    nats = run_native_batch(srcs, cases)
    if isinstance(nats, str):
        if len(cases) == 1: return [(cases[0], nats)]
        return [hit for c in cases for hit in check_batch([c])]
    fails = []
    for c, raw, nat in zip(cases, raws, nats):
        ora = run_oracle(raw, {**c["regs"], 30: STOP}, c["vregs"])
        diffs = diff_one(ora, nat)
        if diffs: fails.append((c, str(diffs[:4])))
    return fails

def shrink(case: dict) -> tuple[dict, str]:
    """Delta-shrink a failing multi-instruction case to the shortest failing subsequence."""
    cur, reason = case, check_batch([case])[0][1]
    while len(cur["insns"]) > 1:
        for i in range(len(cur["insns"])):
            sub = cur["insns"][:i] + cur["insns"][i + 1:]
            cand = {**cur, "insns": sub, "asm": "\n".join(sub + ["ret"])}
            hits = check_batch([cand])
            if hits:
                cur, reason = cand, hits[0][1]
                break
        else:
            break
    return cur, reason

def parse_args(argv: list[str]) -> tuple[int, int]:
    """(count, seed) from --count=N and --seed=S command-line arguments."""
    count = next((int(a.split("=", 1)[1]) for a in argv if a.startswith("--count=")), 256)
    seed = next((int(a.split("=", 1)[1]) for a in argv if a.startswith("--seed=")), 0xF022)
    return count, seed

###############
# run
###############
COUNT, SEED = parse_args(sys.argv[1:])
CASES = gen_cases(COUNT, SEED)
BATCHES = [CASES[i:i + BATCH] for i in range(0, len(CASES), BATCH)]
FAILS: list[tuple[dict, str]] = []
with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
    for hits in pool.map(check_batch, BATCHES):
        FAILS += hits
for _case, _err in FAILS[:5]:
    _min, _merr = shrink(_case)
    print("FAIL %s: %s\n  shrunk asm: %r\n  regs: %s\n  vregs: %s" % (_min["name"], _merr, _min["asm"], _min["regs"], _min["vregs"]))
print("fuzz_lift: %d/%d match Unicorn (seed=%#x, sanitize=%s)" % (COUNT - len(FAILS), COUNT, SEED, gdyld.SANITIZE or "off"))
sys.exit(1 if FAILS else 0)
