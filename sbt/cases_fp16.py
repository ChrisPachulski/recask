"""Differential FP16 microtest cases for sbt/microtest.py: scalar h-register and NEON .4h/.8h
instructions (fcmp/fcmpe/fccmp, scvtf/ucvtf integer and fixed-point, fadd/fsub/fmul/fdiv/fsqrt/
fmadd/fmsub/fnmadd/fmaxnm/fminnm/fabs/fneg/fcsel/fmov/frint*/fcvt*, and NEON fadd/fsub/fmul/
fdiv/fmla/fmls/faddp/fcm*/scvtf/fcvtzs) on subnormals, ties-to-even, overflow, +-0, qNaN, sNaN."""
###############
# imports and constants
###############
from __future__ import annotations
import random

###############
# helpers
###############
def h4(a: int, b: int = 0, c: int = 0, d: int = 0) -> tuple[int, int]:
    """Pack four 16-bit half-precision bit patterns into a (lo_u64, hi_u64) V-register value."""
    return a | (b << 16) | (c << 32) | (d << 48), 0

def h8(xs: list[int]) -> tuple[int, int]:
    """Pack eight 16-bit half-precision bit patterns into a (lo_u64, hi_u64) V-register value."""
    return (xs[0] | (xs[1] << 16) | (xs[2] << 32) | (xs[3] << 48),
            xs[4] | (xs[5] << 16) | (xs[6] << 32) | (xs[7] << 48))

def fp16_case(name: str, body: str, regs: dict | None = None, vregs: dict | None = None, flags: bool = False) -> dict:
    """One ARMv8.2 FP16 microtest case with .arch armv8.2-a+fp16 preamble."""
    c: dict = {"v": True, "name": name, "asm": ".arch armv8.2-a+fp16\n" + body + "\nret"}
    if regs is not None: c["regs"] = regs
    if vregs is not None: c["vregs"] = vregs
    if flags: c["flags"] = True
    return c

###############
# run
###############
CASES: list[dict] = [
    # Scalar fcmp / fcmpe / fccmp on h registers (lt, eq, gt, +-0, subnormals, NaN)
    fp16_case("fcmp h lt", "fcmp h0, h1", vregs={0: h4(0x3c00), 1: h4(0x4000)}, flags=True),
    fp16_case("fcmp h eq +-0", "fcmp h0, h1", vregs={0: h4(0x0000), 1: h4(0x8000)}, flags=True),
    fp16_case("fcmp h gt sub", "fcmp h0, h1", vregs={0: h4(0x0002), 1: h4(0x0001)}, flags=True),
    fp16_case("fcmp h nan", "fcmp h0, h1", vregs={0: h4(0x7e01), 1: h4(0x3c00)}, flags=True),
    fp16_case("fcmpe h #0.0", "fcmpe h0, #0.0", vregs={0: h4(0xbc00)}, flags=True),
    fp16_case("fccmp h true", "cmp x0, x0\nfccmp h0, h1, #5, eq", vregs={0: h4(0x4200), 1: h4(0x4000)}, flags=True),
    fp16_case("fccmp h false", "cmp x0, #1\nfccmp h0, h1, #0xa, eq", regs={0: 0}, vregs={0: h4(0x4200), 1: h4(0x4000)}, flags=True),
    # Scalar scvtf / ucvtf (int32, int64, fixed-point, ties-to-even, overflow to Inf, subnormal)
    fp16_case("scvtf h w", "scvtf h0, w1", regs={1: 0xfffffffe}, vregs={0: h4(0)}),
    fp16_case("scvtf h w tie-even", "scvtf h0, w1", regs={1: 2049}, vregs={0: h4(0)}),
    fp16_case("scvtf h w tie-odd", "scvtf h0, w1", regs={1: 2051}, vregs={0: h4(0)}),
    fp16_case("scvtf h w ovf-inf", "scvtf h0, w1", regs={1: 65520}, vregs={0: h4(0)}),
    fp16_case("scvtf h w max-fin", "scvtf h0, w1", regs={1: 65519}, vregs={0: h4(0)}),
    fp16_case("ucvtf h x", "ucvtf h0, x1", regs={1: 12345}, vregs={0: h4(0)}),
    fp16_case("scvtf h w fix3", "scvtf h0, w1, #3", regs={1: (-13) & 0xffffffff}, vregs={0: h4(0)}),
    fp16_case("ucvtf h x fix24", "ucvtf h0, x1, #24", regs={1: 3}, vregs={0: h4(0)}),
    fp16_case("scvtf h x intmin", "scvtf h0, x1, #63", regs={1: 0x8000000000000000}, vregs={0: h4(0)}),
    # Scalar h arithmetic, FMA, sqrt, maxnm/minnm, rint, fcsel, fmov, fcvt-to-int
    fp16_case("fadd h normal", "fadd h0, h1, h2", vregs={1: h4(0x3c00), 2: h4(0x3e00)}),
    fp16_case("fadd h snan", "fadd h0, h1, h2", vregs={1: h4(0x7d05), 2: h4(0x7e09)}),
    fp16_case("fsub h subnorm", "fsub h0, h1, h2", vregs={1: h4(0x0401), 2: h4(0x0400)}),
    fp16_case("fmul h round", "fmul h0, h1, h2", vregs={1: h4(0x3d55), 2: h4(0x3eb3)}),
    fp16_case("fdiv h round", "fdiv h0, h1, h2", vregs={1: h4(0x3c00), 2: h4(0x4200)}),
    fp16_case("fsqrt h 2", "fsqrt h0, h1", vregs={1: h4(0x4000)}),
    fp16_case("fsqrt h neg", "fsqrt h0, h1", vregs={1: h4(0xbc00)}),
    fp16_case("fmadd h exact", "fmadd h0, h1, h2, h3", vregs={1: h4(0x3d55), 2: h4(0x3eb3), 3: h4(0xb999)}),
    fp16_case("fmsub h", "fmsub h0, h1, h2, h3", vregs={1: h4(0x4000), 2: h4(0x4200), 3: h4(0x4900)}),
    fp16_case("fnmadd h", "fnmadd h0, h1, h2, h3", vregs={1: h4(0x3c00), 2: h4(0x4000), 3: h4(0x4200)}),
    fp16_case("fmaxnm h qnan", "fmaxnm h0, h1, h2", vregs={1: h4(0x7e01), 2: h4(0xc000)}),
    fp16_case("fminnm h +-0", "fminnm h0, h1, h2", vregs={1: h4(0x0000), 2: h4(0x8000)}),
    fp16_case("fabs+fneg+fcsel h", "fabs h0, h1\nfneg h2, h0\ncmp x0, #0\nfcsel h3, h0, h2, eq", regs={0: 1}, vregs={1: h4(0xc200)}),
    fp16_case("fmov h reg", "fmov h0, h1", vregs={1: h4(0x4567)}),
    fp16_case("fcvtzs w h", "fcvtzs w0, h1", vregs={1: h4(0xc300)}),
    fp16_case("fcvtzu x h fix2", "fcvtzu x0, h1, #2", vregs={1: h4(0x4280)}),
    fp16_case("fcvtas h h", "fcvtas h0, h1", vregs={1: h4(0x7bff)}),
    fp16_case("frinta+m+p h", "frinta h0, h3\nfrintm h1, h3\nfrintp h2, h3", vregs={3: h4(0xbe00)}),
    # NEON .4h / .8h vector FP16 arithmetic, FMA, faddp, comparisons, conversions
    fp16_case("neon fadd 4h", "fadd v0.4h, v1.4h, v2.4h",
              vregs={1: h4(0x3c00, 0x4000, 0x0001, 0x7e01), 2: h4(0x3e00, 0xc000, 0x0002, 0x3c00)}),
    fp16_case("neon fsub+fmul 8h", "fsub v0.8h, v1.8h, v2.8h\nfmul v3.8h, v1.8h, v2.8h",
              vregs={1: h8([0x3c00, 0x4000, 0x4200, 0xbc00, 0x0400, 0x7bff, 0x0000, 0x7c00]),
                     2: h8([0x3e00, 0x3800, 0x4000, 0xc000, 0x0001, 0x3c00, 0x8000, 0x0000])}),
    fp16_case("neon fdiv+fsqrt 4h", "fdiv v0.4h, v1.4h, v2.4h\nfsqrt v3.4h, v1.4h",
              vregs={1: h4(0x3c00, 0x4000, 0x4880, 0xbc00), 2: h4(0x4200, 0x3c00, 0x4000, 0x3c00)}),
    fp16_case("neon fmla+fmls 4h", "fmla v0.4h, v1.4h, v2.4h\nfmls v3.4h, v1.4h, v2.4h",
              vregs={0: h4(0x3c00, 0x4000, 0x0000, 0xbc00), 1: h4(0x3d55, 0x4000, 0x7c00, 0x3c00),
                     2: h4(0x3eb3, 0x4200, 0x0000, 0x4000), 3: h4(0x4900, 0x4400, 0x3c00, 0x4200)}),
    fp16_case("neon faddp 4h+h", "faddp v0.4h, v1.4h, v2.4h\nfaddp h3, v1.2h",
              vregs={1: h4(0x3c00, 0x4000, 0x4200, 0x4400), 2: h4(0xbc00, 0xc000, 0x0001, 0x0002)}),
    fp16_case("neon fcm 4h", "fcmeq v0.4h, v1.4h, v2.4h\nfcmgt v3.4h, v1.4h, v2.4h\nfcmge v4.4h, v1.4h, #0.0",
              vregs={1: h4(0x3c00, 0x0000, 0xbc00, 0x7e01), 2: h4(0x3c00, 0x8000, 0x3c00, 0x7e01)}),
    fp16_case("neon scvtf+fcvtzs 4h", "scvtf v0.4h, v1.4h\nucvtf v2.4h, v1.4h\nfcvtzs v3.4h, v0.4h\nfcvtzu v4.4h, v2.4h",
              vregs={1: h4(0x0000, 0x0007, 0xfff3, 0x7fff)}),
]

###############
# reductions and fused refinement steps
###############
RNG = random.Random(0x16f00d)
VECTORS = [
    [0, 0x8000, 0x7c00, 0xfc00, 0x7c01, 0xfe12, 0x03ff, 0x8001],
    [0x7c00, 0xfc00, 0, 0x8000, 0x7e02, 0xfc21, 1, 0x0400],
    [0x7bff, 0xfbff, 0x3c00, 0x4000, 0x4200, 0x3555, 0x3c01, 0xbfff],
    [0x7e11, 0xfe22, 0x7c33, 0xfc44, 0x8000, 0, 0xbc00, 0x3c00],
] + [[RNG.randrange(65536) for _ in range(8)] for _ in range(32)]
for i, values in enumerate(VECTORS):
    pair = {1: h8(values), 2: h8(VECTORS[i ^ 1])}
    for op in ("fmaxv", "fminv", "fmaxnmv", "fminnmv"):
        CASES.append(fp16_case(f"{op} h {i}", f"{op} h1, v1.4h\n{op} h2, v2.8h", vregs=pair))
    for op in ("frecps", "frsqrts"):
        CASES.append(fp16_case(f"{op} h {i}", f"{op} h0, h1, h2\n{op} v3.4h, v1.4h, v2.4h\n{op} v2.8h, v1.8h, v2.8h", vregs=pair))
print("cases_fp16: %d cases" % len(CASES))
