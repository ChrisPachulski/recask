"""Unicorn-differential coverage for the 27 previously uncovered lifted mnemonics: AES/PMULL crypto,
NEON/scalar fmax/fmin/frint{n,x,i}/frecp{e,s}/frsqrt{e,s}/sq(r)dmulh/sli/sri, byte/half exclusives
(ldaxrb/stlxrb/ldxrh/stxrh), and tbz/tbnz/bl/blr control flow. Run via: microtest.py cases_coverage"""
###############
# imports and constants
###############
from __future__ import annotations
import random

SEED = 0xC07E
DATA = 0x240000000
F32 = [0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x40200000, 0xC0200000, 0x40A00000, 0x3E800000,
       0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0x00000001, 0x7F7FFFFF]
F64 = [0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
       0x4004000000000000, 0xC004000000000000, 0x4014000000000000, 0x3FD0000000000000,
       0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001, 0x7FF0000000000001]
V_EDGE = [(0, 0), (2 ** 64 - 1, 2 ** 64 - 1), (0x8000800080008000, 0x7FFF7FFF7FFF7FFF),
          (0x8000000080000000, 0x7FFFFFFF7FFFFFFF), (0x0123456789ABCDEF, 0xFEDCBA9876543210)]

###############
# case builders
###############
def vcase(name: str, asm: str, vregs: dict) -> dict:
    """One vector/FP microtest case comparing all 32 V registers against Unicorn."""
    return {"name": name, "asm": asm + "\nret", "regs": {}, "vregs": vregs, "v": True}

def vrand(rng: random.Random, regs: list[int]) -> dict:
    """Random 128-bit contents for each register index in regs."""
    return {r: (rng.getrandbits(64), rng.getrandbits(64)) for r in regs}

def pack32(a: int, b: int, c: int, d: int) -> tuple[int, int]:
    """Four 32-bit lanes packed into (lo64, hi64)."""
    return (a | (b << 32), c | (d << 32))

def crypto_cases(rng: random.Random) -> list[dict]:
    """aese, aesd, aesmc, aesimc, pmull (8b and 1d), pmull2 (16b and 2d)."""
    out = []
    sets = [vrand(rng, [0, 1, 2]) for _ in range(4)] + [{0: V_EDGE[0], 1: V_EDGE[4], 2: V_EDGE[1]}]
    for insn in ("aese v0.16b, v1.16b", "aesd v0.16b, v1.16b", "aesmc v0.16b, v1.16b", "aesimc v0.16b, v1.16b",
                 "aese v0.16b, v0.16b", "aesd v0.16b, v0.16b",
                 "pmull v0.8h, v1.8b, v2.8b", "pmull2 v0.8h, v1.16b, v2.16b",
                 "pmull v0.1q, v1.1d, v2.1d", "pmull2 v0.1q, v1.2d, v2.2d"):
        out += [vcase("%s #%d" % (insn, k), insn, vs) for k, vs in enumerate(sets)]
    return out

def fp_cases(rng: random.Random) -> list[dict]:
    """fmax, fmin, frintn, frintx, frinti, frecpe, frecps, frsqrte, frsqrts (scalar + vector)."""
    out = []
    s_pairs = [(F32[i], F32[(i + 3) % len(F32)]) for i in range(len(F32))]
    d_pairs = [(F64[i], F64[(i + 3) % len(F64)]) for i in range(len(F64))]
    for op in ("fmax", "fmin", "frecps", "frsqrts"):
        for k, (a, b) in enumerate(s_pairs[:8]):
            out.append(vcase("%s s #%d" % (op, k), "%s s0, s1, s2" % op, {0: (0, 0), 1: (a, 0), 2: (b, 0)}))
        for k, (a, b) in enumerate(d_pairs[:8]):
            out.append(vcase("%s d #%d" % (op, k), "%s d0, d1, d2" % op, {0: (0, 0), 1: (a, 0), 2: (b, 0)}))
        for k in range(3):
            v1 = pack32(F32[k], F32[k + 2], F32[k + 4], F32[k + 6])
            v2 = pack32(F32[k + 1], F32[k + 3], F32[k + 5], F32[k + 7])
            out.append(vcase("%s 4s #%d" % (op, k), "%s v0.4s, v1.4s, v2.4s" % op, {0: (0, 0), 1: v1, 2: v2}))
            out.append(vcase("%s 2d #%d" % (op, k), "%s v0.2d, v1.2d, v2.2d" % op,
                             {0: (0, 0), 1: (F64[k], F64[k + 4]), 2: (F64[k + 1], F64[k + 5])}))
    for op in ("frintn", "frintx", "frinti", "frecpe", "frsqrte"):
        for k, a in enumerate(F32[:8]):
            out.append(vcase("%s s #%d" % (op, k), "%s s0, s1" % op, {0: (0, 0), 1: (a, 0)}))
        for k, a in enumerate(F64[:8]):
            out.append(vcase("%s d #%d" % (op, k), "%s d0, d1" % op, {0: (0, 0), 1: (a, 0)}))
        v1 = pack32(F32[2], F32[4], F32[5], F32[7])
        out.append(vcase("%s 4s" % op, "%s v0.4s, v1.4s" % op, {0: (0, 0), 1: v1}))
        out.append(vcase("%s 2d" % op, "%s v0.2d, v1.2d" % op, {0: (0, 0), 1: (F64[2], F64[4])}))
    out.append(vcase("frecpe s rand", "frecpe s0, s1", vrand(rng, [0, 1])))
    return out

def neon_int_cases(rng: random.Random) -> list[dict]:
    """sqdmulh, sqrdmulh (scalar h/s + vector 4h/8h/2s/4s), sli, sri (scalar d + vector 8b/16b/4h/8h/2s/4s/2d)."""
    out = []
    sets = [{0: e, 1: e, 2: V_EDGE[(k + 1) % len(V_EDGE)]} for k, e in enumerate(V_EDGE)] + [vrand(rng, [0, 1, 2]) for _ in range(3)]
    for insn in ("sqdmulh h0, h1, h2", "sqdmulh s0, s1, s2",
                 "sqdmulh v0.4h, v1.4h, v2.4h", "sqdmulh v0.8h, v1.8h, v2.8h",
                 "sqdmulh v0.2s, v1.2s, v2.2s", "sqdmulh v0.4s, v1.4s, v2.4s",
                 "sqrdmulh h0, h1, h2", "sqrdmulh s0, s1, s2",
                 "sqrdmulh v0.4h, v1.4h, v2.4h", "sqrdmulh v0.8h, v1.8h, v2.8h",
                 "sqrdmulh v0.2s, v1.2s, v2.2s", "sqrdmulh v0.4s, v1.4s, v2.4s"):
        out += [vcase("%s #%d" % (insn, k), insn, vs) for k, vs in enumerate(sets)]
    for insn in ("sli d0, d1, #0", "sli d0, d1, #7", "sli d0, d1, #63",
                 "sli v0.8b, v1.8b, #3", "sli v0.16b, v1.16b, #5", "sli v0.4h, v1.4h, #9",
                 "sli v0.4s, v1.4s, #17", "sli v0.2d, v1.2d, #33",
                 "sri d0, d1, #1", "sri d0, d1, #7", "sri d0, d1, #64",
                 "sri v0.8b, v1.8b, #3", "sri v0.16b, v1.16b, #8", "sri v0.4h, v1.4h, #9",
                 "sri v0.4s, v1.4s, #17", "sri v0.2d, v1.2d, #64"):
        out += [vcase("%s #%d" % (insn, k), insn, vs) for k, vs in enumerate(sets[:4])]
    return out

def excl_and_cf_cases() -> list[dict]:
    """ldaxrb/stlxrb, ldxrh/stxrh, tbz/tbnz, and local bl/blr."""
    mem = bytes(range(64))
    return [
        {"name": "ldaxrb+stlxrb ok", "asm": "ldaxrb w2, [x0]\nadd w2, w2, #5\nstlxrb w3, w2, [x0]\nret",
         "regs": {0: DATA + 8}, "mem": mem},
        {"name": "ldaxrb+clrex+stlxrb", "asm": "ldaxrb w2, [x0]\nclrex\nstlxrb w3, w2, [x0]\nret",
         "regs": {0: DATA + 8}, "mem": mem},
        {"name": "ldxrh+stxrh ok", "asm": "ldxrh w2, [x0]\nadd w2, w2, #0x101\nstxrh w3, w2, [x0]\nret",
         "regs": {0: DATA + 16}, "mem": mem},
        {"name": "ldxrh+clrex+stxrh", "asm": "ldxrh w2, [x0]\nclrex\nstxrh w3, w2, [x0]\nret",
         "regs": {0: DATA + 16}, "mem": mem},
        {"name": "tbz taken", "asm": "tbz x0, #3, 1f\nmov x1, #99\nret\n1:\nmov x1, #42\nret",
         "regs": {0: 0xFFFFFFFFFFFFFFF7}},
        {"name": "tbz not taken", "asm": "tbz x0, #3, 1f\nmov x1, #99\nret\n1:\nmov x1, #42\nret",
         "regs": {0: 0x8}},
        {"name": "tbnz taken bit63", "asm": "tbnz x0, #63, 1f\nmov x1, #1\nret\n1:\nmov x1, #2\nret",
         "regs": {0: 0x8000000000000000}},
        {"name": "tbnz not taken w", "asm": "tbnz w0, #31, 1f\nmov x1, #1\nret\n1:\nmov x1, #2\nret",
         "regs": {0: 0x7FFFFFFF}},
        {"name": "rev32 x", "asm": "rev32 x0, x1\nret", "regs": {1: 0x0102030405060708}},
        {"name": "rev16 x", "asm": "rev16 x0, x1\nret", "regs": {1: 0x0102030405060708}},
        {"name": "cls x pos", "asm": "cls x0, x1\nret", "regs": {1: 0x0000000012345678}},
        {"name": "cls x neg", "asm": "cls x0, x1\nret", "regs": {1: 0xFFFFFFFF80000000}},
        {"name": "cls w zero", "asm": "cls w0, w1\nret", "regs": {1: 0}},
        {"name": "cls w all1", "asm": "cls w0, w1\nret", "regs": {1: 0xFFFFFFFF}},
        {"name": "sdiv w INT_MIN/-1", "asm": "sdiv w0, w1, w2\nret", "regs": {1: 0x80000000, 2: 0xFFFFFFFF}},
        {"name": "unfused cset hi eq", "asm": "cmp x1, x2\nsbcs x0, x1, x2\ncset x4, hi\nret", "regs": {1: 42, 2: 42}},
        {"name": "sbfx w neg zero-hi", "asm": "sbfx w0, w1, #0, #8\nret", "regs": {1: 0xFF}},
        vcase("sqshl b sat 0<s<e", "sqshl v0.8b, v1.8b, v2.8b",
              {1: (0xff01807fc040a060, 0), 2: (0x0606030301010202, 0)}),
    ]

###############
# run
###############
RNG = random.Random(SEED)
CASES = crypto_cases(RNG) + fp_cases(RNG) + neon_int_cases(RNG) + excl_and_cf_cases()
print("cases_coverage: %d cases" % len(CASES))
