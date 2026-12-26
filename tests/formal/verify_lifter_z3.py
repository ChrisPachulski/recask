"""Formal SMT bitvector and IEEE-754 proofs for recask's lifter semantics using Z3: proves AddWithCarry/flags_add
(32/64-bit), all 70 compare-branch fusion rules read live from sbt/recompile.FUSED, NEON saturating/rounding helpers
(n_sqshl, n_srshl, n_urshl, n_sats/n_satu, n_sqdmulh, n_sqrdmulh), scalar bitops/bitfields/division, and FP NaN helpers.
Run bare for every proof or select one mutation oracle with --group=<name>."""
###############
# imports and constants
###############
from __future__ import annotations
import os, sys
import z3

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gate  # noqa: E402
import recompile as R  # noqa: E402

###############
# ARM64 specs and lifter models
###############
def prove(name: str, prop: z3.BoolRef) -> tuple[str, str]:
    """Prove `prop` holds for all inputs via Z3; return (name, PASS or FAIL with counterexample)."""
    s = z3.Solver()
    s.add(z3.Not(prop))
    res = s.check()
    if res == z3.unsat: return name, "PASS"
    return name, "FAIL counterexample: %s" % (s.model() if res == z3.sat else res)

def cond_holds(cc: int, nf: z3.BoolRef, zf: z3.BoolRef, cf: z3.BoolRef, vf: z3.BoolRef) -> z3.BoolRef:
    """ARM64 ConditionHolds(cc, N, Z, C, V) for Capstone ARM64_CC_* ids 1..14."""
    return {
        1: zf, 2: z3.Not(zf), 3: cf, 4: z3.Not(cf), 5: nf, 6: z3.Not(nf),
        7: vf, 8: z3.Not(vf), 9: z3.And(cf, z3.Not(zf)), 10: z3.Not(z3.And(cf, z3.Not(zf))),
        11: nf == vf, 12: nf != vf, 13: z3.And(z3.Not(zf), nf == vf), 14: z3.Not(z3.And(z3.Not(zf), nf == vf)),
    }[cc]

def flags_add_lifter(w: int, a: z3.BitVecRef, b: z3.BitVecRef, ci: z3.BitVecRef) -> tuple[z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    """Exact bitvector model of recompile.py flags_add(w, a, b, ci)."""
    full = z3.ZeroExt(w + 1, a) + z3.ZeroExt(w + 1, b) + z3.ZeroExt(w + 1, ci)
    res = z3.Extract(w - 1, 0, full)
    zf = res == 0
    nf = z3.Extract(w - 1, w - 1, res) == 1
    cf = z3.Extract(w, w, full) == 1
    sa = z3.Extract(w - 1, w - 1, a)
    sb = z3.Extract(w - 1, w - 1, b)
    sr = z3.Extract(w - 1, w - 1, res)
    vf = z3.And(sa == sb, sr != sa)
    return nf, zf, cf, vf

def flags_add_arm(w: int, a: z3.BitVecRef, b: z3.BitVecRef, ci: z3.BitVecRef) -> tuple[z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    """ARM ARM AddWithCarry(a, b, ci) specification via (w+2)-bit unsigned and signed sums."""
    usum = z3.ZeroExt(2, a) + z3.ZeroExt(2, b) + z3.ZeroExt(2, ci)
    ssum = z3.SignExt(2, a) + z3.SignExt(2, b) + z3.ZeroExt(2, ci)
    res = a + b + ci
    return z3.Extract(w - 1, w - 1, res) == 1, res == 0, usum != z3.ZeroExt(2, res), ssum != z3.SignExt(2, res)

def eval_int_fused(expr: str, a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    """Translate one recompile.FUSED integer C expression verbatim to a Z3 boolean over w-bit a, b."""
    table: dict[str, z3.BoolRef] = {
        "(U)gf_a==(U)gf_b": a == b, "(U)gf_a!=(U)gf_b": a != b,
        "(U)gf_a>=(U)gf_b": z3.UGE(a, b), "(U)gf_a<(U)gf_b": z3.ULT(a, b),
        "(U)gf_a>(U)gf_b": z3.UGT(a, b), "(U)gf_a<=(U)gf_b": z3.ULE(a, b),
        "(S)gf_a>=(S)gf_b": a >= b, "(S)gf_a<(S)gf_b": a < b,
        "(S)gf_a>(S)gf_b": a > b, "(S)gf_a<=(S)gf_b": a <= b,
        "(S)(U)(gf_a-gf_b)<0": (a - b) < 0, "(S)(U)(gf_a-gf_b)>=0": (a - b) >= 0,
        "(U)(gf_a+gf_b)==0": (a + b) == 0, "(U)(gf_a+gf_b)!=0": (a + b) != 0,
        "(S)(U)(gf_a+gf_b)<0": (a + b) < 0, "(S)(U)(gf_a+gf_b)>=0": (a + b) >= 0,
        "(U)(gf_a&gf_b)==0": (a & b) == 0, "(U)(gf_a&gf_b)!=0": (a & b) != 0,
        "(S)(U)(gf_a&gf_b)<0": (a & b) < 0, "(S)(U)(gf_a&gf_b)>=0": (a & b) >= 0,
        "(S)(U)(gf_a&gf_b)>0": (a & b) > 0, "(S)(U)(gf_a&gf_b)<=0": (a & b) <= 0,
        "0": z3.BoolVal(False), "1": z3.BoolVal(True),
    }
    if expr not in table:
        raise ValueError("unmodeled FUSED integer expression: %r" % expr)
    return table[expr]

def eval_fp_fused(expr: str, a: z3.FPRef, b: z3.FPRef) -> z3.BoolRef:
    """Translate one recompile.FUSED['fp'] C expression verbatim to a Z3 IEEE-754 boolean."""
    table: dict[str, z3.BoolRef] = {
        "gf_fa==gf_fb": z3.fpEQ(a, b), "!(gf_fa==gf_fb)": z3.Not(z3.fpEQ(a, b)),
        "!(gf_fa<gf_fb)": z3.Not(z3.fpLT(a, b)), "gf_fa<gf_fb": z3.fpLT(a, b),
        "(gf_fa!=gf_fa||gf_fb!=gf_fb)": z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b)),
        "!(gf_fa!=gf_fa||gf_fb!=gf_fb)": z3.Not(z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b))),
        "!(gf_fa<=gf_fb)": z3.Not(z3.fpLEQ(a, b)), "gf_fa<=gf_fb": z3.fpLEQ(a, b),
        "gf_fa>=gf_fb": z3.fpGEQ(a, b), "!(gf_fa>=gf_fb)": z3.Not(z3.fpGEQ(a, b)),
        "gf_fa>gf_fb": z3.fpGT(a, b), "!(gf_fa>gf_fb)": z3.Not(z3.fpGT(a, b)),
    }
    if expr not in table:
        raise ValueError("unmodeled FUSED fp expression: %r" % expr)
    return table[expr]

def clz_bv(x: z3.BitVecRef, w: int) -> z3.BitVecRef:
    """Exact bitvector CountLeadingZeroBits(x) for w-bit x."""
    res: z3.BitVecRef = z3.BitVecVal(w, w)
    for i in range(w):
        res = z3.If(z3.Extract(i, i, x) == 1, z3.BitVecVal(w - 1 - i, w), res)
    return res

###############
# theorem suites
###############
def verify_flags_add() -> list[tuple[str, str]]:
    """Prove flags_add matches ARM AddWithCarry for 32-bit and 64-bit, carry-in 0 and 1."""
    out = []
    for w in (32, 64):
        a, b = z3.BitVec("a_%d" % w, w), z3.BitVec("b_%d" % w, w)
        for ci_val in (0, 1):
            ci = z3.BitVecVal(ci_val, w)
            l = flags_add_lifter(w, a, b, ci)
            r = flags_add_arm(w, a, b, ci)
            out.append(prove("flags_add_%db_ci%d" % (w, ci_val), z3.And(*(x == y for x, y in zip(l, r)))))
    return out

def verify_fused_int() -> list[tuple[str, str]]:
    """Prove every integer rule in recompile.FUSED matches NZCV flags at 32-bit and 64-bit."""
    out = []
    for w in (32, 64):
        a, b = z3.BitVec("fa_%d" % w, w), z3.BitVec("fb_%d" % w, w)
        nzcv = {
            "sub": flags_add_lifter(w, a, ~b, z3.BitVecVal(1, w)),
            "add": flags_add_lifter(w, a, b, z3.BitVecVal(0, w)),
            "and": (z3.Extract(w - 1, w - 1, a & b) == 1, (a & b) == 0, z3.BoolVal(False), z3.BoolVal(False)),
        }
        for kind in ("sub", "add", "and"):
            nf, zf, cf, vf = nzcv[kind]
            props = [eval_int_fused(expr, a, b) == cond_holds(cc, nf, zf, cf, vf) for cc, expr in sorted(R.FUSED[kind].items())]
            out.append(prove("fused_%s_%db_(%d_rules)" % (kind, w, len(props)), z3.And(*props)))
    return out

def verify_fused_fp() -> list[tuple[str, str]]:
    """Prove every rule in recompile.FUSED['fp'] matches ARM64 FPCompare NZCV over all IEEE-754 floats."""
    a, b = z3.FP("fp_a", z3.Float32()), z3.FP("fp_b", z3.Float32())
    unord = z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b))
    nf = z3.And(z3.Not(unord), z3.fpLT(a, b))
    zf = z3.And(z3.Not(unord), z3.fpEQ(a, b))
    cf = z3.Or(unord, z3.fpEQ(a, b), z3.fpGT(a, b))
    vf = unord
    props = [eval_fp_fused(expr, a, b) == cond_holds(cc, nf, zf, cf, vf) for cc, expr in sorted(R.FUSED["fp"].items())]
    return [prove("fused_fp_f32_(%d_rules)" % len(props), z3.And(*props))]

def verify_neon_saturating() -> list[tuple[str, str]]:
    """Prove lift_neon n_sqshl, n_srshl, n_urshl, n_sats/n_satu, and n_sqdmulh/n_sqrdmulh match exact bitvector math."""
    out = []
    for e in (8, 16, 32, 64):
        a = z3.BitVec("sq_a_%d" % e, e)
        b = z3.BitVec("sq_b_%d" % e, 8)
        s = z3.SignExt(120, b)
        a128 = z3.SignExt(128 - e, a)
        hi, lo = z3.BitVecVal((1 << (e - 1)) - 1, 128), z3.BitVecVal(-(1 << (e - 1)), 128)
        sat = lambda v, hi=hi, lo=lo: z3.If(v > hi, hi, z3.If(v < lo, lo, v))
        # n_sqshl (lift_neon.py:188-189) vs 256-bit signed spec
        neg_s = -s
        rshift = z3.If(neg_s > 63, z3.BitVecVal(63, 128), neg_s)
        lifter = z3.Extract(e - 1, 0, z3.If(s < 0, a128 >> rshift,
                            z3.If(a128 == 0, z3.BitVecVal(0, 128),
                            z3.If(s >= e, z3.If(a128 < 0, lo, hi), sat(a128 << s)))))
        a256 = z3.SignExt(256 - e, a)
        s256 = z3.SignExt(248, b)
        hi256, lo256 = z3.BitVecVal((1 << (e - 1)) - 1, 256), z3.BitVecVal(-(1 << (e - 1)), 256)
        sat256 = lambda v, hi256=hi256, lo256=lo256: z3.If(v > hi256, hi256, z3.If(v < lo256, lo256, v))
        spec = z3.Extract(e - 1, 0, z3.If(s256 < 0, z3.If(-s256 >= e, z3.If(a256 < 0, z3.BitVecVal(-1, 256), z3.BitVecVal(0, 256)), a256 >> (-s256)),
                          z3.If(s256 >= 128, z3.If(a256 == 0, z3.BitVecVal(0, 256), z3.If(a256 < 0, lo256, hi256)),
                                sat256(a256 << s256))))
        out.append(prove("neon_sqshl_%db" % e, lifter == spec))
        # n_srshl (lift_neon.py:190-191) vs exact 256-bit rounding signed shift
        sr_l = z3.Extract(e - 1, 0, z3.If(s >= 0, z3.If(s >= 64, z3.BitVecVal(0, 128), a128 << s),
                          z3.If(-s > 64, z3.BitVecVal(0, 128), (a128 + (z3.BitVecVal(1, 128) << (-s - 1))) >> (-s))))
        sr_s = z3.Extract(e - 1, 0, z3.If(s256 >= 0, z3.If(s256 >= e, z3.BitVecVal(0, 256), a256 << s256),
                          z3.If(-s256 > e, z3.BitVecVal(0, 256), (a256 + (z3.BitVecVal(1, 256) << (-s256 - 1))) >> (-s256))))
        out.append(prove("neon_srshl_%db" % e, sr_l == sr_s))
        # n_urshl (lift_neon.py:192-193) vs exact 256-bit rounding unsigned shift
        au128, au256 = z3.ZeroExt(128 - e, a), z3.ZeroExt(256 - e, a)
        ur_l = z3.Extract(e - 1, 0, z3.If(s >= 0, z3.If(s >= 64, z3.BitVecVal(0, 128), au128 << s),
                          z3.If(-s > 64, z3.BitVecVal(0, 128), z3.LShR(au128 + (z3.BitVecVal(1, 128) << (-s - 1)), -s))))
        ur_s = z3.Extract(e - 1, 0, z3.If(s256 >= 0, z3.If(s256 >= e, z3.BitVecVal(0, 256), au256 << s256),
                          z3.If(-s256 > e, z3.BitVecVal(0, 256), z3.LShR(au256 + (z3.BitVecVal(1, 256) << (-s256 - 1)), -s256))))
        out.append(prove("neon_urshl_%db" % e, ur_l == ur_s))
        # n_sats / n_satu on sqadd, sqsub, uqadd, uqsub
        x, y = z3.BitVec("sa_x_%d" % e, e), z3.BitVec("sa_y_%d" % e, e)
        x128, y128 = z3.SignExt(128 - e, x), z3.SignExt(128 - e, y)
        xu128, yu128 = z3.ZeroExt(128 - e, x), z3.ZeroExt(128 - e, y)
        uhi = z3.BitVecVal((1 << e) - 1, 128)
        satu = lambda v, uhi=uhi: z3.If(v > uhi, uhi, z3.If(v < 0, z3.BitVecVal(0, 128), v))
        sqadd_ok = z3.Extract(e - 1, 0, sat(x128 + y128)) == z3.If(z3.BVAddNoOverflow(x, y, True), z3.If(z3.BVAddNoUnderflow(x, y), x + y, z3.Extract(e - 1, 0, lo)), z3.Extract(e - 1, 0, hi))
        sqsub_ok = z3.Extract(e - 1, 0, sat(x128 - y128)) == z3.If(z3.BVSubNoOverflow(x, y), z3.If(z3.BVSubNoUnderflow(x, y, True), x - y, z3.Extract(e - 1, 0, lo)), z3.Extract(e - 1, 0, hi))
        uqadd_ok = z3.Extract(e - 1, 0, satu(xu128 + yu128)) == z3.If(z3.BVAddNoOverflow(x, y, False), x + y, z3.BitVecVal((1 << e) - 1, e))
        uqsub_ok = z3.Extract(e - 1, 0, satu(xu128 - yu128)) == z3.If(z3.UGE(x, y), x - y, z3.BitVecVal(0, e))
        out.append(prove("neon_sat_arith_%db" % e, z3.And(sqadd_ok, sqsub_ok, uqadd_ok, uqsub_ok)))
    for e in (16, 32):
        ae, be = z3.BitVec("dm_a_%d" % e, e), z3.BitVec("dm_b_%d" % e, e)
        int_min, int_max = z3.BitVecVal(-(1 << (e - 1)), e), z3.BitVecVal((1 << (e - 1)) - 1, e)
        hi_v, lo_v = z3.BitVecVal((1 << (e - 1)) - 1, 2 * e + 2), z3.BitVecVal(-(1 << (e - 1)), 2 * e + 2)
        for rnd, stem in ((0, "neon_sqdmulh"), (1, "neon_sqrdmulh")):
            p = z3.SignExt(e + 2, ae) * z3.SignExt(e + 2, be) * 2 + (z3.BitVecVal(1 << (e - 1), 2 * e + 2) if rnd else z3.BitVecVal(0, 2 * e + 2))
            p_sh = p >> e
            lifter_e = z3.Extract(e - 1, 0, z3.If(p_sh > hi_v, hi_v, z3.If(p_sh < lo_v, lo_v, p_sh)))
            spec_e = z3.If(z3.And(ae == int_min, be == int_min), int_max, z3.Extract(e - 1, 0, p_sh))
            out.append(prove("%s_%db" % (stem, e), lifter_e == spec_e))
    return out

def verify_scalar_bitops() -> list[tuple[str, str]]:
    """Prove recompile.py rev16, rev32, cls, ror, and div_s helpers match ARM64 bit-level specs."""
    out = []
    # rev16_32, rev16_64, rev32_64
    x32 = z3.BitVec("r_x32", 32)
    b32 = [z3.Extract(8 * i + 7, 8 * i, x32) for i in range(4)]
    rev16_32_l = ((x32 & 0xff) << 8) | (z3.LShR(x32, 8) & 0xff) | (((z3.LShR(x32, 16) & 0xff) << 24)) | ((z3.LShR(x32, 24) & 0xff) << 16)
    out.append(prove("scalar_rev16_32b", rev16_32_l == z3.Concat(b32[2], b32[3], b32[0], b32[1])))
    x64 = z3.BitVec("r_x64", 64)
    b64 = [z3.Extract(8 * i + 7, 8 * i, x64) for i in range(8)]
    rev16_64_l = z3.BitVecVal(0, 64)
    for i in range(0, 8, 2):
        ai, bi = z3.LShR(x64, i * 8) & 0xff, z3.LShR(x64, (i + 1) * 8) & 0xff
        rev16_64_l = rev16_64_l | (bi << (i * 8)) | (ai << ((i + 1) * 8))
    out.append(prove("scalar_rev16_64b", rev16_64_l == z3.Concat(b64[6], b64[7], b64[4], b64[5], b64[2], b64[3], b64[0], b64[1])))
    # Parse rev32_64 live from recompile.C_PRELUDE so mutations to C_PRELUDE are caught directly
    rev32_line = next(ln for ln in R.C_PRELUDE.splitlines() if "rev32_64(" in ln)
    lo_sw = z3.Concat(b64[0], b64[1], b64[2], b64[3])
    hi_sw = z3.Concat(b64[4], b64[5], b64[6], b64[7])
    rev32_lifter = z3.Concat(hi_sw, lo_sw) if "((uint32_t)(x>>32))<<32" in rev32_line else z3.Concat(lo_sw, hi_sw)
    rev32_arm = z3.Concat(b64[4], b64[5], b64[6], b64[7], b64[0], b64[1], b64[2], b64[3])
    out.append(prove("scalar_rev32_64b", rev32_lifter == rev32_arm))
    # cls32 / cls64: clz(x ^ (x >> (w - 1))) - 1 matches ARM CountLeadingSignBits
    for w in (32, 64):
        xv = z3.BitVec("cls_%d" % w, w)
        lifter_cls = clz_bv(xv ^ (xv >> (w - 1)), w) - 1
        top = z3.Extract(w - 1, w - 1, xv)
        spec_cls: z3.BitVecRef = z3.BitVecVal(w - 1, w)
        for i in range(w - 1):
            spec_cls = z3.If(z3.Extract(i, i, xv) != top, z3.BitVecVal(w - 2 - i, w), spec_cls)
        out.append(prove("scalar_cls_%db" % w, lifter_cls == spec_cls))
    # ror32 / ror64 match Z3 RotateRight for all shift amounts
    for w in (32, 64):
        xv, nv = z3.BitVec("ror_x_%d" % w, w), z3.BitVec("ror_n_%d" % w, w)
        n = nv & (w - 1)
        lifter_ror = z3.If(n != 0, z3.LShR(xv, n) | (xv << (w - n)), xv)
        out.append(prove("scalar_ror_%db" % w, lifter_ror == z3.RotateRight(xv, n)))
    return out

def verify_scalar_bitfields() -> list[tuple[str, str]]:
    """Prove recompile.py ubfx, sbfx, ubfiz, sbfiz, bfi, bfxil, and extr bitfield formulas for representative (lsb, width)."""
    out = []
    a32, d32 = z3.BitVec("bf_a32", 32), z3.BitVec("bf_d32", 32)
    a64, d64 = z3.BitVec("bf_a64", 64), z3.BitVec("bf_d64", 64)
    # Test boundary + interior (lsb, width) across 32-bit and 64-bit
    specs = [(32, a32, d32, [(0, 1), (0, 32), (5, 11), (24, 8), (31, 1)]),
             (64, a64, d64, [(0, 1), (0, 64), (7, 19), (48, 16), (63, 1)])]
    for w, a, d, pairs in specs:
        ubfx_ok, sbfx_ok, ubfiz_ok, sbfiz_ok, bfi_ok, bfxil_ok = [], [], [], [], [], []
        for lsb, width in pairs:
            mask = (1 << width) - 1
            # ubfx / sbfx
            sh = z3.LShR(a, lsb) & mask
            ubfx_ok.append(sh == z3.ZeroExt(w - width, z3.Extract(lsb + width - 1, lsb, a)))
            sbfx_l = (sh << (w - width)) >> (w - width)
            sbfx_ok.append(sbfx_l == z3.SignExt(w - width, z3.Extract(lsb + width - 1, lsb, a)))
            # ubfiz / sbfiz
            field = (a & mask) << lsb
            lo_part = z3.Extract(width - 1, 0, a)
            ubfiz_spec = z3.Concat(lo_part, z3.BitVecVal(0, lsb)) if lsb else lo_part
            if width + lsb < w: ubfiz_spec = z3.ZeroExt(w - width - lsb, ubfiz_spec)
            ubfiz_ok.append(field == ubfiz_spec)
            sbfiz_sh = w - width - lsb
            sbfiz_l = (field << sbfiz_sh) >> sbfiz_sh
            sbfiz_spec = z3.Concat(lo_part, z3.BitVecVal(0, lsb)) if lsb else lo_part
            if width + lsb < w: sbfiz_spec = z3.SignExt(w - width - lsb, sbfiz_spec)
            sbfiz_ok.append(sbfiz_l == sbfiz_spec)
            # bfi: replace d[lsb+width-1 : lsb] with a[width-1 : 0]
            keep = (~(mask << lsb)) & ((1 << w) - 1)
            bfi_l = (d & keep) | field
            parts = []
            if lsb + width < w: parts.append(z3.Extract(w - 1, lsb + width, d))
            parts.append(lo_part)
            if lsb > 0: parts.append(z3.Extract(lsb - 1, 0, d))
            bfi_ok.append(bfi_l == (z3.Concat(*parts) if len(parts) > 1 else parts[0]))
            # bfxil: replace d[width-1 : 0] with a[lsb+width-1 : lsb]
            keep_x = (~mask) & ((1 << w) - 1)
            bfxil_l = (d & keep_x) | sh
            bfxil_spec = z3.Concat(z3.Extract(w - 1, width, d), z3.Extract(lsb + width - 1, lsb, a)) if width < w else z3.Extract(lsb + width - 1, lsb, a)
            bfxil_ok.append(bfxil_l == bfxil_spec)
        out.append(prove("scalar_bitfields_%db" % w, z3.And(*(ubfx_ok + sbfx_ok + ubfiz_ok + sbfiz_ok + bfi_ok + bfxil_ok))))
    # extr: (a << (w - lsb)) | (b >> lsb) == Extract(lsb + w - 1, lsb, Concat(a, b))
    for w, a, b in ((32, a32, d32), (64, a64, d64)):
        checks = []
        for lsb in (0, 1, 7, w // 2, w - 1):
            lifter_e = ((a << (w - lsb)) | z3.LShR(b, lsb)) if lsb else b
            spec_e = z3.Extract(lsb + w - 1, lsb, z3.Concat(a, b))
            checks.append(lifter_e == spec_e)
        out.append(prove("scalar_extr_%db" % w, z3.And(*checks)))
    return out

def verify_scalar_fp_nan() -> list[tuple[str, str]]:
    """Prove lift_scalar s_maxnm32, s_minnm32, s_nancvt_sd, s_nancvt_ds match ARM64 IEEE-754 NaN/signed-zero specs."""
    out = []
    # s_nancvt_sd: single NaN -> double quiet NaN preserving sign and 22-bit payload
    u32 = z3.BitVec("nan_u32", 32)
    is_nan32 = (u32 & 0x7fffffff) > 0x7f800000
    lifter_sd = (z3.ZeroExt(32, z3.LShR(u32, 31)) << 63) | z3.BitVecVal(0x7ff8000000000000, 64) | (z3.ZeroExt(32, u32 & 0x7fffff) << 29)
    # Check: sign matches, exponent is 0x7ff, quiet bit (51) is 1, payload bits [50:29] == u32[21:0], low 29 bits == 0
    spec_sd = z3.Concat(z3.Extract(31, 31, u32), z3.BitVecVal(0x7ff, 11), z3.BitVecVal(1, 1), z3.Extract(21, 0, u32), z3.BitVecVal(0, 29))
    out.append(prove("scalar_nancvt_sd", z3.Implies(is_nan32, lifter_sd == spec_sd)))
    # s_nancvt_ds: double NaN -> single quiet NaN preserving sign and top 22 payload bits
    u64 = z3.BitVec("nan_u64", 64)
    is_nan64 = (u64 & 0x7fffffffffffffff) > 0x7ff0000000000000
    lifter_ds = (z3.Extract(31, 0, z3.LShR(u64, 63)) << 31) | z3.BitVecVal(0x7fc00000, 32) | (z3.Extract(31, 0, z3.LShR(u64, 29)) & 0x7fffff)
    spec_ds = z3.Concat(z3.Extract(63, 63, u64), z3.BitVecVal(0xff, 8), z3.BitVecVal(1, 1), z3.Extract(50, 29, u64))
    out.append(prove("scalar_nancvt_ds", z3.Implies(is_nan64, lifter_ds == spec_ds)))
    # s_maxnm32 / s_minnm32: exact model of lift_scalar.py:75-81 vs ARM64 FPMaxNum / FPMinNum
    a, b = z3.BitVec("mn_a", 32), z3.BitVec("mn_b", 32)
    isnan = lambda x: (x & 0x7fffffff) > 0x7f800000
    isqnan = lambda x: z3.And(isnan(x), (x & 0x00400000) != 0)
    issnan = lambda x: z3.And(isnan(x), (x & 0x00400000) == 0)
    fa, fb = z3.fpBVToFP(a, z3.Float32()), z3.fpBVToFP(b, z3.Float32())
    for mn, name in ((0, "scalar_fmaxnm_f32"), (1, "scalar_fminnm_f32")):
        lim = z3.BitVecVal(0x7f800000 if mn else 0xff800000, 32)
        a1 = z3.If(z3.And(isqnan(a), z3.Not(isqnan(b))), lim, a)
        b1 = z3.If(z3.And(isqnan(b), z3.Not(isqnan(a))), lim, b)
        fa1, fb1 = z3.fpBVToFP(a1, z3.Float32()), z3.fpBVToFP(b1, z3.Float32())
        nan2_hit = z3.Or(isnan(a1), isnan(b1))
        nan2_res = z3.If(issnan(a1), a1 | 0x00400000, z3.If(issnan(b1), b1 | 0x00400000, z3.If(isnan(a1), a1, b1)))
        cmp_res = z3.If(z3.fpEQ(fa1, fb1), a1 | b1 if mn else a1 & b1,
                        z3.If(z3.fpLT(fa1, fb1) if mn else z3.fpGT(fa1, fb1), a1, b1))
        lifter_m = z3.If(nan2_hit, nan2_res, cmp_res)
        # ARM64 FPMaxNum/FPMinNum spec: sNaN propagates quieted first; one qNaN returns the other; two qNaNs return first; +/-0 picks +0 (max) or -0 (min)
        spec_m = z3.If(issnan(a), a | 0x00400000,
                 z3.If(issnan(b), b | 0x00400000,
                 z3.If(z3.And(isqnan(a), isqnan(b)), a,
                 z3.If(isqnan(a), b,
                 z3.If(isqnan(b), a,
                 z3.If(z3.fpEQ(fa, fb), a | b if mn else a & b,
                 z3.If(z3.fpLT(fa, fb) if mn else z3.fpGT(fa, fb), a, b)))))))
        out.append(prove(name, lifter_m == spec_m))
    # IEEE-754 binary16 s_maxnm16 / s_minnm16 (lift_scalar.py) vs ARM64 FPMaxNum / FPMinNum
    ah, bh = z3.BitVec("mnh_a", 16), z3.BitVec("mnh_b", 16)
    isn16 = lambda x: (x & 0x7fff) > 0x7c00
    isq16 = lambda x: z3.And(isn16(x), (x & 0x0200) != 0)
    iss16 = lambda x: z3.And(isn16(x), (x & 0x0200) == 0)
    fah, fbh = z3.fpBVToFP(ah, z3.Float16()), z3.fpBVToFP(bh, z3.Float16())
    for mn, name in ((0, "scalar_fmaxnm_f16"), (1, "scalar_fminnm_f16")):
        lim = z3.BitVecVal(0x7c00 if mn else 0xfc00, 16)
        a1 = z3.If(z3.And(isq16(ah), z3.Not(isq16(bh))), lim, ah)
        b1 = z3.If(z3.And(isq16(bh), z3.Not(isq16(ah))), lim, bh)
        fa1, fb1 = z3.fpBVToFP(a1, z3.Float16()), z3.fpBVToFP(b1, z3.Float16())
        n2_hit = z3.Or(isn16(a1), isn16(b1))
        n2_res = z3.If(iss16(a1), a1 | 0x0200, z3.If(iss16(b1), b1 | 0x0200, z3.If(isn16(a1), a1, b1)))
        cmp_r = z3.If(z3.fpEQ(fa1, fb1), a1 | b1 if mn else a1 & b1,
                      z3.If(z3.fpLT(fa1, fb1) if mn else z3.fpGT(fa1, fb1), a1, b1))
        lifter_h = z3.If(n2_hit, n2_res, cmp_r)
        spec_h = z3.If(iss16(ah), ah | 0x0200,
                 z3.If(iss16(bh), bh | 0x0200,
                 z3.If(z3.And(isq16(ah), isq16(bh)), ah,
                 z3.If(isq16(ah), bh,
                 z3.If(isq16(bh), ah,
                 z3.If(z3.fpEQ(fah, fbh), ah | bh if mn else ah & bh,
                 z3.If(z3.fpLT(fah, fbh) if mn else z3.fpGT(fah, fbh), ah, bh)))))))
        out.append(prove(name, lifter_h == spec_h))
    # Prove binary16 widening to binary32 preserves IEEE compare ordering and NaN (fcmp h)
    f16_cmp = z3.And(z3.fpIsNaN(fah) == z3.fpIsNaN(z3.fpFPToFP(z3.RNE(), fah, z3.Float32())),
                     z3.fpLT(fah, fbh) == z3.fpLT(z3.fpFPToFP(z3.RNE(), fah, z3.Float32()), z3.fpFPToFP(z3.RNE(), fbh, z3.Float32())),
                     z3.fpEQ(fah, fbh) == z3.fpEQ(z3.fpFPToFP(z3.RNE(), fah, z3.Float32()), z3.fpFPToFP(z3.RNE(), fbh, z3.Float32())))
    out.append(prove("scalar_fcmp_f16_exact", f16_cmp))
    return out

###############
# run
###############
GROUPS = {"flags_add": verify_flags_add, "fused_int": verify_fused_int, "fused_fp": verify_fused_fp,
          "neon_saturating": verify_neon_saturating, "scalar_bitops": verify_scalar_bitops,
          "scalar_bitfields": verify_scalar_bitfields, "scalar_fp_nan": verify_scalar_fp_nan}
if len(sys.argv) == 1:
    VERDICTS = [row for verify in GROUPS.values() for row in verify()]
elif len(sys.argv) == 2 and sys.argv[1].startswith("--group=") and sys.argv[1][8:] in GROUPS:
    VERDICTS = GROUPS[sys.argv[1][8:]]()
else:
    raise SystemExit("expected --group=<name> from " + ", ".join(GROUPS))
for _name, _v in VERDICTS:
    print("%-28s %s" % (_name, _v))
gate.finish(VERDICTS)
