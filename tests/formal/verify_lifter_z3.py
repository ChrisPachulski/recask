"""Formal SMT bitvector and IEEE-754 proofs for recask's lifter semantics using Z3: proves AddWithCarry/flags_add
(32/64-bit), all 56 integer and 14 floating-point compare-branch fusion rules read live from sbt/recompile.FUSED,
and NEON saturating shift/multiply helpers (n_sqshl, n_sqdmulh, n_sqrdmulh) across all inputs.
Run bare: sbtenv/bin/python tests/formal/verify_lifter_z3.py"""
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
    """Prove lift_neon n_sqshl (all widths 8..64) and n_sqdmulh/n_sqrdmulh (16/32-bit) match exact signed bitvector math."""
    out = []
    for e in (8, 16, 32, 64):
        a = z3.BitVec("sq_a_%d" % e, e)
        b = z3.BitVec("sq_b_%d" % e, 8)
        s = z3.SignExt(120, b)
        a128 = z3.SignExt(128 - e, a)
        hi, lo = z3.BitVecVal((1 << (e - 1)) - 1, 128), z3.BitVecVal(-(1 << (e - 1)), 128)
        sat = lambda v, hi=hi, lo=lo: z3.If(v > hi, hi, z3.If(v < lo, lo, v))
        # Exact model of lift_neon.py:187-188 (UB-fixed unsigned shift)
        neg_s = -s
        rshift = z3.If(neg_s > 63, z3.BitVecVal(63, 128), neg_s)
        lifter = z3.Extract(e - 1, 0, z3.If(s < 0, a128 >> rshift,
                            z3.If(a128 == 0, z3.BitVecVal(0, 128),
                            z3.If(s >= e, z3.If(a128 < 0, lo, hi), sat(a128 << s)))))
        # Pure 256-bit signed reference spec (no saturation truncation before clamp)
        a256 = z3.SignExt(256 - e, a)
        s256 = z3.SignExt(248, b)
        hi256, lo256 = z3.BitVecVal((1 << (e - 1)) - 1, 256), z3.BitVecVal(-(1 << (e - 1)), 256)
        sat256 = lambda v, hi256=hi256, lo256=lo256: z3.If(v > hi256, hi256, z3.If(v < lo256, lo256, v))
        spec = z3.Extract(e - 1, 0, z3.If(s256 < 0, z3.If(-s256 >= e, z3.If(a256 < 0, z3.BitVecVal(-1, 256), z3.BitVecVal(0, 256)), a256 >> (-s256)),
                          z3.If(s256 >= 128, z3.If(a256 == 0, z3.BitVecVal(0, 256), z3.If(a256 < 0, lo256, hi256)),
                                sat256(a256 << s256))))
        out.append(prove("neon_sqshl_%db" % e, lifter == spec))
    # n_sqdmulh / n_sqrdmulh for e = 16 and e = 32: prove saturation occurs iff a == b == INT_MIN, and exact high bits otherwise
    for e in (16, 32):
        ae, be = z3.BitVec("dm_a_%d" % e, e), z3.BitVec("dm_b_%d" % e, e)
        int_min = z3.BitVecVal(-(1 << (e - 1)), e)
        int_max = z3.BitVecVal((1 << (e - 1)) - 1, e)
        hi_v, lo_v = z3.BitVecVal((1 << (e - 1)) - 1, 2 * e + 2), z3.BitVecVal(-(1 << (e - 1)), 2 * e + 2)
        for rnd, stem in ((0, "neon_sqdmulh"), (1, "neon_sqrdmulh")):
            p = z3.SignExt(e + 2, ae) * z3.SignExt(e + 2, be) * 2 + (z3.BitVecVal(1 << (e - 1), 2 * e + 2) if rnd else z3.BitVecVal(0, 2 * e + 2))
            p_sh = p >> e
            lifter_e = z3.Extract(e - 1, 0, z3.If(p_sh > hi_v, hi_v, z3.If(p_sh < lo_v, lo_v, p_sh)))
            spec_e = z3.If(z3.And(ae == int_min, be == int_min), int_max, z3.Extract(e - 1, 0, p_sh))
            out.append(prove("%s_%db" % (stem, e), lifter_e == spec_e))
    return out

###############
# run
###############
VERDICTS = verify_flags_add() + verify_fused_int() + verify_fused_fp() + verify_neon_saturating()
for _name, _v in VERDICTS:
    print("%-28s %s" % (_name, _v))
gate.finish(VERDICTS)
