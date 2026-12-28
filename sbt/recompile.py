"""AArch64 -> C static recompiler (library). Lifts one decoded function's Capstone
instructions into a C function that mutates a flat CPU state, N64Recomp/XenonRecomp style.
Loads/stores use absolute guest addresses so pointer values match the arm64 original.
No arm64 is executed by the output; Unicorn is only the differential oracle in the driver.
Pure functions; proven by sbt/microtest.py (differential vs Unicorn) and the gdyld beds."""
###############
# imports and constants
###############
from __future__ import annotations
import re
from typing import Any
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_FP, ARM64_SFT_LSL
from cgen import (CC, SIMD, reg_parts, rd, wr, shifted_reg, has_vector, mem_addr,
                  simd_load, simd_store)
import lift_scalar
import lift_neon
from recompile_cf import (BRANCH_IMM as BRANCH_IMM, DATA_MNEMONIC, code_refs as code_refs,
                          const_val, find_def, jump_edges, reach as reach, table_load, xname)
from recompile_abi import (ABI_NOT_IN as ABI_NOT_IN, ABI_EXTRA as ABI_EXTRA, ABI_NOT_OUT as ABI_NOT_OUT, ABI_CS as ABI_CS,
                           CS_ORDER as CS_ORDER, cs_compact as cs_compact,
                           flag_facts as flag_facts, flag_wrap as flag_wrap, flow_edges,
                           localize as localize, reg_names as reg_names)

BRANCH = {"b", "br", "bl", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz"}
UNDECODED_MARK = "/* GD_UNDECODED_BR */"                                # first body line of a function lifted with fallback
HUGE_SWITCH = 256                                                      # br switch cases past which a function keeps guest state in c-> (no locals)
SVE_REG = re.compile(r"\b(?:[zp]\d{1,2}|za\d*[hvbsdq]?)\b")             # z0-z31, p0-p15, za / za0h / za1v: never NEON or scalar
SVE_ONLY = {"addvl","addpl", "rdvl", "cntb", "cnth", "cntw", "cntd", "incb", "inch", "incw", "incd", "decb", "dech",
            "decw", "decd", "ptrue", "ptrues", "pfalse", "setffr", "rdffr", "wrffr", "smstart", "smstop", "zero"}
SCALAR_FAMILIES = {"add", "sub", "adds", "subs", "cmp", "cmn", "adc", "sbc", "adcs", "sbcs", "neg", "negs", "and", "orr", "eor",
                   "ands", "tst", "bic", "orn", "eon", "mvn", "bics", "lsl", "lsr", "asr", "ror", "lslv", "lsrv", "asrv", "rorv",
                   "sbfm", "ubfm", "bfm", "sbfiz", "sbfx", "ubfiz", "ubfx", "bfi", "bfc", "bfxil", "sxtb", "sxth", "sxtw", "uxtb", "uxth",
                   "extr", "mul", "madd", "msub", "mneg", "smull", "umull", "smulh", "umulh", "smaddl", "umaddl", "smsubl",
                   "umsubl", "udiv", "sdiv", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "clz",
                   "rbit", "rev", "rev16", "rev32", "cls"}                 # integer-register families of lift()
SPILL, RELOAD, TAIL = "GD_SPILL ", " GD_RELOAD", "GD_TAIL;"            # markers lift_function expands per function
NAN_OP = re.compile(r"^\{ (?:V128 _[abd]=c->V\[\d+\]; )+V128 _r=\{0\}; .*c->V\[(\d+)\]=_r; \}$")   # a lift_neon FAST op (one instruction)
NAN_CHK = re.compile(r" (?:gv4i|gv2l) _m=_r\.vf(?:32|64)!=_r\.vf(?:32|64); if \(__builtin_expect\(\(__builtin_ia32_movmsk(?:ps|pd)"
                     r"\(\((?:gv4f|gv2d)\)_m\) & \d+\)!=0, 0\)\) \{ _r\.vf(?:32|64)=n_fixv_\w+\(.*?\); \}")   # its per-op NaN check
FLAG_WRITE = re.compile(r"c->(?:NF|ZF|CF|VF)\s*=(?!=)|flags_add\(")      # lifted text that sets NZCV
FUSE_SETTER = {"cmp": ("sub", 0), "subs": ("sub", 1), "negs": ("sub", -1), "cmn": ("add", 0), "adds": ("add", 1),
               "tst": ("and", 0), "ands": ("and", 1), "fcmp": ("fp", 0), "fcmpe": ("fp", 0)}   # kind, index of the first source (-1: zero)
FUSED = {"sub": {1: "(U)gf_a==(U)gf_b", 2: "(U)gf_a!=(U)gf_b", 3: "(U)gf_a>=(U)gf_b", 4: "(U)gf_a<(U)gf_b", 9: "(U)gf_a>(U)gf_b",
                 10: "(U)gf_a<=(U)gf_b", 11: "(S)gf_a>=(S)gf_b", 12: "(S)gf_a<(S)gf_b", 13: "(S)gf_a>(S)gf_b", 14: "(S)gf_a<=(S)gf_b",
                 5: "(S)(U)(gf_a-gf_b)<0", 6: "(S)(U)(gf_a-gf_b)>=0"},
         "add": {1: "(U)(gf_a+gf_b)==0", 2: "(U)(gf_a+gf_b)!=0", 5: "(S)(U)(gf_a+gf_b)<0", 6: "(S)(U)(gf_a+gf_b)>=0"},
         "and": {1: "(U)(gf_a&gf_b)==0", 2: "(U)(gf_a&gf_b)!=0", 5: "(S)(U)(gf_a&gf_b)<0", 6: "(S)(U)(gf_a&gf_b)>=0",
                 11: "(S)(U)(gf_a&gf_b)>=0", 12: "(S)(U)(gf_a&gf_b)<0", 13: "(S)(U)(gf_a&gf_b)>0", 14: "(S)(U)(gf_a&gf_b)<=0",
                 3: "0", 4: "1", 9: "0", 10: "1"},
         "fp": {1: "gf_fa==gf_fb", 2: "!(gf_fa==gf_fb)", 3: "!(gf_fa<gf_fb)", 4: "gf_fa<gf_fb", 5: "gf_fa<gf_fb", 6: "!(gf_fa<gf_fb)",
                7: "(gf_fa!=gf_fa||gf_fb!=gf_fb)", 8: "!(gf_fa!=gf_fa||gf_fb!=gf_fb)", 9: "!(gf_fa<=gf_fb)", 10: "gf_fa<=gf_fb",
                11: "gf_fa>=gf_fb", 12: "!(gf_fa>=gf_fb)", 13: "gf_fa>gf_fb", 14: "!(gf_fa>gf_fb)"}}   # capstone cc -> C, same truth as CC on the flags
C_PRELUDE = r"""
#include <stdint.h>
#include <string.h>
#include <math.h>
#define GUEST_BASE 0x200000000ULL
typedef float gv4f __attribute__((vector_size(16), aligned(8))); typedef double gv2d __attribute__((vector_size(16), aligned(8))); typedef int32_t gv4i __attribute__((vector_size(16), aligned(8))); typedef int64_t gv2l __attribute__((vector_size(16), aligned(8))); typedef uint8_t gv16u8 __attribute__((vector_size(16), aligned(8))); typedef uint16_t gv8u16 __attribute__((vector_size(16), aligned(8))); typedef uint32_t gv4u32 __attribute__((vector_size(16), aligned(8))); typedef uint64_t gv2u64 __attribute__((vector_size(16), aligned(8))); typedef int8_t gv16i8 __attribute__((vector_size(16), aligned(8))); typedef int16_t gv8i16 __attribute__((vector_size(16), aligned(8))); typedef uint8_t gh8u8 __attribute__((vector_size(8))); typedef uint16_t gh4u16 __attribute__((vector_size(8))); typedef uint32_t gh2u32 __attribute__((vector_size(8))); typedef int8_t gh8i8 __attribute__((vector_size(8))); typedef int16_t gh4i16 __attribute__((vector_size(8))); typedef int32_t gh2i32 __attribute__((vector_size(8)));
typedef union { uint64_t u64[2]; uint32_t u32[4]; uint16_t u16[8]; uint8_t u8[16]; double f64[2]; float f32[4]; gv4f vf32; gv2d vf64; gv16u8 vu8; gv8u16 vu16; gv4u32 vu32; gv2u64 vu64; } V128;
typedef struct { uint64_t X[31]; uint64_t SP; uint32_t NF,ZF,CF,VF; V128 V[32]; int fault; uint64_t fpc; uint64_t unw; } CPU;
#ifdef GD_NORC
#define GD_RC(a)                                                        /* gdyld: no extra entry point in the process, so nothing sets c->unw */
#else
#define GD_RC(a) if (__builtin_expect(c->unw != 0, 0)) { if (c->unw != (a) + GUEST_BASE) return; c->unw = 0; }
#endif
#ifndef GD_FLAGS_ALL
#define GD_FLAGS_ALL 1
#endif
#ifndef GD_ABI
#define GD_ABI 0
#endif
#define GD_SIGF __atomic_signal_fence(__ATOMIC_SEQ_CST)                 /* compiler-only: memory ops stay on their side */
#define GD_SPW GD_SIGF                                                  /* sp written to c-> directly (no locals) */
#define GD_LOOP __asm__ __volatile__("" ::: "memory")                   /* loop head: guest memory is re-read and stores land every turn */
static inline void gd_ent_ret(CPU*c,uint64_t ra){ if(!c->unw && c->X[30]!=ra) c->unw=c->X[30]; }
static inline uint32_t ror32(uint32_t x,unsigned n){n&=31;return n?(x>>n)|(x<<(32-n)):x;}
static inline uint64_t ror64(uint64_t x,unsigned n){n&=63;return n?(x>>n)|(x<<(64-n)):x;}
static inline uint32_t clz32(uint32_t x){return x?__builtin_clz(x):32;}
static inline uint64_t clz64(uint64_t x){return x?__builtin_clzll(x):64;}
static inline uint32_t cls32(uint32_t x){return clz32(x^(((int32_t)x)>>31))-1;}
static inline uint64_t cls64(uint64_t x){return clz64(x^(((int64_t)x)>>63))-1;}
static inline uint32_t rbit32(uint32_t x){return __builtin_bitreverse32(x);}
static inline uint64_t rbit64(uint64_t x){return __builtin_bitreverse64(x);}
static inline uint32_t rev32(uint32_t x){return __builtin_bswap32(x);}
static inline uint64_t rev64(uint64_t x){return __builtin_bswap64(x);}
static inline uint32_t rev16_32(uint32_t x){return ((x&0xff)<<8)|((x>>8)&0xff)|(((x>>16)&0xff)<<24)|(((x>>24)&0xff)<<16);}
static inline uint64_t rev16_64(uint64_t x){uint64_t r=0;for(int i=0;i<8;i+=2){uint64_t a=(x>>(i*8))&0xff,b=(x>>((i+1)*8))&0xff;r|=(b<<(i*8))|(a<<((i+1)*8));}return r;}
static inline uint64_t rev32_64(uint64_t x){return ((uint64_t)__builtin_bswap32((uint32_t)(x>>32))<<32)|__builtin_bswap32((uint32_t)x);}
static inline int32_t div_s32(int32_t a,int32_t b){if(b==-1&&a==INT32_MIN)return a;return a/b;}
static inline int64_t div_s64(int64_t a,int64_t b){if(b==-1&&a==INT64_MIN)return a;return a/b;}
static inline void flags_add(CPU*c,int w,uint64_t a,uint64_t b,uint64_t ci){
  unsigned __int128 full=(unsigned __int128)a+(unsigned __int128)b+ci;
  uint64_t res=(uint64_t)full & (w==32?0xffffffffULL:~0ULL);
  c->ZF=(res==0); c->NF=(res>>(w-1))&1; c->CF=(uint64_t)(full>>w)&1;
  uint64_t sa=(a>>(w-1))&1, sb=(b>>(w-1))&1, sr=(res>>(w-1))&1; c->VF=(sa==sb)&&(sr!=sa);
}
static inline void flags_add_l(uint32_t*N,uint32_t*Z,uint32_t*C,uint32_t*V,int w,uint64_t a,uint64_t b,uint64_t ci){
  unsigned __int128 full=(unsigned __int128)a+(unsigned __int128)b+ci;
  uint64_t res=(uint64_t)full & (w==32?0xffffffffULL:~0ULL);
  *Z=(res==0); *N=(res>>(w-1))&1; *C=(uint64_t)(full>>w)&1;
  uint64_t sa=(a>>(w-1))&1, sb=(b>>(w-1))&1, sr=(res>>(w-1))&1; *V=(sa==sb)&&(sr!=sa);
}
void extern_stub(CPU*c,uint64_t a);
void dispatch(CPU*c,uint64_t a);
typedef struct { uint64_t a; void (*f)(CPU*); } GPair;                  /* guest address -> translated function */
extern const GPair gd_nopair;
void gd_icall_slow(CPU*c,uint64_t t,const GPair**ic);
#define GD_ICALL(t) do { static const GPair* _ic = &gd_nopair; const GPair* _p = __atomic_load_n(&_ic, __ATOMIC_RELAXED); \
  if (__builtin_expect(_p->a == (t), 1)) _p->f(c); else gd_icall_slow(c, (t), &_ic); } while (0)   /* per-site inline cache */
extern int gd_imp_slow;                                                 /* gbridge: an import diagnostic is armed */
#define GDL_P(i) ((void*)(uintptr_t)c->X[i])
#define GD_LEAF(s, e) if (__builtin_expect(_t == (s) && !gd_imp_slow, 1)) { e; } else   /* gdyld GDL_<got>: the leaf import, called here */
typedef struct { const void* e; } GMsgIC;                               /* per-site objc_msgSend cache (gobjc.hpp MIc) */
void gd_msgsend(CPU*c,GMsgIC*ic,int k,uint64_t s);
#ifndef GD_MSG_SLOT0
#define GD_MSG_SLOT0 1ULL
#define GD_MSG_SLOT1 1ULL
#define GD_MSG_SLOT2 1ULL
#endif
#define GD_MSGSEND(t, k, s) do { static GMsgIC _mc; if (__builtin_expect((t) == (s), 1)) gd_msgsend(c, &_mc, (k), (s)); else GD_ICALL(t); } while (0)   /* k: 0 objc_msgSend, 1 Super, 2 Super2; s its import slot (gdyld header) */
void unsupported(CPU*c,uint64_t a);
void gd_die(const char*what,uint64_t a);
""" + lift_scalar.C_HELPERS + lift_neon.C_HELPERS                      # runtime contract; drivers define the 3 hooks

###############
# loads and stores
###############
LOADS = {"ldr": ("uint", None), "ldrb": ("uint8_t", None), "ldrh": ("uint16_t", None),
         "ldur": ("uint", None), "ldurb": ("uint8_t", None), "ldurh": ("uint16_t", None),
         "ldrsb": ("int8_t", "s"), "ldrsh": ("int16_t", "s"), "ldrsw": ("int32_t", "s"),
         "ldursb": ("int8_t", "s"), "ldursh": ("int16_t", "s"), "ldursw": ("int32_t", "s")}
STORES = {"str": "uint", "strb": "uint8_t", "strh": "uint16_t",
          "stur": "uint", "sturb": "uint8_t", "sturh": "uint16_t"}

###############
# per-instruction lifting
###############
def lift(ins: Any, fstarts: set, calls: set) -> str:
    """Return C statements for one instruction (no label). May raise NotImplementedError."""
    m = ins.mnemonic
    base_m = m.split(".")[0]
    ops = ins.operands
    def R(i: int) -> tuple: return reg_parts(ins.reg_name(ops[i].reg))

    if m == "stg" and not ins.writeback:                               # MTE tag store: x86 has no tags, data untouched
        return ";"
    if m in ("nop", "hint", "yield", "prfm", "prfum", "pacibsp", "autibsp", "isb", "pfm", "autia1716", "autib1716",
             "pacia1716", "pacib1716"):                                # hints and prefetches: no architectural effect
        return ";"
    if m == "wfe":                                                     # Arm lets it complete with no event: guest loops recheck
        return "__builtin_ia32_pause();"
    if m == "udf":                                                     # permanently undefined: SIGILL, as on arm64
        return "__builtin_trap();"
    if trap_kind(ins) == "sve":                                        # only behind a runtime SVE/SME test the x86 host answers "no"
        return 'gd_die("SVE/SME instruction `%s %s` (this x86-64 host has no SVE/SME) at", 0x%xULL); return;' % (
            m, ins.op_str, ins.address)
    if trap_kind(ins) == "sysreg":                                     # EL1 ID register, read only behind an env-only OpenSSL bit
        return 'gd_die("EL1 system register read `%s %s` (no EL0 value to give) at", 0x%xULL); return;' % (
            m, ins.op_str, ins.address)
    if m in ("dmb", "dsb"):                                           # guest threads run on host threads
        return "__atomic_thread_fence(__ATOMIC_SEQ_CST);"
    if base_m in lift_neon.MNEMONICS and (has_vector(ins) or lift_neon.scalar_form(ins, base_m)):
        return lift_neon.lift_neon(ins, base_m, ops)
    if not has_vector(ins) and base_m in lift_scalar.MNEMONICS:
        return lift_scalar.lift_scalar(ins, base_m, ops)
    if base_m == "mov" and len(ops) == 2 and ops[1].type == ARM64_OP_REG:
        dk, di, dw = R(0); sk, si, sw = R(1)
        return wr(dk, di, dw, rd(sk, si, dw))
    if base_m in ("mov", "movz") and ops[1].type == ARM64_OP_IMM:
        dk, di, dw = R(0)
        val = ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0)
        return wr(dk, di, dw, "0x%xULL" % (val & ((1 << dw) - 1)))
    if base_m == "movn":
        dk, di, dw = R(0)
        val = ~(ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0))
        return wr(dk, di, dw, "0x%xULL" % (val & ((1 << dw) - 1)))
    if base_m == "movk":
        dk, di, dw = R(0)
        sh = ops[1].shift.value if ops[1].shift.type else 0
        mask = ~(0xFFFF << sh) & ((1 << dw) - 1)
        cur = rd(dk, di, dw)
        return wr(dk, di, dw, "((%s & 0x%xULL) | 0x%xULL)" % (cur, mask, (ops[1].imm << sh)))

    if has_vector(ins) and base_m in SCALAR_FAMILIES:                  # e.g. cls v0.16b: no NEON case; never lift it as x registers
        raise NotImplementedError("vector form of " + base_m)
    if base_m in ("add", "sub", "adds", "subs", "cmp", "cmn", "adc", "sbc", "adcs", "sbcs", "neg", "negs"):
        return lift_addsub(ins, base_m, ops, R)
    if base_m in ("and", "orr", "eor", "ands", "tst", "bic", "orn", "eon", "mvn", "bics"):
        return lift_logic(ins, base_m, ops, R)
    if base_m in ("lsl", "lsr", "asr", "ror", "lslv", "lsrv", "asrv", "rorv"):
        return lift_shift(ins, base_m, ops, R)
    if base_m in ("sbfm", "ubfm", "bfm", "sbfiz", "sbfx", "ubfiz", "ubfx", "bfi", "bfc", "bfxil",
                  "sxtb", "sxth", "sxtw", "uxtb", "uxth", "extr"):
        return lift_bitfield(ins, base_m, ops, R)
    if base_m in ("mul", "madd", "msub", "mneg", "smull", "umull", "smulh", "umulh",
                  "smaddl", "umaddl", "smsubl", "umsubl", "udiv", "sdiv"):
        return lift_muldiv(ins, base_m, ops, R)
    if base_m in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
        return lift_csel(ins, base_m, ops, R)
    if base_m in ("clz", "rbit", "rev", "rev16", "rev32", "cls"):
        return lift_bitops(ins, base_m, ops, R)

    if base_m in LOADS: return lift_load(ins, base_m, ops)
    if base_m in STORES: return lift_store(ins, base_m, ops)
    if base_m in ("ldp", "ldpsw", "stp", "ldnp", "stnp"):               # ldnp/stnp: ldp/stp with a non-temporal hint
        return lift_pair(ins, {"ldnp": "ldp", "stnp": "stp"}.get(base_m, base_m), ops)

    if base_m == "adrp":
        dk, di, dw = R(0)
        return wr(dk, di, 64, "(0x%xULL + GUEST_BASE)" % ops[1].imm)
    if base_m == "adr":
        dk, di, dw = R(0)
        return wr(dk, di, 64, "(0x%xULL + GUEST_BASE)" % ops[1].imm)

    if base_m in ("fmov", "fcmp", "fcmpe", "scvtf", "ucvtf", "cnt", "uaddlv", "addv", "movi"):
        return lift_fp(ins, base_m, ops, R)

    raise NotImplementedError(base_m)

def lift_addsub(ins: Any, m: str, ops: list, R: Any) -> str:
    setf = m in ("adds", "subs", "cmp", "cmn", "adcs", "sbcs", "negs")
    is_sub = m in ("sub", "subs", "cmp", "neg", "negs", "sbc", "sbcs")
    cmp = m in ("cmp", "cmn")
    if cmp:
        dk, di, dw = ("zr", 31, reg_parts(ins.reg_name(ops[0].reg))[2]); ai = 0; bi = 1
    else:
        dk, di, dw = R(0); ai = 1; bi = 2
    if m in ("neg", "negs"):
        a = "0"; b = operand_val(ins, ops[1], dw)
    else:
        a = rd(*reg_parts(ins.reg_name(ops[ai].reg))[:2], dw) if ops[ai].type == ARM64_OP_REG else "0"
        if ops[ai].type == ARM64_OP_REG:
            ka, ia, _ = reg_parts(ins.reg_name(ops[ai].reg)); a = rd(ka, ia, dw)
        b = operand_val(ins, ops[bi], dw)
    cin = "c->CF" if m in ("adc", "sbc", "adcs", "sbcs") else "0"
    if is_sub:
        bb = "(~(uint64_t)(%s))" % b
        cin = "1" if m in ("sub", "subs", "cmp", "neg", "negs") else cin
    else:
        bb = "(uint64_t)(%s)" % b
    mask = (1 << dw) - 1
    out = []
    out.append("{ uint64_t _a=(uint64_t)(%s), _b=%s, _ci=%s;" % (a, bb, cin))
    out.append("  uint64_t _r=(_a + _b + _ci) & 0x%xULL;" % mask)
    if setf:
        out.append("  flags_add(c, %d, _a & 0x%xULL, _b & 0x%xULL, _ci);" % (dw, mask, mask))
    if not cmp:
        rise = dw == 64 and dk == "sp" and m == "add" and ops[ai].type == ARM64_OP_REG and reg_parts(ins.reg_name(ops[ai].reg))[0] == "sp" \
            and ops[bi].type == ARM64_OP_IMM                           # add sp, sp, #imm frees a frame: no sp publish needed
        out.append("  " + (wr(dk, di, dw, "_r").replace(" GD_SPW;", "") if rise else wr(dk, di, dw, "_r")))
    out.append("}")
    return "\n".join(out)

def operand_val(ins: Any, o: Any, w: int) -> str:
    if o.type == ARM64_OP_IMM:
        v = o.imm
        if o.shift.type == ARM64_SFT_LSL and o.shift.value: v = v << o.shift.value
        return "0x%xULL" % (v & ((1 << w) - 1))
    if o.ext:
        k, i, rw = reg_parts(ins.reg_name(o.reg))
        ew = {1: 8, 2: 16, 3: 32, 4: 64, 5: 8, 6: 16, 7: 32, 8: 64}.get(o.ext, w)
        signed = o.ext in (5, 6, 7, 8)
        raw = "c->X[%d]" % i if k == "x" else ("c->SP" if k == "sp" else "0")
        ct = "int%d_t" % ew if signed else "uint%d_t" % ew
        v = "((uint64_t)(%s)(%s))" % (ct, raw)
        if o.shift.value: v = "(%s << %d)" % (v, o.shift.value)
        return v
    return shifted_reg(ins, o, w)

def lift_logic(ins: Any, m: str, ops: list, R: Any) -> str:
    setf = m in ("ands", "tst", "bics")
    tst = m == "tst"
    if tst:
        dw = reg_parts(ins.reg_name(ops[0].reg))[2]; ai = 0; bi = 1; dk, di = ("zr", 31)
    else:
        dk, di, dw = R(0); ai = 1; bi = 2
    if m == "mvn":
        ka, ia, _ = reg_parts(ins.reg_name(ops[1].reg)) if ops[1].type == ARM64_OP_REG else ("zr", 31, dw)
        expr = "(~(%s))" % operand_val(ins, ops[1], dw)
        return wr(dk, di, dw, expr)
    ka, ia, _ = reg_parts(ins.reg_name(ops[ai].reg))
    a = rd(ka, ia, dw)
    b = operand_val(ins, ops[bi], dw)
    if m in ("bic", "bics"): b = "(~(%s))" % b
    if m == "orn": b = "(~(%s))" % b
    if m == "eon": b = "(~(%s))" % b
    op = {"and": "&", "ands": "&", "tst": "&", "bic": "&", "bics": "&",
          "orr": "|", "orn": "|", "eor": "^", "eon": "^"}[m]
    mask = (1 << dw) - 1
    expr = "(((uint64_t)(%s) %s (uint64_t)(%s)) & 0x%xULL)" % (a, op, b, mask)
    out = ["{ uint64_t _r=%s;" % expr]
    if setf:
        out.append("  c->NF=(_r>>%d)&1; c->ZF=(_r==0); c->CF=0; c->VF=0;" % (dw - 1))
    if not tst:
        out.append("  " + wr(dk, di, dw, "_r"))
    out.append("}")
    return "\n".join(out)

def lift_shift(ins: Any, m: str, ops: list, R: Any) -> str:
    dk, di, dw = R(0)
    ka, ia, _ = reg_parts(ins.reg_name(ops[1].reg)); a = rd(ka, ia, dw)
    base = m.rstrip("v")
    if ops[2].type == ARM64_OP_IMM:
        amt = "%d" % (ops[2].imm % dw)
    else:
        kc, ic, _ = reg_parts(ins.reg_name(ops[2].reg)); amt = "((%s) %% %d)" % (rd(kc, ic, dw), dw)
    if base == "lsl": expr = "((uint%d_t)(%s) << %s)" % (dw, a, amt)
    elif base == "lsr": expr = "((uint%d_t)(%s) >> %s)" % (dw, a, amt)
    elif base == "asr": expr = "((int%d_t)(%s) >> %s)" % (dw, a, amt)
    elif base == "ror": expr = "ror%d(%s, %s)" % (dw, a, amt)
    else: raise NotImplementedError(m)
    return wr(dk, di, dw, expr)

def lift_bitfield(ins: Any, m: str, ops: list, R: Any) -> str:
    dk, di, dw = R(0)
    if m == "bfc":
        keep = ((1 << dw) - 1) ^ (((1 << ops[2].imm) - 1) << ops[1].imm)
        return wr(dk, di, dw, "(%s & 0x%xULL)" % (rd(dk, di, dw), keep))
    ka, ia, _ = reg_parts(ins.reg_name(ops[1].reg)); a = rd(ka, ia, dw)
    if m in ("sxtb", "sxth", "sxtw", "uxtb", "uxth"):
        sw = {"sxtb": 8, "sxth": 16, "sxtw": 32, "uxtb": 8, "uxth": 16}[m]
        ct = ("int%d_t" % sw) if m[0] == "s" else ("uint%d_t" % sw)
        return wr(dk, di, dw, "(%s)(%s)" % (ct, a))
    if m == "extr":
        kb, ib, _ = reg_parts(ins.reg_name(ops[2].reg)); b = rd(kb, ib, dw)
        lsb = ops[3].imm
        return wr(dk, di, dw, "(((uint%d_t)(%s)<<%d) | ((uint%d_t)(%s)>>%d))" % (dw, a, dw - lsb, dw, b, lsb) if lsb else "(%s)" % b)
    if m in ("ubfx", "sbfx"):
        lsb = ops[2].imm; width = ops[3].imm
        sh = "(((uint%d_t)(%s)>>%d) & 0x%xULL)" % (dw, a, lsb, (1 << width) - 1)
        if m == "sbfx":
            return wr(dk, di, dw, "((int%d_t)(%s<<%d)>>%d)" % (dw, sh, dw - width, dw - width))
        return wr(dk, di, dw, sh)
    if m in ("ubfiz", "sbfiz"):
        lsb = ops[2].imm; width = ops[3].imm
        field = "((uint%d_t)(%s) & 0x%xULL)" % (dw, a, (1 << width) - 1)
        val = "((uint%d_t)%s << %d)" % (dw, field, lsb)
        if m == "sbfiz":
            sh = dw - width - lsb                                      # sign-extend from bit lsb+width-1
            return wr(dk, di, dw, "((int%d_t)(%s << %d) >> %d)" % (dw, val, sh, sh))
        return wr(dk, di, dw, val)
    if m in ("bfi", "bfxil", "bfm"):
        return lift_bfm(ins, m, ops, R, dk, di, dw, a)
    raise NotImplementedError(m)

def lift_bfm(ins: Any, m: str, ops: list, R: Any, dk: str, di: int, dw: int, a: str) -> str:
    cur = rd(dk, di, dw)
    if m == "bfi":
        lsb = ops[2].imm; width = ops[3].imm
        field = "(((uint%d_t)(%s) & 0x%xULL) << %d)" % (dw, a, (1 << width) - 1, lsb)
        keep = ~(((1 << width) - 1) << lsb) & ((1 << dw) - 1)
        return wr(dk, di, dw, "((%s & 0x%xULL) | %s)" % (cur, keep, field))
    if m == "bfxil":
        lsb = ops[2].imm; width = ops[3].imm
        field = "(((uint%d_t)(%s) >> %d) & 0x%xULL)" % (dw, a, lsb, (1 << width) - 1)
        keep = ~((1 << width) - 1) & ((1 << dw) - 1)
        return wr(dk, di, dw, "((%s & 0x%xULL) | %s)" % (cur, keep, field))
    raise NotImplementedError(m)

def lift_muldiv(ins: Any, m: str, ops: list, R: Any) -> str:
    dk, di, dw = R(0)
    if m in ("mul", "mneg"):
        ka, ia, _ = R(1); kb, ib, _ = R(2)
        e = "((uint%d_t)(%s) * (uint%d_t)(%s))" % (dw, rd(ka, ia, dw), dw, rd(kb, ib, dw))
        return wr(dk, di, dw, ("-" + e) if m == "mneg" else e)
    if m in ("madd", "msub"):
        ka, ia, _ = R(1); kb, ib, _ = R(2); kc, ic, _ = R(3)
        mul = "((uint%d_t)(%s) * (uint%d_t)(%s))" % (dw, rd(ka, ia, dw), dw, rd(kb, ib, dw))
        op = "-" if m == "msub" else "+"
        return wr(dk, di, dw, "((uint%d_t)(%s) %s %s)" % (dw, rd(kc, ic, dw), op, mul))
    if m in ("smulh", "umulh"):
        ka, ia, _ = R(1); kb, ib, _ = R(2)
        ct = "__int128" if m == "smulh" else "unsigned __int128"
        cc = "int64_t" if m == "smulh" else "uint64_t"
        return wr(dk, di, 64, "(uint64_t)(((%s)(%s)%s * (%s)(%s)%s) >> 64)" % (ct, cc, rd(ka, ia, 64), ct, cc, rd(kb, ib, 64)))
    if m in ("smull", "umull", "smaddl", "umaddl", "smsubl", "umsubl"):
        ka, ia, _ = R(1); kb, ib, _ = R(2)
        ct = "int64_t" if m[0] == "s" else "uint64_t"
        st = "int32_t" if m[0] == "s" else "uint32_t"
        mul = "((%s)(%s)(%s) * (%s)(%s)(%s))" % (ct, st, rd(ka, ia, 32), ct, st, rd(kb, ib, 32))
        if m in ("smull", "umull"): return wr(dk, di, 64, mul)
        kc, ic, _ = R(3); op = "-" if "msub" in m else "+"
        return wr(dk, di, 64, "((%s)%s %s %s)" % (ct, rd(kc, ic, 64), op, mul))
    if m in ("udiv", "sdiv"):
        ka, ia, _ = R(1); kb, ib, _ = R(2)
        a = rd(ka, ia, dw); b = rd(kb, ib, dw)
        if m == "udiv":
            return wr(dk, di, dw, "((uint%d_t)(%s)==0 ? 0 : (uint%d_t)(%s) / (uint%d_t)(%s))" % (dw, b, dw, a, dw, b))
        return wr(dk, di, dw, "((int%d_t)(%s)==0 ? 0 : div_s%d((int%d_t)(%s),(int%d_t)(%s)))" % (dw, b, dw, dw, a, dw, b))
    raise NotImplementedError(m)

def lift_csel(ins: Any, m: str, ops: list, R: Any) -> str:
    dk, di, dw = R(0)
    cc = CC[ins.cc]
    if m in ("cset", "csetm"):
        val = "1" if m == "cset" else ("0xffffffffULL" if dw == 32 else "0xffffffffffffffffULL")
        return wr(dk, di, dw, "(%s ? %s : 0)" % (cc, val))
    ka, ia, _ = R(1); a = rd(ka, ia, dw)
    if m in ("cinc", "cinv", "cneg"):
        t = {"cinc": "((%s)+1)", "cinv": "(~(%s))", "cneg": "(-(%s))"}[m] % a
        return wr(dk, di, dw, "(%s ? %s : %s)" % (CC[ins.cc], t, a))   # cond ? op(Xn) : Xn
    kb, ib, _ = R(2); b = rd(kb, ib, dw)
    if m == "csel": tb = b
    elif m == "csinc": tb = "((%s)+1)" % b
    elif m == "csinv": tb = "(~(%s))" % b
    elif m == "csneg": tb = "(-(%s))" % b
    else: raise NotImplementedError(m)
    return wr(dk, di, dw, "(%s ? (%s) : (%s))" % (cc, a, tb))

def lift_bitops(ins: Any, m: str, ops: list, R: Any) -> str:
    dk, di, dw = R(0); ka, ia, _ = R(1); a = rd(ka, ia, dw)
    if m == "clz": return wr(dk, di, dw, "clz%d(%s)" % (dw, a))
    if m == "rbit": return wr(dk, di, dw, "rbit%d(%s)" % (dw, a))
    if m == "rev": return wr(dk, di, dw, "rev%d(%s)" % (dw, a))
    if m == "rev16": return wr(dk, di, dw, "rev16_%d(%s)" % (dw, a))
    if m == "rev32": return wr(dk, di, dw, "rev32_64(%s)" % a)
    if m == "cls": return wr(dk, di, dw, "cls%d(%s)" % (dw, a))
    raise NotImplementedError(m)

def lift_load(ins: Any, m: str, ops: list) -> str:
    cty, sign = LOADS[m]
    dk, di, dw = reg_parts(ins.reg_name(ops[0].reg))
    post = ops[2].imm if len(ops) > 2 and ops[2].type == ARM64_OP_IMM else None
    if ops[1].type == ARM64_OP_IMM:                                    # literal: capstone gives the absolute vmaddr
        addr, pre, postwb = "(0x%xULL + GUEST_BASE)" % ops[1].imm, "", ""
    else:
        addr, pre, postwb = mem_addr(ins, ops[1], post)
    out = []
    if pre: out.append(pre)
    if dk in SIMD:
        out.append(simd_load(di, dw, addr))
    else:
        if cty == "uint": cty = "uint%d_t" % dw
        load = "(*(%s*)(%s))" % (cty, addr)
        val = (("(uint64_t)(int64_t)(%s)" if dw == 64 else "(uint32_t)(int32_t)(%s)") % load) if sign == "s" else load
        out.append(wr(dk, di, dw, val))
    if postwb: out.append(postwb)
    return " ".join(out)

def lift_store(ins: Any, m: str, ops: list) -> str:
    cty = STORES[m]
    sk, si, sw = reg_parts(ins.reg_name(ops[0].reg))
    post = ops[2].imm if len(ops) > 2 and ops[2].type == ARM64_OP_IMM else None
    addr, pre, postwb = mem_addr(ins, ops[1], post)
    out = []
    if pre: out.append(pre)
    if sk in SIMD:
        out.append(simd_store(si, sw, addr))
    else:
        if cty == "uint": cty = "uint%d_t" % sw
        out.append("*(%s*)(%s) = (%s)(%s);" % (cty, addr, cty, rd(sk, si, sw)))
    if postwb: out.append(postwb)
    return " ".join(out)

def lift_pair(ins: Any, m: str, ops: list) -> str:
    r1k, r1i, w = reg_parts(ins.reg_name(ops[0].reg))
    r2k, r2i, _ = reg_parts(ins.reg_name(ops[1].reg))
    memop = ops[2]
    post = ops[3].imm if len(ops) > 3 and ops[3].type == ARM64_OP_IMM else None
    addr, pre, postwb = mem_addr(ins, memop, post)
    sz = w // 8
    out = ([pre] if pre else []) + ["{ uint64_t _ad = %s;" % addr]    # base may also be a dest; capture once (after an sp pre-index)
    ad = "_ad"
    if r1k in SIMD:
        out.append(simd_store(r1i, w, ad) if m == "stp" else simd_load(r1i, w, ad))
        out.append(simd_store(r2i, w, "(%s + %d)" % (ad, sz)) if m == "stp" else simd_load(r2i, w, "(%s + %d)" % (ad, sz)))
    elif m == "stp":
        cty = "uint%d_t" % w
        out.append("*(%s*)(%s) = (%s)(%s);" % (cty, ad, cty, rd(r1k, r1i, w)))
        out.append("*(%s*)(%s + %d) = (%s)(%s);" % (cty, ad, sz, cty, rd(r2k, r2i, w)))
    elif m == "ldpsw":                                                # two signed 32-bit words -> 64-bit
        v1 = "(*(uint32_t*)(%s))" % ad; v2 = "(*(uint32_t*)(%s + 4))" % ad
        out.append(wr(r1k, r1i, 64, "(uint64_t)(int64_t)(int32_t)%s" % v1))
        out.append(wr(r2k, r2i, 64, "(uint64_t)(int64_t)(int32_t)%s" % v2))
    else:
        cty = "uint%d_t" % w
        v1 = "(*(%s*)(%s))" % (cty, ad); v2 = "(*(%s*)(%s + %d))" % (cty, ad, sz)
        out.append(wr(r1k, r1i, w, v1)); out.append(wr(r2k, r2i, w, v2))
    if postwb: out.append(postwb)
    out.append("}")
    return " ".join(out)

def lift_fp(ins: Any, m: str, ops: list, R: Any) -> str:
    """Minimal FP/NEON: the popcount idiom, zeroing, int<->float, basic float ALU."""
    if m == "movi":                                                    # scalar movi d<n>, #imm64 (byte-mask immediate)
        k, i, w = R(0)
        return "c->V[%d].u64[0]=0x%xULL; c->V[%d].u64[1]=0;" % (i, ops[1].imm & (2 ** 64 - 1), i)
    if m == "cnt":                                                     # per-byte popcount, 8B
        k, i, w = R(0); ks, isrc, _ = R(1)
        return ("for(int _j=0;_j<8;_j++) c->V[%d].u8[_j]=__builtin_popcount(c->V[%d].u8[_j]);" % (i, isrc))
    if m in ("uaddlv", "addv"):                                        # horizontal add of 8 bytes -> H
        kd, idv, _ = R(0); ks, isrc, _ = R(1)
        return ("{ uint32_t _s=0; for(int _j=0;_j<8;_j++) _s+=c->V[%d].u8[_j]; "
                "c->V[%d].u64[0]=_s; c->V[%d].u64[1]=0; }" % (isrc, idv, idv))
    if m == "fmov":
        kd, idv, wd = R(0)
        if ops[1].type == ARM64_OP_FP:
            return "c->V[%d].f64[0]=%r; c->V[%d].u64[1]=0;" % (idv, float(ops[1].fp), idv) if kd == "d" else \
                   "c->V[%d].f32[0]=%r; c->V[%d].u32[1]=0; c->V[%d].u64[1]=0;" % (idv, float(ops[1].fp), idv, idv)
        ks, isrc, ws = R(1)
        if kd in "dsq" and ks == "x":                                  # gpr -> fpr
            fld = "u64[0]" if kd == "d" else "u32[0]"
            return "c->V[%d].%s = (uint%d_t)%s; c->V[%d].u64[1]=0;" % (idv, fld, 64 if kd == "d" else 32, rd(ks, isrc, 64 if kd == "d" else 32), idv) + (" c->V[%d].u32[1]=0;" % idv if kd == "s" else "")
        if kd == "x" and ks in "dsq":                                  # fpr -> gpr
            fld = "u64[0]" if ks == "d" else "u32[0]"
            return wr(kd, idv, 64 if kd == "x" else 32, "c->V[%d].%s" % (isrc, fld))
        if kd in "dsq" and ks in "dsq":
            return "c->V[%d]=c->V[%d];" % (idv, isrc)
    if m in ("scvtf", "ucvtf"):
        kd, idv, _ = R(0); ks, isrc, ws = R(1)
        src = rd(ks, isrc, ws) if ks in ("x", "sp", "zr") else "c->V[%d].%s" % (isrc, {16: "u16[0]", 32: "u32[0]", 64: "u64[0]"}[ws])
        if kd == "h":
            fb = ops[2].imm if len(ops) == 3 else 0
            return "c->V[%d].u64[0]=(uint64_t)s_i2h((uint64_t)(%s), %d, %d, %d); c->V[%d].u64[1]=0;" % (idv, src, ws, int(m == "ucvtf"), fb, idv)
        if ks == "h": raise NotImplementedError("fp16 src " + m)
        fld = "f64[0]" if kd == "d" else "f32[0]"
        ct = ("int%d_t" % ws) if m == "scvtf" else ("uint%d_t" % ws)
        clr = " c->V[%d].u32[1]=0; c->V[%d].u64[1]=0;" % (idv, idv) if kd == "s" else " c->V[%d].u64[1]=0;" % idv
        fbits = " / %r" % float(2 ** ops[2].imm) if len(ops) == 3 else ""  # fixed-point: exact power-of-two scale after one rounding
        return "c->V[%d].%s = (%s)(%s)(%s)%s;" % (idv, fld, "double" if kd == "d" else "float", ct, src, fbits) + clr
    if m in ("fcmp", "fcmpe"):
        ka, ia, _ = R(0)
        if ka == "h":
            a = "s_tf16(c->V[%d].u16[0])" % ia
            b = "0.0" if ops[1].type == ARM64_OP_FP else "s_tf16(c->V[%d].u16[0])" % reg_parts(ins.reg_name(ops[1].reg))[1]
            return ("{ double _x=%s,_y=%s; c->NF=(_x<_y); c->ZF=(_x==_y); c->CF=(_x>=_y||_x!=_x||_y!=_y); c->VF=(_x!=_x||_y!=_y); }" % (a, b))
        fld = "f64[0]" if ka == "d" else "f32[0]"
        b = "0.0" if ops[1].type == ARM64_OP_FP else "c->V[%d].%s" % (reg_parts(ins.reg_name(ops[1].reg))[1], fld)
        a = "c->V[%d].%s" % (ia, fld)
        return ("{ double _x=%s,_y=%s; c->NF=(_x<_y); c->ZF=(_x==_y); c->CF=(_x>=_y||_x!=_x||_y!=_y); c->VF=(_x!=_x||_y!=_y); }" % (a, b))
    raise NotImplementedError("fp:" + m)

def trap_kind(ins: Any) -> str:
    """'data', 'udf', 'sve' (SVE/SME: z/p/za registers anywhere in the operands, or SVE-only ops), 'sysreg' (mrs of an EL1 ID register) or '' for one instruction."""
    if ins.mnemonic == DATA_MNEMONIC: return "data"
    if ins.mnemonic == "udf": return "udf"
    if ins.mnemonic == "mrs" and re.search(r"\b(midr|mpidr|revidr|id_[a-z0-9_]+)_el1\b", ins.op_str): return "sysreg"
    return "sve" if ins.mnemonic in SVE_ONLY or SVE_REG.search(ins.op_str) else ""

###############
# function assembly
###############
def flag_capture(ins: Any) -> tuple[str, int, str] | None:
    """(kind, width, C statements saving the setter's source operands into gf_a/gf_b or gf_fa/gf_fb before it runs) for a compare-like NZCV setter FUSED can rewrite readers of, else None."""
    k = FUSE_SETTER.get(ins.mnemonic)
    if k is None or has_vector(ins): return None
    kind, i = k
    ops = ins.operands
    if kind == "fp":
        ka, ia, wa = reg_parts(ins.reg_name(ops[0].reg))
        if ka not in ("d", "s"): return None                           # half precision: not fused
        fld = "f64[0]" if ka == "d" else "f32[0]"
        b = "0.0" if ops[1].type == ARM64_OP_FP else "c->V[%d].%s" % (reg_parts(ins.reg_name(ops[1].reg))[1], fld)
        return ("fp", 64, "gf_fa=(double)c->V[%d].%s; gf_fb=(double)(%s);" % (ia, fld, b))
    w = reg_parts(ins.reg_name(ops[0].reg))[2]
    if i >= 0 and ops[i].type != ARM64_OP_REG: return None
    a = "0" if i < 0 else rd(*reg_parts(ins.reg_name(ops[i].reg))[:2], w)
    return (kind, w, "gf_a=(uint64_t)(%s); gf_b=(uint64_t)(%s);" % (a, operand_val(ins, ops[i + 1 if i >= 0 else 1], w)))

def fuse_reader(text: str, cc: int, state: tuple | None) -> str:
    """Reader text with its condition CC[cc] rewritten from the captured compare operands (state: flag_capture's kind and width), else unchanged."""
    if state is None or cc not in FUSED[state[0]] or CC.get(cc, "") not in text: return text
    expr = FUSED[state[0]][cc].replace("(U)", "(uint%d_t)" % state[1]).replace("(S)", "(int%d_t)" % state[1])
    return text.replace(CC[cc], "(%s)" % expr)

def loop_heads(edges: list, insns: list, addrs: set, fstarts: set) -> set[int]:
    """Instruction indexes that get a GD_LOOP barrier: every target of an edge that does not go forward (every cycle has one), and the entry when a direct tail call leaves the function (clang may turn a tail call that inlining makes self-recursive into a loop). Without it -O2 keeps a polled guest word in a register or sinks a loop's stores past it (spin-waits, relaxed atomics, setjmp-volatile locals)."""
    back = {s for n, (succ, _c) in enumerate(edges) for s in succ if s <= n}
    tails = any((i.mnemonic in BRANCH_IMM or i.mnemonic.startswith(("b.", "bc."))) and i.operands and i.operands[-1].type == ARM64_OP_IMM
                and i.operands[-1].imm not in addrs and i.operands[-1].imm in fstarts for i in insns)
    return back | ({0} if tails else set())

def exit_to(tgt: int, addrs: set, fstarts: set) -> str:
    """C statement leaving through a direct branch: goto inside the function, else a tail call (a function start or extern_stub)."""
    if tgt in addrs: return "goto L_%x;" % tgt
    if tgt in fstarts: return "GD_SPILLD%x func_%x(c); %s" % (tgt, tgt, TAIL)
    return "%sextern_stub(c, 0x%xULL); %s" % (SPILL, tgt, TAIL)

def icall_of(msgk: int | None) -> str:
    """The inline-cached call of _t: GD_MSGSEND (the site's own objc_msgSend cache) when the target is bound to the objc_msgSend family member msgk, else GD_ICALL."""
    return "GD_ICALL(_t);" if msgk is None else "GD_MSGSEND(_t, %d, GD_MSG_SLOT%d);" % (msgk, msgk)

def got_call(got: int, ret: int | None, msgk: int | None = None) -> str:
    """Call through an import stub's GOT slot (x16 = target, as the stub's adrp/ldr/br leaves it) via the site's inline cache, or, when gdyld defines GDL_<got> (the slot is bound to a LEAF_DIRECT import) and the slot still holds that import, the host function itself; ret: the return address of a bl, None for a tail call; msgk: the GOT is bound to that objc_msgSend family member (icall_of)."""
    lr = "c->X[30] = 0x%xULL + GUEST_BASE; " % ret if ret is not None else ""
    leaf = "\n#ifdef GDL_%x\nGDL_%x\n#endif\n" % (got, got) if msgk is None else ""   # gdyld: the slot's leaf import, inline
    head = "{ uint64_t _t = *(volatile uint64_t*)(0x%xULL + GUEST_BASE); c->X[16] = _t; %s%s%s%s" % (got, lr, SPILL, leaf, icall_of(msgk))
    return head + (" } GD_RC(0x%xULL)%s" % (ret, RELOAD) if ret is not None else " %s }" % TAIL)

def got_load(insns: list, k: int, reg: str, joins: set) -> int | None:
    """vmaddr of the memory word reg holds just before insns[k] when it was loaded by `ldr reg, [base, #off]` from a constant base (an adrp GOT page, as objc_msgSend$sel stubs do), else None."""
    j = find_def(insns, k, reg, joins)
    if j is None or insns[j].mnemonic != "ldr" or len(insns[j].operands) != 2 or insns[j].operands[1].type != ARM64_OP_MEM: return None
    if insns[j].reg_name(insns[j].operands[0].reg)[0] != "x": return None
    m = insns[j].operands[1].mem
    if m.index or insns[j].writeback: return None
    base = const_val(insns, j, xname(insns[j].reg_name(m.base)), joins)
    return None if base is None else base + m.disp

def nan_groups(body: list[tuple[int, str]], insns: list, joins: set) -> tuple[list[tuple[int, str]], set[int]]:
    """(body, V registers snapshotted) with each run of 2+ consecutive vector FP ops of one element width (lift_neon FAST: add, sub, mul, div, fmla, fmls; no other path enters after its first) checked once: the ops run without their per-op NaN check, then one test, at the run's width, of every V register the run wrote; a NaN lane there re-runs the whole run from a snapshot of those registers through the per-op exact path. Exact: these ops turn a NaN operand lane into a NaN result lane of the same width, so when no written register ends with a NaN lane, no value the run's final state depends on was NaN, and non-NaN IEEE results are the same on x86-64 and AArch64; NaNs in values the run overwrote are not architectural (FPSR is not modelled on either path). One width per run: a NaN read at the other width can be a finite number (its high word as a float, or two floats as a double), so the final test would miss it."""
    code = {n: k for k, (n, t) in enumerate(body) if n >= 0 and NAN_OP.match(t.strip()) and len(NAN_CHK.findall(t)) == 1}
    wid = {n: 64 if "_m=_r.vf64" in body[k][1] else 32 for n, k in code.items()}
    runs: list[list[int]] = []
    cur: list[int] = []
    for n in sorted(code):
        if cur and n == cur[-1] + 1 and code[n] == code[cur[-1]] + 2 and wid[n] == wid[cur[-1]] and insns[n].address not in joins:
            cur.append(n)
        else: runs.append(cur); cur = [n]
    runs.append(cur)
    out, saved = list(body), set()
    for run in (r for r in runs if len(r) > 1):
        texts = [body[code[n]][1].strip() for n in run]
        dst = sorted({int(m.group(1)) for t in texts if (m := NAN_OP.match(t))})
        saved |= set(dst)
        fast = [NAN_CHK.sub("", t) for t in texts]
        vi, vf, vt, mm = ("gv4i", "gv4f", "vf32", "ps") if wid[run[0]] == 32 else ("gv2l", "gv2d", "vf64", "pd")
        test = "|".join("(%s)(c->V[%d].%s!=c->V[%d].%s)" % (vi, r, vt, r, vt) for r in dst)
        fast[0] = "".join("gs_%d=c->V[%d]; " % (r, r) for r in dst) + fast[0]
        fast[-1] += " { %s _gm=%s; if (__builtin_expect(__builtin_ia32_movmsk%s((%s)_gm)!=0, 0)) { %s%s } }" % (
            vi, test, mm, vf, "".join("c->V[%d]=gs_%d; " % (r, r) for r in dst), " ".join(texts))
        for n, t in zip(run, fast): out[code[n]] = (n, "  " + t)
    return out, saved

def darwin_self_read(insns: list, n: int, joins: set) -> tuple[int, int] | None:
    """(pointer register, loaded register) of a Darwin TSD slot-zero load with no entry into its interior."""
    if n + 2 >= len(insns): return None
    first, mask, load = insns[n:n+3]
    if mask.address != first.address + 4 or load.address != first.address + 8: return None
    if mask.address in joins or load.address in joins: return None
    word = int.from_bytes(first.bytes, "little")
    rd_index = word & 31
    if word & ~31 != 0xd53bd060 or rd_index == 31: return None
    pair = rd_index << 5 | rd_index
    if int.from_bytes(mask.bytes, "little") != 0x927df000 | pair: return None
    word = int.from_bytes(load.bytes, "little")
    if word & ~31 != 0xf9400000 | rd_index << 5 or word & 31 == 31: return None
    return rd_index, word & 31

def lift_function(insns: list, fstarts: set, cname: str, resume: list | None = None,
                  read: Any = None, inside: bool = True, regs: bool = True, stubs: dict | None = None,
                  ic: bool = False, msg: dict | None = None, abi: bool = False, noret: frozenset = frozenset()) -> tuple[str, list, set, str]:
    """lift_function_x without the flag facts."""
    return lift_function_x(insns, fstarts, cname, resume, read, inside, regs, stubs, ic, msg, abi, noret)[:4]

def lift_function_x(insns: list, fstarts: set, cname: str, resume: list | None = None,
                    read: Any = None, inside: bool = True, regs: bool = True, stubs: dict | None = None,
                    ic: bool = False, msg: dict | None = None, abi: bool = False,
                    noret: frozenset = frozenset(), refs: list | None = None, rejoin: frozenset = frozenset()) -> tuple[str, list, set, str, dict | None]:
    """Lift a whole function -> (c_source, unsupported_list, call_targets, kind, flag_facts: where NZCV values cross calls, returns and entries, None when unknown); with `resume` it takes int gd_entry. Only words reached from the entry and resume points are lifted; read(vmaddr, n) -> bytes decodes jump tables (read(vmaddr, n, True) -> relocated 8-byte words, label tables); inside=False is the caller's proof that no code pointer into this function's interior exists (see reach); regs keeps guest registers in C locals (localize); ic: indirect calls and calls/tail calls into import stubs (stubs: stub vmaddr -> GOT vmaddr) go through a per-site inline cache (GD_ICALL) instead of dispatch / extern_stub; msg (GOT vmaddr -> objc_msgSend family member, with ic): calls through those GOT words (import stubs, objc_msgSend$sel stubs' ldr/br) get a per-site send cache (GD_MSGSEND); abi: localize's (the AAPCS64 register contract; each direct, stub and GOT-loaded call or tail call is a localize site); noret: function starts that never return (abi_check); refs: the [lo, hi) ranges a code pointer may hold that meet this function (gdyld pointer_refs): a label table's word may be rewritten to one (see reach), so its exact ones are br targets and gd_ijump cases, and a label table's case goes to its label only while the word still holds it."""
    msg = msg if ic and msg else {}
    body = []                                                          # (instruction index or -1, C text)
    unsupported = []
    calls = set()
    has_extern = False
    has_indirect = False
    ijump = False
    addrs = {i.address for i in insns}
    gots = stubs if ic and stubs else {}
    sites = {}                                                         # localize sites
    icall = "GD_ICALL(_t);" if ic else "dispatch(c, _t);"
    reached, brs, fallback = reach(insns, [insns[0].address] + list(resume or []), read, inside, refs)
    joins = jump_edges(insns) | set(resume or []) | {t for _k, ts in brs.values() for t in ts}   # where another path may enter
    call_joins = joins | {i.address + 4 for i in insns if i.mnemonic in ("bl", "blr")}
    self_end = -1
    fz, fused = None, False                                            # flag_capture state reaching this instruction on its one path
    pos = {ins.address: n for n, ins in enumerate(insns)}
    jtab = {} if fallback else {jl: (pos[a], tg) for a, (kd, tg) in brs.items() if kd in ("table", "label")
                                 for jl in [table_load(insns, pos[a], joins)] if jl is not None}   # table load -> (its br, targets)
    jbr = {kb: tg for kb, tg in jtab.values()}
    first: dict[tuple[tuple[int, ...], str], int] = {}                  # a threaded interpreter's computed gotos: every handler's br over one table
    for kb in sorted(jbr): first.setdefault((tuple(jbr[kb]), insns[kb].op_str), kb)
    shared = {kb: first[(tuple(tg), insns[kb].op_str)] for kb, tg in jbr.items() if first[(tuple(tg), insns[kb].op_str)] != kb}   # br -> the first br
                                                                       # with its targets and register: one switch, not a label's phis per br
    for n, ins in enumerate(insns):
        if ins.address not in reached:                                 # never reached by control flow: data, not lifted
            if n == 0 or insns[n - 1].address in reached:
                body.append((-1, "/* 0x%x: not reached from the entry: data */" % ins.address))
            fz = None; continue
        body.append((n, "L_%x:" % ins.address))
        if ins.mnemonic == DATA_MNEMONIC:                              # undecodable word reached by control flow
            body.append((n, "  unsupported(c, 0x%xULL); return; /* data %s */" % (ins.address, ins.op_str))); fz = None; continue
        bm = ins.mnemonic.split(".")[0]
        if fallback or ins.address in joins: fz = None
        k0 = len(body)
        cap = None if fallback else flag_capture(ins)
        if cap: body.append((n, "  " + cap[2])); fused = True
        if n in jtab:                                                  # the table index, before the load may overwrite it: its br
                                                                       # switches on it (a table read_vm read is never written)
            k, i, w = reg_parts(ins.reg_name(ins.operands[1].mem.index)); body.append((n, "  gd_jx = %s;" % rd(k, i, w)))
        try:
            if n <= self_end:
                body.append((n, "  ;"))
            elif bm == "mrs" and not fallback and (slots := darwin_self_read(insns, n, joins)) is not None:
                # Darwin stores pthread_self in TSD slot zero, addressed through GS on Intel.
                base, slot = slots                                     # a base that survives the load: tsd[] inside the host's pthread
                body.append((n, '  { uint64_t _self; __asm__ volatile("movq %%gs:0,%0" : "=r"(_self) :: "memory"); '
                             + ("" if base == slot else 'if (*(uint64_t*)(_self + 224) != _self) gd_die("unknown Intel thread data layout at", 0x%xULL); '
                                % ins.address + wr("x", base, 64, "_self + 224") + " ")
                             + wr("x", slot, 64, "_self") + ' }'))
                self_end = n + 2
            elif bm == "ret":
                body.append((n, "  return;"))
            elif ins.mnemonic == "b" and ins.operands and ins.operands[0].type == ARM64_OP_IMM:
                tgt = ins.operands[0].imm
                if tgt in fstarts and tgt not in addrs: calls.add(tgt); sites[n] = ("d", tgt)
                if tgt not in addrs and tgt not in fstarts: has_extern = True
                if tgt in gots and tgt not in addrs and tgt not in fstarts: sites[n] = ("g", gots[tgt])
                body.append((n, "  " + (got_call(gots[tgt], None, msg.get(gots[tgt])) if tgt in gots and tgt not in addrs and tgt not in fstarts
                                        else exit_to(tgt, addrs, fstarts))))
            elif ins.mnemonic.startswith(("b.", "bc.")) and ins.operands:  # bc.cond (FEAT_HBC) branches like b.cond
                tgt = ins.operands[0].imm
                if tgt in fstarts and tgt not in addrs: calls.add(tgt); sites[n] = ("d", tgt)
                if tgt not in addrs and tgt not in fstarts: has_extern = True
                body.append((n, "  if (%s) { %s }" % (CC[ins.cc], exit_to(tgt, addrs, fstarts))))
            elif bm in ("cbz", "cbnz"):
                k, i, w = reg_parts(ins.reg_name(ins.operands[0].reg)); tgt = ins.operands[1].imm
                test = "==0" if bm == "cbz" else "!=0"
                if tgt in fstarts and tgt not in addrs: calls.add(tgt); sites[n] = ("d", tgt)
                body.append((n, "  if ((%s) %s) { %s }" % (rd(k, i, w), test, exit_to(tgt, addrs, fstarts))))
            elif bm in ("tbz", "tbnz"):
                k, i, w = reg_parts(ins.reg_name(ins.operands[0].reg)); bit = ins.operands[1].imm; tgt = ins.operands[2].imm
                test = "==0" if bm == "tbz" else "!=0"
                if tgt in fstarts and tgt not in addrs: calls.add(tgt); sites[n] = ("d", tgt)
                body.append((n, "  if (((%s >> %d) & 1) %s) { %s }" % (rd(k, i, 64), bit, test, exit_to(tgt, addrs, fstarts))))
            elif bm == "bl":
                tgt = ins.operands[0].imm
                lr = "c->X[30] = 0x%xULL + GUEST_BASE; " % (ins.address + 4)   # guest return address: frame records + unwinder
                rc = " GD_RC(0x%xULL)%s" % (ins.address + 4, RELOAD)  # unw: the guest returned past this call site
                if tgt in fstarts:
                    calls.add(tgt); sites[n] = ("d", tgt); body.append((n, "  %sGD_SPILLD%x func_%x(c);%s" % (lr, tgt, tgt, rc)))
                elif tgt in gots:
                    has_extern = True; sites[n] = ("g", gots[tgt]); body.append((n, "  " + got_call(gots[tgt], ins.address + 4, msg.get(gots[tgt]))))
                else:
                    has_extern = True; body.append((n, "  %s%sextern_stub(c, 0x%xULL);%s" % (lr, SPILL, tgt, rc)))
            elif bm == "blr":
                has_indirect = True
                k, i, w = reg_parts(ins.reg_name(ins.operands[0].reg))
                g = got_load(insns, n, xname(ins.reg_name(ins.operands[0].reg)), joins)
                mk = msg.get(g) if msg else None
                target = const_val(insns, n, xname(ins.reg_name(ins.operands[0].reg)), call_joins)
                sites[n] = ("d", target) if target in fstarts else ("g", g) if g is not None else ("i", 0)
                body.append((n, "  { uint64_t _t = %s; c->X[30] = 0x%xULL + GUEST_BASE; %s%s } GD_RC(0x%xULL)%s" % (
                    rd(k, i, 64), ins.address + 4, SPILL, icall if mk is None else icall_of(mk), ins.address + 4, RELOAD)))
            elif n in shared:                                          # gd_jx and the register hold what the first br switches on
                body.append((n, "  goto L_%x;" % insns[shared[n]].address))
            elif bm == "br":                                           # inside the function: jump table; else tail call
                has_indirect = True; ijump = True
                k, i, w = reg_parts(ins.reg_name(ins.operands[0].reg))
                g = got_load(insns, n, xname(ins.reg_name(ins.operands[0].reg)), joins)
                mk = msg.get(g) if msg else None
                if g is not None: sites[n] = ("g", g)
                elif brs.get(ins.address, ("undecoded", ()))[0] not in ("table", "const"):
                    target = const_val(insns, n, xname(ins.reg_name(ins.operands[0].reg)), call_joins)
                    sites[n] = ("d", target) if target in fstarts else ("i", 0)
                chk = n in jbr and brs[ins.address][0] == "label"                                                       # a word that may be rewritten: its label while it holds it
                arm = "case %d: if (_t == 0x%xULL + GUEST_BASE) goto L_%x ; break;" if chk else "case %d: goto L_%x ;"  # else gd_ijump
                dense = "" if n not in jbr else " switch (gd_jx) { %s default: break; }" % " ".join(
                    arm % ((j, t, t) if chk else (j, t)) for j, t in enumerate(jbr[n]))                                 # spaced: not a place_edge_spills edge
                body.append((n, "  { uint64_t _t = %s;%s if (_t - (0x%xULL + GUEST_BASE) < 0x%xULL) { gd_t = _t - GUEST_BASE; goto gd_ijump; }"
                                " %s%s %s }" % (rd(k, i, 64), dense, insns[0].address, insns[-1].address + 4 - insns[0].address, SPILL,
                                                icall if mk is None else icall_of(mk), TAIL)))
            else:
                body.append((n, "  " + lift(ins, fstarts, calls).replace("\n", "\n  ")))
        except NotImplementedError as e:
            unsupported.append((ins.address, ins.mnemonic, str(e)))
            body.append((n, "  unsupported(c, 0x%xULL); /* %s %s */" % (ins.address, ins.mnemonic, ins.op_str))); cap = fz = None
        except (IndexError, KeyError, ValueError, TypeError) as e:     # operand shape the lifter has no case for
            unsupported.append((ins.address, ins.mnemonic, "shape:%s:%s" % (type(e).__name__, e)))
            body.append((n, "  unsupported(c, 0x%xULL); /* %s %s */" % (ins.address, ins.mnemonic, ins.op_str))); cap = fz = None
        if fz is not None and ins.cc and not cap:                      # a reader of the captured compare's flags
            body[k0:] = [(i, fuse_reader(t, ins.cc, fz)) for i, t in body[k0:]]
        written = bm in ("bl", "blr") or FLAG_WRITE.search("".join(t for _i, t in body[k0:]))
        fz = (cap[0], cap[1]) if cap else None if written else fz
    body, gsv = (body, set()) if fallback else nan_groups(body, insns, joins)
    pre = ("  uint64_t gd_t = 0;\n" if ijump else "") + ("  uint64_t gd_jx = 0;\n" if jtab else "") + ("  uint64_t gf_a = 0, gf_b = 0; double gf_fa = 0, gf_fb = 0;\n" if fused else "") \
        + "".join("  V128 gs_%d;\n" % r for r in sorted(gsv))           # before any goto (C++)
    body.append((-1, "  return;"))
    cases = (reached if fallback else {insns[0].address} | {t for _k, ts in brs.values() for t in ts}) if ijump else set()
    if ijump:                                                          # decoded tables list their targets; an undecoded one lists every word
        body.append((-1, "gd_ijump: switch (gd_t) {\n%s\n  default: %sdispatch(c, gd_t + GUEST_BASE); %s }" % ("\n".join(
            "  case 0x%xULL: goto L_%x;" % (a, a) for a in sorted(cases)), SPILL, TAIL)))
    at = {i.address: n for n, i in enumerate(insns)}
    edges = flow_edges(insns, reached, cases, shared)
    heads = loop_heads(edges, insns, addrs, fstarts)
    body = [(n, t + " GD_LOOP;" if n in heads and t == "L_%x:" % insns[n].address else t) for n, t in body]
    blind = frozenset(n for n, i in enumerate(insns) if i.mnemonic == "br") if fallback else frozenset()   # br edges to every word
    regs = regs and len(cases) <= HUGE_SWITCH                          # a huge every-word switch: phis per local per label stall clang
    text, decl, facts = localize(body, edges, [0] + [at[a] for a in resume or [] if a in at], regs, insns, fstarts, blind, abi, noret,
                                 None if fallback else {at[a]: [shared[at[a]]] if at[a] in shared else
                                                        [at[t] for t in ts if t in at] for a, (_k, ts) in brs.items() if a in at}, sites,
                                 frozenset(at[a] for a in rejoin if a in at))
    mark = "  " + UNDECODED_MARK + "\n" if fallback else ""           # gdyld's build report names these functions
    if resume:
        bad = [hex(a) for a in resume if a not in addrs]
        if bad: raise ValueError("%s: resume points outside the function: %s" % (cname, bad))
        jumps = " ".join("case %d: goto L_%x;" % (j, a) for j, a in enumerate(resume))
        src = "void %s(CPU *restrict c, int gd_entry) {\n%s%s%s  switch (gd_entry) { %s default: break; }\n%s\n}\n" % (cname, mark, decl, pre, jumps, text)
    else:
        src = "void %s(CPU *restrict c) {\n%s%s%s%s\n}\n" % (cname, mark, decl, pre, text)   # restrict: guest memory never points into the host CPU struct
    kind = "extern" if has_extern else ("indirect" if has_indirect else ("intra" if calls else "leaf"))
    return src, unsupported, calls, kind, facts
