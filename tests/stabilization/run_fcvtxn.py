"""Compare lifted FCVTXN and FCVTXN2 with exact rational arithmetic and with Unicorn, in all four FPCR rounding modes, with and without flush to zero.
Run with sbtenv/bin/python tests/stabilization/run_fcvtxn.py.
"""
###############
# inputs and ARM encodings
###############
from __future__ import annotations
import random, struct, subprocess, sys, tempfile
from fractions import Fraction
from pathlib import Path
import capstone
import unicorn
from unicorn import arm64_const as uca

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sbt"))
import gdyld
import recompile

FORMS = [("fcvtxn", 0x2E616820, 0, 1), ("fcvtxn", 0x2E616820, 1, 1), ("fcvtxn", 0x2E616820, 31, 17),
         ("fcvtxn2", 0x6E616820, 0, 1), ("fcvtxn2", 0x6E616820, 1, 1), ("fcvtxn2", 0x6E616820, 31, 17),
         ("fcvtxn s", 0x7E616820, 0, 1), ("fcvtxn s", 0x7E616820, 1, 1)]   # (name, encoding with Rn=1 Rd=0, d, n)
MODES = [(rm, fz) for fz in (0, 1) for rm in range(4)]                       # FPCR.RMode: nearest, up, down, zero
MXCSR = [0x1F80 | (0, 2, 1, 3)[rm] << 13 | 0x8040 * fz for rm, fz in MODES]  # the words gfenv.hpp sets for them
SIGN = 1 << 63
RNG = random.Random(531)

def widen(p: int) -> int:
    """f64 bits of the finite f32 pattern p."""
    return struct.unpack("<Q", struct.pack("<d", struct.unpack("<f", struct.pack("<I", p))[0]))[0]

SPECIAL = [0, 1, 2, 0x000FFFFFFFFFFFFF, 0x0010000000000000, 0x7FEFFFFFFFFFFFFF, 0x7FF0000000000000, 0x7FF0000000000001, 0x7FF7FFFFFFFFFFFF,
           0x7FF8000000000000, 0x7FF8000020000000, 0x7FFFFFFFFFFFFFFF, 0x7FF0000020000000, 0x47F0000000000000, 0x47EFFFFFFFFFFFFF,
           0x47EFFFFFEFFFFFFF, 0x47EFFFFFF0000000, 0x47EFFFFFF0000001, 0x3FEFFFFFFFFFFFFF, 0x3690000000000000, 0x3690000000000001,
           0x368FFFFFFFFFFFFF, 0x36A0000000000000, 0x3680000000000000, 0x380FFFFFFFFFFFFF, 0x380FFFFFF0000000, 0x3810000000000000]
EDGES = [1, 2, 3, 4, 5, 0x3FFFFF, 0x400000, 0x7FFFFE, 0x7FFFFF, 0x800000, 0x800001, 0x3F7FFFFF, 0x3F800000, 0x3F800001, 0x7F7FFFFE, 0x7F7FFFFF]
EDGES += [RNG.randrange(1, 0x800000) for _ in range(150)] + [RNG.randrange(0x800000, 0x7F800000) for _ in range(150)]
VALUES = SPECIAL + [0x7FF0000000000000 | RNG.getrandbits(52) for _ in range(60)]
for edge in EDGES:                                                     # each f32, its upper midpoint, and the f64 beside both
    low = widen(edge)
    high = widen(edge + 1) if edge < 0x7F7FFFFF else 0x47F0000000000000
    mid = struct.unpack("<Q", struct.pack("<d", float((Fraction(struct.unpack("<d", struct.pack("<Q", low))[0])
                                                       + Fraction(struct.unpack("<d", struct.pack("<Q", high))[0])) / 2)))[0]
    VALUES += [low - 1, low, low + 1, mid - 1, mid, mid + 1]
VALUES += [RNG.randrange(860, 1160) << 52 | RNG.getrandbits(52) for _ in range(800)] + [RNG.getrandbits(63) for _ in range(300)]
VALUES = [v | s for v in VALUES for s in (0, SIGN)]
RNG.shuffle(VALUES)
VALUES += [0] * (len(VALUES) % 2)
INPUTS = [struct.pack("<2Q", *VALUES[i:i+2]) + RNG.randbytes(16) for i in range(0, len(VALUES), 2)]   # source register, old destination

###############
# exact reference
###############
def f32_value(p: int) -> Fraction:
    """Exact value of the finite, positive f32 pattern p."""
    e, m = p >> 23, p & 0x7FFFFF
    return Fraction(m, 2 ** 149) if e == 0 else Fraction(m + 0x800000) * Fraction(2) ** (e - 150)

def odd32(bits: int, fz: int) -> int:
    """f32 pattern of an f64 rounded to odd: the exact value, else the neighbour whose last bit is one."""
    sign, x = bits >> 63 << 31, bits & (SIGN - 1)
    e, m = x >> 52, x & (2 ** 52 - 1)
    if e == 0x7FF: return sign | (0x7FC00000 | m >> 29 if m else 0x7F800000)
    value = Fraction(m, 2 ** 1074) if e == 0 else Fraction(m + 2 ** 52) * Fraction(2) ** (e - 1075)
    if fz and value < Fraction(1, 2 ** 126): return sign
    lo, hi = 0, 0x7F800000                                             # f32_value(lo) <= value; hi is infinity or above the value
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if f32_value(mid) <= value else (lo, mid)
    return sign | (lo if f32_value(lo) == value else lo | 1)

def expected(data: bytes, name: str, same: bool, fz: int) -> bytes:
    """The whole destination register: fcvtxn clears its upper half, fcvtxn2 keeps its lower half."""
    x, y = (ODD[fz][v] for v in struct.unpack_from("<2Q", data))
    if name == "fcvtxn2": return (data[:8] if same else data[16:24]) + struct.pack("<2I", x, y)
    return struct.pack("<4I", x, 0 if name == "fcvtxn s" else y, 0, 0)

ODD = [{v: odd32(v, fz) for v in {w for i in INPUTS for w in struct.unpack_from("<2Q", i)}} for fz in (0, 1)]

###############
# Unicorn
###############
def oracle(word: int, d: int, n: int, rm: int, fz: int) -> list[bytes]:
    """Destination register of one instruction for every input, under one FPCR."""
    mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    mu.ctl_set_cpu_model(uca.UC_CPU_ARM64_MAX)
    mu.mem_map(0x1000, 0x1000)
    mu.mem_write(0x1000, struct.pack("<I", word))
    mu.reg_write(uca.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.reg_write(uca.UC_ARM64_REG_FPCR, rm << 22 | fz << 24)
    if mu.reg_read(uca.UC_ARM64_REG_FPCR) != rm << 22 | fz << 24: raise RuntimeError("Unicorn did not take the FPCR value")
    out = []
    for data in INPUTS:
        mu.reg_write(uca.UC_ARM64_REG_Q0 + d, int.from_bytes(data[16:], "little"))
        mu.reg_write(uca.UC_ARM64_REG_Q0 + n, int.from_bytes(data[:16], "little"))
        mu.emu_start(0x1000, 0x1004, count=1)
        out.append(mu.reg_read(uca.UC_ARM64_REG_Q0 + d).to_bytes(16, "little"))
    return out

###############
# lifted code
###############
MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
MD.detail = True
WORDS = [base & ~0x3FF | n << 5 | d for _name, base, d, n in FORMS]
BODY = []
for (name, _base, _d, _n), word in zip(FORMS, WORDS):
    ins, = MD.disasm(struct.pack("<I", word), 0)
    if ins.mnemonic != name.split()[0]: raise RuntimeError(f"{word:#x} decoded as {ins.mnemonic}")
    BODY.append("case %d: %s break;" % (len(BODY), recompile.lift(ins, set(), set())))
DRIVER = recompile.C_PRELUDE + """
#include <stdio.h>
#include <xmmintrin.h>
static __attribute__((noinline)) void step(CPU *c, unsigned i) { switch (i) { %s } }
int main(void) {
    static const unsigned mode[] = {%s}, reg[][2] = {%s};
    static uint8_t in[%d][32];
    if (fread(in, sizeof in, 1, stdin) != 1) return 1;
    for (unsigned m=0; m<%d; m++) for (unsigned f=0; f<%d; f++) for (unsigned i=0; i<sizeof in/32; i++) {
        CPU state={0}, *c=&state;
        memcpy(&c->V[reg[f][0]], in[i]+16, 16);
        memcpy(&c->V[reg[f][1]], in[i], 16);
        unsigned saved=_mm_getcsr();
        _mm_setcsr(mode[m]);
        step(c, f);
        _mm_setcsr(saved);
        if (fwrite(&c->V[reg[f][0]], 16, 1, stdout) != 1) return 2;
    }
    return 0;
}
""" % ("\n".join(BODY), ", ".join(map(hex, MXCSR)), ", ".join("{%d,%d}" % f[2:] for f in FORMS), len(INPUTS), len(MODES), len(FORMS))

def translated(flags: list[str]) -> bytes:
    """Output of the lifted forms, compiled as gdyld compiles a chunk plus flags."""
    with tempfile.TemporaryDirectory() as folder:
        exe = str(Path(folder) / "fcvtxn")
        subprocess.run(["clang", "-arch", "x86_64", *gdyld.CHUNK_CFLAGS, *flags, "-x", "c", "-", "-o", exe], input=DRIVER.encode(), check=True)
        return subprocess.run([exe], input=b"".join(INPUTS), stdout=subprocess.PIPE, check=True, timeout=120).stdout

###############
# comparison
###############
WANT = [expected(data, name, d == n, fz) for _rm, fz in MODES for name, _base, d, n in FORMS for data in INPUTS]
UNICORN = [out for rm, fz in MODES for (_name, _base, d, n), word in zip(FORMS, WORDS) for out in oracle(word, d, n, rm, fz)]
GOT = {" ".join(flags) or "default": translated(flags) for flags in ([], ["-frounding-math"])}   # gdyld adds it to a guest that changes the mode
for label, rows in [("Unicorn", UNICORN)] + [(k, [v[i:i+16] for i in range(0, len(v), 16)]) for k, v in GOT.items()]:
    if len(rows) != len(WANT): raise RuntimeError(f"{label}: {len(rows)} results, expected {len(WANT)}")
    bad = [i for i, (got, want) in enumerate(zip(rows, WANT)) if got != want]
    if bad:
        mode, form, item = bad[0] // (len(FORMS) * len(INPUTS)), bad[0] // len(INPUTS) % len(FORMS), bad[0] % len(INPUTS)
        raise AssertionError(f"{label}: {len(bad)} differences, first {FORMS[form]} FPCR mode, FZ {MODES[mode]} input {INPUTS[item][:16].hex()} "
                             f"got {rows[bad[0]].hex()} want {WANT[bad[0]].hex()}")
print(f"FCVTXN: {len(FORMS)} forms, {len(MODES)} FPCR settings, {len(VALUES)} f64 values, {len(WANT)} registers match the exact reference and Unicorn PASS")
