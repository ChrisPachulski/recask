"""Compare lifted NEON byte dot products and matrix multiplies with integer arithmetic.
Unicorn 2.1.4 traps on FEAT_I8MM. Run with sbtenv/bin/python tests/stabilization/run_i8mm.py.
"""
###############
# inputs and ARM encodings
###############
from __future__ import annotations
import random, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sbt"))
import gdyld
import recompile

VECTOR = {"sdot": 0x0E809400, "udot": 0x2E809400, "usdot": 0x0E809C00}
INDEXED = {"sdot": 0x0F80E000, "udot": 0x2F80E000, "usdot": 0x0F80F000, "sudot": 0x0F00F000}
MATRIX = {"smmla": 0x4E80A400, "ummla": 0x6E80A400, "usmmla": 0x4E80AC00}
FORMS = [(op, code | q << 30, 2 << q, -1) for op, code in VECTOR.items() for q in range(2)]
FORMS += [(op, code | q << 30 | (idx & 1) << 21 | (idx >> 1) << 11, 2 << q, idx)
          for op, code in INDEXED.items() for q in range(2) for idx in range(4)]
FORMS += [(op, code, 4, -1) for op, code in MATRIX.items()]
REGS = (0, 17, 31)
ALIASES = [(0, 1, 2), (1, 1, 2), (2, 1, 2), (0, 1, 1), (1, 1, 1)]
RNG = random.Random(492)
INPUTS = [bytes.fromhex("ffffffff0000000000000080ffffff7f 00ff8001fe027f0311c8630523f08906 80ff7f01fc05f8074010fe9064a0bf03"),
          bytes([255]) * 48, bytes(16) + bytes([255]) * 16 + bytes([128]) * 16]
INPUTS += [RNG.randbytes(48) for _ in range(61)]

###############
# exact integer reference
###############
def expected(data: bytes, op: str, lanes: int, idx: int, regs: tuple[int, int, int]) -> bytes:
    d, a, b = (data[16*r:16*r+16] for r in regs)
    left = struct.unpack("16b" if op.startswith("s") else "16B", a)
    right = struct.unpack("16B" if op in ("udot", "sudot", "ummla") else "16b", b)
    if op in MATRIX:
        pairs = [(row, col) for row in (left[:8], left[8:]) for col in (right[:8], right[8:])]
    else:
        groups = [right[i:i+4] for i in range(0, 16, 4)]
        pairs = [(left[4*i:4*i+4], groups[i if idx < 0 else idx]) for i in range(lanes)]
    acc = struct.unpack("<4I", d)
    values = [(acc[i] + sum(x*y for x, y in zip(row, col))) % 2**32 for i, (row, col) in enumerate(pairs)]
    off = 16 * regs[0]
    return data[:off] + struct.pack("<%dI" % lanes, *values).ljust(16, b"\0") + data[off+16:]

###############
# compile the lifted instructions once and check all three registers after each case
###############
MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
MD.detail = True
BODY = []
CASES = []
for op, code, lanes, idx in FORMS:
    for regs in ALIASES:
        d, a, b = (REGS[r] for r in regs)
        word = code | d | a << 5 | b << 16
        ins, = MD.disasm(struct.pack("<I", word), 0)
        if ins.mnemonic != op: raise RuntimeError(f"{word:#x} decoded as {ins.mnemonic}")
        BODY.append("case %d: %s break;" % (len(BODY), recompile.lift(ins, set(), set())))
        CASES.append((op, lanes, idx, regs))
DRIVER = recompile.C_PRELUDE + """
#include <stdio.h>
static void step(CPU *c, unsigned i) {
    switch (i) { %s }
}
int main(void) {
    CPU state={0}, *c=&state;
    const unsigned count=%d;
    for (unsigned i=0; i<=count; i++) for (unsigned j=0; j<%d; j++) {
        %s
        for (unsigned k=(i==count ? 0 : i); k<(i==count ? count : i+1); ++k) {
            step(c,k);
            %s
        }
    }
    return 0;
}
""" % ("\n".join(BODY), len(CASES), len(INPUTS), "".join(f"if(fread(&c->V[{r}],16,1,stdin)!=1) return 1;" for r in REGS),
       "".join(f"if(fwrite(&c->V[{r}],16,1,stdout)!=1) return 2;" for r in REGS))
with tempfile.TemporaryDirectory() as folder:
    exe = str(Path(folder) / "i8mm")
    subprocess.run(["clang", "-arch", "x86_64", *gdyld.CHUNK_CFLAGS, "-x", "c", "-", "-o", exe], input=DRIVER.encode(), check=True)
    output = subprocess.check_output([exe], input=b"".join(INPUTS) * (len(CASES) + 1))
SIZE = len(CASES) * len(INPUTS) * 48
if len(output) != 2 * SIZE: raise RuntimeError("wrong output size")
for i, case in enumerate(CASES):
    for j, data in enumerate(INPUTS):
        pos = (i * len(INPUTS) + j) * 48
        if output[pos:pos+48] != expected(data, *case): raise AssertionError((case, j))
for j, data in enumerate(INPUTS):
    for i, case in enumerate(CASES):
        data = expected(data, *case)
        pos = SIZE + (j * len(CASES) + i) * 48
        if output[pos:pos+48] != data: raise AssertionError(("chain", case, j))
print(f"NEON dot and matrix: {len(FORMS)} forms, {SIZE // 48} isolated and {SIZE // 48} chained cases PASS")
