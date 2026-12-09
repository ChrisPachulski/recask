"""Differential FP16 verification bed: checks raw A64 half-precision encodings lift cleanly
(fcmp/fcmpe/scvtf/ucvtf on h, s, d) and runs sbt/cases_fp16.py through sbt/microtest.py
against Unicorn for bit-exact scalar and NEON binary16 verification.
Run bare: sbtenv/bin/python tests/fp16/run_fp16_loud.py"""
###############
# imports and constants
###############
from __future__ import annotations
import os, struct, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SBT = os.path.join(ROOT, "sbt")
sys.path.insert(0, SBT)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import gate
import recompile

FP16_WORDS = [
    (0x1EE12000, "fcmp h0, h1"),
    (0x1EE02018, "fcmpe h0, #0.0"),
    (0x1EE20020, "scvtf h0, w1"),
    (0x9EE30020, "ucvtf h0, x1"),
    (0x1EC2F420, "scvtf h0, w1, #3"),
    (0x1E212000, "fcmp s0, s1"),
    (0x1E612000, "fcmp d0, d1"),
    (0x1E220020, "scvtf s0, w1"),
    (0x9E630020, "ucvtf d0, x1"),
]

###############
# functions
###############
def disasm(word: int) -> object:
    """One capstone instruction (with operand detail) for a 32-bit A64 word at 0x1000."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    return next(md.disasm(struct.pack("<I", word), 0x1000))

def check_lift() -> list[tuple[str, str]]:
    """Verify every word in FP16_WORDS lifts cleanly with the expected Capstone decode."""
    out = []
    for word, expect_text in FP16_WORDS:
        ins = disasm(word)
        text = "%s %s" % (ins.mnemonic, ins.op_str)
        try:
            recompile.lift(ins, set(), set())
            ok = text == expect_text
            out.append(("lift %s" % expect_text, "PASS" if ok else "FAIL decoded as %r" % text))
        except NotImplementedError as e:
            out.append(("lift %s" % expect_text, "FAIL still loud: %s" % e))
    return out

def check_unicorn() -> tuple[str, str]:
    """Run sbt/microtest.py cases_fp16 and verify every scalar and NEON FP16 case matches Unicorn."""
    r = subprocess.run([sys.executable, os.path.join(SBT, "microtest.py"), "cases_fp16"],
                       cwd=ROOT, capture_output=True, text=True, timeout=180)
    tail = (r.stdout.strip().splitlines() or [""])[-1]
    if r.returncode == 0: return "unicorn_fp16", "PASS (%s)" % tail
    return "unicorn_fp16", "FAIL rc=%d: %s" % (r.returncode, (r.stdout + "\n" + r.stderr).strip()[-600:])

###############
# run
###############
VERDICTS = check_lift() + [check_unicorn()]
for _n, _v in VERDICTS: print("%-28s %s" % (_n, _v))
gate.finish(VERDICTS)
