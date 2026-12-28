"""Colour attachments read by fragment shaders (sbt/gmetal.hpp): tile.m renders offscreen on this Mac's GPU, no window. The
translated arm64 program must print the values computed here for each pixel. The same source built for Intel shows what the
GPU gives without gmetal.hpp. Needs a Metal GPU.
Run bare: sbtenv/bin/python tests/metal/run_metal.py"""
###############
# imports and constants
###############
from __future__ import annotations
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), "sbt"))
import gdyld  # noqa: E402
import gate  # noqa: E402

SDK = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True).stdout.strip()
BUILD = os.path.join(HERE, "build")
PIXELS = [(k * 5, k * 2 + 1) for k in range(4)]
MEMBER = [(1000 * y + x + 40000, x, y, 2) for x, y in PIXELS]           # attachment 1 plus the buffer's value, attachment 2, back facing (as the Intel build prints)
WANT = {**{n: MEMBER for n in ("member", "member-reflection", "member-later", "member-slice")},
        "direct": [(1000 * y + x, x, 7, 7) for x, y in PIXELS], "plain": [(5, x, y, 5) for x, y in PIXELS]}
RUN_TIMEOUT = 60                                                        # seconds per run

###############
# functions
###############
def build(arch: str) -> str:
    """tile.m for one architecture; its path."""
    exe = os.path.join(BUILD, "tile_" + arch)
    subprocess.run(["clang", "-isysroot", SDK, "-arch", arch, "-O1", "-fobjc-arc", "-mmacosx-version-min=13.0", os.path.join(HERE, "tile.m"),
                    "-framework", "Foundation", "-framework", "Metal", "-framework", "CoreGraphics", "-o", exe], check=True)
    return exe

def lines(exe: str, *args: str) -> tuple[int, dict[str, str], str]:
    """(exit, case -> printed values, stderr) of one run."""
    r = subprocess.run([exe, *args], cwd=BUILD, capture_output=True, text=True, errors="replace", timeout=RUN_TIMEOUT)
    return r.returncode, dict(ln.split(" | ", 1) for ln in r.stdout.splitlines() if " | " in ln) or {"output": r.stdout}, r.stderr

def judge(exe: str, *args: str) -> list[tuple[str, str]]:
    """Verdict per case of one translated run."""
    rc, got, err = lines(exe, *args)
    out = []
    for name, want in WANT.items():
        text = " | ".join("%d %d %d %d" % row for row in want)
        good = rc == 0 and got.get(name) == text
        print("%-18s %s%s" % (" ".join([name, *args]), "PASS" if good else "FAIL", "" if good else " exit %d want %s got %s\n%s" % (rc, text, got, err[-600:])))
        out.append((" ".join([name, *args]), "PASS" if good else "FAIL"))
    return out

###############
# run
###############
os.makedirs(BUILD, exist_ok=True)
print("Intel build without gmetal.hpp:", lines(build("x86_64"))[1].get("member"))
_res = gdyld.translate(build("arm64"), os.path.join(BUILD, "gdyld"), SDK, ui_guard=False)
print("translate: error %r" % _res["error"][-1500:])
gate.finish(judge(_res["exe"]) + judge(_res["exe"], "all"))
