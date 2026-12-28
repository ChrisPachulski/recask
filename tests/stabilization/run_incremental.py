"""Check compatibility reports, cold and resumed chunk output and invalidation on synthetic ARM64 code.
Run with sbtenv/bin/python tests/stabilization/run_incremental.py.
"""
###############
# setup
###############
from __future__ import annotations
import json, os, random, struct, subprocess, sys, tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sbt"))
import compatibility
import gdyld
import lift_neon

ROOT = Path(__file__).resolve().parents[2]
SOURCE = """
.text
.globl _main
_main:
    urhadd v0.4s, v1.4s, v2.4s
    ret
.globl _second
_second:
    add w0,w1,w2
    ret
.globl _third
_third:
    mrs x0, tpidrro_el0
    ret
"""

def generate(images: list, out: Path, jobs: int = 1) -> tuple[dict, dict, dict]:
    out.mkdir()
    lifts, stats = gdyld.lift_images(images, str(out), [frozenset()], jobs)
    facts = {k: v for k, v in lifts[0].items() if k not in ("units", "eh_units")}
    return {f.name: f.read_bytes() for f in out.iterdir()}, facts, stats

def check(tmp: Path) -> None:
    rng = random.Random(173)
    for high in range(256):
        for low in (0, 0xffffff, rng.randrange(1 << 24)):
            word = struct.pack("<I", (high << 24) | low)
            expected = compatibility.probe(compatibility.decoder(), word, 4096)[0]
            assert compatibility.scan_block((0, 4096, word))[0] == {expected: 1}, word
    exe = tmp / "probe"
    subprocess.run(["clang", "-arch", "arm64", "-x", "assembler", "-", "-o", exe], input=SOURCE, text=True, check=True)
    images = gdyld.load_images(str(exe))
    cache = tmp / "entries"
    with patch.dict(os.environ, GDYLD_LIFT_CACHE=""), patch.object(gdyld, "CHUNK_INSNS", 2):
        clean = generate(images, tmp / "clean")
        os.environ["GDYLD_LIFT_CACHE"] = str(cache)
        cold = generate(images, tmp / "cold")
        assert cold[:2] == clean[:2] and cold[2]["cache_hits"] == 0
        chunks = cold[2]["chunks"]
        assert chunks >= 3
        with patch.object(gdyld, "LIFT_MIN_CHUNKS", 1), patch.object(gdyld, "LIFT_TASK_CHUNKS", 1):
            warm = generate(images, tmp / "warm", 2)
        assert warm[:2] == cold[:2] and warm[2]["cache_hits"] == chunks
        entries = list(cache.glob("*/*.z"))
        entries[0].unlink()
        entries[1].write_bytes(b"interrupted")
        restored = generate(images, tmp / "resume")
        assert restored[:2] == clean[:2] and restored[2]["cache_hits"] == chunks - 2
        with patch.dict(lift_neon.ELEM, urhadd=lift_neon.ELEM["uhadd"]):
            changed = generate(images, tmp / "changed")
            assert changed[2]["cache_hits"] == chunks - 1 and changed[0] != clean[0]
        with patch.dict(os.environ, GDYLD_ABI="0"):
            assert generate(images, tmp / "abi")[2]["cache_hits"] == 0
    report = tmp / "sites.json"
    cli = [sys.executable, str(ROOT / "tools/compat.py")]
    corpus = sorted((ROOT / "tests/compat").glob("*.json"))
    assert len(corpus) >= 2
    batch = subprocess.run([*cli, "replay", *corpus], capture_output=True, check=True)
    assert len(batch.stdout.splitlines()) == len(corpus)
    for line in batch.stdout.splitlines():
        summary = json.loads(line)
        assert summary["sites"] == summary["counts"]["lifted"] > 0
    assert subprocess.run([*cli, "replay", str(corpus[0]), "--max-seconds=0.0000001"], capture_output=True).returncode == 1
    scanned = subprocess.run([*cli, "analyze", str(exe), "--no-host", "--jobs=1", "--output", str(report)], capture_output=True)
    assert scanned.returncode == 1 and json.loads(scanned.stdout)["pending"]["mrs"] == 1, scanned
    replay = subprocess.run([*cli, "replay", str(report), "--max-pending=1"], capture_output=True)
    assert replay.returncode == 0 and json.loads(replay.stdout)["pending"] == {"mrs": 1}, replay
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    out = tmp / "early"
    with patch.object(gdyld, "compile_all", side_effect=AssertionError("unexpected compilation")):
        try: gdyld.translate(str(exe), str(out), sdk, require_supported=True)
        except ValueError as exc: assert "unsupported instructions before compilation" in str(exc), exc
        else: raise AssertionError("strict build accepted a raw thread pointer read")
    assert compatibility.replay(json.loads((out / "compatibility.json").read_text()))["pending"] == {"mrs": 1}
    assert compatibility.replay(compatibility.capture(out))["pending"] == {"mrs": 1}
    assert not (out / "translated").exists()
    next(out.glob("image0_0.c*")).unlink()
    try: compatibility.capture(out)
    except ValueError as exc: assert "missing or mixed chunks" in str(exc)
    else: raise AssertionError("accepted an incomplete build")

###############
# run
###############
if not __debug__: raise SystemExit("incremental tests require assertions")
with tempfile.TemporaryDirectory() as folder: check(Path(folder))
print("incremental checks PASS")
