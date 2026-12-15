"""Regression checks for build diagnostics, output isolation and test verdicts.
Run with sbtenv/bin/python tests/stabilization/run_checks.py."""
###############
# imports and constants
###############
from __future__ import annotations
import concurrent.futures, contextlib, io, subprocess, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "sbt"), str(ROOT / "tools")]
import cases_fp16  # noqa: E402
import macho  # noqa: E402
import gate  # noqa: E402
import gdyld  # noqa: E402
import bundle_paths  # noqa: E402
import gswift  # noqa: E402
import recompile  # noqa: E402
import capstone  # noqa: E402

###############
# checks
###############
def gate_status(rows: list[tuple[str, str]]) -> int:
    """Get the real gate status without swallowing a failed assertion."""
    with contextlib.redirect_stdout(io.StringIO()):
        try: gate.finish(rows)
        except SystemExit as e: return int(str(e.code))
    raise AssertionError("gate did not exit")

def rejected(fn: object, *args: object) -> None:
    """Expect an input refusal."""
    try:
        assert callable(fn)
        fn(*args)
    except (ValueError, OSError, SystemExit):
        return
    raise AssertionError("operation accepted invalid inputs")

def cross_chunk(tmp: Path) -> None:
    """A load-exclusive in C and a store-exclusive in C++ must observe the same TLS reservation."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    def lift(word: int) -> str:
        ins = next(md.disasm(word.to_bytes(4, "little"), 0x1000))
        return recompile.lift(ins, set(), set())
    assert "GD_SPW" in lift(0x110043FF)  # add wsp, wsp, #16 can wrap downwards
    prelude = "\n".join(gdyld.chunk_prelude({"slide": 0}, 0))
    load = prelude + "\nvoid load(CPU*c)" + lift(0xC85F7C01)
    store = '#define restrict __restrict\nextern "C" {\n' + prelude + "\nvoid store(CPU*c)" + lift(0xC8027C01) + "\n}"
    driver = recompile.C_PRELUDE + """
void load(CPU*); void store(CPU*);
int main(void) {
    CPU state={0}, *c=&state;
    uint64_t value=10;
    c->X[0]=(uintptr_t)&value;
    load(c); c->X[1]++; store(c);
    if (value!=11 || c->X[2]) return 1;
    load(c); c->X[1]++;
    """ + lift(0xD5033F5F) + """
    store(c);
    return !(value==11 && c->X[2]==1);
}
"""
    objects = []
    for name, text in (("driver.c", driver), ("load.c", load), ("store.cc", store)):
        path = tmp / name
        path.write_text(text)
        cmd = gdyld.c_compile_cmd(str(path))
        subprocess.run(cmd, check=True)
        objects.append(cmd[-1])
    exe = tmp / "exclusive"
    subprocess.run(["clang++", "-arch", "x86_64", *objects, "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)

def swift_cache(tmp: Path) -> None:
    """Parallel signature writers retain the union, and SDK changes invalidate the snapshot."""
    with patch.object(gswift, "DERIVED", str(tmp / "derived")), patch.object(gswift.gswift_iface, "toolchain_id", side_effect=str):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda i: gswift.merge_derived("sdk", {str(i): i}, {}), range(16)))
        assert len(gswift.read_derived("sdk")["funcs"]) == 16
        assert not gswift.read_derived("new")["funcs"]
        gswift.merge_derived("new", {"other": 123}, {})
        assert len(gswift.read_derived("sdk")["funcs"]) == 16
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    with patch.object(gswift.gswift_iface, "CACHE", str(tmp / "probes")):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            probes = list(pool.map(lambda _: gswift.gswift_iface.compile_ir("public func same() {}", "arm64", sdk), range(8)))
        assert probes[0][0] and len(set(probes)) == 1, probes[0][1]

def checks(tmp: Path) -> None:
    """Run regressions in an isolated directory."""
    assert gate_status([("x", "FAIL"), ("x", "PASS")]) == 1
    assert gate_status([("x", "PASS")]) == 0
    for old in ("LIMIT", "LIMIT-FIXED"):
        assert gate_status([("abi", old)]) == 1
    state = ([0] * 31, 0, 0, [(0, 0)] * 32, b"")
    changed = (*state[:3], [(1, 0)] + state[3][1:], b"")
    assert cases_fp16.CASES and all(not gate.diff_case(c, state, changed)[0] for c in cases_fp16.CASES)
    rejected(macho.uleb, b"\x80", 0)
    rejected(macho.uleb, b"\xff" * 10 + b"\0", 0)
    assert macho.uleb(b"\xff" * 9 + b"\x01", 0)[0] == 2**64 - 1
    rejected(gdyld.export_trie, {"exports_lc": (0, 5), "data": b"\x00\x01x\x00\x00"})
    rejected(gdyld.export_trie, {"exports_lc": (0, 2), "data": b"\x00"})
    for arg, msg in (("missing_bed", b"unknown beds"), ("--typo", b"unknown option"), ("--jobs=0", b"positive integer")):
        p = subprocess.run([sys.executable, str(ROOT / "tools/run_beds.py"), "--log=" + str(tmp), arg, "static"], capture_output=True)
        assert p.returncode != 0 and msg in p.stderr
    with patch.object(gdyld, "run_timed", return_value=SimpleNamespace(returncode=1, stderr="", secs=0, rss=0)):
        assert gdyld.compile_all(str(tmp), ["host.cpp"], [], "unused")[0]
        assert gdyld.compile_all(str(tmp), [], [], "unused")[0]
    # Deep build paths and template notes can push the primary diagnostic out of the display tail.
    for units, message, expected in (
        (["host.cpp"], "static assertion failed due to requirement 'false': GDYLD_LINK_ERROR: invalid ABI", "invalid ABI"),
        ([], '"_missing_symbol", referenced from', "_missing_symbol"),
    ):
        failure = SimpleNamespace(returncode=1, stderr=message + "\n" + "note: template expansion\n" * 200, secs=0, rss=0)
        with patch.object(gdyld, "run_timed", return_value=failure):
            err, _ = gdyld.compile_all(str(tmp), units, [], "unused")
            assert expected in gdyld.link_errors(err), expected
    with patch.object(gdyld, "OBJ_CACHE", str(tmp / "objects")):
        for folder, value, hit in (("first", 1, False), ("second", 1, True), ("third", 2, False)):
            d = tmp / folder
            d.mkdir()
            header = d / "gd_flags_0.h"
            header.write_text("#define VALUE %d\n" % value)
            source = d / "chunk.c"
            source.write_text("int f(void) { return VALUE; }\n")
            cmd = gdyld.c_compile_cmd(str(source), ["-include", str(header), "-DGDF_H=%016x" % value])
            result = gdyld.cached_compile(cmd)
            assert result.returncode == 0 and (result.rss == 0) == hit, (folder, result.stderr)
    empty = tmp / "empty"
    empty.touch()
    rejected(gdyld.parse_image, str(empty))
    app, out, work = tmp / "A.app", tmp / "B.app", tmp / "work"
    for d in (app, out, work): d.mkdir()
    sentinel = out / "keep"
    sentinel.write_text("safe")
    for dest in (tmp, app, app / "Nested.app", out):
        rejected(bundle_paths.validate_paths, str(app), str(dest), None)
    rejected(bundle_paths.validate_paths, str(app), str(tmp / "new.app"), str(app / "work"))
    assert sentinel.read_text() == "safe"
    for name in ("../keep", "/absolute", "a/../../keep", "keep", "host_link_cmds.json", "Translated", "image1_0.cc.o"):
        rejected(gdyld.link_host_file, str(out), name, str(empty))
    (work / "image0.bin").symlink_to(sentinel)
    rejected(gdyld.check_outputs, str(work))
    (out / "alias").symlink_to(work)
    rejected(gdyld.link_host_file, str(out), "alias/escape", str(empty))
    assert not (work / "escape").exists() and sentinel.read_text() == "safe"
    for _ in range(2): gdyld.link_host_file(str(out), "lib.dylib", str(empty))
    assert (out / "lib.dylib").resolve() == empty.resolve()
    staged = tmp / "stage"
    staged.mkdir()
    rejected(bundle_paths.publish, str(staged), str(work))
    assert staged.exists() and work.is_dir()
    bundle_paths.publish(str(staged), str(tmp / "Published.app"))
    assert (tmp / "Published.app").is_dir()
    exe = tmp / "varargs"
    subprocess.run(["clang", "-O1", str(Path(__file__).with_name("varargs.c")), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    cross_chunk(tmp)
    swift_cache(tmp)

###############
# run
###############
if not __debug__: raise SystemExit("stabilization checks require assertions")
with tempfile.TemporaryDirectory() as folder: checks(Path(folder))
print("stabilization checks PASS")
