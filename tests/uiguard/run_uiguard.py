"""Lane M4a step 7 guard proof: ui.m (arm64 only, never run natively) is translated by gdyld and run once per case; every
window-server / AppKit-UI / GPU case must stop loudly before its call (FATAL 'blocked window-server', exit 70, no REACHED
line), and the Foundation-only case must still run. Safety order: two benign AppKit pre-flight cases (NSColor) must stop
first, and the bridge table must route every guarded C import to the stop, before any real UI/GPU case runs. A second build
with no_gpu=True must answer the two Metal device queries with no device and stop every other case the same way.
Run bare: sbtenv/bin/python tests/uiguard/run_uiguard.py"""
###############
# imports and constants
###############
from __future__ import annotations
import os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
LANE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(LANE, "sbt"))
import gdyld
import gate

SDK = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True).stdout.strip()
BUILD = os.path.join(HERE, "build")
GUEST = os.path.join(BUILD, "ui_arm64")
PROBES = ["probe_msg", "probe_alloc"]                                  # benign if the guard failed: NSColor only
CASES = ["mtl", "mtlall", "app", "appmain", "win", "gview", "layer", "cg", "cfalert",
         "r_imp", "r_method_imp", "r_invoke", "r_invoke_target", "r_perform_all", "r_nstimer", "r_thread", "r_observer",
         "r_dlsym", "r_dispatch", "r_cftimer", "r_cftimer_import",
         "r_inv_saved", "r_inv_perform", "r_inv_perform_all", "r_inv_timer"]   # r_*: host-side routes, benign targets (NSColor, NSBitsPerPixelFromDepth)
C_IMPORTS = ["_MTLCreateSystemDefaultDevice", "_MTLCopyAllDevices", "_NSApplicationMain", "_CGMainDisplayID", "_CFUserNotificationDisplayAlert"]
DEVICE_QUERIES = {"_MTLCreateSystemDefaultDevice": "GD_S(sp_no_gpu_device,", "_MTLCopyAllDevices": "GD_S(sp_no_gpu_devices,"}
NO_GPU_NOTE = "gdyld: no GPU (built with no_gpu=True): Metal device queries find no device"
RUN_TIMEOUT = 60                                                        # seconds per translated run
MARK = "blocked window-server / AppKit-UI / GPU entry point"

###############
# functions
###############
def build() -> str:
    """The arm64 guest only (no x86_64 build: the native program must never run); '' or the compiler error."""
    os.makedirs(BUILD, exist_ok=True)
    r = subprocess.run(["clang", "-isysroot", SDK, "-arch", "arm64", "-O1", "-mmacosx-version-min=13.0", os.path.join(HERE, "ui.m"),
                        "-framework", "Foundation", "-framework", "AppKit", "-framework", "Metal", "-framework", "QuartzCore",
                        "-framework", "CoreGraphics", "-o", GUEST], capture_output=True, text=True)
    return r.stderr if r.returncode else ""

def run_case(exe: str, case: str) -> tuple[int, str, str]:
    """(exit, stdout, last stderr line) of the translated program on one case."""
    r = subprocess.run([exe, case], cwd=BUILD, capture_output=True, text=True, errors="replace", timeout=RUN_TIMEOUT)
    return r.returncode, r.stdout, (r.stderr.strip().splitlines() or [""])[-1]

def loud(exe: str, case: str, mode: str = "") -> bool:
    """Run one case; True when it stopped at the guard before the call. mode: verdict name prefix of a non-default build."""
    rc, out, last = run_case(exe, case)
    good = rc == 70 and MARK in last and "REACHED" not in out and out == "case %s: before\n" % case
    print("%-11s %s exit %d | %s" % (case, "LOUD-OK" if good else "FAIL", rc, last))
    VERDICTS.append((mode + case, "LOUD-OK" if good else "FAIL"))
    return good

def no_gpu_answers(exe: str) -> bool:
    """Both device queries find no device, the empty array is usable and owned, and stderr holds the note exactly once."""
    r = subprocess.run([exe, "nogpu"], cwd=BUILD, capture_output=True, text=True, errors="replace", timeout=RUN_TIMEOUT)
    good = (r.returncode == 0 and r.stdout == "case nogpu: before\ndevice 0 array 1 count 0 again 0\n"
            and r.stderr.splitlines().count(NO_GPU_NOTE) == 1)
    print("nogpu       %s exit %d | stdout %r | stderr %r" % ("PASS" if good else "FAIL", r.returncode, r.stdout, r.stderr[-300:]))
    return good

def table_routes(bridge: str, names: list) -> dict[str, str]:
    """Import name -> its bridge.hpp entry macro (GD_S(sp_ui_stop ...) / GD_UIU expected)."""
    return {n: next((m.group(0)[:40] for m in re.finditer(r"GD_\w+\([^\n]*\"%s\"\)" % re.escape(n), bridge)), "absent") for n in names}

###############
# run
###############
VERDICTS: list[tuple[str, str]] = []
_err = build()
print("build: %s" % (_err or "ok"))
_res = gdyld.translate(GUEST, os.path.join(BUILD, "gdyld"), SDK)
print("translate: error %r; ui-guard imports %s; prototype+ui-check %s" % (
    _res["error"][-300:], sorted(_res["classes"].get("ui-guard", [])), sorted(_res["classes"].get("prototype+ui-check", []))))
_routes = table_routes(open(os.path.join(BUILD, "gdyld", "bridge.hpp")).read(), C_IMPORTS)
print("bridge routes: %s" % _routes)
_preflight = all(loud(_res["exe"], p) for p in PROBES) and all(r.startswith(("GD_S(sp_ui_stop", "GD_UIU(")) for r in _routes.values())
print("pre-flight (guard proven on benign NSColor + bridge routes): %s" % ("PASS" if _preflight else "FAIL: real UI/GPU cases not run"))
_ok = sum(loud(_res["exe"], c) for c in CASES) if _preflight else 0
_rc, _out, _last = run_case(_res["exe"], "ok")
print("ok          %s exit %d | stdout %r" % ("PASS" if _rc == 0 and "7-foundation ok" in _out else "FAIL", _rc, _out))
print("RESULT: %d/%d guarded cases stopped loudly before the call" % (_ok, len(CASES)))
_gpu = gdyld.translate(GUEST, os.path.join(BUILD, "gdyld_no_gpu"), SDK, no_gpu=True)
_gpu_routes = table_routes(open(os.path.join(BUILD, "gdyld_no_gpu", "bridge.hpp")).read(), C_IMPORTS)
print("no_gpu translate: error %r; bridge routes: %s" % (_gpu["error"][-300:], _gpu_routes))
_gpu_preflight = _preflight and all(loud(_gpu["exe"], p, "no_gpu:") for p in PROBES) and all(
    r.startswith(DEVICE_QUERIES.get(n, ("GD_S(sp_ui_stop", "GD_UIU("))) for n, r in _gpu_routes.items())
print("no_gpu pre-flight: %s" % ("PASS" if _gpu_preflight else "FAIL: no_gpu cases not run"))
_answers = _gpu_preflight and no_gpu_answers(_gpu["exe"])
_kept = [c for c in CASES if c not in ("mtl", "mtlall")]
_gpu_ok = sum(loud(_gpu["exe"], c, "no_gpu:") for c in _kept) if _gpu_preflight else 0
print("RESULT no_gpu: %d/%d other guarded cases stopped loudly" % (_gpu_ok, len(_kept)))
gate.finish(VERDICTS + [("no_gpu:pre-flight", "PASS" if _gpu_preflight else "FAIL"), ("no_gpu:nogpu", "PASS" if _answers else "FAIL"),
                        ("pre-flight", "PASS" if _preflight else "FAIL"), ("ok", "PASS" if _rc == 0 and "7-foundation ok" in _out else "FAIL")])
