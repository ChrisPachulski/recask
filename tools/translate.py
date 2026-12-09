"""Translates one arm64 macOS executable, with the arm64 dylibs it loads, into a native x86-64 executable
(<out dir>/translated) and prints gdyld's build report. --ui-guard-off lets the translated program reach the window
server and the GPU; --scan-bundle includes arm64-only plugins/frameworks in the enclosing .app; --extra-dylib=<path>
adds an arm64 dylib/bundle opened lazily via dlopen. Exit 1 on build, unsupported, input, or link errors.
Run bare: sbtenv/bin/python tools/translate.py <arm64 executable> <out dir> [--ui-guard-off] [--scan-bundle] [--extra-dylib=<path>]"""
###############
# imports and constants
###############
from __future__ import annotations
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gdyld  # noqa: E402  (the translator library)

USAGE = "usage: translate.py <arm64 executable> <out dir> [--ui-guard-off] [--scan-bundle] [--extra-dylib=<path>]"
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
OPTS = [a for a in sys.argv[1:] if a.startswith("--")]

###############
# functions
###############
def parse_opts(opts: list[str]) -> tuple[bool, bool, list[str]]:
    """Parse CLI options into (ui_guard, scan_bundle, extra_dylibs); exit with USAGE on any unknown option."""
    ui_guard, scan, extras = True, False, []
    for o in opts:
        if o == "--ui-guard-off": ui_guard = False
        elif o == "--scan-bundle": scan = True
        elif o.startswith("--extra-dylib=") and len(o) > len("--extra-dylib="): extras.append(os.path.abspath(o.split("=", 1)[1]))
        else: raise SystemExit(USAGE)
    return ui_guard, scan, extras

def translate(exe: str, out: str, sdk: str, ui_guard: bool, extras: list[str]) -> dict:
    """gdyld.translate; its input, link and address-space errors become a one-line exit."""
    try:
        return gdyld.translate(exe, out, sdk, ui_guard=ui_guard, extra_dylibs=extras or None)
    except (ValueError, OSError, LookupError, MemoryError) as e:
        if isinstance(e, (KeyError, IndexError)): raise                # a translator bug: keep the traceback
        raise SystemExit("translate.py: %s: %s" % (type(e).__name__, str(e)[-2000:])) from None

###############
# run
###############
if len(ARGS) != 2: raise SystemExit(USAGE)
UI_GUARD, SCAN, EXTRAS = parse_opts(OPTS)
EXE = os.path.abspath(ARGS[0])
if SCAN: EXTRAS = list(dict.fromkeys(EXTRAS + gdyld.scan_bundle(EXE)))
SDK = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=True).stdout.strip()
RES = translate(EXE, os.path.abspath(ARGS[1]), SDK, UI_GUARD, EXTRAS)
print("\n".join(RES["report"]))
print("executable: %s | unsupported instructions: %d | build error: %s" % (RES["exe"], len(RES["unsupported"]), RES["error"][-2000:] or "none"))
if RES["error"] or RES["unsupported"]: raise SystemExit(1)
