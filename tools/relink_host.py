"""Recompile host.cpp and relink a gdyld build in place from its host_link_cmds.json (written by gdyld.compile_all), for a
change to the host runtime headers only (gbridge.hpp, gobjc.hpp, gswift.hpp ...): the lifted chunks are not touched.
Run bare: sbtenv/bin/python tools/relink_host.py <gdyld out dir> [--objects-only]"""
###############
# imports and constants
###############
from __future__ import annotations
import json, os, subprocess, sys, time

if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--objects-only"):
    raise SystemExit("usage: relink_host.py <build-directory> [--objects-only]")
OUT = os.path.abspath(sys.argv[1])

###############
# functions
###############
def step(cmd: list[str]) -> tuple[int, float, str]:
    """(exit, seconds, stderr tail) of one command."""
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, time.time() - t0, r.stderr[-2000:]

###############
# run
###############
_cmds = json.load(open(os.path.join(OUT, "host_link_cmds.json")))
if "--objects-only" in sys.argv:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sbt"))
    import gdyld
    gdyld.check_outputs(OUT)
    _link = _cmds.get("original_link", _cmds["link"])
    if os.path.realpath(_link[-1]) != os.path.realpath(os.path.join(OUT, "translated")):
        raise SystemExit("run from the original build location")
    _err, _stats = gdyld.link_objects(OUT, _cmds["host"], _link)
    for _label, _seconds, _rss in _stats: print("%s: %.2fs, %.0f MiB" % (_label, _seconds, _rss / 2**20))
    if _err: raise SystemExit(_err[:2000])
    print("executable:", _link[-1])
    raise SystemExit(0)
for _name in ("host", "link"):
    _rc, _secs, _err = step(_cmds[_name])
    print("%s: exit %d after %.0f s%s" % (_name, _rc, _secs, "" if not _rc else "\n" + _err))
    if _rc: raise SystemExit(1)
print("executable: %s, %d bytes" % (_cmds["link"][-1], os.path.getsize(_cmds["link"][-1])))
