"""Exercise the benchmark runner through its normal CLI with deterministic native and translated observations."""
###############
# isolated runner
###############
from __future__ import annotations
import contextlib, io, json, runpy, shutil, subprocess, sys, tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sbt"))
import gdyld

HERE = Path(__file__).resolve().parent

def trial(folder: Path, fault: str, args: list[str]) -> tuple[int, dict]:
    """Keep generated reports and build paths out of the real benchmark directory."""
    script = folder / "run_perf.py"
    shutil.copyfile(HERE / "run_perf.py", script)
    exe = folder / "translated"
    exe.touch()
    before = set(folder.glob("results/*.json"))
    def fake(cmd: list[str], **options: object) -> subprocess.CompletedProcess:
        if cmd[0] == "git": return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "xcrun": return subprocess.CompletedProcess(cmd, 0, "sdk", "")
        if cmd[0].startswith("/usr/bin/clang"): return subprocess.CompletedProcess(cmd, 0, "", "")
        guest = cmd[0] == str(exe)
        duration = 200 if guest else 100
        rc = 1 if fault == "exit" else 0
        out = "differ" if guest and fault == "diff" else "EXIT 0\n"
        err = "PERF_NS invalid" if fault == "bad" else f"PERF_NS {duration}"
        return subprocess.CompletedProcess(cmd, rc, out, err)
    result = {"exe": str(exe), "report": [], "error": "failed" if fault == "build" else ""}
    with patch.object(sys, "argv", [str(script), "b01_int", *args]), patch.object(subprocess, "run", fake), \
         patch("platform.platform", return_value="fixture"), patch.object(sys, "path", sys.path.copy()), \
         patch.object(gdyld, "translate", return_value=result), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try: runpy.run_path(str(script))
        except SystemExit as exc: code = int(str(exc.code))
        else: raise AssertionError("benchmark must produce an exit verdict")
    reports = set(folder.glob("results/*.json")) - before
    if code == 2:
        assert not reports
        return code, {}
    report, = reports
    row = json.loads(report.read_text())
    assert row["passed"] == (code == 0)
    return code, row

###############
# positive and negative controls
###############
if not __debug__: raise SystemExit("performance checks require assertions")
with tempfile.TemporaryDirectory() as path:
    tmp = Path(path)
    for file in ("b01_int.c", "perf.h"): shutil.copyfile(HERE / file, tmp / file)
    status, sample = trial(tmp, "", ["--max-slowdown=2"])
    assert status == 0 and sample["geomean"] == 2
    for reason in ("diff", "bad", "exit", "build"):
        assert trial(tmp, reason, [])[0] == 1, reason
    assert trial(tmp, "", ["--max-slowdown=1.99"])[0] == 1
    assert trial(tmp, "", ["--max-regression=5"])[0] == 2
    baseline = tmp / "reference.json"
    baseline.write_text(json.dumps(sample))
    budget = ["--baseline", str(baseline), "--max-regression=0"]
    assert trial(tmp, "", budget)[0] == 0
    sample["results"][0]["translated"]["kernel"] = [1e-7] * 5
    baseline.write_text(json.dumps(sample))
    status, report = trial(tmp, "", budget)
    assert status == 1 and report["regressions"] == ["b01_int"]
    sample["environment"]["sdk"] = "different"
    baseline.write_text(json.dumps(sample))
    assert trial(tmp, "", budget)[0] == 2
    sample["environment"]["sdk"] = "sdk"
    baseline.write_text(json.dumps(sample))
    (tmp / "perf.h").write_text("changed")
    assert trial(tmp, "", budget)[0] == 2
print("performance verdicts: 11/11 PASS")
