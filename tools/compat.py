"""Screen a thin arm64 executable or .app, compile only its host bridge, or replay saved sites.
Run sbtenv/bin/python tools/compat.py --help. No guest executable is launched.
"""
###############
# inputs
###############
from __future__ import annotations
import argparse, json, math, os, subprocess, sys, tempfile, time
from pathlib import Path
from bundle_paths import main_executable

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sbt"))
import compatibility as compat
import cases_i8mm
import gdyld
import lift_neon

FAMILIES = {
    "byte products": {row[0] for row in cases_i8mm.FORMS},
    "pairwise extrema": lift_neon.PAIR_EXTREMA,
    "absolute comparisons": {"facgt", "facge"},
    "bounded rounding": {f"frint{w}{m}" for w in (32, 64) for m in ("x", "z")},
    "saturating shifts": {"sqshl", "uqshl", "sqrshl", "uqrshl", "sqshlu"},
    "doubling multiplies": {k + s for k in lift_neon.QDMUL for s in ("", "2")},
    "complex addition": {"fcadd"},
    "saturating arithmetic": {"sqadd", "sqsub", "uqadd", "uqsub", "sqabs", "sqneg"},
    "widening": {k + s for k in lift_neon.LONG for s in ("", "2")},
    "narrowing": {k + s for k in lift_neon.NARROW for s in ("", "2")},
}

def family(op: str) -> dict:
    """List peer mnemonics without equating dispatch support with verified operand forms."""
    for name, members in FAMILIES.items():
        if op in members:
            info: dict = {"family": name, "registered": sorted(members & lift_neon.MNEMONICS),
                          "missing": sorted(members - lift_neon.MNEMONICS)}
            if name == "byte products":
                info["forms"] = len(cases_i8mm.FORMS)
                info["alias_patterns"] = len(cases_i8mm.ALIASES)
            return info
    return {"family": "unclassified", "mnemonic": op}

def host(exe: str, extras: list[str], ui_guard: bool) -> dict:
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="recask-host-") as folder:
        result = gdyld.translate(exe, folder, sdk, ui_guard=ui_guard, extra_dylibs=extras, host_only=True)
        classes = Path(folder) / "classes.json"
        classes.write_text(json.dumps(result["classes"]))
        audit = subprocess.run([sys.executable, str(Path(__file__).with_name("abi_audit.py")), folder, str(classes)],
                               text=True, capture_output=True)
    lines = result["diagnostics"].splitlines()
    differences = audit.stdout.splitlines()
    return {"exit": result["host_exit"], "seconds": round(result["seconds"], 3),
            "images": len(result["images"]), "imports": result["classes"],
            "abi": differences if not audit.returncode else [audit.stderr[-1500:]],
            "abi_exit": audit.returncode, "open_layouts": sum(line.startswith("OPEN") for line in differences),
            "warnings": sum("warning:" in line for line in lines),
            "errors": [line for line in lines if "error:" in line][:20] or (lines[-8:] if result["host_exit"] else [])}

def analyze(path: Path, args: argparse.Namespace) -> dict:
    """Run cheap checks first and keep the instruction findings if host preparation fails."""
    exe = main_executable(str(path))[1] if path.is_dir() else str(path)
    extras = list(dict.fromkeys((gdyld.scan_bundle(exe) if path.is_dir() or args.scan_bundle else []) +
                                [os.path.abspath(p) for p in args.extra_dylib]))
    report = {}
    if not args.host_only:
        report = compat.scan(gdyld.load_images(exe, frozenset(), extras), args.jobs)
    if not args.no_host:
        try: report["host"] = host(exe, extras, not args.ui_guard_off)
        except (OSError, ValueError, LookupError, MemoryError, subprocess.SubprocessError) as exc:
            report["host"] = {"exit": 1, "errors": [str(exc)[:2000]]}
    return report

def check(item: str, args: argparse.Namespace) -> tuple[dict, bool]:
    start = time.monotonic()
    if args.action == "family":
        info = family(item)
        failed = bool(info.get("missing")) or info["family"] == "unclassified"
        if args.exercise and not failed:
            root = Path(__file__).resolve().parents[1]
            test = ([str(root / "tests/stabilization/run_i8mm.py")] if info["family"] == "byte products"
                    else [str(root / "sbt/microtest.py"), "cases_neon", "cases_neon_adv1", "cases_neon_adv2"])
            run = subprocess.run([sys.executable, *test], capture_output=True, text=True)
            info["test"] = (run.stdout if run.returncode == 0 else run.stdout + run.stderr).strip()[-1200:]
            failed = run.returncode != 0
        return info, failed
    path = Path(item).absolute()
    if args.action == "analyze": report = analyze(path, args)
    elif args.action == "capture": report = compat.capture(path)
    else: report = json.loads(path.read_text())
    failed = False
    summary = {"input": item, "action": args.action}
    if "schema" in report or args.action != "analyze":
        replay = compat.replay(report)
        pending = replay["pending"]
        catalog = [family(op) for op in replay.pop("mnemonics")]
        summary.update(replay, images=len(report["images"]), instructions=report.get("instructions"),
                       sites=len(report["sites"]), source=report["source"],
                       families=list({f["family"]: f for f in catalog if f["family"] != "unclassified"}.values()))
        failed = sum(pending.values()) > args.max_pending
        if "counts" in report: summary["screen_counts"] = report["counts"]
    if "host" in report and args.action == "analyze":
        checks = report["host"].copy()
        if "imports" in checks:
            checks["imports"] = {k: len(v) for k, v in checks["imports"].items()}
        summary["host"] = checks
        failed |= bool(checks["exit"] or checks.get("abi_exit") or checks.get("open_layouts"))
    if args.output:
        with args.output.open("x") as dest: json.dump(report, dest, separators=(",", ":"))
    elapsed = time.monotonic() - start
    summary["seconds"] = round(elapsed, 3)
    if args.max_seconds is not None and elapsed > args.max_seconds:
        summary["over_budget"] = True
        failed = True
    return summary, failed

###############
# command
###############
PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument("action", choices=["analyze", "capture", "replay", "family"])
PARSER.add_argument("inputs", nargs="+", help="executable/app, old build folder, report JSON, or mnemonic")
PARSER.add_argument("--output", type=Path, help="new JSON file for analyze or capture")
PARSER.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
PARSER.add_argument("--max-pending", type=int, default=0, help="allowed unresolved sites per input")
PARSER.add_argument("--max-seconds", type=float, help="fail when an input exceeds this elapsed time")
PARSER.add_argument("--scan-bundle", action="store_true")
PARSER.add_argument("--extra-dylib", action="append", default=[])
PARSER.add_argument("--ui-guard-off", action="store_true")
PARSER.add_argument("--exercise", action="store_true", help="run reference tests for a recognized NEON family")
MODES = PARSER.add_mutually_exclusive_group()
MODES.add_argument("--host-only", action="store_true")
MODES.add_argument("--no-host", action="store_true")
ARGS = PARSER.parse_args()
if ARGS.exercise and ARGS.action != "family": PARSER.error("--exercise requires family")
if ARGS.jobs < 1 or ARGS.max_pending < 0 or (ARGS.max_seconds is not None and not 0 < ARGS.max_seconds < math.inf):
    PARSER.error("invalid worker count or budget")
if ARGS.output and (ARGS.action not in ("analyze", "capture") or len(ARGS.inputs) != 1 or ARGS.output.exists()):
    PARSER.error("--output requires one analyze/capture input and a new file")
if ARGS.action != "analyze" and (ARGS.no_host or ARGS.host_only or ARGS.extra_dylib or ARGS.scan_bundle or ARGS.ui_guard_off):
    PARSER.error("host and library options require analyze")
EXIT = 0
for _item in ARGS.inputs:
    try:
        _summary, _failed = check(_item, ARGS)
        print(json.dumps(_summary, sort_keys=True), flush=True)
        EXIT = max(EXIT, int(_failed))
    except (OSError, ValueError, LookupError, TypeError, SystemExit) as _error:
        print(json.dumps({"input": _item, "error": str(_error)}), flush=True)
        EXIT = 2
sys.exit(EXIT)
