"""Repackage a Silicon-only macOS .app bundle into a portable, re-signed x86-64 .app bundle.
Reads Contents/Info.plist to locate the main executable, scans Contents/{Frameworks,PlugIns,XPCServices,MacOS}
for arm64-only plugins and frameworks, translates everything with gdyld, places image*.bin under
Contents/Resources/recask/, and re-signs the output bundle locally with codesign.
Run bare: sbtenv/bin/python tools/bundle_app.py <input.app> <output.app> [--ui-guard-off] [--sign=<id>|--no-sign] [--no-scan] [--work=<dir>] [--extra-dylib=<path>]"""
###############
# imports and constants
###############
from __future__ import annotations
import glob, os, plistlib, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gdyld  # noqa: E402  (the translator library)

USAGE = ("usage: bundle_app.py <input.app> <output.app> [--ui-guard-off] "
         "[--sign=<identity>|--no-sign] [--no-scan] [--work=<dir>] [--extra-dylib=<path>]")

###############
# helpers
###############
def parse_cli(argv: list[str]) -> tuple[str, str, bool, str | None, bool, str | None, list[str]]:
    """Parse CLI arguments into (in_app, out_app, ui_guard, sign_id, scan, work_dir, extra_dylibs)."""
    if not argv or "-h" in argv or "--help" in argv:
        print(USAGE)
        sys.exit(0)
    pos = [a for a in argv if not a.startswith("--")]
    opts = [a for a in argv if a.startswith("--")]
    if len(pos) != 2: raise SystemExit(USAGE)
    ui_guard, scan, extras = True, True, []
    sign_id: str | None = "-"
    work_dir: str | None = None
    for o in opts:
        if o == "--ui-guard-off": ui_guard = False
        elif o == "--no-sign": sign_id = None
        elif o == "--no-scan": scan = False
        elif o.startswith("--sign=") and len(o) > len("--sign="): sign_id = o.split("=", 1)[1]
        elif o.startswith("--work=") and len(o) > len("--work="): work_dir = os.path.abspath(o.split("=", 1)[1])
        elif o.startswith("--extra-dylib=") and len(o) > len("--extra-dylib="): extras.append(os.path.abspath(o.split("=", 1)[1]))
        else: raise SystemExit(USAGE)
    return os.path.abspath(pos[0]), os.path.abspath(pos[1]), ui_guard, sign_id, scan, work_dir, extras

def main_executable(app_path: str) -> tuple[str, str]:
    """Return (CFBundleExecutable name, absolute path to Contents/MacOS/<exe>) from Info.plist."""
    plist_path = os.path.join(app_path, "Contents", "Info.plist")
    if not os.path.isfile(plist_path): raise SystemExit("bundle_app.py: missing Info.plist in %s" % app_path)
    with open(plist_path, "rb") as f: info = plistlib.load(f)
    name = info.get("CFBundleExecutable")
    if not isinstance(name, str) or not name:
        raise SystemExit("bundle_app.py: CFBundleExecutable missing in %s" % plist_path)
    exe = os.path.join(app_path, "Contents", "MacOS", name)
    if not os.path.isfile(exe): raise SystemExit("bundle_app.py: executable not found: %s" % exe)
    return name, exe

def run_cmd(cmd: list[str], label: str) -> None:
    """Run a subprocess command and exit cleanly with stderr on failure."""
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("bundle_app.py: %s failed (exit %d): %s" % (label, r.returncode, (r.stderr or r.stdout).strip()[-1000:]))

def package_bundle(in_app: str, out_app: str, exe_name: str, work_dir: str, sign_id: str | None) -> int:
    """Copy in_app -> out_app, install translated exe + image*.bin into Resources/recask, and optionally re-sign."""
    if os.path.realpath(in_app) == os.path.realpath(out_app):
        raise SystemExit("bundle_app.py: output.app must differ from input.app")
    if os.path.exists(out_app): shutil.rmtree(out_app)
    shutil.copytree(in_app, out_app, symlinks=True)
    dst_exe = os.path.join(out_app, "Contents", "MacOS", exe_name)
    shutil.copy2(os.path.join(work_dir, "translated"), dst_exe)
    os.chmod(dst_exe, 0o755)
    recask_dir = os.path.join(out_app, "Contents", "Resources", "recask")
    os.makedirs(recask_dir, exist_ok=True)
    bins = sorted(glob.glob(os.path.join(work_dir, "image*.bin")))
    for b in bins: shutil.copy2(b, os.path.join(recask_dir, os.path.basename(b)))
    subprocess.run(["xattr", "-dr", "com.apple.quarantine", out_app], capture_output=True)
    if sign_id is not None:
        run_cmd(["codesign", "--force", "--deep", "--sign", sign_id, out_app], "codesign")
        run_cmd(["codesign", "--verify", "--deep", "--strict", out_app], "codesign --verify")
    return len(bins)

def bundle_app(in_app: str, out_app: str, ui_guard: bool, sign_id: str | None, scan: bool, work_dir: str | None,
               extra_dylibs: list[str]) -> None:
    """Translate in_app and build a portable, re-signed x86-64 bundle at out_app."""
    exe_name, exe_path = main_executable(in_app)
    extras = list(extra_dylibs)
    if scan: extras = list(dict.fromkeys(extras + gdyld.scan_bundle(exe_path)))
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=True).stdout.strip()
    tmp = tempfile.TemporaryDirectory(prefix="recask_bundle_") if work_dir is None else None
    wdir = tmp.name if tmp is not None else (work_dir or "")
    try:
        try:
            res = gdyld.translate(exe_path, wdir, sdk, ui_guard=ui_guard, extra_dylibs=extras or None)
        except (ValueError, OSError, LookupError, MemoryError) as e:
            if isinstance(e, (KeyError, IndexError)): raise
            raise SystemExit("bundle_app.py: %s: %s" % (type(e).__name__, str(e)[-2000:])) from None
        if res["error"] or res["unsupported"]:
            raise SystemExit("bundle_app.py: build failed (unsupported=%d, error=%s)" % (
                len(res["unsupported"]), res["error"][-1000:] or "none"))
        nbins = package_bundle(in_app, out_app, exe_name, wdir, sign_id)
        print("bundled %s -> %s | images: %d | plugins: %d | signed: %s" % (
            os.path.basename(in_app), out_app, nbins, len(extras), sign_id if sign_id is not None else "no"))
    finally:
        if tmp is not None: tmp.cleanup()

###############
# run
###############
IN_APP, OUT_APP, UI_GUARD, SIGN_ID, SCAN, WORK_DIR, EXTRAS = parse_cli(sys.argv[1:])
bundle_app(IN_APP, OUT_APP, UI_GUARD, SIGN_ID, SCAN, WORK_DIR, EXTRAS)
