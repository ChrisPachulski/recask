"""Repackage a Silicon-only macOS .app bundle into a portable, re-signed x86-64 .app bundle.
Reads Contents/Info.plist to locate the main executable, scans Contents/{Frameworks,PlugIns,XPCServices,MacOS}
for arm64-only plugins and frameworks, translates everything with gdyld, places image*.bin under
Contents/Resources/recask/, and re-signs the output bundle locally with codesign.
Run bare: sbtenv/bin/python tools/bundle_app.py <input.app> <output.app> [--ui-guard-off|--no-gpu] [--sign=<id>|--no-sign] [--no-scan] [--work=<dir>] [--extra-dylib=<path>]"""
###############
# imports and constants
###############
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

from bundle_paths import bundle_path, main_executable, publish, validate_paths

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gdyld  # noqa: E402  (the translator library)
import compatibility  # noqa: E402
import native_link  # noqa: E402

USAGE = ("usage: bundle_app.py <input.app> <output.app> [--ui-guard-off|--no-gpu] "
         "[--sign=<identity>|--no-sign] [--no-scan] [--work=<dir>|--reuse=<build-dir>] [--extra-dylib=<path>]")

###############
# helpers
###############
def parse_cli(argv: list[str]) -> tuple[str, str, bool, str | None, bool, str | None, list[str], str | None, bool]:
    """Parse CLI arguments into (in_app, out_app, ui_guard, sign_id, scan, work_dir, extra_dylibs, reuse, no_gpu)."""
    if not argv or "-h" in argv or "--help" in argv:
        print(USAGE)
        sys.exit(0)
    pos = [a for a in argv if not a.startswith("--")]
    opts = [a for a in argv if a.startswith("--")]
    if len(pos) != 2: raise SystemExit(USAGE)
    ui_guard, no_gpu, scan, extras = True, False, True, []
    sign_id: str | None = "-"
    work_dir: str | None = None
    reuse: str | None = None
    for o in opts:
        if o == "--ui-guard-off": ui_guard = False
        elif o == "--no-gpu": no_gpu = True
        elif o == "--no-sign": sign_id = None
        elif o == "--no-scan": scan = False
        elif o.startswith("--sign=") and len(o) > len("--sign="): sign_id = o.split("=", 1)[1]
        elif o.startswith("--work=") and len(o) > len("--work="): work_dir = os.path.abspath(o.split("=", 1)[1])
        elif o.startswith("--reuse=") and len(o) > len("--reuse="): reuse = os.path.abspath(o.split("=", 1)[1])
        elif o.startswith("--extra-dylib=") and len(o) > len("--extra-dylib="): extras.append(os.path.abspath(o.split("=", 1)[1]))
        else: raise SystemExit(USAGE)
    if (reuse and work_dir) or (no_gpu and not ui_guard): raise SystemExit(USAGE)
    return os.path.abspath(pos[0]), os.path.abspath(pos[1]), ui_guard, sign_id, scan, work_dir, extras, reuse, no_gpu

def file_hash(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""): sha.update(block)
    return sha.hexdigest()

def receipt(folder: str, inputs: list, hosts: dict, guard: bool, libraries: list[str], no_gpu: bool) -> dict:
    """Bind a successful translation to the guest graph, native libraries and exact output bytes."""
    outputs = ["translated", *libraries] + [f"image{k}.bin" for k in range(len(inputs))]
    return {"version": 1, "ui_guard": guard, "inputs": inputs,
            "hosts": {name: [path, file_hash(Path(path))] for name, path in hosts.items()},
            "outputs": {name: file_hash(Path(bundle_path(folder, name))) for name in outputs},
            **({"no_gpu": True} if no_gpu else {})}

def run_cmd(cmd: list[str], label: str) -> None:
    """Run a subprocess command and exit cleanly with stderr on failure."""
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("bundle_app.py: %s failed (exit %d): %s" % (label, r.returncode, (r.stderr or r.stdout).strip()[-1000:]))

def stage_bundle(in_app: str, out_app: str, exe_name: str, work_dir: str, sign_id: str | None, images: list[str], libraries: list[str]) -> None:
    """Install only the current translation's artifacts into a fresh private copy."""
    shutil.copytree(in_app, out_app, symlinks=True)
    dst_exe = bundle_path(out_app, "Contents", "MacOS", exe_name)
    shutil.copy2(os.path.join(work_dir, "translated"), dst_exe)
    os.chmod(dst_exe, 0o755)
    for name in libraries:
        target = bundle_path(out_app, "Contents", "MacOS", name)
        if os.path.lexists(target): raise ValueError("code library would replace an existing bundle file: " + name)
        shutil.copy2(bundle_path(work_dir, name), target)
    recask_dir = bundle_path(out_app, "Contents", "Resources", "recask")
    os.makedirs(recask_dir)
    for b in images: shutil.copy2(b, os.path.join(recask_dir, os.path.basename(b)))
    if sign_id is not None:
        run_cmd(["codesign", "--force", "--deep", "--sign", sign_id, out_app], "codesign")
        run_cmd(["codesign", "--verify", "--deep", "--strict", out_app], "codesign --verify")

def bundle_app(in_app: str, out_app: str, ui_guard: bool, sign_id: str | None, scan: bool, work_dir: str | None,
               extra_dylibs: list[str], reuse: str | None, no_gpu: bool) -> None:
    """Translate in_app and build a portable, re-signed x86-64 bundle at out_app."""
    validate_paths(in_app, out_app, reuse or work_dir)
    exe_name, exe_path = main_executable(in_app)
    extras = list(extra_dylibs)
    if scan: extras = list(dict.fromkeys(extras + gdyld.scan_bundle(exe_path)))
    tmp = tempfile.TemporaryDirectory(prefix="recask_bundle_") if not (work_dir or reuse) else None
    if work_dir: os.makedirs(work_dir, exist_ok=True)
    wdir = reuse or (tmp.name if tmp is not None else tempfile.mkdtemp(dir=work_dir, prefix="build-"))
    try:
        try:
            saved = Path(bundle_path(wdir, "bundle.json"))
            if reuse:
                graph = gdyld.load_images(exe_path, frozenset(), extras)
                inputs = [compatibility.identity(i) for i in graph]
                count = json.loads((Path(wdir) / "host_link_cmds.json").read_text()).get("libraries", 0)
                if type(count) is not int or not 0 <= count <= len(inputs): raise ValueError("invalid code library count")
                libraries = [native_link.library_name(k) for k in range(count)]
                if json.loads(saved.read_text()) != receipt(wdir, inputs, graph[0]["host_files"], ui_guard, libraries, no_gpu):
                    raise ValueError("bundle inputs, UI guard, GPU option or build artifacts changed")
                images = [bundle_path(wdir, f"image{k}.bin") for k in range(len(graph))]
            else:
                sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=True).stdout.strip()
                res = gdyld.translate(exe_path, wdir, sdk, ui_guard=ui_guard, extra_dylibs=extras or None, require_supported=True, no_gpu=no_gpu)
                if res["error"] or res["unsupported"]:
                    raise SystemExit("bundle_app.py: build failed (unsupported=%d, error=%s)" % (
                        len(res["unsupported"]), res["error"] or "none"))
                images = res["images"]
                libraries = res["libraries"]
                if work_dir:
                    inputs = json.loads((Path(wdir) / "compatibility.json").read_text())["images"]
                    compatibility.publish(saved, receipt(wdir, inputs, res["host_files"], ui_guard, libraries, no_gpu))
                    print("reusable build:", wdir)
        except (ValueError, OSError, LookupError, MemoryError) as e:
            if isinstance(e, (KeyError, IndexError)): raise
            raise SystemExit("bundle_app.py: %s: %s" % (type(e).__name__, str(e)[-2000:])) from None
        try:
            parent = os.path.dirname(out_app)
            os.makedirs(parent, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=parent) as staging:
                staged = os.path.join(staging, os.path.basename(out_app))
                stage_bundle(in_app, staged, exe_name, wdir, sign_id, images, libraries)
                validate_paths(in_app, out_app, reuse or work_dir)
                publish(staged, out_app)
        except (ValueError, OSError, shutil.Error) as e:
            raise SystemExit("bundle_app.py: publish failed: %s: %s" % (type(e).__name__, str(e)[-2000:])) from None
        nbins = len(images)
        print("bundled %s -> %s | images: %d | plugins: %d | signed: %s" % (
            os.path.basename(in_app), out_app, nbins, len(extras), sign_id if sign_id is not None else "no"))
    finally:
        if tmp is not None: tmp.cleanup()

###############
# run
###############
bundle_app(*parse_cli(sys.argv[1:]))
