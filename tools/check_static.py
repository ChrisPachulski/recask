"""Static analysis and architectural invariant gate for recask: runs ruff against pyproject.toml and checks
import-layer boundaries, SP-publish discipline (cgen.publish), 100% function type annotations in sbt/ and tools/,
and absence of bare except clauses. Exits 1 on any failure (sbt/gate.py).
Run bare: sbtenv/bin/python tools/check_static.py"""
###############
# imports and constants
###############
from __future__ import annotations
import ast, glob, os, re, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gate  # noqa: E402

RUFF_TARGETS = ["sbt", "tools", "tests", "guestrt"]
MYPY_EXTRA = ["tests/formal/verify_lifter_z3.py", "tests/formal/verify_send_cache_model.py"]   # extra verification scripts checked alongside all core sbt/ + tools/ files
ALLOWED_IMPORTS = {                                                                            # sbt module -> permitted local sbt imports (strictly acyclic)
    "cgen": frozenset(),
    "gate": frozenset(),
    "macho": frozenset(),
    "gswift_ir": frozenset(),
    "gdyld_hdr": frozenset(),
    "recompile_cf": frozenset(),
    "lift_scalar": frozenset({"cgen"}),
    "lift_neon": frozenset({"cgen"}),
    "lift_cache": frozenset({"lift_neon"}),
    "native_link": frozenset(),
    "build_progress": frozenset(),
    "compatibility": frozenset({"gdyld_load", "recompile", "build_progress"}),
    "recompile_abi": frozenset({"recompile_cf"}),
    "recompile": frozenset({"cgen", "lift_scalar", "lift_neon", "recompile_cf", "recompile_abi"}),
    "gdyld_load": frozenset({"macho"}),
    "gswift_iface": frozenset({"gswift_ir"}),
    "gswift": frozenset({"gswift_ir", "gswift_iface"}),
    "gdyld": frozenset({"macho", "recompile", "gswift", "gdyld_load", "gdyld_hdr", "lift_cache", "compatibility", "native_link", "build_progress"}),
}
SP_WRITE_RE = re.compile(r"c->SP\s*=")
SP_ALLOWED_LINES = ("SPILL_TEXT =", 'replace("GD_SPW;"')               # infrastructure sites in recompile_abi.py / recompile.py
LIFTER_FILES = ["sbt/lift_scalar.py", "sbt/lift_neon.py", "sbt/recompile.py", "sbt/recompile_abi.py"]

###############
# checks
###############
def core_py_files() -> list[str]:
    """All core Python files in sbt/ and tools/ (excluding cases_* microtest data modules)."""
    paths = glob.glob(os.path.join(ROOT, "sbt", "*.py")) + glob.glob(os.path.join(ROOT, "tools", "*.py"))
    return sorted(p for p in paths if not os.path.basename(p).startswith("cases_"))

def check_ruff() -> tuple[str, str]:
    """Run ruff check against pyproject.toml across sbt, tools, tests, and guestrt."""
    exe = os.path.join(os.path.dirname(sys.executable), "ruff")
    if not os.path.exists(exe): exe = shutil.which("ruff") or ""
    if not exe:
        return "ruff", "FAIL ruff executable not found in sbtenv or PATH"
    cmd = [exe, "check", "--config", os.path.join(ROOT, "pyproject.toml")] + [os.path.join(ROOT, t) for t in RUFF_TARGETS]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        tail = " | ".join(r.stdout.strip().splitlines()[:8])
        return "ruff", "FAIL %s" % (tail or r.stderr.strip()[:300])
    return "ruff", "PASS (%d trees)" % len(RUFF_TARGETS)

def check_mypy() -> tuple[str, str]:
    """Run mypy against pyproject.toml on 100% of core sbt/ + tools/ files plus MYPY_EXTRA."""
    exe = os.path.join(os.path.dirname(sys.executable), "mypy")
    if not os.path.exists(exe): exe = shutil.which("mypy") or ""
    if not exe:
        return "mypy", "FAIL mypy executable not found in sbtenv or PATH"
    core = core_py_files()
    extra = [os.path.join(ROOT, f) for f in MYPY_EXTRA]
    cmd = [exe, "--config-file", os.path.join(ROOT, "pyproject.toml")] + core + extra
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        tail = " | ".join(r.stdout.strip().splitlines()[:8])
        return "mypy", "FAIL %s" % (tail or r.stderr.strip()[:300])
    return "mypy", "PASS (%d/%d core files + %d test)" % (len(core), len(core), len(extra))

def local_imports(path: str, local_mods: set[str]) -> set[str]:
    """Set of local sbt module names imported by `path`."""
    tree = ast.parse(open(path).read(), path)
    imps: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imps.update(a.name.split(".")[0] for a in node.names if a.name.split(".")[0] in local_mods)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module.split(".")[0]
            if mod in local_mods: imps.add(mod)
    return imps

def check_import_boundaries() -> tuple[str, str]:
    """Verify sbt/ modules respect ALLOWED_IMPORTS layer boundaries and have zero import cycles."""
    local_mods = {os.path.splitext(os.path.basename(p))[0] for p in glob.glob(os.path.join(ROOT, "sbt", "*.py"))}
    bad = []
    graph: dict[str, set[str]] = {}
    for mod, allowed in sorted(ALLOWED_IMPORTS.items()):
        path = os.path.join(ROOT, "sbt", mod + ".py")
        imps = local_imports(path, local_mods)
        graph[mod] = imps & set(ALLOWED_IMPORTS)
        extra = sorted(imps - allowed)
        if extra: bad.append("%s->%s" % (mod, extra))
    # Topological check: every module in ALLOWED_IMPORTS must resolve with zero cycles
    rem = {m: set(ds) for m, ds in graph.items()}
    while rem:
        ready = [m for m, ds in rem.items() if not ds]
        if not ready:
            bad.append("cycle:%s" % sorted(rem))
            break
        for m in ready: rem.pop(m)
        for ds in rem.values(): ds.difference_update(ready)
    return "import_boundaries", "FAIL %s" % bad if bad else "PASS (%d modules, acyclic)" % len(ALLOWED_IMPORTS)

def check_sp_publish() -> tuple[str, str]:
    """Verify lifter modules never emit raw c->SP= writes outside cgen.publish() infrastructure."""
    bad = []
    for rel in LIFTER_FILES:
        for i, ln in enumerate(open(os.path.join(ROOT, rel)), 1):
            if SP_WRITE_RE.search(ln) and not any(ok in ln for ok in SP_ALLOWED_LINES):
                bad.append("%s:%d" % (rel, i))
    return "sp_publish", "FAIL raw c->SP= at %s" % bad if bad else "PASS (%d files)" % len(LIFTER_FILES)

def check_annotations() -> tuple[str, str]:
    """Verify 100% of functions in core sbt/ and tools/ annotate every parameter and return."""
    files = core_py_files()
    missing = []
    funcs = 0
    for path in files:
        rel = os.path.relpath(path, ROOT)
        tree = ast.parse(open(path).read(), path)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                funcs += 1
                args = node.args.args + node.args.kwonlyargs
                if node.returns is None or any(a.annotation is None for a in args):
                    missing.append("%s:%d:%s" % (rel, node.lineno, node.name))
    return "annotations", "FAIL missing annotations: %s" % missing[:10] if missing else "PASS (%d funcs in %d files)" % (funcs, len(files))

def check_bare_except() -> tuple[str, str]:
    """Verify no bare `except:` clauses exist in sbt/ or tools/."""
    files = sorted(glob.glob(os.path.join(ROOT, "sbt", "*.py")) + glob.glob(os.path.join(ROOT, "tools", "*.py")))
    bad = []
    for path in files:
        rel = os.path.relpath(path, ROOT)
        tree = ast.parse(open(path).read(), path)
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                bad.append("%s:%d" % (rel, node.lineno))
    return "no_bare_except", "FAIL bare except at %s" % bad if bad else "PASS (%d files)" % len(files)

###############
# run
###############
VERDICTS = [check_ruff(), check_mypy(), check_import_boundaries(), check_sp_publish(), check_annotations(), check_bare_except()]
for _name, _verdict in VERDICTS:
    print("%-20s %s" % (_name, _verdict))
gate.finish(VERDICTS)
