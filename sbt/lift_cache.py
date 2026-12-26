"""Content-addressed checkpoints of lifted guest chunks, before ABI planning and host compilation.
Only use a private, trusted cache directory. Values contain generated source, never executable Python.
"""
###############
# fingerprints
###############
from __future__ import annotations
import ast, hashlib, json, os, sys, tempfile, zlib
from pathlib import Path
from typing import Any
import capstone
import lift_neon

ROOT = Path(__file__).resolve().parent
SOURCES = ("lift_cache", "compatibility", "gdyld", "gdyld_load", "macho", "recompile", "recompile_abi", "recompile_cf", "lift_scalar", "cgen")

def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def fingerprints() -> tuple[str, dict[str, str]]:
    """Keep shared dependencies global and fingerprint isolated NEON handlers by mnemonic."""
    tree = ast.parse((ROOT / "lift_neon.py").read_text())
    shared, handlers = [], {}
    names = {f.__name__ for f in lift_neon.DISPATCH.values()}
    # A handler also called outside dispatch (e.g. lift_elem) is a shared dependency.
    refs = {n.id for node in tree.body if not (isinstance(node, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == "DISPATCH" for t in node.targets)) for n in ast.walk(node) if isinstance(n, ast.Name)}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names - refs:
            handlers[node.name] = ast.dump(node)
        elif not (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("DISPATCH", "ELEM") for t in node.targets)):
            shared.append(ast.dump(node))
    per_op = {m: digest([f.__name__, handlers.get(f.__name__), lift_neon.ELEM.get(m),
                         lift_neon.ELEM.get(m[:-1]) if m in lift_neon.PAIR_EXTREMA else None])
              for m, f in lift_neon.DISPATCH.items()}
    versions = [hashlib.sha256((ROOT / (name + ".py")).read_bytes()).hexdigest() for name in SOURCES]
    return digest([sys.version, capstone.__version__, capstone.cs_version(), versions, shared]), per_op

def image_key(img: dict, index: int, shared: str, cxx: bool, chunk_size: int) -> str:
    """Image-wide reads include jump tables and interior references outside the current chunk."""
    return digest([shared, index, hashlib.sha256(img["data"]).hexdigest(), img["slide"], img["id"],
                   img.get("indirect_setjmp", False), os.environ.get("GDYLD_ABI"), cxx, chunk_size])

###############
# typed metadata and atomic records
###############
def pack(x: Any) -> Any:
    if isinstance(x, dict): return ["dict", [[pack(k), pack(v)] for k, v in x.items()]]
    if isinstance(x, (set, frozenset, tuple, list)): return [type(x).__name__, [pack(i) for i in x]]
    return x

def unpack(x: Any) -> Any:
    if not isinstance(x, list): return x
    tag, items = x
    if tag == "dict": return {unpack(k): unpack(v) for k, v in items}
    return {"list": list, "tuple": tuple, "set": set, "frozenset": frozenset}[tag](unpack(i) for i in items)

def load(path: Path, key: str, versions: dict[str, str]) -> tuple | None:
    """A miss, a torn entry or a changed handler requires a fresh lift."""
    try:
        raw = path.read_bytes()
        if hashlib.sha256(raw[32:]).digest() != raw[:32]: return None
        saved, deps, payload = json.loads(zlib.decompress(raw[32:]))
        if key != saved or any(versions.get(name) != value for name, value in deps.items()): return None
        return unpack(payload)
    except (OSError, ValueError, TypeError, KeyError, zlib.error):
        return None

def save(path: Path, key: str, deps: dict, value: tuple) -> None:
    payload = zlib.compress(json.dumps([key, deps, pack(value)], separators=(",", ":")).encode(), 1)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(hashlib.sha256(payload).digest() + payload)
            f.close()
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)
