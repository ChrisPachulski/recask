"""Filesystem boundaries for staging and publishing macOS application bundles."""
###############
# imports and constants
###############
from __future__ import annotations
import ctypes, os, plistlib

def main_executable(app_path: str) -> tuple[str, str]:
    """Return (CFBundleExecutable name, absolute path to Contents/MacOS/<exe>) from Info.plist."""
    plist_path = bundle_path(app_path, "Contents", "Info.plist")
    if not os.path.isfile(plist_path): raise SystemExit("bundle_app.py: missing Info.plist in %s" % app_path)
    with open(plist_path, "rb") as f: info = plistlib.load(f)
    name = info.get("CFBundleExecutable")
    if not isinstance(name, str) or not name:
        raise SystemExit("bundle_app.py: CFBundleExecutable missing in %s" % plist_path)
    exe = bundle_path(app_path, "Contents", "MacOS", name)
    if not os.path.isfile(exe): raise SystemExit("bundle_app.py: executable not found: %s" % exe)
    return name, exe

###############
# functions
###############
def validate_paths(src: str, dst: str, work: str | None) -> None:
    """Keep the source, output and scratch trees disjoint and refuse existing destinations."""
    if os.path.lexists(dst): raise SystemExit("bundle_app.py: destination already exists: " + dst)
    roots = [os.path.realpath(p) for p in (src, dst, work) if p]
    for i, a in enumerate(roots):
        for b in roots[:i]:
            if os.path.commonpath([a, b]) in (a, b) or contains(a, b) or contains(b, a):
                raise SystemExit("bundle_app.py: input, output and work directories must be separate")

def contains(root: str, path: str) -> bool:
    """Match existing ancestors by inode, including aliases on case-insensitive volumes."""
    if not os.path.exists(root): return False
    while True:
        if os.path.exists(path) and os.path.samefile(root, path): return True
        parent = os.path.dirname(path)
        if parent == path: return False
        path = parent

def publish(staged: str, destination: str) -> None:
    """Use Darwin renamex_np with RENAME_EXCL so even a late destination is preserved."""
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    if rename(os.fsencode(staged), os.fsencode(destination), 0x04):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), destination)

def bundle_path(app: str, *parts: str) -> str:
    """Reject symbolic links along a packaging read or write path."""
    path = app
    for part in parts:
        if not part or part in (".", "..") or "/" in part:
            raise SystemExit("bundle_app.py: invalid path component: " + repr(part))
        path = os.path.join(path, part)
        if os.path.islink(path): raise SystemExit("bundle_app.py: unexpected symlink: " + path)
    return path
