"""Plan x86-64 macOS links with one or more separately loaded guest code libraries.
Each image owns its direct branch targets. Calls across images go through the host dispatch table.
"""
###############
# object grouping and linker inputs
###############
from __future__ import annotations
import os, re
from pathlib import Path

IMAGE_OBJECT = re.compile(r"image(\d+)_(?:\d+\.c[c]?|\d+_eh\.cpp|t\.c)\.o")
LIMIT = 1280 * 1024**2
RUNTIME = ("dispatch", "unsupported", "gd_die", "gd_icall_slow", "gd_imp_slow", "gd_nopair", "gd_fpcr_read", "gd_fpcr_write",
           "gd_eh_run", "gd_eh_run_at", "gd_msgsend", "gd_jumpto", "s_xa", "s_xv", "gbridge", "gbridge_leaf")

def groups(objects: list[str], limit: int = LIMIT) -> list[dict[int, list[str]]]:
    """Pack whole images together and never separate a chunk from its direct callees."""
    by_image: dict[int, list[str]] = {}
    for obj in objects:
        match = IMAGE_OBJECT.fullmatch(os.path.basename(obj))
        if match: by_image.setdefault(int(match[1]), []).append(obj)
    result: list[dict[int, list[str]]] = []
    used = 0
    for idx, files in by_image.items():
        size = sum(os.stat(p).st_size for p in files)
        if not result or used + size > limit:
            result.append({})
            used = 0
        result[-1][idx] = files
        used += size
    return result

def library_name(index: int) -> str:
    return f"RecaskCode{index}.dylib"

def loader_source(parts: list[dict[int, list[str]]]) -> str:
    """First lookup happens after the host reserves its guest image, import and handle addresses."""
    code = ['#include <stdint.h>', '#include <dlfcn.h>', '#include <pthread.h>',
            'typedef struct CPU CPU;', 'typedef void (*gfn)(CPU*);', 'typedef struct GPair GPair;',
            'extern void gd_die(const char*,uint64_t);', 'static pthread_once_t once=PTHREAD_ONCE_INIT;']
    setup = ['static void load_code(void){']
    wrappers = []
    for j, images in enumerate(parts):
        setup.append(f'void* h{j}=dlopen("@executable_path/{library_name(j)}",RTLD_NOW|RTLD_FIRST|RTLD_LOCAL);')
        setup.append(f'if(!h{j}) gd_die(dlerror(),{j});')
        for i in images:
            for suffix, ret in (("lookup", "gfn"), ("lookup_p", "const GPair*")):
                name = f"m{i}_{suffix}"
                code.append(f"static {ret} (*p_{name})(uint64_t);")
                setup.append(f'p_{name}=dlsym(h{j},"{name}"); if(!p_{name}) gd_die(dlerror(),{i});')
                wrappers.append(f"{ret} {name}(uint64_t a){{pthread_once(&once,load_code); return p_{name}(a);}}")
    return "\n".join(code + setup + ["}"] + wrappers) + "\n"

def split_commands(link: list[str], objects: list[str], out: Path, flags: list[str], limit: int = LIMIT) -> tuple[list[list[str]], list[str]]:
    """Return library and loader build commands followed by the replacement host link."""
    parts = groups(objects, limit)
    if not parts: raise ValueError("split link requires guest objects")
    source = out / "gd_loader.c"
    source.write_text(loader_source(parts))
    loader = str(source) + ".o"
    commands = [link[:3] + ["-O2", "-x", "c", "-c", str(source), "-o", loader]]
    guest = set()
    for j, images in enumerate(parts):
        name = library_name(j)
        files = [obj for batch in images.values() for obj in batch]
        guest.update(files)
        exports = [f"-Wl,-exported_symbol,_m{i}_{s}" for i in images for s in ("lookup", "lookup_p")]
        # Keep weak RTTI coalescible with the executable so GuestResume catches match across images.
        exports.append("-Wl,-exported_symbol,__ZT*11GuestResume")
        imports = [f"-Wl,-U,_{sym}" for sym in RUNTIME]
        commands.append(link[:3] + flags + ["-dynamiclib", "-install_name", "@loader_path/" + name] +
                        files + imports + exports + ["-o", str(out / name)])
    return commands, [arg for arg in link[:-2] if arg not in guest] + [loader, *link[-2:]]
