"""Record and replay ARM64 compatibility findings without compiling guest code.
Each site uses an image index, an unslid address, the original bytes and a reason.
"""
###############
# reports
###############
from __future__ import annotations
import concurrent.futures, functools, hashlib, json, multiprocessing, os, re, struct, tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import gdyld_load as loader
import recompile
from build_progress import track

SCHEMA = "recask.sites.v1"
MARKER = re.compile(rb"unsupported\(c, 0x([0-9a-f]+)ULL\);")

def data_sites(src: str, unsupported: list) -> list[int]:
    if "/* data " not in src: return []
    decoded = {row[0] for row in unsupported}
    return [a for a in (int(m[1], 16) for m in MARKER.finditer(src.encode())) if a not in decoded]

def publish(path: Path, value: dict) -> None:
    """Publish complete JSON atomically, even with concurrent writers."""
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        try:
            json.dump(value, f, separators=(",", ":"))
            f.close()
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)

def identity(img: dict) -> dict:
    return {"name": os.path.basename(img["path"]), "sha256": hashlib.sha256(img["data"]).hexdigest()}

def record(path: Path, images: list, lifts: list, stats: dict) -> int:
    """Capture the real lift's unsupported instructions before whole-program analysis."""
    sites = []
    for k, (img, li) in enumerate(zip(images, lifts)):
        for addr, op, reason in li["unsupported"] + [(a, ".word", "undecoded") for a in li.get("data_sites", [])]:
            raw, offset = loader.vm_bytes(img, addr)
            sites.append((k, addr, raw[offset:offset+4].hex(), reason or op))
    publish(path, {"schema": SCHEMA, "source": "lift", "images": [identity(i) for i in images],
                   "sites": sites, "stats": stats, "instructions": sum(li["instructions"] for li in lifts)})
    return sum(len(li["unsupported"]) for li in lifts)

def capture(directory: Path) -> dict:
    """Recover markers from a prior build, including reached undecoded data words."""
    images: list[dict] = []
    sites = []
    for path in sorted(directory.glob("image*.bin")):
        match = re.fullmatch(r"image(\d+)\.bin", path.name)
        if not match: continue
        stem = path.stem
        chunks = sorted(p for p in directory.glob(stem + "_*") if re.fullmatch(stem + r"_\d+\.cc?", p.name))
        tail = (directory / (stem + "_t.c")).read_text()
        expected = re.findall(r"extern const GPair m" + match[1] + r"_p(\d+)\[\];", tail)
        if not expected or sorted(expected) != sorted(p.stem.split("_")[1] for p in chunks):
            raise ValueError(f"missing or mixed chunks for {path}")
        img = loader.parse_image(str(path))
        image = identity(img)
        image["name"] = stem
        for chunk in chunks:
            for hit in MARKER.finditer(chunk.read_bytes()):
                addr = int(hit[1], 16)
                off = addr - img["vm_base"]
                if not 0 <= off <= len(img["data"]) - 4: raise ValueError(f"invalid marker in {chunk}")
                sites.append((len(images), addr, img["data"][off:off+4].hex(), "legacy marker"))
        images.append(image)
    if not images: raise ValueError(f"no guest images in {directory}")
    return {"schema": SCHEMA, "source": "legacy", "images": images, "sites": sorted(sites)}

###############
# independent, local instruction probes
###############
BRANCHES = {"ret", "b", "bc", "cbz", "cbnz", "tbz", "tbnz", "bl", "blr", "br"}

def probe(md: Cs, word: bytes, addr: int) -> tuple[str, str, str]:
    """Check one form. Branches need control-flow context, and runtime traps stay visible."""
    ins = next(md.disasm(word, addr), None)
    if ins is None: return "undecoded", ".word", "no decoder match"
    if ins.mnemonic.split(".")[0] in BRANCHES: return "control_flow", ins.mnemonic, "requires function context"
    trap = recompile.trap_kind(ins)
    if trap: return "trap", ins.mnemonic, trap
    try: recompile.lift(ins, set(), set())
    except (NotImplementedError, IndexError, KeyError, ValueError, TypeError) as exc:
        return "unsupported", ins.mnemonic, str(exc)
    return "lifted", ins.mnemonic, ""

@functools.lru_cache(maxsize=1)
def decoder() -> Cs:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    return md

@functools.lru_cache(maxsize=131072)
def classify(word: bytes) -> tuple[str, str, str]:
    """Reuse address-independent form classifications across blocks in a scan worker."""
    return probe(decoder(), word, 0)

def scan_block(task: tuple[int, int, bytes]) -> tuple[dict, list]:
    """Probe distinct instruction words within a bounded block and retain every suspect address."""
    k, start, data = task
    counts: Counter[str] = Counter()
    sites = []
    for i, (word,) in enumerate(struct.iter_unpack("4s", data)):
        # B/BL, CBZ/CBNZ and TBZ/TBNZ. Their displacement bits churn the form cache.
        if (word[3] & 0x7c) in (0x14, 0x34):
            counts["control_flow"] += 1
            continue
        status, name, reason = classify(word)
        counts[status] += 1
        if status in ("unsupported", "undecoded", "trap"):
            sites.append((k, start + i * 4, word.hex(), reason or name))
    return dict(counts), sites

def scan(images: list, jobs: int) -> dict:
    """Screen instruction sections, including possible inline data and unreachable paths."""
    counts: Counter[str] = Counter()
    sites = []
    blocks = ((k, addr + i, img["data"][off+i:off+min(size, i+262144)]) for k, img in enumerate(images)
              for addr, size, off in loader.code_sections(img) for i in range(0, size, 262144))
    with concurrent.futures.ProcessPoolExecutor(jobs, mp_context=multiprocessing.get_context("fork")) as pool:
        total = sum((n + 262143) // 262144 for img in images for _, n, _ in loader.code_sections(img))
        for tally, records in track("Screening code blocks", pool.map(scan_block, blocks), total):
            counts.update(tally)
            sites.extend(records)
    if not counts: raise ValueError("no instruction words found")
    return {"schema": SCHEMA, "source": "screen", "images": [identity(i) for i in images], "sites": sites,
            "counts": dict(counts), "instructions": sum(counts.values())}

def replay(report: dict) -> dict:
    """Recheck captured bytes in their original address context without needing the source app."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA or report.get("source") not in ("legacy", "screen", "lift", "synthetic"):
        raise ValueError("invalid compatibility report")
    if not isinstance(report.get("sites"), list) or not isinstance(report.get("images"), list) or not report["images"]:
        raise ValueError("invalid compatibility report")
    if any(not isinstance(img, dict) or not isinstance(img.get("name"), str) for img in report["images"]):
        raise ValueError("invalid image identity")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    counts: Counter[str] = Counter()
    pending: Counter[str] = Counter()
    seen: set[str] = set()
    unresolved: Counter[str] = Counter()
    examples: dict[str, Any] = {}
    for k, addr, raw, _reason in report["sites"]:
        word = bytes.fromhex(raw)
        if len(word) != 4 or type(k) is not int or type(addr) is not int or not 0 <= k < len(report["images"]) or not 0 <= addr < 2**64:
            raise ValueError("invalid replay site")
        status, op, reason = probe(md, word, addr)
        if report["source"] == "synthetic" and op != _reason: raise ValueError(f"expected {_reason}, decoded {op}")
        if status in ("unsupported", "lifted"): seen.add(op)
        if status == "unsupported": unresolved[op] += 1
        counts[status] += 1
        if status != "lifted":
            pending[op] += 1
            examples.setdefault(op, [report["images"][k]["name"], hex(addr), raw, reason])
    return {"counts": dict(counts), "pending": dict(pending.most_common()), "examples": examples,
            "unsupported": dict(unresolved), "mnemonics": sorted(seen)}
