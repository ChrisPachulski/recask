"""Control-flow recovery for sbt/recompile.py: recursive descent from function entries,
register value tracking, jump-table and label-table decoding, and code-reference scanning.
Pure leaf module; no local sbt imports."""
###############
# imports and constants
###############
from __future__ import annotations
import struct
from typing import Any
from capstone.arm64 import (ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM, ARM64_EXT_SXTW, ARM64_EXT_UXTW, ARM64_SFT_LSL)

DATA_MNEMONIC = ".byte"                                                # capstone skipdata word (macho.iter_functions)
CALLS = {"bl", "blr", "blraa", "blrab", "blraaz", "blrabz"}
CALL_CLOBBER = {"x%d" % k for k in range(19)} | {"x30"}                 # AAPCS64 caller-saved after any call
NO_FALL = {"b", "br", "ret", "retaa", "retab", "eret", "udf", "brk", "hlt", "braa", "brab", "braaz", "brabz", "drps"}
BRANCH_IMM = {"b", "cbz", "cbnz", "tbz", "tbnz"}                       # direct intra-function edges (b.cond / bc.cond apart)
TABLE_LOADS = {"ldrb": (1, "B"), "ldrsb": (1, "b"), "ldrh": (2, "H"), "ldrsh": (2, "h"), "ldrsw": (4, "i"), "ldr": (4, "I")}
DEF_WINDOW = 48                                                        # instructions scanned back for a register's definition
MAX_TABLE = 4096                                                       # entries; a larger bound is not a switch
LABEL_KINDS = ("label", "lword")                                       # br_kind's decodes of words the program may rewrite
PAGE_WINDOW = 16                                                       # words followed after an adrp (page_uses); past it the whole page counts

###############
# code versus data: recursive descent from the entry, jump tables
###############
def xname(name: str) -> str:
    """Canonical 64-bit name of an integer register ('w8' -> 'x8', 'lr' -> 'x30'); other names unchanged."""
    n = {"lr": "x30", "fp": "x29", "wsp": "sp", "wzr": "xzr"}.get(name, name)
    return "x" + n[1:] if n[:1] == "w" and n[1:].isdigit() else n

def writes(ins: Any) -> set:
    """Integer registers (canonical x names) one instruction writes; calls clobber x0-x18 and x30."""
    if ins.mnemonic in CALLS: return CALL_CLOBBER
    if ins.mnemonic == DATA_MNEMONIC: return set()                      # a skipdata word has no operands; reaching it traps
    return {xname(ins.reg_name(r)) for r in ins.regs_access()[1]}

def jump_edges(insns: list) -> set:
    """Targets of the direct branches (b, b.cond, bc.cond, cbz/cbnz, tbz/tbnz) among insns."""
    return {i.operands[-1].imm for i in insns if (i.mnemonic in BRANCH_IMM or i.mnemonic.startswith(("b.", "bc.")))
            and i.operands and i.operands[-1].type == ARM64_OP_IMM}

NAC = -1                                                               # reg_values: not one constant on every path

def guest_edges(insns: list, at: dict, brs: dict) -> list[list[int]]:
    """Successor indexes per instruction as the guest runs: direct branches and the fall-through, a call returning to the next instruction; a br goes to its targets in brs (br address -> (kind, targets)) and else leaves the function."""
    out: list[list[int]] = []
    for n, ins in enumerate(insns):
        m = ins.mnemonic
        if m == DATA_MNEMONIC: out.append([]); continue
        tg = brs.get(ins.address, ("", []))[1] if m == "br" else [ins.operands[-1].imm] if (m in BRANCH_IMM or m.startswith(("b.", "bc."))) \
            and ins.operands and ins.operands[-1].type == ARM64_OP_IMM else []
        out.append([at[t] for t in tg if t in at] + ([n + 1] if m not in NO_FALL and n + 1 < len(insns) else []))
    return out

def reg_after(insns: list, n: int, reg: str, v: int, joins: set) -> int:
    """reg_values' transfer: reg's value after insns[n], v before it; constant only for adr/adrp, add #imm and mov of a constant (const_val's idioms, with reg's own value carried), NAC for any other write (a call clobbers CALL_CLOBBER)."""
    i = insns[n]
    if reg not in writes(i): return v
    ops = i.operands
    if not ops or ops[0].type != ARM64_OP_REG or i.reg_name(ops[0].reg)[:1] != "x" or xname(i.reg_name(ops[0].reg)) != reg: return NAC
    if i.mnemonic in ("adr", "adrp"): return ops[1].imm
    if i.mnemonic == "mov" and len(ops) == 2 and ops[1].type == ARM64_OP_IMM: return ops[1].imm & (2 ** 64 - 1)
    if i.mnemonic in ("add", "mov") and len(ops) >= 2 and ops[1].type == ARM64_OP_REG:
        src = xname(i.reg_name(ops[1].reg))
        b = v if src == reg else const_val(insns, n, src, joins)
        if b is None or b == NAC: return NAC
        if i.mnemonic == "mov" and len(ops) == 2: return b
        if i.mnemonic == "add" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
            return (b + (ops[2].imm << (ops[2].shift.value if ops[2].shift.type else 0))) & (2 ** 64 - 1)
    return NAC

def reg_values(insns: list, at: dict, roots: list, edges: list, reg: str, joins: set) -> list:
    """Forward constant propagation of one x register over guest_edges: per instruction index, its value where the instruction starts (None: no path reaches it, NAC: not one constant on every path). Roots hold an unknown value (the caller's, a landing pad's)."""
    val: list[int | None] = [None] * len(insns)
    work: list[int] = []
    for r in roots:
        if r in at: val[at[r]] = NAC; work.append(at[r])
    while work:
        n = work.pop()
        vn = val[n]
        assert vn is not None
        out = reg_after(insns, n, reg, vn, joins)
        for t in edges[n]:
            v = out if val[t] is None else val[t] if val[t] == out else NAC
            if v != val[t]: val[t] = v; work.append(t)
    return val

def hoisted(h: dict, k: int, reg: str) -> int | None:
    """reg's constant where insns[k] starts on every path of the CFG reach knows so far (h: its hoist state), else None."""
    if "edges" not in h: h["edges"] = guest_edges(h["insns"], h["at"], h["brs"])
    if reg not in h["vals"]: h["vals"][reg] = reg_values(h["insns"], h["at"], h["roots"], h["edges"], reg, h["joins"])
    v = h["vals"][reg][k]
    return None if v is None or v == NAC else v

def find_def(insns: list, k: int, reg: str, joins: set) -> int | None:
    """Index of the writer of reg that every path into insns[k] passes: the nearest one in straight-line code with no join (an address in joins: branch target, resume point) after it; None at a join, a stop or the window end."""
    for j in range(k - 1, max(-1, k - DEF_WINDOW), -1):
        if insns[j + 1].address in joins: return None                 # another path enters between the writer and k
        if insns[j].mnemonic in NO_FALL or insns[j].mnemonic == DATA_MNEMONIC: return None
        if reg in writes(insns[j]): return j
    return None

def const_val(insns: list, k: int, reg: str, joins: set, depth: int = 0) -> int | None:
    """Value of reg just before insns[k] on every path when built by adr / adrp (+ add #imm) / mov, else None."""
    j = find_def(insns, k, reg, joins)
    if j is None or depth > 4: return None
    i = insns[j]; ops = i.operands
    if i.mnemonic in ("adr", "adrp"): return ops[1].imm
    if i.mnemonic not in ("add", "mov") or len(ops) < 2 or ops[1].type != ARM64_OP_REG: return None
    mask = 0xFFFFFFFF if i.reg_name(ops[0].reg)[:1] == "w" else 2 ** 64 - 1   # a w destination truncates
    if i.mnemonic == "add" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
        base = const_val(insns, j, xname(i.reg_name(ops[1].reg)), joins, depth + 1)
        return None if base is None else (base + (ops[2].imm << (ops[2].shift.value if ops[2].shift.type else 0))) & mask
    if i.mnemonic == "mov" and len(ops) == 2:
        v = const_val(insns, j, xname(i.reg_name(ops[1].reg)), joins, depth + 1)
        return None if v is None else v & mask
    return None

def zero_upper(insns: list, k: int, reg: str, joins: set) -> bool:
    """True when reg's 64-bit value just before insns[k] has its upper 32 bits zero (last written as a w register)."""
    j = find_def(insns, k, reg, joins)
    if j is None: return False
    o = insns[j].operands
    return bool(o) and o[0].type == ARM64_OP_REG and insns[j].reg_name(o[0].reg)[:1] == "w"

def flag_setter(insns: list, j: int, stop: int, idx: str, joins: set) -> int | None:
    """Index of the instruction that set the NZCV insns[j] reads, past instructions that write neither NZCV nor idx (clang may schedule a load between cmp and b.hi), with no join after it; None at a join, call, stop or index `stop`."""
    for s in range(j - 1, stop, -1):
        if insns[s + 1].address in joins: return None
        i = insns[s]
        if i.mnemonic in NO_FALL or i.mnemonic in CALLS or i.mnemonic == DATA_MNEMONIC: return None
        w = writes(i)
        if "nzcv" in w: return s
        if idx in w: return None
    return None

def copy_of(insns: list, s: int, a: str, b: str, joins: set) -> bool:
    """a holds b's value where insns[s] starts (in b's compared width): a straight-line `mov a, b`, b not written since."""
    j = find_def(insns, s, a, joins)
    if j is None: return False
    i = insns[j]; o = i.operands
    if i.mnemonic != "mov" or len(o) != 2 or o[1].type != ARM64_OP_REG or xname(i.reg_name(o[1].reg)) != b: return False
    return all(b not in writes(insns[t]) for t in range(j + 1, s))

def and_twin_bound(insns: list, j: int, src: str, mask: int, stop: int, joins: set) -> int | None:
    """Bound of `and idx, src, #mask` at insns[j] (mask < 2^32) from an earlier `and c, src, #mask` + cmp c,#N + b.hi/b.hs on its straight-line path (clang recomputes the masked index after the bound check), src not written in between."""
    for t in range(j - 1, stop, -1):
        if insns[t + 1].address in joins: return None
        i = insns[t]
        if i.mnemonic in NO_FALL or i.mnemonic == DATA_MNEMONIC or src in writes(i): return None
        if i.mnemonic not in ("b.hi", "b.hs") or i.address in joins: continue
        s = flag_setter(insns, t, stop, "", joins)
        if s is None or insns[s].mnemonic != "cmp" or insns[s].operands[1].type != ARM64_OP_IMM: return None
        c = insns[s]; o = c.operands
        d = find_def(insns, s, xname(c.reg_name(o[0].reg)), joins)
        do = insns[d].operands if d is not None else []
        if d is None or insns[d].mnemonic != "and" or len(do) != 3 or do[1].type != ARM64_OP_REG or do[2].type != ARM64_OP_IMM \
                or xname(insns[d].reg_name(do[1].reg)) != src or do[2].imm != mask: return None
        if any(src in writes(insns[u]) for u in range(d + 1, j)): return None
        return (o[1].imm << (o[1].shift.value if o[1].shift.type else 0)) + (1 if i.mnemonic == "b.hi" else 0)
    return None

def table_bound(insns: list, k: int, idx: str, wide: bool, joins: set) -> int | None:
    """Entry count proven on every path into the table load insns[k] (wide: the load indexes with all 64 bits): the fall-through of cmp idx,#N + b.hi/b.hs (instructions that write neither NZCV nor idx may sit between them; the cmp may be on the register idx was copied from), or idx = and #(2^m-1) (tightened by an equal masked value's cmp: and_twin_bound), with no join in between (a jump past the bound)."""
    for j in range(k - 1, max(-1, k - DEF_WINDOW), -1):
        if insns[j + 1].address in joins: return None
        i = insns[j]
        if i.mnemonic in NO_FALL or i.mnemonic == DATA_MNEMONIC: return None
        s = flag_setter(insns, j, max(-1, k - DEF_WINDOW), idx, joins) if i.mnemonic in ("b.hi", "b.hs") and i.address not in joins else None
        if s is not None and insns[s].mnemonic == "cmp":
            c = insns[s]; o = c.operands
            cw = c.reg_name(o[0].reg)
            same = xname(cw) == idx or copy_of(insns, s, idx, xname(cw), joins)      # cmp on the register idx was copied from
            if same and o[1].type == ARM64_OP_IMM and (not wide or cw[0] == "x" or zero_upper(insns, s, idx, joins)):
                return (o[1].imm << (o[1].shift.value if o[1].shift.type else 0)) + (1 if i.mnemonic == "b.hi" else 0)
        if idx in writes(i):
            o = i.operands
            if i.mnemonic == "mov" and len(o) == 2 and o[1].type == ARM64_OP_REG:
                wide = wide and i.reg_name(o[0].reg)[0] == "x"   # a w copy zero-extends: only the low half matters
                idx = xname(i.reg_name(o[1].reg)); continue      # the bound was proven on the copy's source
            if i.mnemonic == "and" and o[2].type == ARM64_OP_IMM and (o[2].imm + 1) & o[2].imm == 0:
                t = and_twin_bound(insns, j, xname(i.reg_name(o[1].reg)), o[2].imm, max(-1, k - DEF_WINDOW), joins) \
                    if o[1].type == ARM64_OP_REG and o[2].imm < 2 ** 32 else None
                return o[2].imm + 1 if t is None else min(o[2].imm + 1, t)
            return None
    return None

def jump_table(insns: list, j: int, lo: int, hi: int, read: Any, joins: set, hoist: dict | None = None) -> list | None:
    """Targets of `add T, B, E{lsl|sxtw #s}` fed by a bounded ld{r,rb,rh,rsb,rsh,rsw} E,[tab, idx]; None if not that idiom. hoist (reach's state): B or tab may be a register set before a join (a table base kept across a loop); its value comes from hoisted and goes into hoist["uses"], which reach checks against the final CFG."""
    i = insns[j]; ops = i.operands
    if i.mnemonic != "add" or len(ops) != 3 or ops[2].type != ARM64_OP_REG or read is None: return None
    pend, breg = [], xname(i.reg_name(ops[1].reg))
    base = const_val(insns, j, breg, joins)
    if base is None and hoist is not None and (base := hoisted(hoist, j, breg)) is not None: pend.append((j, breg, base))
    e = xname(i.reg_name(ops[2].reg))
    jl = find_def(insns, j, e, joins)
    if base is None or jl is None or insns[jl].mnemonic not in TABLE_LOADS: return None
    ld = insns[jl]; mo = ld.operands[1]
    if mo.type != ARM64_OP_MEM or not mo.mem.index or mo.mem.disp: return None
    treg = xname(ld.reg_name(mo.mem.base))
    tab = const_val(insns, jl, treg, joins)
    if tab is None and hoist is not None and (tab := hoisted(hoist, jl, treg)) is not None: pend.append((jl, treg, tab))
    n = table_bound(insns, jl, xname(ld.reg_name(mo.mem.index)), ld.reg_name(mo.mem.index)[0] == "x", joins)
    width, fmt = TABLE_LOADS[ld.mnemonic]
    if tab is None or n is None or not 0 < n <= MAX_TABLE: return None
    if ld.mnemonic == "ldr" and ld.reg_name(ld.operands[0].reg)[0] != "w": return None
    if (1 << (mo.shift.value if mo.shift.type else 0)) != width: return None   # index scaled by the entry size
    raw = read(tab, n * width)
    if raw is None or len(raw) != n * width: return None
    wdst = ld.reg_name(ld.operands[0].reg)[0] == "w"                   # a w destination zero-extends into x
    ents = [x & 0xFFFFFFFF if wdst else x & (2 ** 64 - 1) for x in struct.unpack("<%d%s" % (n, fmt), raw)]
    if ops[2].ext == ARM64_EXT_SXTW: ents = [(x & 0xFFFFFFFF) - ((x & 0x80000000) << 1) for x in ents]
    elif ops[2].ext == ARM64_EXT_UXTW: ents = [x & 0xFFFFFFFF for x in ents]
    elif ops[2].ext: return None
    sh = ops[2].shift.value if ops[2].shift.type == ARM64_SFT_LSL else 0
    if ops[2].shift.type not in (0, ARM64_SFT_LSL): return None
    tg = [(base + (x << sh)) & (2 ** 64 - 1) for x in ents]
    if not all(lo <= t < hi and t % 4 == 0 for t in tg): return None
    if hoist is not None: hoist["uses"] += pend
    return tg

def label_table(insns: list, j: int, lo: int, hi: int, read: Any, joins: set, hoist: dict | None = None) -> list | None:
    """Targets of a computed goto's `ldr T, [tab, idx{, uxtw} #3]` (labels as values: a table of absolute code addresses), one per entry as read(tab, n * 8, True) gives them (relocated by the image's rebases; it stops at the table's own object, which may be shorter than the bound: Lua masks its opcode to 7 bits over 83 entries); None if not that idiom, the base or the bound is unknown, or any entry is not a word of this function [lo, hi). An index past the decoded entries loads its word at run time and goes through gd_ijump like any computed target. hoist: as jump_table's."""
    i = insns[j]; mo = i.operands[1]
    if read is None or i.reg_name(i.operands[0].reg)[0] != "x" or mo.mem.disp or mo.shift.type != ARM64_SFT_LSL or mo.shift.value != 3:
        return None
    idx = i.reg_name(mo.mem.index)
    if mo.ext not in (0, ARM64_EXT_UXTW) or (idx[0] == "x") != (not mo.ext): return None   # a w index zero-extends; sxtw may be negative
    pend, treg = [], xname(i.reg_name(mo.mem.base))
    tab = const_val(insns, j, treg, joins)
    if tab is None and hoist is not None and (tab := hoisted(hoist, j, treg)) is not None: pend.append((j, treg, tab))
    n = table_bound(insns, j, xname(idx), idx[0] == "x", joins)
    if tab is None or n is None or not 0 < n <= MAX_TABLE: return None
    try: tg = read(tab, n * 8, True)
    except TypeError: return None                                      # a bytes-only reader (test harnesses): no label tables
    if not tg or not all(t is not None and lo <= t < hi and t % 4 == 0 for t in tg): return None
    if hoist is not None: hoist["uses"] += pend
    return tg

def label_word(insns: list, j: int, lo: int, hi: int, read: Any, joins: set) -> int | None:
    """The word of this function [lo, hi) that `ldr T, [B, #off]` at insns[j] loads when B is a constant and the word a relocated code address that cannot change (read(a, 8, True): one entry of a label table clang folded the index of), else None."""
    i = insns[j]; mo = i.operands[1]
    base = const_val(insns, j, xname(i.reg_name(mo.mem.base)), joins) if read is not None else None
    if base is None or i.reg_name(i.operands[0].reg)[0] != "x": return None
    try: t = read(base + mo.mem.disp, 8, True)
    except TypeError: return None                                      # a bytes-only reader: no label words
    return t[0] if t and t[0] is not None and lo <= t[0] < hi and t[0] % 4 == 0 else None

def table_load(insns: list, k: int, joins: set) -> int | None:
    """Index of the table load whose entry the br at insns[k] adds to a base (br_kind's 'table' idiom: `add T, B, E` fed by `ld E, [tab, idx]`, mov copies of T followed) or jumps to (label_table's `ldr T, [tab, idx, lsl #3]`), else None."""
    reg = xname(insns[k].reg_name(insns[k].operands[0].reg))
    for _hop in range(4):
        j = find_def(insns, k, reg, joins)
        if j is None: return None
        i = insns[j]; ops = i.operands
        if i.mnemonic == "mov" and len(ops) == 2 and ops[1].type == ARM64_OP_REG:
            k, reg = j, xname(i.reg_name(ops[1].reg)); continue
        if i.mnemonic == "ldr" and len(ops) == 2 and ops[1].type == ARM64_OP_MEM and ops[1].mem.index: return j   # label_table's
        if i.mnemonic != "add" or len(ops) != 3 or ops[2].type != ARM64_OP_REG: return None
        jl = find_def(insns, j, xname(i.reg_name(ops[2].reg)), joins)
        return jl if jl is not None and insns[jl].mnemonic in TABLE_LOADS else None
    return None

def br_kind(insns: list, k: int, lo: int, hi: int, read: Any, joins: set, hoist: dict | None = None) -> tuple[str, list]:
    """Classify the br at insns[k]: ('table'|'const', in-function targets), ('label'|'lword', the targets of a label table or of one word of it, as linked: lift_function_x checks them at run time), ('tail', []) constant target outside the function, ('pointer', []) a code pointer from an argument, call or memory, ('undecoded', []) anything else."""
    reg = xname(insns[k].reg_name(insns[k].operands[0].reg))
    for _hop in range(4):
        j = find_def(insns, k, reg, joins)
        if reg == "x30" and (j is None or insns[j].mnemonic in CALLS): return ("undecoded", [])   # a return address
        if j is None or insns[j].mnemonic in CALLS: return ("pointer", [])
        i = insns[j]; ops = i.operands
        cv = const_val(insns, k, reg, joins)
        if cv is not None: return ("const", [cv]) if lo <= cv < hi else ("tail", [])
        if i.mnemonic == "mov" and len(ops) == 2 and ops[1].type == ARM64_OP_REG:
            k, reg = j, xname(i.reg_name(ops[1].reg)); continue
        if i.mnemonic in ("ldp", "ldnp") and ops[2].type == ARM64_OP_MEM and not ops[2].mem.index:
            return ("pointer", [])                                     # a pair of pointers from an object (closure, vtable)
        if i.mnemonic in ("ldr", "ldur", "ldapr", "ldar") and len(ops) >= 2 and ops[1].type == ARM64_OP_MEM:
            m = ops[1].mem                                             # pointer from memory; indexed off a constant base = label table
            tg = label_table(insns, j, lo, hi, read, joins, hoist) if i.mnemonic == "ldr" and m.index else None
            if tg is not None: return ("label", tg)
            cv = label_word(insns, j, lo, hi, read, joins) if i.mnemonic in ("ldr", "ldur") and not m.index else None
            if cv is not None: return ("lword", [cv])
            static = m.index and const_val(insns, j, xname(i.reg_name(m.base)), joins) is not None
            return ("undecoded", []) if static else ("pointer", [])
        tg = jump_table(insns, j, lo, hi, read, joins, hoist)
        return ("table", tg) if tg is not None else ("undecoded", [])
    return ("undecoded", [])

def walk(insns: list, at: dict, roots: list, read: Any, joins: set, hoist: dict | None = None, held: list | None = None) -> tuple[set, dict]:
    """One recursive-descent pass from roots -> (reached addresses, br address -> br_kind) under the given joins (hoist: jump_table's); held: the code pointers into the function a label table's word may be rewritten to, appended to a 'label' / 'lword' br's targets."""
    lo, hi = insns[0].address, insns[-1].address + insns[-1].size
    seen, brs, work = set(), {}, [a for a in roots if a in at]
    while work:
        n = at[work.pop()]
        while n < len(insns) and insns[n].address not in seen:
            ins = insns[n]; m = ins.mnemonic
            seen.add(ins.address)
            if m == DATA_MNEMONIC: break                               # control reaches data: a loud trap there
            if m == "br":
                kd, tg = br_kind(insns, n, lo, hi, read, joins, hoist)
                brs[ins.address] = (kd, tg + [t for t in held if t not in tg]) if kd in LABEL_KINDS and held else (kd, tg)
                work += [t for t in brs[ins.address][1] if t in at]
                break
            if m in BRANCH_IMM or m.startswith(("b.", "bc.")):
                t = ins.operands[-1].imm
                if t in at: work.append(t)
            if m in NO_FALL: break
            n += 1
    return seen, brs

def reach(insns: list, roots: list, read: Any = None, inside: bool = True, refs: list | None = None) -> tuple[set, dict, bool]:
    """Recursive descent over one function -> (reached addresses, br address -> (kind, targets), fallback). Joins are every direct-branch target, root and decoded br target, grown to a fixed point. Fallback: an undecoded br (or a 'pointer' br while `inside`, i.e. some pointer into this function's interior may exist) may land anywhere, so every decoded word counts as reached and the br switch lists them all. A label table's words (br_kind 'label' / 'lword') may be rewritten (mprotect): its br also reaches each exact code pointer into the function among refs (gdyld pointer_refs ranges that meet it: rebase and adr targets; walk). lift_function_x checks the word at run time, so any other value (only an escaping adrp page reaches it, or misaligned) goes to dispatch, which stops loudly."""
    at = {ins.address: n for n, ins in enumerate(insns)}
    held = sorted({l for l, h in refs or [] if h - l == 1 and l in at})  # exact code pointers a label word may be rewritten to
    joins = jump_edges(insns) | set(roots)                               # every edge, reached or not: a superset is conservative
    brs: dict[int, tuple[str, list[int]]] = {}
    for _round in range(len(insns) + 1):
        hoist = {"insns": insns, "at": at, "roots": roots, "brs": brs, "joins": joins, "vals": {}, "uses": []}   # optimistic: last round's CFG
        seen, brs = walk(insns, at, roots, read, joins, hoist, held)
        found = {t for _k, ts in brs.values() for t in ts} - joins
        if not found: break
        joins = joins | found
    if hoist["uses"]:                                                  # each hoisted base must hold on the final CFG, its tables' edges included
        edges, vals = guest_edges(insns, at, brs), {}
        for k, reg, v in hoist["uses"]:
            if reg not in vals: vals[reg] = reg_values(insns, at, roots, edges, reg, joins)
            if vals[reg][k] != v: return {i.address for i in insns if i.mnemonic != DATA_MNEMONIC}, brs, True
    if any(k == "undecoded" or (k == "pointer" and inside) for k, _t in brs.values()):
        return {i.address for i in insns if i.mnemonic != DATA_MNEMONIC}, brs, True
    return seen, brs, False

def page_uses(page: int, d: int, w: tuple) -> set:
    """[lo, hi) ranges of the adrp result page in register d over the straight-line words w after it: exact for add/sub #imm and load/store offsets (through mov copies), the whole page when it may escape otherwise (stored, passed, other arithmetic, live across a branch or past the window)."""
    regs, out, whole = {d}, set(), {(page, page + 0x1000)}
    for y in w:
        rd, rn, rm, ra = y & 31, (y >> 5) & 31, (y >> 16) & 31, (y >> 10) & 31
        if y & 0x9F000000 in (0x10000000, 0x90000000):                 # adr / adrp: a pure write of rd
            regs.discard(rd)
        elif y & 0xBF800000 == 0x91000000:                             # add / sub (immediate), 64-bit, no flags
            v = ((y >> 10) & 0xFFF) << (12 if y >> 22 & 1 else 0)
            if rn in regs: out.add((page - v, page - v + 1) if y >> 30 & 1 else (page + v, page + v + 1))
            regs.discard(rd)
        elif y & 0xFFE0FFE0 == 0xAA0003E0:                             # mov xd, xm (orr xd, xzr, xm)
            regs.add(rd) if rm in regs else regs.discard(rd)
        elif y & 0x3B000000 == 0x39000000:                             # load / store, unsigned offset (rd is rt)
            simd, opc = y >> 26 & 1, y >> 22 & 3
            gpr_load = not simd and opc and not (y >> 30 == 3 and opc == 2)   # size 3 opc 2 is prfm: rt is no register
            if not simd and not opc and rd in regs: return out | whole        # stores the page value
            if rn in regs:
                v = ((y >> 10) & 0xFFF) << (y >> 30)
                out.add((page + v, page + v + 1))
            if gpr_load: regs.discard(rd)
        elif y & 0x7C000000 == 0x14000000 or y & 0xFE000000 in (0x54000000, 0xD6000000) or y & 0x7E000000 in (0x34000000, 0x36000000):
            return out | whole if regs else out                        # control flow (b/bl, b.cond, br/blr/ret, cbz, tbz) with the page live
        elif {rd, rn, rm, ra} & regs:                                  # any other instruction naming it: may escape
            return out | whole
        if not regs: return out
    return out | whole

def code_refs(addr: int, raw: bytes) -> set:
    """[lo, hi) ranges an address that adr or adrp forms in raw at addr may end up as: adr its exact target; adrp what page_uses follows it to (exact through copies and add, else its whole 4 KB page)."""
    w = struct.unpack("<%dI" % (len(raw) // 4), raw[:len(raw) // 4 * 4])
    sx = lambda v: v - (1 << 21) if v & (1 << 20) else v              # 21-bit signed immediate
    out = set()
    for n, x in enumerate(w):
        if x & 0x9F000000 == 0x10000000:                               # adr
            t = addr + 4 * n + sx(((x >> 5) & 0x7FFFF) << 2 | (x >> 29) & 3)
            out.add((t, t + 1))
        elif x & 0x9F000000 == 0x90000000 and x & 31 != 31:            # adrp (xzr destination: no value)
            page = ((addr + 4 * n) & ~0xFFF) + (sx(((x >> 5) & 0x7FFFF) << 2 | (x >> 29) & 3) << 12)
            out |= page_uses(page, x & 31, w[n + 1:n + 1 + PAGE_WINDOW])
    return out

