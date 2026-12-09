"""Register localization, NZCV flag-origin analysis, and AAPCS64 contract verification
for sbt/recompile.py: maps CPU fields to C locals, places edge spills, prunes unread
callee-saved prologue saves, and classifies ABI-conforming functions."""
###############
# imports and constants
###############
from __future__ import annotations
import collections, functools, re
from typing import Any
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM, ARM64_SFT_LSL
from recompile_cf import BRANCH_IMM, DATA_MNEMONIC, NO_FALL, writes

RELOAD, TAIL = " GD_RELOAD", "GD_TAIL;"                                # markers lift_function expands per function

REG_REF = re.compile(r"c->(?:X\[(\d+)\]|V\[(\d+)\]|(SP|NF|ZF|CF|VF)\b)")   # guest state the lifted text names
LOCAL_NAME = re.compile(r"\bgr_(?:[xv]\d+|sp|nf|zf|cf|vf)\b")
LOCAL_WRITE = re.compile(r"(?:&|\+\+|--)\s*(gr_(?:[xv]\d+|sp|nf|zf|cf|vf))\b|\b(gr_(?:[xv]\d+|sp|nf|zf|cf|vf))\b"
                         r"(?:\.\w+(?:\[[^\]]*\])?)?\s*(?:(?:[-+*/%&|^]|<<|>>)?=(?!=)|\+\+|--)")   # assigned, incremented or address taken
LOCAL_BIT = {**{"gr_x%d" % i: i for i in range(31)}, "gr_sp": 31, "gr_nf": 32, "gr_zf": 33, "gr_cf": 34, "gr_vf": 35,
             **{"gr_v%d" % i: 36 + i for i in range(32)}}             # bit of each local in a dirty mask
LOCAL_AT = sorted(LOCAL_BIT, key=lambda k: LOCAL_BIT[k])
FLAG_BIT0 = LOCAL_BIT["gr_nf"]                                         # nf zf cf vf are 4 consecutive bits
REG_BITS = ((1 << len(LOCAL_AT)) - 1) & ~(15 << FLAG_BIT0)             # every local but the four flags (their stores have guards)
NZCV_BITS = 15 << FLAG_BIT0
ABI_IN = sum(1 << LOCAL_BIT[n] for n in ["gr_x%d" % i for i in range(9)] + ["gr_x16", "gr_x17", "gr_x29", "gr_x30", "gr_sp"]
             + ["gr_v%d" % i for i in range(8)]) | NZCV_BITS             # a call's stores under GD_ABI: arguments, x8, IP0/IP1, fp, lr, sp
ABI_OUT = sum(1 << LOCAL_BIT[n] for n in ["gr_x0", "gr_x1", "gr_x29", "gr_sp"] + ["gr_v%d" % i for i in range(4)]) | NZCV_BITS   # a return's: results, fp, sp
ABI_BACK = sum(1 << LOCAL_BIT[n] for n in ["gr_x0", "gr_x1"] + ["gr_v%d" % i for i in range(4)]) | NZCV_BITS   # reloaded after a call: results
ABI_CLOBBER = sum(1 << LOCAL_BIT[n] for n in ["gr_x%d" % i for i in range(19)] + ["gr_x30"] + ["gr_v%d" % i for i in range(8)]
                  + ["gr_v%d" % i for i in range(16, 32)])             # AAPCS64 caller-saved: undefined after a call
ABI_NOT_IN = sum(1 << LOCAL_BIT[n] for n in ["gr_x%d" % i for i in range(9, 16)] + ["gr_x18"] + ["gr_v%d" % i for i in range(16, 32)])   # never an argument
ABI_NOT_OUT = ABI_CLOBBER & ~ABI_BACK & ~(1 << LOCAL_BIT["gr_x30"])    # never a result
PLAIN_WRITE = re.compile(r"(?<![\w&.>])(gr_(?:[xv]\d+|sp))\s*=(?!=)")   # a whole-register assignment
DEAD_DEST = re.compile(r"\bV128 _d=gr_v\d+; ")                         # lift_neon's copy of the destination, a read only where _d is used
LANE_WRITE = re.compile(r"\b(gr_v\d+)\.(u8|u16|u32|u64|f32|f64|v\w+)(?:\[(\d+)\])?\s*=(?!=)")   # a V register's lane (or whole vector view) assigned
LANE_BYTES = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "f32": 4, "f64": 8}
ABI_CS = sum(1 << LOCAL_BIT[n] for n in ["gr_x%d" % i for i in range(19, 29)] + ["gr_v%d" % i for i in range(8, 16)])   # callee-saved
ABI_EXTRA = ABI_NOT_IN | ABI_CS                                        # what a call under the contract does not pass
CS_ORDER = [LOCAL_BIT[n] for n in ["gr_x%d" % i for i in range(19, 29)] + ["gr_v%d" % i for i in range(8, 16)]]   # gdyld GDA_O_ bit k: CS_ORDER[k]
SAVE_OPS = {"stp", "stnp", "str", "stur"}                              # stores that can be a prologue save
CSE_KEEP = "!GD_ABI || !defined(GD_CSE) || defined(GDA_K_%x)"          # an unread prologue save stays (saved_reads; gdyld GD_CSE, GDA_K_)
NARROW_ACCESS = {"ldrb": 1, "ldurb": 1, "ldrsb": 1, "ldursb": 1, "ldrh": 2, "ldurh": 2, "ldrsh": 2, "ldursh": 2, "ldrsw": 4,
                 "ldursw": 4, "ldpsw": 4, "strb": 1, "sturb": 1, "strh": 2, "sturh": 2}   # bytes per register, narrower than it
CS_STORE = re.compile(r"\*\(uint64_t\*\)\([^;]*?\) = \(uint64_t\)\((gr_x\d+)\);|\{ V128 _s=(gr_v\d+); \*\(uint64_t\*\)\([^;]*?\)=_s\.u64\[0\]; \}")
SPILL_TEXT = (["c->X[%d]=gr_x%d; " % (i, i) for i in range(31)] + ["c->SP=gr_sp; "] + ["c->%s=gr_%s; " % (f, f.lower()) for f in ("NF", "ZF", "CF", "VF")]
              + ["c->V[%d]=gr_v%d; " % (i, i) for i in range(32)])   # store of each local, in LOCAL_BIT order
SPILL_MARK = re.compile(r"GD_SPILL(D[0-9a-f]+|R)? ")          # SPILL plus the site kind: D<hex> direct call / tail call, R return
SITE_RE = re.compile(r"GD_SPILLD([0-9a-f]+) ")                # the callee of a direct call / tail call site
FLAG_READ = re.compile(r"(?<!&)\bgr_[nzcv]f\b(?!\s*=(?!=))")  # a flag local not written (= or &, as flags_add_l takes it)
FLAG_KILL = {"adds", "subs", "cmp", "cmn", "ands", "tst", "bics", "adcs", "sbcs", "negs", "ngcs", "fcmp", "fcmpe", "ccmp",
             "ccmn", "fccmp", "fccmpe"}                                 # always set all of NZCV

###############
# function assembly
###############
def local_of(m: re.Match) -> str:
    """C local standing for one CPU field reference (REG_REF match)."""
    return "gr_x%s" % m.group(1) if m.group(1) else "gr_v%s" % m.group(2) if m.group(2) else "gr_" + m.group(3).lower()

def field_of(name: str) -> str:
    """CPU field of a gr_ local."""
    k = name[3:]
    if not k[1:].isdigit(): return "c->" + k.upper()                   # sp and the flags (gr_vf is the V flag, not a register)
    return "c->X[%s]" % k[1:] if k[0] == "x" else "c->V[%s]" % k[1:]

def local_type(name: str) -> str:
    """C type of a gr_ local."""
    k = name[3:]
    return "uint64_t" if k == "sp" or k[0] == "x" else "V128" if k[1:].isdigit() else "uint32_t"

def mask_of(names: Any) -> int:
    """Dirty-mask bits of gr_ local names."""
    m = 0
    for n in names: m |= 1 << LOCAL_BIT[n]
    return m

@functools.lru_cache(maxsize=None)
def spill_of(mask: int, fwrap: str) -> str:
    """C stores of the locals in a dirty mask back to the CPU struct; the NZCV stores go inside fwrap (a %s format: the preprocessor condition of the site, see flag_wrap)."""
    regs = "".join(SPILL_TEXT[k] for k in range(FLAG_BIT0) if mask >> k & 1) + "".join(SPILL_TEXT[k] for k in range(FLAG_BIT0 + 4, len(LOCAL_AT)) if mask >> k & 1)
    flags = "".join(SPILL_TEXT[k] for k in range(FLAG_BIT0, FLAG_BIT0 + 4) if mask >> k & 1)
    return regs + (fwrap % flags if flags else "")

def flag_wrap(kind: str, self_start: int) -> str:
    """Preprocessor guard of the NZCV stores at a spill site: a direct call or tail call to f ('D<hex>') stores them when f reads flags at entry (GDF_IN_<f>), a return ('R') when a caller reads them after the call (GDF_RET_<own start>), any other site only when gdyld could not place every flag use (GD_FLAGS_ALL; 1 unless gdyld's header says 0)."""
    cond = "defined(GDF_IN_%s)" % kind[1:] if kind[:1] == "D" else "defined(GDF_RET_%x)" % self_start if kind == "R" else "0"
    return "\n#if GD_FLAGS_ALL || %s\n%%s\n#endif\n" % cond

def flag_facts(parts: list[tuple[int, str]], edges: list, entries: list[int], insns: list, fstarts: set, blind: frozenset = frozenset()) -> dict:
    """Where the NZCV values this function's flag sinks see come from (flag_origins: 'E' its entry, ('N', address) a resume or extra entry, ('S', target) the return of a bl to an import stub (or extern), 'I' an indirect call's, an int: that direct callee's return, ('B', origin) that origin carried through an undecoded br's edges to every word (blind); values it sets itself are not listed): 'local' at its own flag reads, 'ret' at its returns, 'sites' {callee: origins} at each direct call or tail call, plus 'tails' direct tail-call targets, 'stails' stub (or extern) tail-call targets and 'itail' an indirect tail exit. gdyld.flag_plan closes these over the image: a return matters when a caller needs the callee's flags, a call site when the callee reads flags at entry."""
    inn = flag_origins(edges, entries, insns, fstarts, blind)
    addrs = {i.address for i in insns}
    out: dict[str, Any] = {"local": set(), "ret": set(), "sites": {}, "tails": set(), "stails": set(), "itail": False}
    last = max((n for n, (succ, _c) in enumerate(edges) if inn[n] is not None), default=-1)
    for n, t in parts:
        o = inn[n] if n >= 0 and inn[n] is not None else frozenset()
        if n < 0 and "GD_SPILLR" in t and last >= 0 and insns[last].mnemonic not in NO_FALL:
            il = inn[last]
            if il is not None: out["ret"] |= flag_out(insns[last], il, fstarts, edges[last][1])   # the last instruction falls into the closing return
        if n < 0 or not o: continue
        if FLAG_READ.search(t): out["local"] |= o
        if "GD_SPILLR" in t: out["ret"] |= o
        for g in SITE_RE.findall(t): out["sites"][int(g, 16)] = out["sites"].get(int(g, 16), frozenset()) | o
    for n, ins in enumerate(insns):
        if inn[n] is None: continue
        m = ins.mnemonic
        if (m in BRANCH_IMM or m.startswith(("b.", "bc."))) and ins.operands and ins.operands[-1].type == ARM64_OP_IMM:
            t = ins.operands[-1].imm
            if t not in addrs:
                if t in fstarts: out["tails"].add(t)
                else: out["stails"].add(t)                             # an import stub (or an extern_stub stop)
        if m == "br": out["itail"] = True                              # a br may dispatch out of the function
    return {**out, "local": frozenset(out["local"]), "ret": frozenset(out["ret"])}

def flag_out(ins: Any, o: frozenset, fstarts: set, call: bool) -> frozenset:
    """Origins of NZCV after one instruction given those before it: a direct call's callee, ('S', target) after a bl to anything else (an import stub), 'I' after an indirect call, none after a full NZCV write (FLAG_KILL), else unchanged."""
    if call:
        t = ins.operands[0].imm if ins.mnemonic == "bl" and ins.operands and ins.operands[0].type == ARM64_OP_IMM else None
        return frozenset([t if t in fstarts else ("S", t) if t is not None else "I"])
    return frozenset() if ins.mnemonic in FLAG_KILL else o

def flag_origins(edges: list, entries: list[int], insns: list, fstarts: set, blind: frozenset = frozenset()) -> list[frozenset | None]:
    """Forward dataflow per instruction index: the origins (flag_facts) of the NZCV value where it starts ('E' the function start, ('N', address) a resume or extra entry point); None where no C path reaches it. The edges out of an instruction index in blind (an undecoded br's, to every word) tag each origin they carry ('B', origin), once."""
    inn: list[frozenset | None] = [None] * len(edges)
    work: list[int] = []
    for k, e in enumerate(entries):
        inn[e] = (inn[e] or frozenset()) | frozenset(["E" if k == 0 else ("N", insns[e].address)]); work.append(e)
    while work:
        n = work.pop()
        succ, call = edges[n]
        in_n = inn[n]
        assert in_n is not None
        o = flag_out(insns[n], in_n, fstarts, call)
        if n in blind: o = frozenset(x if isinstance(x, tuple) and x[0] == "B" else ("B", x) for x in o)
        for s in succ:
            if inn[s] is None or not o <= inn[s]:
                inn[s] = o if inn[s] is None else inn[s] | o
                work.append(s)
    return inn

def flow_edges(insns: list, reached: set, cases: set, shared: dict | None = None) -> list[tuple[list[int], bool]]:
    """Per instruction index, as the lifted C runs: (successor indices, True for a call after which every local equals the CPU struct again). A br reaches every case of the function's gd_ijump switch; one in shared (br index -> the br whose switch it uses) reaches only that br."""
    at = {i.address: n for n, i in enumerate(insns)}
    out: list[tuple[list[int], bool]] = []
    for n, ins in enumerate(insns):
        m = ins.mnemonic
        if ins.address not in reached or m == DATA_MNEMONIC: out.append(([], False)); continue
        tg = [insns[shared[n]].address] if shared and n in shared else sorted(cases) if m == "br" \
            else [ins.operands[-1].imm] if (m in BRANCH_IMM or m.startswith(("b.", "bc."))) \
            and ins.operands and ins.operands[-1].type == ARM64_OP_IMM else []
        nxt = [n + 1] if m not in NO_FALL and n + 1 < len(insns) else []
        out.append(([at[t] for t in tg if t in at and t in reached] + nxt, m in ("bl", "blr")))
    return out

def dirty_in(edges: list, writes: list[int], entries: list[int], edge_clean: dict | None = None, keep: int = 0, after_call: int = 0) -> list[int | None]:
    """Forward dataflow: mask of the locals that may differ from the CPU struct where each instruction starts (None: no C path reaches it). Entries start clean; a call leaves everything clean (stored before, reloaded after) but keep, which it may neither store nor reload (localize abi: callee-saved registers); edge_clean[(n, s)]: locals a spill on the edge n -> s stores (loop_entry_spills)."""
    din: list[int | None] = [None] * len(edges)
    work: list[int] = []
    for e in entries:
        if din[e] is None: din[e] = 0; work.append(e)
    while work:
        n = work.pop()
        succ, call = edges[n]
        dn = din[n]
        assert dn is not None
        out = (dn | writes[n]) & keep | after_call if call else dn | writes[n]
        for s in succ:
            o = out & ~edge_clean.get((n, s), 0) if edge_clean else out
            if din[s] is None or din[s] | o != din[s]:
                din[s] = o if din[s] is None else din[s] | o
                work.append(s)
    return din

def loop_entry_spills(edges: list, writes: list[int], din: list, texts: dict, insns: list) -> dict:
    """{(pred, head): mask} of the locals to store on each forward edge into a loop head whose index range holds a call: those dirty on the edge that no instruction in the range writes (a register set before the loop and only read in it would otherwise be stored at every call in every turn). Only edges a spill can be placed on: the head's own fallthrough, or a `goto L_<head>;` in the predecessor's text (texts: index -> its joined text)."""
    last: dict[int, int] = {}
    preds: dict[int, set[int]] = {}
    ncall = [0]                                                        # head -> last back-edge source; head -> forward preds; calls before each index
    for n, (succ, call) in enumerate(edges):
        ncall.append(ncall[-1] + call)
        for s in succ:
            if s <= n: last[s] = max(last.get(s, n), n)
            else: preds.setdefault(s, set()).add(n)
    out = {}
    for h in sorted(last):
        if ncall[last[h] + 1] == ncall[h]: continue
        inloop = 0
        for n in range(h, last[h] + 1): inloop |= writes[n]           # ponytail: sum of loop extents (n x nesting depth), fine for real code
        for p in sorted(preds.get(h, ())):
            if din[p] is None or edges[p][1]: continue
            m = (din[p] | writes[p]) & REG_BITS & ~inloop
            fall = h == p + 1 and insns[p].mnemonic not in NO_FALL
            if m and (fall or "goto L_%x;" % insns[h].address in texts.get(p, "")): out[(p, h)] = m
    return out

def prune_spills(edges: list, writes: list[int], entries: list[int], spills: dict, keep: int, split: bool) -> dict:
    """spills (loop_entry_spills) less the locals already clean where each edge leaves its source once every spill is placed: an inner loop head's entry edge inside an outer loop would otherwise store, every turn, what the outer head's entry edge stored once. Under the register contract (split) a call reloads only ABI_BACK and the callee's return stores only ABI_OUT, so any other local but keep may differ from the CPU struct after a call (the callee's own calls stored its values there): this analysis counts them dirty past every call, which also covers the image built without the contract. Sound: on any path from a write or call to a pruned edge, the first spill edge sees the local dirty, so it keeps it."""
    if not spills: return spills
    din = dirty_in(edges, writes, entries, spills, keep, ((1 << len(LOCAL_AT)) - 1) & ~ABI_OUT & ~keep if split else 0)
    out = {}
    for (p, h), m in spills.items():
        m &= din[p] | writes[p] if din[p] is not None else m
        if m: out[(p, h)] = m
    return out

def cs_compact(mask: int) -> int:
    """The callee-saved registers of a LOCAL_BIT mask as gdyld's GDA_O_ value (bit k: CS_ORDER[k])."""
    return sum(1 << k for k, b in enumerate(CS_ORDER) if mask >> b & 1)

def abi_split(mask: int, keep: int, fwrap: str, split: bool, cond: str = "!GD_ABI") -> str:
    """spill_of(mask, fwrap), with the stores outside keep only under the preprocessor condition cond when split (the image runs under the AAPCS64 register contract only when gdyld's header says GD_ABI 1)."""
    if not split or not mask & ~keep: return spill_of(mask, fwrap)
    return spill_of(mask & keep, fwrap) + "\n#if %s\n%s\n#endif\n" % (cond, spill_of(mask & ~keep, ""))

def reg_names(mask: int) -> str:
    """The guest registers of a LOCAL_BIT mask, for a report."""
    return ", ".join(LOCAL_AT[k][3:] for k in range(len(LOCAL_AT)) if mask >> k & 1)

UNSEEN = object()                                                      # path_values: no path reaches it

def path_values(succs: list, entries: list[int], rejoin: frozenset, calls: list[int], first: Any, step: Any) -> list:
    """Per instruction, the value (an sp or x29 offset) that every path from an entry gives it, else None (UNSEEN: none reaches it): first at the entry, step(i, v) past each instruction. An extra entry starts unknown, but one in rejoin (a landing pad, setjmp's second return) comes back as at the call it returns from, the one value every call has when they agree."""
    n = len(succs)
    def run(join: bool) -> tuple[list, set]:
        vals = [UNSEEN] * n; vals[0] = first
        def go(work: list) -> None:
            while work:
                i = work.pop(); d = step(i, vals[i])
                for s in succs[i]:
                    if vals[s] is UNSEEN: vals[s] = d; work.append(s)
                    elif vals[s] is not None and vals[s] != d: vals[s] = None; work.append(s)
        go([0])
        seen = {vals[i] for i in calls if vals[i] is not UNSEEN}
        back = next(iter(seen)) if join and len(seen) == 1 else None
        for e in entries[1:]:
            v = back if e in rejoin else None
            vals[e] = v if vals[e] is UNSEEN or vals[e] == v else None
        go(list(entries[1:]))
        return vals, {vals[i] for i in calls if vals[i] is not UNSEEN}
    vals, seen = run(bool(rejoin))
    return vals if not rejoin or len(seen) <= 1 else run(False)[0]     # a call only an extra entry reaches has another value

def sp_after(ins: Any, d: int | None) -> int | None:
    """sp's offset from its value at the function's entry after ins, from d before it (None: unknown): sub/add sp, sp, #imm and sp-based writeback are followed, any other write of sp loses it."""
    if d is None or "sp" not in writes(ins): return d
    ops, mem = ins.operands, [o for o in ins.operands if o.type == ARM64_OP_MEM]
    if ins.mnemonic in ("add", "sub") and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and ins.reg_name(ops[1].reg) == "sp":
        v = ops[2].imm << (ops[2].shift.value if ops[2].shift.type == ARM64_SFT_LSL else 0)
        return d - v if ins.mnemonic == "sub" else d + v
    if ins.writeback and mem and ins.reg_name(mem[0].mem.base) == "sp" and not mem[0].mem.index:
        return d + (ops[-1].imm if ins.post_index else mem[0].mem.disp)
    return None

def saved_by(ins: Any, d: int | None) -> int:
    """Mask of the callee-saved registers ins stores below sp's entry value, a prologue save (d: sp_after's offset before ins)."""
    if d is None or ins.mnemonic not in SAVE_OPS: return 0
    mem = [o for o in ins.operands if o.type == ARM64_OP_MEM]
    if not mem or ins.reg_name(mem[0].mem.base) != "sp" or mem[0].mem.index: return 0
    if d + (0 if ins.post_index else mem[0].mem.disp) >= 0: return 0
    names = [ins.reg_name(o.reg) for o in ins.operands if o.type == ARM64_OP_REG]
    return mask_of("gr_x" + r[1:] if r[0] == "x" else "gr_v" + r[1:] for r in names if r[0] in "xdq" and r[1:].isdigit()) & ABI_CS

def abi_check(parts: list[tuple[int, str]], edges: list, entries: list[int], insns: list, fstarts: set,
              noret: frozenset = frozenset(), brt: dict | None = None, sites: dict | None = None, blind: frozenset = frozenset(),
              rejoin: frozenset = frozenset()) -> tuple[dict[int, int], tuple[Any, ...], dict[int, int]]:
    """({index of a direct call: mask of the ABI_NOT_OUT registers read after it}: the site reloads them all and the callee keeps every store at its returns, gdyld GDA_RET_<callee>; compiled code does this for an undefined value or a callee with its own convention, (reads, writes, calls, flat: no text sets x29, a frame record, and no branch lands inside the function but a closing br, the outliner's tail call through a register; the shape of a machine-outlined body), the unread prologue saves (saved_reads; none when a call is read past)): what gdyld abi_plan closes over the image's calls to tell which functions break the AAPCS64 register contract GD_ABI relies on, as machine-outlined bodies do: reads, the ABI_EXTRA registers live at the entry (read before written) or whose entry values a load takes back from their save slots (saved_reads); writes, the callee-saved registers written where no prologue save (saved_by, stored below the entry sp on every path there) came first; calls, [(sites[index], ABI_EXTRA registers that may still hold their entry values there and are not yet saved (owned), callee-saved registers saved on every path there)] per reached call or tail call site (sites: index -> ('d', callee) or ('g', GOT vmaddr)). Backward liveness over the lifted text (parts with locals): a read is a mention that is not an assignment (lift_neon's unused _d copy is none), a prologue save, or of a callee-saved register already saved on every path there (the function owns it; its reads past correlated branches the liveness cannot follow are its own), a text without `if (` kills what it assigns whole (a V register: all 16 bytes of its lanes), a call kills ABI_CLOBBER (what it reads is the callee's own entry check), a direct call into noret has no successor, and an exit or br keeps the results live (a br reaches its own decoded table's targets (brt: index -> target indices; else every case but the function start, a tail call that sets its own arguments), and an undecoded one (blind) has no successor here: a compiled jump table's targets read only what is defined at the br, never an entry value of ABI_EXTRA registers, and write callee-saved registers only after the prologue saves before it, while its edges to every word make every register look live and every save look skipped); a callee-saved register is not live at an exit, its value is not read there. Limits (tests/adv abi_brx, abi_psv): the call sites past an undecoded br are not in calls, so a callee breaking the contract there gives this function no RET or keep (the compiled jump tables found call only functions that keep it); and a read of a callee-saved register after its prologue save is not counted though it may still hold the entry value (a getter that saves x19 and returns it; compiled code reads a saved register only after writing it)."""
    n = len(edges)
    texts: dict[int, str] = {}
    for i, t in parts:
        if i >= 0: texts[i] = texts.get(i, "") + t + "\n"
    rd, kl, anyw = [0] * n, [0] * n, [0] * n
    preds: list[list[int]] = [[] for _ in range(n)]
    for i, t in texts.items():
        if DEAD_DEST.search(t) and len(re.findall(r"\b_d\b", t)) == 1: t = DEAD_DEST.sub("", t)
        occ, whole = collections.Counter(LOCAL_NAME.findall(t)), collections.Counter(PLAIN_WRITE.findall(t))
        lanes: collections.Counter[str] = collections.Counter()
        cover: dict[str, set[int]] = {}
        for r, f, k in LANE_WRITE.findall(t):
            lanes[r] += 1
            if f[0] == "v": cover[r] = set(range(16))
            else: w = LANE_BYTES[f]; cover.setdefault(r, set()).update(range(int(k) * w, int(k) * w + w))
        rd[i] = mask_of(x for x in occ if occ[x] > whole[x] + lanes[x]) & ~NZCV_BITS
        kl[i] = 0 if "if (" in t else mask_of(list(whole) + [r for r, c in cover.items() if len(c) >= 16])
        anyw[i] = mask_of(list(whole) + list(lanes))
    succs = [[] if i in blind or call and insns[i].mnemonic == "bl" and insns[i].operands[0].imm in noret else
             (brt[i] if brt and i in brt else [x for x in succ if x]) if insns[i].mnemonic == "br" else succ for i, (succ, call) in enumerate(edges)]
    for i, (_succ, call) in enumerate(edges):
        if call: kl[i] |= ABI_CLOBBER
        for s in succs[i]: preds[s].append(i)
    unseen, call_at = UNSEEN, [i for i, (_s, call) in enumerate(edges) if call]
    spd = path_values(succs, entries, rejoin, call_at, 0, lambda i, d: sp_after(insns[i], d))   # sp offsets
    sv = [0 if spd[i] is unseen else saved_by(insns[i], spd[i]) for i in range(n)]
    def flow(vals: list, work: list, step: Any, join: Any) -> None:
        while work:
            i = work.pop(); o = step(i, vals[i])
            for s in succs[i]:
                v = o if vals[s] is None else join(vals[s], o)
                if v != vals[s]: vals[s] = v; work.append(s)
    save_step, entry_step = lambda i, v: v | sv[i], lambda i, v: v & ~kl[i]
    both, either = lambda a, b: a & b, lambda a, b: a | b
    saved: list[int | None] = [None] * n
    entry: list[int | None] = [None] * n                               # saved on every path; may still hold the entry value
    saved[0], entry[0] = 0, (1 << len(LOCAL_AT)) - 1
    flow(saved, [0], save_step, both); flow(entry, [0], entry_step, either)
    at_calls = [i for i, (_s, call) in enumerate(edges) if call and saved[i] is not None]
    for e in entries[1:]:                                              # a resume point is re-entered past one of the calls
        s = functools.reduce(both, (save_step(i, saved[i]) for i in at_calls), ABI_CS)
        v = functools.reduce(either, (entry_step(i, entry[i]) for i in at_calls), 0)
        se, ee = saved[e], entry[e]
        saved[e] = s if se is None else se & s
        entry[e] = v if ee is None else ee | v
    flow(saved, list(entries[1:]), save_step, both); flow(entry, list(entries[1:]), entry_step, either)
    raw = list(rd)
    for i in range(n): rd[i] &= ~sv[i] & ~(ABI_CS & (saved[i] or 0))   # a function that saved a register owns it
    exit_live = ABI_OUT & ~NZCV_BITS
    live, work = [0] * n, list(range(n))
    while work:
        i = work.pop()
        out = exit_live if not succs[i] or insns[i].mnemonic == "br" else 0
        for s in succs[i]: out |= live[s]
        v = rd[i] | out & ~kl[i]
        if v != live[i]: live[i] = v; work += preds[i]
    late = {}
    for i, (_succ, call) in enumerate(edges):
        if call and insns[i].mnemonic == "bl" and insns[i].operands[0].imm in fstarts:
            after = 0
            for s in succs[i]: after |= live[s]
            if after & ABI_NOT_OUT: late[i] = after & ABI_NOT_OUT
    wrote = 0
    for i in range(n):
        si = saved[i]
        if si is not None: wrote |= anyw[i] & ABI_CS & ~si
    calls = [(r, (entry[i] or 0) & ABI_EXTRA & ~(saved[i] or 0), saved[i] or 0) for i, r in sorted((sites or {}).items()) if saved[i] is not None]
    unread, back = saved_reads(insns, succs, preds, entries, spd, sv, anyw, kl, raw, flow, rejoin, call_at)
    flat = not any(w >> LOCAL_BIT["gr_x29"] & 1 for w in anyw) and all(s == k + 1 for k, (succ, _c) in enumerate(edges) for s in succ if k + 1 < n or insns[k].mnemonic != "br")   # gdyld outlined_bodies
    return late, (live[0] & ABI_EXTRA | back, wrote, calls, flat), ({} if late else unread)

def saved_reads(insns: list, succs: list, preds: list, entries: list[int], spd: list, sv: list, anyw: list, kl: list, raw: list,
                flow: Any, rejoin: frozenset = frozenset(), call_at: list | None = None) -> tuple[dict[int, int], int]:
    """(unread, read) for abi_check's prologue saves, the stores of callee-saved registers that hold their entry values on every path there: read, the callee-saved registers whose entry value a load takes back from its save slot into a register then used (any but a callee-saved one, or one live after it: liveness over the unmasked reads `raw` and abi_check's kills `kl`, no callee-saved register live at an exit), which reads the caller's register the way an entry read does; unread ({index: registers}), the saves no such load reads, in a function with one entry. A load may read a slot when it is sp- or fp-based at an offset that overlaps the slot, or at an unknown one (x29 set from sp by add or mov keeps its offset), on a path where no store at a known offset covered the slot since the save; other bases point into objects, not save slots. Under the register contract callers keep these registers themselves, so an unread save only feeds the epilogue's restore, whose result is dead, and a guest unwinder (gdyld GD_CSE: none loaded): localize puts it under CSE_KEEP."""
    n, every = len(insns), (1 << len(LOCAL_AT)) - 1
    must: list[int | None] = [None] * n; must[0] = every               # holds the entry value on every path
    flow(must, [0], lambda i, v: v & ~anyw[i], lambda a, b: a & b)
    def span(ins: Any, d: int) -> tuple[int, int, list]:
        m = [o for o in ins.operands if o.type == ARM64_OP_MEM][0].mem
        regs = [ins.reg_name(o.reg) for o in ins.operands if o.type == ARM64_OP_REG]
        a = d + (0 if ins.post_index else m.disp)
        size = NARROW_ACCESS.get(ins.mnemonic, 0)
        return a, a + sum(size or {"q": 16, "v": 16, "x": 8, "d": 8, "w": 4, "s": 4, "h": 2, "b": 1}.get(r[0], 16) for r in regs), regs
    slots = []                                                         # (save index, register bit, first byte, end) per saved register
    for i in range(n):
        mi = must[i]
        if not sv[i] or mi is None or not isinstance(spd[i], int) or sv[i] & ~mi: continue
        a, _e, regs = span(insns[i], spd[i])
        if mask_of("gr_x" + r[1:] if r[0] == "x" else "gr_v" + r[1:] for r in regs if r[0] in "xd" and r[1:].isdigit()) != sv[i] or len(regs) != bin(sv[i]).count("1"):
            continue                                                   # a q register or a register outside the contract's saves
        for k, r in enumerate(regs):
            slots.append((i, 1 << LOCAL_BIT["gr_x" + r[1:] if r[0] == "x" else "gr_v" + r[1:]], a + 8 * k, a + 8 * k + 8))
    if not slots: return {}, 0
    def fp_step(i: int, d: int | None) -> int | None:
        ins = insns[i]
        if "x29" not in writes(ins): return d
        o = ins.operands
        return (spd[i] + (o[2].imm if len(o) == 3 else 0)) if ins.mnemonic in ("add", "mov") and len(o) in (2, 3) and o[1].type == ARM64_OP_REG \
            and ins.reg_name(o[1].reg) == "sp" and (len(o) == 2 or o[2].type == ARM64_OP_IMM and not o[2].shift.type) and isinstance(spd[i], int) else None
    fpd = path_values(succs, entries, rejoin, call_at or [], None, fp_step)   # x29 less the entry sp
    def access(ins: Any, j: int) -> tuple[int, int] | None | bool:
        """(first byte, end) of a stack access off sp or x29, None at an unknown offset, False for any other base."""
        mem = [o for o in ins.operands if o.type == ARM64_OP_MEM]
        base = ins.reg_name(mem[0].mem.base) if mem else ""
        if base not in ("sp", "x29", "fp"): return False
        d = spd[j] if base == "sp" else fpd[j]
        if mem[0].mem.index or not isinstance(d, int): return None
        a, e, _r = span(ins, d)
        return a, max(e, a + 1)
    gen, kill = [0] * n, [0] * n
    for j, ins in enumerate(insns):
        if ins.mnemonic.startswith("st") and ins.mnemonic != DATA_MNEMONIC and isinstance(r := access(ins, j), tuple):
            for k, (i, _b, a, e) in enumerate(slots):
                if i == j: gen[j] |= 1 << k
                elif r[0] <= a and e <= r[1]: kill[j] |= 1 << k      # the whole slot overwritten
    held: list[int | None] = [None] * n; held[0] = 0                   # slots that may still hold the entry value
    for e in entries[1:]: held[e] = (1 << len(slots)) - 1
    flow(held, [0] + list(entries[1:]), lambda i, v: v & ~kill[i] | gen[i], lambda a, b: a | b)
    live, work = [0] * n, list(range(n))
    while work:
        i = work.pop()
        out = 0
        for s in succs[i]: out |= live[s]
        v = raw[i] | out & ~kl[i]
        if v != live[i]: live[i] = v; work += preds[i]
    read = 0
    used: set[int] = set()
    for j, ins in enumerate(insns):
        hj = held[j]
        if not ins.mnemonic.startswith("ld") or ins.mnemonic == DATA_MNEMONIC or not hj or (r2 := access(ins, j)) is False: continue
        after = 0
        for s in succs[j]: after |= live[s]
        dest = anyw[j] & ~(1 << LOCAL_BIT["gr_sp"])
        if not (dest & ~ABI_CS or dest & after): continue
        for k, (i, b, a, e) in enumerate(slots):
            if hj >> k & 1 and (r2 is None or (isinstance(r2, tuple) and a < r2[1] and r2[0] < e)): read |= b; used.add(i)
    return ({} if entries[1:] else {i: sv[i] for i, _b, _a, _e in slots if i not in used}), read

def place_edge_spills(parts: list[tuple[int, str]], spills: dict, insns: list, split: bool = False, cond: str = "!GD_ABI") -> list[tuple[int, str]]:
    """parts with each loop_entry_spills store placed on its edge: inside the predecessor's `goto L_<head>;` and after its last part when it falls into the head (split: abi_split against ABI_IN, the rest under cond)."""
    by_pred: dict[int, list[tuple[int, int]]] = {}
    for (p, h), m in spills.items(): by_pred.setdefault(p, []).append((h, m))
    last_part = {n: k for k, (n, _t) in enumerate(parts) if n >= 0}
    out = []
    for k, (n, t) in enumerate(parts):
        for h, m in by_pred.get(n, []):
            go = "goto L_%x;" % insns[h].address
            t = t.replace(go, "{ %s%s }" % (abi_split(m, ABI_IN, "", split, cond), go))
        out.append((n, t))
        if n >= 0 and last_part[n] == k:
            out += [(n, "  " + abi_split(m, ABI_IN, "", split, cond)) for h, m in by_pred.get(n, []) if h == n + 1 and insns[n].mnemonic not in NO_FALL]
    return out

def localize(parts: list[tuple[int, str]], edges: list, entries: list[int], regs: bool, insns: list, fstarts: set,
             blind: frozenset = frozenset(), abi: bool = False, noret: frozenset = frozenset(), brt: dict | None = None,
             sites: dict | None = None, rejoin: frozenset = frozenset()) -> tuple[str, str, dict | None]:
    """(body, entry declarations, flag_facts) from (instruction index or -1, text) parts with SPILL / RELOAD / TAIL markers. regs: the guest registers, NZCV and V registers the text names become C locals; each SPILL (and each return) stores only the locals that may be dirty there (dirty_in, plus what the instruction itself wrote), its NZCV stores under the site's flag_wrap guard, each RELOAD reloads them all; else the text keeps c-> (the CPU struct is always current) and the markers vanish (flag_facts as for regs: what the function's callers and callees owe it). abi: the image may run under the AAPCS64 register contract (gdyld GD_ABI): the facts get 'abi_late' and 'abi_fn' (abi_check), and in a function with one entry the stores and reloads the contract makes unneeded go under !GD_ABI: a call stores ABI_IN, a return ABI_OUT, a reload after a call takes ABI_BACK (callee-saved registers keep their locals; caller-saved ones are undefined). A call site (sites: index -> ('d', callee) or ('g', GOT vmaddr)) also stores everything and reloads every caller-saved register when gdyld finds its callee breaks the contract or is a machine-outlined body (GDA_X_<callee>, GDA_G_<GOT>), and a direct call abi_check finds read after always does, its callee-saved registers aside (gdyld makes the callee's returns and tail calls store everything: GDA_RET_<callee>); a call reloads a callee-saved register only where its callee may leave it changed (GDA_O_<callee or GOT>, bit k for CS_ORDER[k]: gdyld abi_plan). A loop-entry edge store in a function with such a site or such returns (GDA_K_) stores everything too: a register set before the loop may reach one of them unchanged. Such a function, whose prologue saves stay (CSE_KEEP), also stores its dirty callee-saved registers at each return and tail call, which then hold its caller's values again: a caller that keeps guest state in the CPU struct (no locals: a HUGE_SWITCH function) reads its callee-saved registers there after the call, so no call may return with another function's values in them (sqlite3's yy_reduce over a by-shape outlined body's caller, sqlite3VdbeExec, in strip -x of the spread's sqlite3). Functions with resume points or extra entries keep every store and reload: the guest unwinder, setjmp and a return past a host call site read the CPU struct."""
    parts = [(n, t.replace("return;", "GD_SPILLR return;") if "return;" in t else t) for n, t in parts]   # every exit but a tail call's
    lparts = [(n, REG_REF.sub(local_of, t.replace("flags_add(c, ", "flags_add_l(&c->NF,&c->ZF,&c->CF,&c->VF, "))
                   .replace("GD_SPW;", "c->SP=gr_sp; GD_SIGF;")) for n, t in parts]
    late, fn, cse = abi_check(lparts, edges, entries, insns, fstarts, noret, brt, sites, blind, rejoin) if abi else ({}, None, {})
    why = {"abi_late": {insns[i].operands[0].imm: m for i, m in late.items()}, "abi_fn": fn} if abi else {}
    if not regs: return ("\n".join(SPILL_MARK.sub("", t).replace(RELOAD, "").replace(TAIL, "return;") for _n, t in parts), "",
                         {**flag_facts(lparts, edges, entries, insns, fstarts, blind), **why})
    split = abi and len(entries) == 1
    assert not (split and rejoin), "a landing pad or setjmp return is an extra entry: its function is never split"
    parts = [(n, cs_keep(t, cse[n], insns[0].address) if split and n in cse else t) for n, t in lparts]
    writes, every = [0] * len(edges), 0
    texts: dict[int, str] = {}
    for n, t in parts:
        w = mask_of(a or b for a, b in LOCAL_WRITE.findall(t))
        every |= w
        if n >= 0: writes[n] |= w; texts[n] = texts.get(n, "") + t
    keep = ABI_CS if split else 0
    din = dirty_in(edges, writes, entries, keep=keep)
    spills = prune_spills(edges, writes, entries, loop_entry_spills(edges, writes, din, texts, insns), keep, split)
    if spills:
        parts = place_edge_spills(parts, spills, insns, split, "!GD_ABI || defined(GDA_K_%x)" % insns[0].address)
        din = dirty_in(edges, writes, entries, spills, keep)
    used = mask_of(n for _n, t in parts for n in LOCAL_NAME.findall(t))
    names = [n for k, n in enumerate(LOCAL_AT) if used >> k & 1]
    reload = " " + "".join("%s=%s; " % (n, field_of(n)) for n in names if not split or ABI_BACK >> LOCAL_BIT[n] & 1)
    rest = "".join("%s=%s; " % (n, field_of(n)) for n in names if split and not (ABI_BACK | ABI_CS) >> LOCAL_BIT[n] & 1)
    cs = [n for n in names if split and ABI_CS >> LOCAL_BIT[n] & 1]
    def cs_of(n: int) -> str:                                          # a callee-saved register reloads only where its callee may leave it changed
        if not cs: return ""
        if not sites or n not in sites: return "\n#if !GD_ABI\n%s\n#endif\n" % "".join("%s=%s; " % (r, field_of(r)) for r in cs)
        return "".join("\n#if !GD_ABI || (GDA_O_%x >> %d & 1)\n%s=%s;\n#endif\n" % (sites[n][1], CS_ORDER.index(LOCAL_BIT[r]), r, field_of(r)) for r in cs)
    reload_of = lambda n, sc: reload + ("\n#if !GD_ABI%s\n%s\n#endif\n" % (sc, rest) if rest else "") + cs_of(n)
    site = {i: " || defined(GDA_%s_%x)" % ("X" if r[0] == "d" else "G", r[1]) for i, r in (sites or {}).items()}   # its callee breaks the contract
    full = " " + "".join("%s=%s; " % (n, field_of(n)) for n in names)
    late_of = lambda n: reload + rest + cs_of(n) if split else full
    back = "!GD_ABI || defined(GDA_RET_%x)" % insns[0].address         # this function's callers read registers past its results
    own = "GD_ABI && defined(GDA_K_%x)" % insns[0].address             # this function may leave its callee-saved registers in the CPU struct
    exit_cs = lambda mask: "\n#if %s\n%s\n#endif\n" % (own, spill_of(mask & ABI_CS, "")) if split and mask & ABI_CS else ""
    facts = {**flag_facts(parts, edges, entries, insns, fstarts, blind), **why}
    start = insns[0].address
    body = []
    for n, t in parts:
        if "GD_SPILL" in t:
            dn = None if n < 0 else din[n]
            mask = every if dn is None else dn | writes[n]
            def _sub(m: re.Match[str], mask: int = mask, n: int = n, t: str = t) -> str:
                return (abi_split(mask, ABI_OUT if m.group(1) == "R" else ~ABI_CS if n in late else ABI_IN, flag_wrap(m.group(1) or "", start),
                                  split, (back if m.group(1) == "R" or TAIL in t else "!GD_ABI") + site.get(n, ""))
                        + (exit_cs(mask) if m.group(1) == "R" or TAIL in t else ""))
            t = SPILL_MARK.sub(_sub, t)
        body.append(t.replace(RELOAD, late_of(n) if n in late else reload_of(n, site.get(n, ""))).replace(TAIL, "return;") if "GD_" in t else t)
    return "\n".join(body), "".join("  %s %s=%s;\n" % (local_type(n), n, field_of(n)) for n in names), facts

def cs_keep(t: str, mask: int, start: int) -> str:
    """t with its stores of the callee-saved registers in mask under CSE_KEEP (saved_reads), unchanged unless each has one."""
    hits = [m for m in CS_STORE.finditer(t) if mask >> LOCAL_BIT[m.group(1) or m.group(2)] & 1]
    if len(hits) != bin(mask).count("1"): return t
    keep = CSE_KEEP % start
    at = {m.span() for m in hits}
    return CS_STORE.sub(lambda m: "\n#if %s\n%s\n#endif\n" % (keep, m.group(0)) if m.span() in at else m.group(0), t)

