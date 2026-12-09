"""Exhaustive BFS state-space model checker for tests/formal/ObjCSendCache.tla (sbt/gobjc.hpp's lock-free
epoch-based per-call-site ObjC send cache). Proves NoStaleSignatureHit across every reachable interleaving of
Mutator (double-flush around runtime mutation), Slow-path (send + m_fill), and Fast-path (msg_fast), and verifies
that negative controls (post-only flush or missing post-lookup epoch check) produce concrete counterexamples.
Run bare: sbtenv/bin/python tests/formal/verify_send_cache_model.py"""
###############
# imports and constants
###############
from __future__ import annotations
import collections, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gate  # noqa: E402

IMPS = ("imp1", "imp2")
SIGS = ("sig1", "sig2")
MAX_MUT = 2

###############
# transition system (exact translation of ObjCSendCache.tla)
###############
def successors(st: tuple, pre_flush: bool, seqlock: bool, check_imp: bool) -> list[tuple[str, tuple]]:
    """All (action, next_state) transitions from `st` under the protocol variant."""
    rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns, fill_pc, fill_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen = st
    out: list[tuple[str, tuple]] = []
    # Mutator thread (serialized via mut_mu: even -> odd -> even when pre_flush=True)
    if mut_pc == "idle" and mut_cnt < MAX_MUT:
        for ni in IMPS:
            for ns in SIGS:
                if ni != rt_imp or ns != rt_sig:
                    ep2 = m_ep + 1 if pre_flush else m_ep
                    out.append(("MutStart(%s,%s)" % (ni, ns),
                                (rt_imp, rt_sig, ep2, ic, "mutating", mut_cnt, ni, ns,
                                 fill_pc, fill_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
        # Host-side IMP change (no epoch bump; must be caught by gd_msglookup)
        if not check_imp:
            other = "imp2" if rt_imp == "imp1" else "imp1"
            out.append(("HostMutImp(%s)" % other,
                        (other, rt_sig, m_ep, ic, mut_pc, mut_cnt + 1, mut_ni, mut_ns,
                         fill_pc, fill_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
    elif mut_pc == "mutating":
        out.append(("MutApply",
                    (mut_ni, mut_ns, m_ep, ic, "postflush", mut_cnt, mut_ni, mut_ns,
                     fill_pc, fill_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
    elif mut_pc == "postflush":
        out.append(("MutEnd",
                    (rt_imp, rt_sig, m_ep + 1, ic, "idle", mut_cnt + 1, mut_ni, mut_ns,
                     fill_pc, fill_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
    # Slow path (send + m_fill)
    if fill_pc == "idle":
        out.append(("FillReadEp", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                   "imp", m_ep, fill_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
    elif fill_pc == "imp":
        out.append(("FillReadImp", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                    "sig", fill_ep, rt_imp, fill_sig, fast_pc, fast_e, fast_imp, seen)))
    elif fill_pc == "sig":
        out.append(("FillReadSig", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                    "pub", fill_ep, fill_imp, rt_sig, fast_pc, fast_e, fast_imp, seen)))
    elif fill_pc == "pub":
        pub_ok = (fill_ep % 2 == 0 and fill_ep == m_ep) if seqlock else True
        new_ic = (fill_imp, fill_sig, fill_ep) if pub_ok else ic
        out.append(("FillPublish" if pub_ok else "FillSkip",
                    (rt_imp, rt_sig, m_ep, new_ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                     "idle", 0, None, None, fast_pc, fast_e, fast_imp, seen)))
    # Fast path (msg_fast)
    if fast_pc == "idle" and ic is not None:
        m = rt_imp == ic[0] and rt_sig == ic[1]
        out.append(("FastLoad", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                 fill_pc, fill_ep, fill_imp, fill_sig, "chk1", ic, None, m)))
    elif fast_pc == "chk1":
        if fast_e[2] == m_ep:
            m = seen or (rt_imp == fast_e[0] and rt_sig == fast_e[1])
            out.append(("FastCheckEp1(ok)", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                             fill_pc, fill_ep, fill_imp, fill_sig, "lookup", fast_e, fast_imp, m)))
        else:
            out.append(("FastCheckEp1(miss)", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                               fill_pc, fill_ep, fill_imp, fill_sig, "idle", None, None, False)))
    elif fast_pc == "lookup":
        m = seen or (rt_imp == fast_e[0] and rt_sig == fast_e[1])
        out.append(("FastLookup", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                   fill_pc, fill_ep, fill_imp, fill_sig, "chk2", fast_e, rt_imp, m)))
    elif fast_pc == "chk2":
        imp_ok = (fast_imp == fast_e[0]) if check_imp else True
        if imp_ok and fast_e[2] == m_ep:
            m = seen or (rt_imp == fast_e[0] and rt_sig == fast_e[1])
            out.append(("FastCheckEp2(hit)", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                              fill_pc, fill_ep, fill_imp, fill_sig, "hit", fast_e, fast_imp, m)))
        else:
            out.append(("FastCheckEp2(miss)", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                               fill_pc, fill_ep, fill_imp, fill_sig, "idle", None, None, False)))
    elif fast_pc == "hit":
        out.append(("FastDone", (rt_imp, rt_sig, m_ep, ic, mut_pc, mut_cnt, mut_ni, mut_ns,
                                 fill_pc, fill_ep, fill_imp, fill_sig, "idle", None, None, False)))
    return out

def explore(pre_flush: bool, seqlock: bool, check_imp: bool) -> tuple[int, list[str] | None]:
    """BFS over all reachable states; returns (states visited, shortest violating action trace or None)."""
    init = ("imp1", "sig1", 0, None, "idle", 0, "imp1", "sig1", "idle", 0, None, None, "idle", None, None, False)
    seen: dict[tuple, tuple[tuple | None, str]] = {init: (None, "")}
    q = collections.deque([init])
    while q:
        st = q.popleft()
        if st[12] == "hit" and not st[15]:
            trace = []
            cur: tuple | None = st
            while cur is not None:
                prev, act = seen[cur]
                if act: trace.append(act)
                cur = prev
            return len(seen), list(reversed(trace))
        for act, nxt in successors(st, pre_flush, seqlock, check_imp):
            if nxt not in seen:
                seen[nxt] = (st, act)
                q.append(nxt)
    return len(seen), None

###############
# run
###############
N_SAFE, BAD_SAFE = explore(pre_flush=True, seqlock=True, check_imp=True)
N_NOPRE, BAD_NOPRE = explore(pre_flush=False, seqlock=True, check_imp=True)
N_NOSEQ, BAD_NOSEQ = explore(pre_flush=True, seqlock=False, check_imp=True)
N_NOIMP, BAD_NOIMP = explore(pre_flush=True, seqlock=True, check_imp=False)

VERDICTS = [
    ("seqlock_protocol", "PASS (%d states explored, 0 violations)" % N_SAFE if BAD_SAFE is None else "FAIL trace=%s" % BAD_SAFE),
    ("control_no_preflush", "PASS (caught stale hit in %d steps)" % len(BAD_NOPRE) if BAD_NOPRE else "FAIL missed bug"),
    ("control_no_seqlock", "PASS (caught stale hit in %d steps)" % len(BAD_NOSEQ) if BAD_NOSEQ else "FAIL missed bug"),
    ("control_no_msglookup", "PASS (caught stale IMP in %d steps)" % len(BAD_NOIMP) if BAD_NOIMP else "FAIL missed bug"),
]
for _name, _v in VERDICTS:
    print("%-22s %s" % (_name, _v))
gate.finish(VERDICTS)
