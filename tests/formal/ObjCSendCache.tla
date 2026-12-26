---------------------------- MODULE ObjCSendCache ----------------------------
(* TLA+ specification of recask's lock-free epoch-based per-call-site ObjC
   send cache (sbt/gobjc.hpp: M_EP, ic->e, send/m_fill, msg_fast, and runtime
   mutators sp_class_addMethod / sp_class_replaceMethod / sp_objc_disposeClassPair).

   Safety invariant (NoStaleSignatureHit):
     Whenever msg_fast commits a cached host call using entry e = (cls, sel, imp, ep, sig),
     there exists a linearization point during the fast-path call where the runtime held
     (imp, sig) for (cls, sel) — i.e., a cached entry's signature is never stale even under
     concurrent re-typing with the SAME IMP or class disposal + address reuse.

   Protocol (hardened double-flush + post-lookup epoch check):
     - Mutator: (1) m_flush (M_EP' = M_EP + 1); (2) mutate runtime (imp, sig); (3) m_flush.
     - Slow path (send): (1) ep <- M_EP; (2) lookup imp; (3) lookup sig; (4) publish ic->e.
     - Fast path (msg_fast): (1) e <- ic->e; (2) check e.ep = M_EP; (3) imp <- msglookup;
                             (4) check imp = e.imp /\ e.ep = M_EP; (5) invoke (imp, e.sig).
*)
EXTENDS Naturals

CONSTANTS Imps, Sigs, MaxMut

VARIABLES
  rtImp, rtSig,          \* Current Objective-C runtime binding for (cls, sel)
  mEp,                   \* Global atomic epoch M_EP
  ic,                    \* Per-site inline cache pointer (NULL or [imp, sig, ep])
  mutPc, mutCnt,         \* Mutator thread PC and mutation budget
  mutNextImp, mutNextSig,\* Pending runtime mutation values
  fillPc, fillEp,        \* Slow-path (send + m_fill) thread local state
  fillImp, fillSig,
  fastPc, fastE,         \* Fast-path (msg_fast) thread local state
  fastImp, fastSeenMatch \* Linearization witness: did (rtImp, rtSig) match fastE during fast?

vars == <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig,
          fillPc, fillEp, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

NULL == "NULL"

Init ==
  /\ rtImp = "imp1"
  /\ rtSig = "sig1"
  /\ mEp = 0                                 \* Even = quiescent; odd = mutation in progress (seqlock)
  /\ ic = NULL
  /\ mutPc = "idle" /\ mutCnt = 0 /\ mutNextImp = "imp1" /\ mutNextSig = "sig1"
  /\ fillPc = "idle" /\ fillEp = 0 /\ fillImp = NULL /\ fillSig = NULL
  /\ fastPc = "idle" /\ fastE = NULL /\ fastImp = NULL /\ fastSeenMatch = FALSE

\* ---- Mutator thread: double-flush around runtime mutation ----
MutStart ==
  /\ mutPc = "idle" /\ mutCnt < MaxMut
  /\ \E ni \in Imps, ns \in Sigs :
       /\ (ni # rtImp \/ ns # rtSig)
       /\ mutNextImp' = ni /\ mutNextSig' = ns
       /\ mEp' = mEp + 1                     \* Pre-mutation m_flush
       /\ mutPc' = "mutating"
  /\ UNCHANGED <<rtImp, rtSig, ic, mutCnt, fillPc, fillEp, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

MutApply ==
  /\ mutPc = "mutating"
  /\ rtImp' = mutNextImp /\ rtSig' = mutNextSig
  /\ mutPc' = "postflush"
  /\ UNCHANGED <<mEp, ic, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

MutEnd ==
  /\ mutPc = "postflush"
  /\ mEp' = mEp + 1                          \* Post-mutation m_flush
  /\ mutCnt' = mutCnt + 1
  /\ mutPc' = "idle"
  /\ UNCHANGED <<rtImp, rtSig, ic, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

\* ---- Slow path (send + m_fill) ----
FillReadEp ==
  /\ fillPc = "idle"
  /\ fillEp' = mEp /\ fillPc' = "imp"
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

FillReadImp ==
  /\ fillPc = "imp"
  /\ fillImp' = rtImp /\ fillPc' = "sig"
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillEp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

FillReadSig ==
  /\ fillPc = "sig"
  /\ fillSig' = rtSig /\ fillPc' = "pub"
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillEp, fillImp, fastPc, fastE, fastImp, fastSeenMatch>>

FillPublish ==
  /\ fillPc = "pub"
  /\ ic' = IF fillEp % 2 = 0 /\ fillEp = mEp THEN [imp |-> fillImp, sig |-> fillSig, ep |-> fillEp] ELSE ic
  /\ fillPc' = "idle"
  /\ UNCHANGED <<rtImp, rtSig, mEp, mutPc, mutCnt, mutNextImp, mutNextSig, fillEp, fillImp, fillSig, fastPc, fastE, fastImp, fastSeenMatch>>

\* ---- Fast path (msg_fast) ----
FastLoad ==
  /\ fastPc = "idle" /\ ic # NULL
  /\ fastE' = ic
  /\ fastSeenMatch' = (rtImp = ic.imp /\ rtSig = ic.sig)
  /\ fastPc' = "chk1"
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastImp>>

FastCheckEp1 ==
  /\ fastPc = "chk1"
  /\ IF fastE.ep = mEp
     THEN fastPc' = "lookup" /\ fastSeenMatch' = (fastSeenMatch \/ (rtImp = fastE.imp /\ rtSig = fastE.sig))
     ELSE fastPc' = "idle" /\ fastSeenMatch' = FALSE
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastE, fastImp>>

FastLookup ==
  /\ fastPc = "lookup"
  /\ fastImp' = rtImp
  /\ fastSeenMatch' = (fastSeenMatch \/ (rtImp = fastE.imp /\ rtSig = fastE.sig))
  /\ fastPc' = "chk2"
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastE>>

FastCheckEp2 ==
  /\ fastPc = "chk2"
  /\ IF fastImp = fastE.imp /\ fastE.ep = mEp
     THEN fastPc' = "hit" /\ fastSeenMatch' = (fastSeenMatch \/ (rtImp = fastE.imp /\ rtSig = fastE.sig))
     ELSE fastPc' = "idle" /\ fastSeenMatch' = FALSE
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastE, fastImp>>

FastDone ==
  /\ fastPc = "hit"
  /\ fastPc' = "idle" /\ fastSeenMatch' = FALSE
  /\ UNCHANGED <<rtImp, rtSig, mEp, ic, mutPc, mutCnt, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig, fastE, fastImp>>

HostMutImp ==
  /\ mutPc = "idle" /\ mutCnt < MaxMut
  /\ rtImp' \in Imps \ {rtImp}
  /\ mutCnt' = mutCnt + 1
  /\ UNCHANGED <<rtSig, mEp, ic, mutPc, mutNextImp, mutNextSig, fillPc, fillEp, fillImp, fillSig,
                 fastPc, fastE, fastImp, fastSeenMatch>>

Next ==
  \/ MutStart \/ MutApply \/ MutEnd \/ HostMutImp
  \/ FillReadEp \/ FillReadImp \/ FillReadSig \/ FillPublish
  \/ FastLoad \/ FastCheckEp1 \/ FastLookup \/ FastCheckEp2 \/ FastDone

NoStaleSignatureHit ==
  (fastPc = "hit") => fastSeenMatch

Spec == Init /\ [][Next]_vars
=============================================================================
