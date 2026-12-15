"""Pass a nonempty bed only when each case has a unique ID and an accepted verdict."""
###############
# imports and constants
###############
from __future__ import annotations
import sys

TIMEOUT = -999                                                     # exit status the runners record for a timed-out run
TIMEOUT_TEXT = "TIMEOUT\n"                                         # how stdout+exit text runners end a timed-out run
PASS = {"MATCH", "LOUD-OK", "LIMIT", "LIMIT-FIXED", "PASS", "OK"}  # LIMIT: a listed limit that shows (docs/limits.md)

###############
# functions
###############
def same(got: tuple | str, want: tuple | str) -> bool:
    """True when two runs agree and neither timed out: (exit, stdout, ...) tuples, or stdout+exit texts."""
    if isinstance(got, str): return got == want and not got.endswith(TIMEOUT_TEXT)
    return TIMEOUT not in (got[0], want[0]) and (got[0], got[1]) == (want[0], want[1])

def finish(verdicts: list[tuple[str, str]]) -> None:
    """Reject duplicate identifiers and empty suites, including under python -O."""
    seen: set[str] = set()
    bad = []
    for case, verdict in verdicts:
        if case in seen: bad.append("duplicate " + case)
        elif (verdict.split() or [""])[0] not in PASS: bad.append(case)
        seen.add(case)
    failed = bool(bad or not verdicts)
    print("gate: %s, %d/%d pass%s" % ("FAIL" if failed else "PASS", len(verdicts) - len(bad),
                                      len(verdicts), "; failing: %s" % bad if bad else ""), flush=True)
    sys.exit(int(failed))

def diff_case(case: dict, ora: tuple | None, nat: tuple) -> tuple[bool, str]:
    """Compare one case's oracle and native states; return (passed, report line)."""
    if ora is None:                                                    # the translation was never compared: a failure, not a skip
        return False, "  %-26s FAIL (oracle faulted, translation not checked)" % case["name"]
    oxs, osp, ofl, ov, omem = ora
    spec = case.get("mem_spec", b"")                                   # memory from the ARM ARM where the oracle is known wrong
    omem = spec + omem[len(spec):]
    nxs, nsp, nfl, nv, nmem = nat
    diffs = [("x%d" % i, hex(oxs[i]), hex(nxs[i])) for i in range(31) if oxs[i] != nxs[i]]
    if osp != nsp: diffs.append(("sp", hex(osp), hex(nsp)))
    if case.get("flags") and ofl != nfl: diffs.append(("NZCV", str(ofl), str(nfl)))
    if case.get("v"):
        for i in range(32):
            if ov[i] != nv[i]: diffs.append(("q%d" % i, str(ov[i]), str(nv[i])))
    if case.get("mem") is not None and omem != nmem[:0x1000]: diffs.append(("mem", "differs", ""))
    return not diffs, "  %-26s %s" % (case["name"], "OK" if not diffs else "FAIL " + str(diffs))
