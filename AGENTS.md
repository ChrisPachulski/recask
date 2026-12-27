# Recask — Agent Guidance

Read `docs/how-it-works.md`, `docs/lifter.md`, `docs/limits.md`, and `docs/testing.md` before non-trivial edits. This file records only operational and judgment rules that no tool enforces.

## Environment & Commands

- Always use `sbtenv/bin/python` (Python 3.9+ with `capstone`, `libclang`, `unicorn`; dev/verification tools pinned in `requirements-dev.txt`), never system Python.
- Never edit `guestrt/src/` (upstream LLVM 20.1.8 source tarball/extract).
- Static gate (< 2 s):
  ```sh
  sbtenv/bin/python tools/check_static.py
  ```
- Fast inner loop (`FAST_GROUPS` / `FAST_BEDS` in `tools/run_beds.py`: static gate, batched Unicorn instruction microtests, FP16 microtests, lifter fuzzer, Z3 formal proofs, send-cache model checker, lifter mutation suite, A/B exit check, stabilization checks, guestrt layout, portable `.app` bundle test, and CF/flags/ABI checks; see `docs/testing.md`):
  ```sh
  sbtenv/bin/python tools/run_beds.py --fast
  ```
- Sanitizer verification (`GDYLD_SANITIZE=ubsan|asan|tsan`):
  ```sh
  GDYLD_SANITIZE=ubsan sbtenv/bin/python tools/run_beds.py microtest_forms microtest_core microtest_m45 microtest_m67 fp16 fuzz_lift
  sbtenv/bin/python tools/run_beds.py --asan
  GDYLD_SANITIZE=tsan sbtenv/bin/python tests/m7b/run_send_cache.py
  ```
- Full regression suite (all public beds in `PUBLIC_BEDS` in `tools/run_beds.py`; see `docs/testing.md` for the canonical bed inventory):
  ```sh
  sbtenv/bin/python tools/run_beds.py
  ```
- Fast host-runtime iteration after editing `sbt/gbridge*.hpp`, `sbt/gobjc*.hpp`, `sbt/gswift.hpp`, or `sbt/gvarargs.h` (skips re-lifting):
  ```sh
  sbtenv/bin/python tools/relink_host.py <out_dir>
  ```

## Change Surface → Required Verification

| Files touched | Minimum beds to run before claiming done |
|---|---|
| `sbt/cgen.py`, `sbt/lift_scalar.py`, `sbt/lift_neon.py`, `sbt/recompile*.py` | `tools/run_beds.py --fast` |
| `sbt/gbridge*.hpp`, `sbt/gvarargs.h` | `static`, `adv`, `cxx`, `cxx_adv`, `dl`, `bundle_portable`, `m5b_cb`, `m5b_dl`, `heapguard`, `abi`, `uiguard` |
| `sbt/gobjc*.hpp` | `static`, `objc`, `objc_adv`, `m6c_objc_cache`, `msglookup`, `send_cache`, `uiguard` |
| `sbt/gswift*.py`, `sbt/gswift.hpp` | `static`, `swift`, `swift_adv`, `swift_adv_corpus`, `swift_link` |
| `sbt/gdyld*.py`, `sbt/macho.py` | `tools/run_beds.py --fast` plus `adv`, `cxx`, `objc`, `swift` |

## Design & Coding Rules (Judgment)

- **Fail loud over silent wrong output:** An unimplemented instruction, unknown host signature, or unbridgeable ABI shape must raise `NotImplementedError` (lifter) or stop with `FATAL:` + exit status 70 (`die()` in `sbt/gbridge.hpp`), never silently approximate.
- **No warning suppression on hand-written C++ runtime headers:** `host.cpp` compiles with `-Wall -Wextra` (excluding only unused-parameter/unused-function/unneeded-internal-declaration); keep `sbt/*.h*` warning-free.
- **Compile-time vs runtime guardrails:** Changes to `OPTNONE_CASES`, `FLAT_O2_CASES`, `CHUNK_INSNS`, or `CHUNK_CFLAGS` `-mllvm` flags in `sbt/gdyld.py` must be backed by timing/RSS evidence (`compile_stats.json` or `tests/perf/run_perf.py`).
- **Python style (`functional-coder`):** Every `.py` file uses a 1–5 line module docstring, `###############` section headers, full parameter and return type annotations (`|` unions), one-line function docstrings at most, and module-level execution at the bottom (no `class`, `def main`, or `if __name__`).
