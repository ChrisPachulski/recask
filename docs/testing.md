# Testing

Most tests are differential: a translation is right when it behaves like a reference.
For whole programs the reference is the same source built natively for x86-64. Most instruction tests use Unicorn to run the arm64 code.
Unicorn 2.1.4 traps on FEAT_I8MM, so the stabilization bed runs `tests/stabilization/run_i8mm.py` against an integer reference. It checks all 41 NEON byte dot-product and matrix-multiply forms with five register overlap patterns, individually and in sequence. The bed also runs `tests/stabilization/run_fcvtxn.py`, which checks FCVTXN and FCVTXN2 (round to odd) against exact rational arithmetic and Unicorn in every supported rounding mode, with and without flush to zero.

## Before you run them

Set up `sbtenv` and build the guest C++ runtime as the [README](../README.md#install) shows.
The beds compile their test programs with clang and swiftc on the Intel Mac, and most of them build every program for both `arm64` and `x86_64`.
Most runners write their builds to a `build/` or `build_*/` directory next to themselves, which git ignores.

## Run the beds

Each invocation records wall time, worker count, sanitizer, link mode, individual times and exit codes in `timings.json` beside its logs. Use separate `--log` directories for concurrent invocations. GitHub Actions also receives a slowest-first step summary. To enforce a measured wall-time budget, pass `--max-seconds=N`. The runner finishes all selected beds and exits 1 on an overrun even when every test succeeded. Compare like hardware and concurrency.

The portable bundle bed forces split linking. It checks non-local jumps, plugin calls, moving a signed app, rejecting a missing code library, and reusing a build after validating its artifacts. To exercise split linking across language boundaries, run `GDYLD_LINK_MODE=split sbtenv/bin/python tools/run_beds.py adv cxx objc swift`.

```sh
sbtenv/bin/python tools/run_beds.py [--fast|--asan] [--jobs=N] [--log=<dir>] [bed names ...]
```

With no names it runs every bed, 4 at a time (`--jobs`), and writes one log per bed to `tests/beds_logs/` (`--log`). `--fast` runs the static gate, all four batched instruction microtest beds, and the fast control-flow/flags/FP16/ABI/portable-bundle/gate beds. `--asan` runs the 14 ASan-compatible host-runtime beds under `GDYLD_SANITIZE=asan` with `ASAN_OPTIONS=handle_sigbus=0`.
Unknown options and bed names, empty selections and conflicting presets fail before any bed starts. It prints one line per bed (name, exit status, seconds, and the last line of its log that looks like a summary), then a total line that lists the beds that exited nonzero.
The shared gate rejects duplicate identifiers and empty result sets. Every ABI program in the adversarial bed must match the native reference. The gate rejects the retired `LIMIT` and `LIMIT-FIXED` verdicts. Missing probe rows and abnormal probe exits fail the bed. `run_beds.py` exits 1 when any bed does. A case passes on MATCH, LOUD-OK, PASS or OK; a run that timed out never matches, even when the native run timed out too. A bed that uses the shared gate ends with a `gate:` line naming what failed (`sbt/gate.py`).

| Bed | Runner | What it checks |
|---|---|---|
| `stabilization` | `tests/stabilization/run_checks.py` | Output isolation, exclusive publication, cache behavior, compiler failures, malformed inputs, FP16 negative controls, mixed C and C++ exclusive operations and guarded variadic calls. |
| `static` | `tools/check_static.py` | `ruff` lint (`pyproject.toml`), `mypy` type checking, `sbt/` import-layer boundaries, `cgen.publish()` SP invariant, 100% function annotations in `sbt/` + `tools/`, and no bare `except:`. |
| `microtest_forms`, `microtest_core`, `microtest_m45`, `microtest_m67` | `sbt/microtest.py` with case modules | Instruction snippets, lifted and compiled for x86-64, compared with Unicorn on `x0`-`x30` and `sp`, and on NZCV, the vector registers and memory where a case asks. |
| `fuzz_lift` | `tools/fuzz_lift.py` | Batched differential fuzzer generating random multi-instruction scalar, flag/fusion, bitfield, and NEON sequences compared against Unicorn (with delta shrinking on mismatch). |
| `formal_z3` | `tests/formal/verify_lifter_z3.py` | Exhaustive Z3 SMT bitvector and IEEE-754 proofs (49 theorems) for `flags_add`, all 70 compare-branch fusion rules in `sbt/recompile.FUSED`, NEON saturating/rounding helpers (`n_sqshl`, `n_srshl`, `n_urshl`, `n_sats`/`n_satu`, `n_sqdmulh`, `n_sqrdmulh`), scalar bitops/bitfields, and FP/binary16 NaN and compare helpers. |
| `formal_send_cache` | `tests/formal/verify_send_cache_model.py` | Exhaustive BFS over the bounded Python model corresponding to `tests/formal/ObjCSendCache.tla` (`sbt/gobjc.hpp`'s seqlock send cache), plus 3 negative controls verifying stale hits are caught when any safeguard is omitted. |
| `mutate_lifter` | `tools/mutate_lifter.py` | Injects 16 semantic bugs in isolated copies. Each mutation runs the relevant microtests or Z3 proof group after an unmodified baseline. The separate `formal_z3` bed runs all proofs. A kill requires a result mismatch, a counterexample or the expected division trap in its specific test. |
| `m3a2_cf` | `sbt/cases_m3a2_cf.py` | Whole arm64 snippets with branches and jump tables, lifted and compared with Unicorn. |
| `check_ab_exit` | `tests/perf/check_ab_exit.py` | `ab_translate.py` and `ab_perf.py` exit nonzero on a translation error and on an output mismatch. |
| `adv` | `tests/adv/run_adv.py` | Adversarial programs against the native build, and cases that must stop loudly at link or run time. |
| `cxx` | `tests/cxx/run_cxx.py` | The loader's fixups of the guest C++ runtime against `dyld_info`, then C++ and exception programs against the native build. |
| `cxx_adv` | `tests/cxx_adv/run_cxx_adv.py` | Harder C++ runtime and exception programs against the native build. |
| `objc`, `objc_adv` | `tests/objc/run_objc.py`, `tests/objc_adv/run_objc_adv.py` | Objective-C and blocks programs against the native build. |
| `m6c_objc_cache` | `tests/m6c/run_objc_cache.py` | The per-call-site Objective-C send cache when a disposed class's address is reused. |
| `m6c_flags` | `tests/m6c/run_flags.py` | NZCV placement: translated flag programs against Unicorn, plus a broken plan that must differ. |
| `swift`, `swift_adv`, `swift_adv_corpus` | `tests/swift/run_swift.py`, `tests/swift_adv/run_swift_adv.py` | Swift programs against the native build; `--corpus` adds the adversarial sources to the signature corpus. |
| `swift_link` | `tests/swift_adv/run_link_checks.py` | Weak Swift imports and the same Swift symbol imported from two host dylibs. |
| `uiguard` | `tests/uiguard/run_uiguard.py` | Every window-server, AppKit-UI and GPU case stops loudly before its call; a Foundation-only case still runs. A `no_gpu` build finds no Metal device and stops on every other case. |
| `dl`, `m5b_dl` | `tests/dl/run_dl.py`, `tests/m5b_adv/dl/run_m5b_dl.py` | Guest `dlopen` and `dlsym`, including an arm64 image outside the load graph. |
| `bundle_portable` | `tests/dl/run_bundle_portable.py` | `tools/bundle_app.py` `.app` repackaging, `--scan-bundle` lazy `dlopen` plugin init, `codesign --verify --deep --strict`, moved `.app` & moved CLI `out/` portability, and end-to-end `_Float16`. |
| `m5b_cb` | `tests/m5b_adv/cb/run_m5b_cb.py` | Guest callbacks that host code calls (libc, CoreFoundation and Foundation callback tables, later calls from other threads), against the native build. |
| `fp16` | `tests/fp16/run_fp16_loud.py` | Verifies scalar and NEON ARMv8.2 FP16 (`h`/`.4h`/`.8h`) instructions (`fcmp`/`fcmpe`/`scvtf`/`ucvtf`/arithmetic/conversions/pairwise) lift cleanly and match Unicorn bit-for-bit (`sbt/cases_fp16.py`). |
| `msglookup` | `tests/m7b/run_msglookup.py` | The `objc_msgLookup` thunks, natively on the host. |
| `send_cache` | `tests/m7b/run_send_cache.py` | One send site under swizzling, method changes, forwarding, KVO and two threads, against the native build. |
| `heapguard` | `tests/heapguard/run_heapguard.py` | `GDYLD_HEAP_GUARD` stops overflows, use after free and double frees; `GDYLD_PROFILE` writes no guest names. |
| `abi` | `tests/abi/run_abi.py` | Cipher-suite array widths, Darwin floating-point environment conversion, per-thread rounding, dynamic lookup, direct FPCR access, unsupported controls, and current-thread `pthread_get_stackaddr_np`/`pthread_get_stacksize_np` guest stack bounds (direct, function-pointer, `dlsym`-only, foreign-thread loud stop, and unrouted baseline negative control). libffi calls and closures in both directions, and LAPACK, curses, libedit, ndbm, semaphores and other host libraries without a framework header, against the native build. |
| `guestrt_layout` | `guestrt/verify_layout.py` | Verifies that all 50 `sizeof`/`alignof`/`offsetof` libc++ layout probes match between the SDK's libc++ headers and the built ones in `guestrt/out`, and that `std::string` reads its long flag at byte 23 with both. |
| `m4a_ix` | `tests/m4a_adv/run_ix.py` | Interior entry points, sorted chunk lookup tables, cross-chunk declarations, and `dlsym` calls into the main image. |
| `m4a_ui2` | `tests/m4a_adv/run_ui2.py` | Additional UI-guard routes including stops inside `+load` and constructors under `GDYLD_INIT_ONLY`. |

## Register and control-flow regressions

Run `sbtenv/bin/python tests/adv/run_adv.py abi_dynamic abi_ind abi_sjp abi_objc abi_nzcv` for a focused check or `sbtenv/bin/python tools/run_beds.py adv` for the complete set.
The fixtures include hand-written arm64 callers and callees with native C references. They check register forwarding at joins, loop and tail edges, cross-library calls, relative Objective-C methods, interior entries and an indirect `setjmp`.
The dynamic test passes a callee-saved register through a writable function pointer and through an indirect tail branch. These use the default translation settings.

## Swift performance measurement

The Swift case `a24_vwt_loop` checks output and limits the translated/native ratio to 10×.
It compares instructions retired when both programs report positive counts. On runners without those counters it compares the median of three paired CPU-time ratios over eight million iterations per run. Each pair must also match output and exit successfully. The log names the metric.

## Your own beds

`tools/beds_local.txt` is optional and ignored by git.
Each line is `cpu <name> <script> [args ...]`, `gpu <name> <script> [args ...]` or `after <name> <script> [args ...]`, with the script path relative to the repository root; `#` starts a comment line.
`cpu` beds join the parallel pool after the built-in ones, and `gpu` beds run one at a time after all of them.
An `after` line adds a step that runs after the bed called `<name>` exits 0, with its output appended to that bed's log.
Every bed runs with the same Python as `run_beds.py`, from the repository root.

## Runners outside the default list

- `tests/perf/run_perf.py` compares native and translated output and timing. Run all 18 programs with no arguments or supply benchmark names. Each side gets one warmup and five timed runs in alternating order. All runs must exit successfully, produce identical output and supply exactly one positive kernel time. Each invocation writes a new JSON report to `tests/perf/results/`.
- `guestrt/census_rt.py` — guest C++ runtime instruction census described in [guestrt/BUILD.md](../guestrt/BUILD.md).

## Performance budgets

Use an idle Intel Mac, record the SDK and compiler, and keep link mode, input sizes and machine settings constant. Pick the baseline from a passing report for the same workload. Review spreads and repeat noisy measurements. The regression limit applies to each translated kernel median. The slowdown limit applies to the geometric mean of translated/native ratios.

With `--max-regression`, the runner checks the recorded platform, SDK, compiler version, sanitizer, link mode, sample count, source and shared benchmark header. It refuses incomplete or incompatible baselines. Match physical hardware and background load separately. Timing spread and individual samples stay in the report so a slow kernel can be investigated even if the overall mean passes.

```sh
sbtenv/bin/python tests/perf/run_perf.py b01_int b02_nbody
sbtenv/bin/python tests/perf/run_perf.py b01_int b02_nbody --baseline path/to/prior.json --max-regression 10
sbtenv/bin/python tests/perf/run_perf.py --max-slowdown 3
```

These numbers illustrate the switches. Set budgets from representative measurements. A build error, inconsistent output, invalid timing or exceeded budget returns 1. Invalid arguments or missing required baseline data return 2. The stabilization bed exercises these verdicts using deterministic observations. For component-level profiling, inspect `compile_stats.json` alongside the report.

## Single instructions

`sbt/microtest.py` runs its built-in cases plus every case module named on its command line:

```sh
sbtenv/bin/python sbt/microtest.py cases_scalar cases_neon
```

[lifter.md](lifter.md) describes the case format and how to add cases.
