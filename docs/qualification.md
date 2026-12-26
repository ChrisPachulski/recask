# Compatibility and release checks

Record the revision, macOS and SDK build, architecture, cache state and input version for every run. Keep each attempt in a fresh directory. A passing instruction probe, working linker, successful launch and correct application result are different milestones.

## Applications

| Input | Reproduction | Evidence and limits |
|---|---|---|
| Lua 5.4.8 | `examples/portable/run.sh lua` | Native and translated interpreters produced identical stdout and a 32,768-byte binary file. The fixture exercises sorting, coroutines, error handling, bytecode loading and binary packing. It does not exercise third-party modules. |
| zlib 1.4 | `examples/portable/run.sh zlib` | Native and translated minigzip produced identical compressed bytes. Each build decoded the other build's stream to the original bytes. |
| SQLite 3.54.1 | `GDYLD_LINK_MODE=split examples/sqlite/run.sh "$PWD/sbt/build/sqlite-check"` | Native output matched the split translation in memory, on disk and for Mandelbrot. The speedtest1 verification hash matched. Compare wall time only on an otherwise idle machine. |
| LLVM Clang 23 | [Compiler example](../examples/clang/run.sh) | The original example compares a SQLite build and records object hashes. An Apple silicon machine is required for an independent ARM64 hash comparison. |
| Hex 3.3.0 | [GUI example](../examples/hex/run.sh) | The existing example checks a rendered frame and process survival. Dictation and meeting transcription remain unverified. |
| MLX 0.32.4 | [CPU training example](../examples/mlx/run.sh) | The original benchmark checks training output. It does not validate GPU kernels. |
| Blender 5.3.1 | `tools/compat.py analyze` and [object-only relinking](incremental.md#large-intel-links) on a trusted build | Saved Intel objects linked into three libraries plus the host. Three startup probes stopped at the headless Metal guard. No passing modeling workload. |

For a new application, select a pinned input and a deterministic workload. Compare output, exit status and saved artifacts with a native reference. Record missing imports, unsupported instructions, API layout differences and failures separately. Reduce each newly fixed failure to a synthetic regression case. Never publish a failing package as a working port.

## Repeatable checks

1. **Correctness.** Run the [fast and full suites](testing.md) plus the applicable sanitizers. Compare clean and cached code generation and exercise a missing artifact. A loud expected refusal counts only when the test verifies the intended reason.
2. **Linking.** Force split mode on C, C++, Objective-C and Swift. Verify exception cleanup, callbacks, threading, non-local jumps, relocation and code signing. Keep one large real build for range and memory regressions.
3. **ABI.** Review the host audit, including declarations unavailable for either architecture. A routed difference has a named conversion path. An open difference needs review before the workload relies on it.
4. **Performance.** Capture `timings.json` and `compile_stats.json`. Report cold and warm runs separately. Compare end-to-end time, queue delay, peak memory, disk usage and native execution speed under matched conditions. Use a measured `--max-seconds` bound on stable hardware.
5. **Desktop.** Run `./Recask.command --build-only` and `tests/desktop/run_desktop.sh`. The first checks prerequisites, project discovery, report formatting and CLI replay. The second exercises the session controller, a missing app, progress parsing, compatibility checking, translation and overwrite refusal. It verifies the generated signature, CPU architecture and output of the disposable fixture. Separately exercise the picker, cancellation of the destination picker and opening the output in Finder on a graphical Mac.

The [portable checks](../examples/portable/run.sh) verify SHA-256 before extracting the [Lua source archive](https://www.lua.org/ftp/) and [zlib source archive](https://www.zlib.net/). Each run uses a new directory below `examples/portable/work` and keeps the archives for subsequent checks.

For a manual CI run, select **Check the desktop, SQLite, Lua and zlib against native Intel output**. The independent application checks run on existing workers. Routine pushes and pull requests do not run those extra steps.
