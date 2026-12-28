<h1 align="center"><img src="docs/icon.png" width="180" alt=""><br>Recask</h1>

<p align="center"><em>The arm64 code never runs. Its x86-64 translation does.</em></p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Output: macOS x86-64" src="https://img.shields.io/badge/output-macOS%20x86--64-lightgrey">
  <img alt="Python 3.9 or newer" src="https://img.shields.io/badge/python-3.9%2B-informational">
</p>

Rosetta 2 lets a Mac with Apple silicon run Intel apps. It does not run the other way.
Hand an Intel Mac a program built only for arm64 and it answers `Bad CPU type in executable`, and that is the end of it.

Recask is a static binary translator that turns that program into a native x86-64 executable.
It lifts the program and its arm64 dylibs to C, compiles that C for x86-64, and links an executable that calls the Intel Mac's own system libraries.
No emulator rides along: the arm64 bytes stay mapped as data and never execute.
In the code and these docs, the translated program is the guest and the Intel Mac's native side is the host.

<p align="center"><img alt="Blender 5.3.1" src="docs/demo/blender.png" width="900"></p>
<p align="center"><sub>Blender 5.3.1, an Apple-silicon-only release, on an Intel iMac (<a href="#blender-53-with-its-window">details</a>).</sub></p>

## Features

- **Native code, not emulation** — each arm64 function becomes a C function; the output runs no arm64 code.
- **Apps, not only commands** — with `--ui-guard-off`, AppKit, Metal and CoreAudio calls reach the Intel Mac's own frameworks.
- **Byte-identical on real software** — translated SQLite matches a native build byte for byte; LLVM's arm64-only clang 23 writes the same objects as on Apple silicon.
- **Measured speed** — SQLite's suite runs in 1.5 times the native time; translated clang compiles SQLite in 3.3 times Apple's native clang's time.
- **The whole load graph** — the program and its arm64 dylibs, C++ runtime included, become one `translated` executable, split if huge; dependencies with an x86-64 slice run natively.
- **Typed calls into macOS** — C functions the SDK declares are bridged with their prototypes' types; `printf` and `objc_msgSend` have hand-written bridges.
- **Objective-C, blocks, Swift and C++** — guest classes join the host runtime, guest blocks become host blocks, Swift imports use swiftc's signatures, C++ exceptions unwind.
- **Loud stops** — what a translation cannot run stops with a `FATAL:` line and exit status 70; the gaps that change output instead are in [docs/limits.md](docs/limits.md).
- **Tested against native** — 36 test beds, most differential: translated arm64 builds against native x86-64 ones, single instructions against the Unicorn emulator; the ABI regressions require identical output and exit status.

## Install

On Intel macOS 13 or newer, **double-click `Recask.command`** in a trusted checkout to prepare and open the desktop app. The launcher checks CPU features and the SDK, uses [uv](https://docs.astral.sh/uv/) to create a missing project environment, installs the pinned Python packages there, and builds any missing guest runtime with CMake. First setup needs network access. If you already have a working `sbtenv`, uv is optional.

Run `./Recask.command --check` for a prerequisite check without installation, or `./Recask.command --build-only` to set up and build without opening a window. The manual setup below remains available.

You need:

- **An Intel Mac** from Intel's Haswell generation (2013) or newer: the lifted code is compiled with AVX2, FMA, BMI1, BMI2, F16C, AES, PCLMULQDQ, POPCNT and LZCNT.
- **Xcode Command Line Tools.** The translator runs `/usr/bin/clang` and `/usr/bin/clang++`, and through `xcrun` it runs `swiftc` and `swift-demangle` and finds the SDK.
- **Python 3.9 or newer**, with the packages in `requirements.txt` (capstone, libclang and unicorn).
- **CMake**, only for building the guest C++ runtime and for the MLX example.

Create the Python environment at the repository root, where the scripts' usage lines expect `sbtenv/bin/python`, and build the guest C++ runtime, which a C++ or Objective-C program and the tests need:

```sh
/usr/bin/python3 -m venv sbtenv
sbtenv/bin/pip install -r requirements.txt
guestrt/build.sh
```

<details>
<summary>The CPU check and what <code>guestrt/build.sh</code> does</summary>

The exact compiler flags are `-mavx2 -mfma -mbmi -mbmi2 -mlzcnt -mpopcnt -mf16c -maes -mpclmul`.
`sysctl machdep.cpu.features machdep.cpu.leaf7_features machdep.cpu.extfeatures` lists your CPU's extensions (look for AVX2, BMI1, BMI2, FMA, F16C, AES, PCLMULQDQ, POPCNT and LZCNT).

The script downloads the LLVM 20.1.8 source release from GitHub when `guestrt/src` lacks it, checks its SHA-256, builds arm64 libunwind, libc++abi and libc++, and copies them to `guestrt/lib`.
[guestrt/BUILD.md](guestrt/BUILD.md) has the build configuration and the scripts that verify it.

</details>

## Quick start

Use trusted executables and libraries. Recask runs guest code with your account’s permissions and calls native frameworks. The UI guard only restricts window and GPU operations. Use a dedicated build directory since translation rewrites generated files there.

### Desktop

After setup, reopen the app without rebuilding it

```sh
open sbt/build/Recask.app
```

Choose a trusted application, then **Check compatibility**. Review the report before choosing **Create Intel copy** and a destination folder. Window and GPU calls are blocked by default. The app never launches the result automatically. **Show in Finder** opens the job folder or selects the completed app.

Keep Recask.app in the checkout. It uses the project's interpreter, tools and runtime. Jobs live in `sbt/build/desktop-jobs` and share `sbt/build/lift-cache`. Large applications can consume many gigabytes. You can remove completed job folders and the cache once their contents are no longer needed.

### Command line

Write a small C program, `hello.c`:

```c
#include <stdio.h>

int main(int argc, char **argv) {
    printf("hello from arm64, %d args\n", argc - 1);
    return 0;
}
```

Build it for arm64 only:

```sh
clang -arch arm64 -isysroot "$(xcrun --show-sdk-path)" -O1 hello.c -o hello
```

Translate it into the directory `out`:

```sh
sbtenv/bin/python tools/translate.py hello out
```

The command prints the build report; when it succeeds, the last line ends in `unsupported instructions: 0 | build error: none` and the exit status is 0.
Run the translation:

```console
$ out/translated a b
hello from arm64, 2 args
```

Three things to know before your own program:

- **The first translation in a checkout is slower.** It builds the Swift signature database `sbt/swift_sigs.json` from the Swift corpus with `swiftc`; later translations reuse it, and compiled chunks are cached in `sbt/build/objcache`.
- **The output directory is portable.** `translated` locates `image0.bin`, `image1.bin`, ... next to itself (or under `../Resources/recask/` when packaged into a `.app` bundle via `tools/bundle_app.py`), using the original build directory if the first image is absent beside a standalone executable. The loader checks each image against its compiled size and SHA-256 digest.
- **CLI options.** `tools/translate.py` accepts `--ui-guard-off` (allow window-server, AppKit and GPU calls), `--scan-bundle` (include arm64-only plugins/frameworks in the enclosing `.app` for lazy `dlopen`), and `--extra-dylib=<path>` (repeatable). To turn an arm64 `.app` into a portable, locally re-signed Intel `.app`, run `sbtenv/bin/python tools/bundle_app.py <Input.app> <Output.app> --ui-guard-off`. Choose a new destination outside the input bundle. Signing and verification finish before publication.

## Check compatibility and repeat a build

Run `sbtenv/bin/python tools/compat.py analyze My.app --output scan.json` to screen a bundle and compile its host bridge without running the app. Pass a thin arm64 executable instead for a command-line program. Use `--host-only` to isolate SDK and ABI issues.

For repeat translations, export `GDYLD_LIFT_CACHE="$PWD/sbt/build/lift-cache"`. Set `GDYLD_PROGRESS=1` for stage updates and estimated remaining time on stderr. See [incremental builds](docs/incremental.md) for replaying failures, recovering interrupted jobs, running family tests and repackaging without recompiling.

## What it runs

The [compatibility matrix](docs/qualification.md) distinguishes linking, startup and verified workloads. Each row gives the check to repeat and what remains unverified.

Run `examples/portable/run.sh` to build native Intel and ARM64 copies of Lua and zlib from checksum-verified sources, translate the ARM64 binaries, and compare their output. See [performance budgets](docs/testing.md#performance-budgets) to compare individual kernels with a prior run.

Five programs, each with a script under `examples/` that downloads its inputs, verifies their hashes and checks the result.
The numbers are from an Intel iMac (Core i9-10910, AMD Radeon Pro 5700).

- **[Blender 5.3](#blender-53-with-its-window)**, whose macOS downloads are for Apple silicon only, opens its full window and renders with EEVEE and Cycles.
- **[LLVM's clang 23](#llvms-clang-23)**, released for Apple silicon only, builds SQLite with objects byte-identical to Apple silicon's.
- **[SQLite](#sqlite-byte-for-byte)** gives byte-identical output to a native x86-64 build and runs SQLite's suite in 1.5 times the native time.
- **[Hex](#hex-an-app-released-only-for-apple-silicon)**, a dictation app released for Apple silicon only, opens its windows and draws them.
- **[Apple's MLX](#apples-mlx)** trains a small network to the same loss and accuracy, digit for digit, as on Apple silicon.

### Blender 5.3, with its window

Blender 4.5 was the last release with an [official Intel Mac version](https://devtalk.blender.org/t/deprecation-and-removal-of-macos-intel-builds-in-blender-5-0/38835). The downloads of Blender 5 for macOS are for Apple silicon only.
[examples/blender](examples/blender/README.md) downloads the official 5.3.1 release, checks its published hash and its signature, and translates the program with its libraries and Python modules:

```sh
sbtenv/bin/python examples/blender/run.py build 5.3.1 --window
```

<details>
<summary>What the run shows</summary>

- The picture at the top is an unedited picture of that window. The translated Cycles rendered the scene live in it, on the CPU, in about 11 minutes.
- The build passes only when Blender saves and reopens a mesh, imports all 153 native modules of its Python, installs and enables an extension, and draws a lit cube in its window with both EEVEE and Cycles.
- EEVEE draws on this Mac's AMD GPU. Blender 5.3.1 reads its G-buffer in a way that only Apple's GPUs support, so Recask rewrites that shader while the program runs.
- Cycles runs on the CPU only, and more slowly than a native build: a 960 by 540 test render takes about 8.7 s, and 1.4 s in Blender 4.5.18, the last official Intel version.
- A first translation takes about two and a half hours on this Mac, and needs at least 64 GiB of free disk space. It leaves no instruction unsupported.
- Sculpting and EEVEE's planar light probes are not tested. Extensions that bring their own arm64 modules do not load.
- Blender 5 can also be compiled for Intel Macs from source, together with its dependencies. The point here is that the released program runs.

The scene is not part of this repository. Its cask and tap were generated with [Higgsfield](https://higgsfield.ai), and its wood, stone and light are photographs from [Poly Haven](https://polyhaven.com) (CC0).

</details>

### LLVM's clang 23

LLVM publishes its macOS release of clang 23.1.4 for Apple silicon only.
[examples/clang/run.sh](examples/clang/run.sh) downloads that release at a pinned hash, translates `clang-23`, and builds the SQLite 3.54.1 shell for x86-64 with it.

<details>
<summary>What the run shows</summary>

The translation takes about 45 minutes and 24 GB of memory on this Mac, and leaves no instruction unsupported.

- The `sqlite3` it builds gives the same output as one that Apple's native clang builds from the same preprocessed source, on suite.sql (in memory and on disk) and mandelbrot.sql.
- From the same preprocessed source, the objects it writes are byte-identical to the ones clang 23 writes running natively on an Apple-silicon Mac. Run there, the script prints the hashes to compare.
- It compiles `sqlite3.i` in 57 s on an otherwise idle iMac; Apple's native clang 17, a different version, takes 17 s.

</details>

### SQLite, byte for byte

The SQLite 3.54.1 shell, built for arm64 only on an Apple-silicon Mac, refused by the Intel iMac, translated, and run:

<p align="center"><img alt="On an Intel iMac: an arm64-only sqlite3 is refused with Bad CPU type, translated, then runs a Mandelbrot query" src="docs/demo/sqlite.gif" width="760"></p>

<details>
<summary>What the run shows</summary>

The recording reuses compiled chunks from an earlier translation; a first translation of `sqlite3` takes about two minutes on this Mac.

[examples/sqlite/run.sh](examples/sqlite/run.sh) repeats the comparison on any Intel Mac.
It downloads the SQLite amalgamation and `speedtest1.c` at pinned hashes, builds each for arm64 and for x86-64, translates the arm64 builds, and compares their output with the native x86-64 builds:

- [suite.sql](examples/sqlite/suite.sql), with an in-memory and with an on-disk database: 200,000 inserts, an index, grouping, window functions, JSON, FTS5, R*Tree, math functions and `printf` formats. The output is byte-identical.
- [mandelbrot.sql](examples/sqlite/mandelbrot.sql), the recursive query in the recording: byte-identical.
- `speedtest1 --verify --size 25`, SQLite's own benchmark: the same verification hash.

On the same Intel iMac, suite.sql takes 0.5 s as a native x86-64 build and 0.76 s translated (about 1.5 times as long), whether Apple clang 17 (what `run.sh` uses on an Intel Mac) or Apple clang 21 built the arm64 binary.
With a profile from a run of speedtest1's SQL (`GDYLD_PGO`, [docs/environment.md](docs/environment.md)) and `GDYLD_LTO=thin`, it takes 0.68 s.

</details>

### Hex, an app released only for Apple silicon

Hex 3.3.0 is an MIT-licensed dictation app; its official macOS release holds an arm64 executable only.
[examples/hex/run.sh](examples/hex/run.sh) downloads that release at a pinned hash, translates its executable with `--ui-guard-off`, puts the translation in a copy of the app bundle, and runs it.

<p align="center"><img alt="Hex's first-run screen, translated, on an Intel iMac" src="docs/demo/hex.png" width="420"></p>

<details>
<summary>What the run shows</summary>

- Hex starts its local API, its dictation and meeting workers and its update check, opens its main window and overlay panels, and draws its first-run screen (the image above) with the AMD GPU.
- [examples/hex/framegrab.m](examples/hex/framegrab.m), loaded into the app, writes the first frame each of its Metal layers presents (up to eight) to a PNG. It reads the GPU texture, not the screen, so it needs no Screen Recording permission; that is where the image comes from.
- The script passes when Hex is still running after `HEX_SECONDS` (30 by default) and one of its windows drew pixels.
- A first translation takes about 45 minutes and 5.3 GB of memory on this Mac. It leaves 661 instructions Recask stops on if they run; none ran.
- Dictation itself is not exercised.

</details>

### Apple's MLX

[examples/mlx/run.sh](examples/mlx/run.sh) builds MLX 0.32.4 from Apple's source for arm64 with its CPU backend, translates [a program](examples/mlx/spiral.cpp) that trains a small network on a three-arm spiral, and compares its output with a run on an Apple-silicon Mac.

<details>
<summary>What the run shows</summary>

Loss falls from 1.4647 to 0.1750 over 400 steps and accuracy reaches 0.9667, identical to the last printed digit; the translated run takes about 3 s.
MLX's float16, float64 and complex kernels hold about 5,600 instructions Recask stops on; the program never reaches them.
This run shows correctness, not necessity: MLX's build refuses x86-64 macOS by default, but builds natively for it with `MLX_ENABLE_X64_MAC`, and its Metal backend fails on this iMac's AMD GPU.

</details>

## How it works

Calls into macOS go to the Intel Mac's own system libraries, through a bridge that the translator generates for each imported symbol.

```mermaid
flowchart TD
    exe[/"arm64 executable"/]
    deps[/"arm64 dylibs it links"/]
    rt[/"guestrt/lib: arm64 libc++, libc++abi, libunwind"/]
    sdk[("macOS SDK headers and x86-64 system libraries")]
    load["load_images: dyld load order"]
    link["link: rebases and binds, image0.bin and up"]
    lift{{"recompile: one C function per arm64 function"}}
    bridge{{"bridge.hpp: one bridge per host import"}}
    build["clang -arch x86_64, linked with host.cpp"]
    out[\"out/translated"/]
    run["start: map images, bind imports, run initializers, call main"]
    exe --> load
    deps --> load
    rt -.->|"programs that link the C++ runtime or libobjc"| load
    load --> link
    link --> lift
    link --> bridge
    sdk -.->|"prototypes"| bridge
    lift --> build
    bridge --> build
    build --> out
    out --> run
    sdk -.->|"host calls"| run
    classDef source fill:#2a4858,stroke:#00f0ff,color:#e0e0e0
    classDef staging fill:#1a1a2a,stroke:#8888cc,color:#c0c0c0
    classDef modelling fill:#3a3a1a,stroke:#ffcc00,color:#e0e0e0
    classDef output fill:#1a3a2a,stroke:#00ff88,color:#e0e0e0
    class exe,deps,rt,sdk source
    class load,link,build staging
    class lift,bridge modelling
    class out,run output
```

`sbt/gdyld.py` is the loader, linker and build driver, and `tools/translate.py` is a thin command line around its `translate()` function.
It loads the executable and its arm64 dylibs in dyld's order, applies their rebases and binds, and writes each image's memory to `image<k>.bin`.
`sbt/recompile.py` lifts every function to C, with `sbt/lift_scalar.py` and `sbt/lift_neon.py` covering the scalar and NEON instruction families.
Each host import gets one entry in the generated `bridge.hpp`, and the host runtime in `sbt/gbridge.hpp`, `sbt/gobjc.hpp` and `sbt/gswift.hpp` is compiled into the generated `host.cpp`.
clang compiles all of it for x86-64 and links `translated`.
At start, `translated` maps the guest images at fixed addresses from `0x240000000`, binds the host imports, registers the Objective-C classes and Swift records, runs the initializers in dependency order, and calls the program's `main`.

[docs/how-it-works.md](docs/how-it-works.md) follows each step and lists the files in the output directory.

## Limits

- A translation is headless by default: AppKit, Metal and the window-server and display functions stop the program before they run. `--ui-guard-off` lets a translated app reach the window server and the GPU.
- By default Recask translates the executable and its linked arm64 dylibs. Use `--scan-bundle` or `--extra-dylib` to include lazy plugins. Opening an untranslated arm64 file returns `NULL` with a diagnostic from `dlerror()`.
- Code the program generates while it runs is not translated; a branch outside the translated images and the known bridges stops with `FATAL: indirect branch to an unmapped target`.
- SVE and SME instructions are lifted to a stop that fires only if one runs; other instructions with no lifter case are counted on the last line of `tools/translate.py`, which then exits 1.
- The input must be a thin arm64 Mach-O executable with an `LC_MAIN` entry point.

[docs/limits.md](docs/limits.md) lists each stop with its message, and the extension points for host libraries outside the SDK.

## Run the tests

A bed is a test runner under `tests/` (the instruction-level ones are in `sbt/`, and a few checks are in `tools/`).
Most beds build each program for arm64 and x86-64, translate the arm64 build, and compare its stdout and exit status with the native run.

```sh
sbtenv/bin/python tools/run_beds.py                    # every bed, 4 at a time
sbtenv/bin/python tools/run_beds.py --jobs=2 adv cxx   # two named beds, 2 at a time
```

Each bed writes `tests/beds_logs/<bed>.log`, and `run_beds.py` prints one line per bed with its exit status, seconds and last summary line.
Every bed exits 1 when a case fails, other than the known gaps it lists from [docs/limits.md](docs/limits.md), and `run_beds.py` exits 1 when any bed does.
Beds of your own go in `tools/beds_local.txt`, which git ignores.

[docs/testing.md](docs/testing.md) lists every bed, the `beds_local.txt` format, and the runners that are not in the default list.

## Debugging a translated program

`translated` reads a few environment variables when it starts.
`GDYLD_CRASH_TRACE=1` prints a host backtrace on a crash or a loud stop, `GDYLD_TRACE_IMPORTS=1` counts the calls to each host import, and `GDYLD_STOP_AT_IMPORT=name` stops the program before a named import runs.
[docs/environment.md](docs/environment.md) lists every variable the runtime and the translator read.

## Documentation

- [docs/how-it-works.md](docs/how-it-works.md) — the translation steps, the output directory and what `translated` does at start.
- [docs/limits.md](docs/limits.md) — what stops a translation or a translated program, and the extension points.
- [docs/environment.md](docs/environment.md) — environment variables of the translator, the runtime and the beds.
- [docs/testing.md](docs/testing.md) — the bed suite and the instruction-level tests.
- [docs/lifter.md](docs/lifter.md) — adding an instruction to the lifter.
- [guestrt/BUILD.md](guestrt/BUILD.md) — the guest C++ runtime build.

## Contributing

To add an instruction that a translation reports as unsupported, [docs/lifter.md](docs/lifter.md) shows where its case goes and how to test it against the Unicorn emulator.
[docs/testing.md](docs/testing.md) covers the beds that check whole programs.

## Why "Recask"?

A whisky moved into a new cask to finish keeps its spirit and takes on new wood.
Recask moves a program to a new CPU: the same program, finished in new instructions.
The icon is that pour.

## License

[MIT](LICENSE).
You need the right to run any program you translate (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
The repository bundles no third-party code; the LLVM runtime sources and the Python packages are fetched at setup time under their own licenses, as [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists.
