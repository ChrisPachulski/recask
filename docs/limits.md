# Limits and loud stops

A problem shows up in one of three places: as a one-line error from `tools/translate.py`, on its last line as a build error or an unsupported-instruction count (exit status 1), or as a loud stop while the translated program runs.
A loud stop prints a `FATAL:` line on stderr and exits with status 70, unless an item below says otherwise.

## What the translator refuses

`tools/translate.py` prints these exceptions from `gdyld` as one line, `translate.py: <exception>: <message>`, and exits 1:

| Situation | Exception |
|---|---|
| The input is not a thin arm64 Mach-O (for example a universal file) | `ValueError: ...: not a thin arm64 Mach-O` |
| The executable has no `LC_MAIN` entry point | `ValueError: ... has no LC_MAIN` |
| A required dylib is not found | `FileNotFoundError: ...: required dylib ... not found` |
| A non-weak symbol is not exported by any image | `LookupError: ...: symbol ... (ordinal ...) not found` |
| The guest images grow into the fixed C++ runtime addresses | `MemoryError: guest images reach the fixed runtime bases at ...` |
| The host link finds a guest-host incompatibility | `LookupError: gdyld link: ...` |
| An image imports `libv8*` and the repository has no `v8/` directory | `LookupError: guest images import libv8*, and this tree has no V8 bridge generators (...)` |

Instructions with no lifter case do not stop the build.
`tools/translate.py` prints their count on its last line and exits 1, and the program they are in stops only if it reaches one (see [lifter.md](lifter.md)).

## Instructions

- **Thread identity** — Recask recognizes the Darwin arm64 inline sequence that reads `TPIDRRO_EL0`, clears the bottom three bits, and loads the current pthread from slot zero. If the load targets another register, the base register receives the address of the host's own slot array, checked at run time. It requires a single entry into the sequence. Raw thread pointer reads and direct loads of other slots stay unsupported. The instruction screen is deliberately conservative because it checks each word in isolation. See Apple's [thread-specific data layout](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/os/tsd.h).
- **`wfe`** — becomes the Intel `pause` hint. Arm lets `WFE` complete at any time, so correct guest code already rechecks its condition. Recask does not model the event register, and a wait uses CPU time.
- **Counter frequency** — `CNTFRQ_EL0` reads 24 MHz, the frequency of the translated virtual and physical counters.

- **FP16** — `sbt/cases_fp16.py` exercises scalar and vector arithmetic, including across-lane min/max reductions, reciprocal steps and reciprocal square-root steps.
- **Floating-point state** — Recask translates the four Darwin rounding modes and maps the arm64 FPCR flush bit to Intel DAZ and FTZ together. A guest graph with an FP environment import or a write to FPCR gets dynamic rounding in all of its translated units. Other FPCR controls, unmasked host exceptions and unsupported FPSR bits in a saved environment cause a loud stop. This is not a full FPSR model. In particular, software-emulated operations do not reproduce every hardware exception flag or the cumulative saturation bit. Intel denormal operand reporting and arm64 input flushing can differ.

- **No lifter case** — `FATAL: unsupported instruction at 0x...` when the instruction runs.
- **SVE and SME** — an instruction with `z`, `p` or `za` registers, or an SVE-only operation, is lifted to a stop: `FATAL: SVE/SME instruction ... (this x86-64 host has no SVE/SME) at 0x...`. It does not count as unsupported, so it only matters if the program runs it.
- **EL1 ID registers** — an `mrs` of `midr_el1`, `mpidr_el1`, `revidr_el1` or an `id_*_el1` register stops with `FATAL: EL1 system register read ...`.
- **`udf`** — traps with `SIGILL`, as it does on arm64.
- **Data reached by control flow** — a word the disassembler cannot decode, if control flow reaches it, stops with `FATAL: unsupported instruction at 0x...`.

## Control transfers and host calls

- **Only translated images can be `dlopen`'d.** By default only the static load graph is translated; pass `--scan-bundle` (or `tools/bundle_app.py`) to include arm64-only plugins and frameworks inside a `.app` bundle, or `--extra-dylib=<path>` for individual arm64 libraries opened lazily via `dlopen`. `dlopen` of an arm64 file that is not part of the translation returns `NULL`, and `dlerror()` returns `gdyld: <path> is an arm64 image that is not part of this translation (only the load graph is translated)`. `dlopen` of an x86-64 library works natively.
- **No code made at run time.** A branch to an address outside the translated images, the import slots and the known bridges stops with `FATAL: indirect branch to an unmapped target`.
- **Native code without a type.** A branch into host code that has no typed bridge stops with `FATAL: indirect branch to native code ... with no typed bridge`, naming the nearest host symbol. A call through a host code pointer whose type is unknown (a `dlsym` result with no known signature, or a `void (*)(void)`) stops with `FATAL: call through an untyped host code pointer ...`. A `dlsym` of a name of four or more characters that the program spells out as a string gets that function's SDK declaration as its type and runs. A block without a signature (Rust's `block2` makes them) passed to an Objective-C method or a C function takes the block type the SDK header declares for that parameter; with none it stops with `FATAL: a guest block without a signature is passed to (no block type in its header)`, naming the selector, or `FATAL: a guest block without a signature reaches native code`. The function slots of a malloc zone (`malloc_default_zone()->malloc` and the rest) are bridged by their `malloc/malloc.h` types on the first call.
- **ucontext and vfork.** `makecontext`, `swapcontext`, `getcontext`, `setcontext` and `vfork` stop with `FATAL: unsupported control transfer ...`. The C++ exception entry points stop the same way, but only when no guest C++ runtime provides them.
- **Undeclared host functions.** Calling a host function that no SDK header declares and no Swift signature covers stops with `FATAL: call to a host import with no header prototype (no bridge)`.
- **Guest images stay loaded.** `dlclose` of a guest image returns 0 and unloads nothing.
- **Variadic functions without a bridge.** A variadic host function with no hand-written bridge stops with `FATAL: variadic import has no bridge: <name>` when called.
- **Callback pointer identity.** When the host stores a guest callback in a host-owned struct (other than bridged ones such as `FTS`) and the guest reads the pointer back directly from memory, it gets the bridge's address, not its own function. Calls through it work; comparing it with the original function does not.

## The UI guard

By default a translation is headless.
These stop before they run, with `FATAL: blocked window-server / AppKit-UI / GPU entry point (headless translation)`:

- imports from AppKit, Metal, MetalKit, MetalFX and the MetalPerformanceShaders frameworks, and from `libswiftAppKit`, `libswiftMetal`, `libswiftMetalKit` and `libswiftQuartzCore`;
- window-server, display, cursor and event-tap functions (`CGS*`, `SLS*`, `CGDisplay*`, `CGWindow*`, `CGEventPost` and similar), `CVDisplayLink*`, `NSApplication*` functions and `CFUserNotification*`;
- Objective-C messages to classes defined in those frameworks or derived from them, and to `CAMetalLayer`, `CADisplayLink` and `CAMetalDisplayLink`.

`tools/translate.py --ui-guard-off` gives those imports and messages their ordinary bridges.
The program then prints `gdyld: UI guard OFF (built with ui_guard=False): window, AppKit and GPU calls run` when it starts.
The library function documents this switch as a runner option for windowed and GPU tests.

With the guard off, shaders that read colour attachments (`[[color(n)]]` fragment inputs) also work on GPUs that are not Apple's.
Those GPUs compile such a shader and give it zero.
`sbt/gmetal.hpp` rewrites the shader source to read the attachment as a texture and binds that texture when the pipeline is set.
Blender's EEVEE needs this on Intel Macs. The program must end the pass that wrote the attachment first, as EEVEE does.
Multisampled, 3D and layered attachments, attachments without shader-read use, and pipelines set on parallel render encoders are not covered. The program prints one line on stderr for each kind it meets.
Shaders from precompiled libraries, and entry points built by macros, are not rewritten and give no message.
`tests/metal/run_metal.py` checks the values on the GPU.

`--no-gpu`, for `tools/translate.py` and `tools/bundle_app.py`, keeps the guard on and changes two imports: `MTLCreateSystemDefaultDevice` returns nil and `MTLCopyAllDevices` returns an empty array, as on a Mac with no GPU.
The program prints one note on stderr at the first such call.
Every other guarded call still stops, including a call to either function through a `dlsym` result.
The bundle receipt records the option, so `--reuse` rejects a build made with a different setting.

## The output directory

- **Portable images** — Recask chooses a single directory using the first image. It searches the bundle’s `Contents/Resources/recask` directory, then `Contents/Resources/recask/<name>` for a helper program that sits at its original place inside the `.app`, then beside the executable, then the recorded build path. Missing, truncated, oversized or mismatched files stop execution before initialization. Keep the complete image set with its executable. A packaged app can be moved or renamed: at start Recask works out where the `.app` is, and `dladdr`, `dlopen` and `@loader_path` give each image's path inside it. Images from outside the original `.app`, and every image of a translation that is not packaged, keep their original paths. Regenerate older builds before using the new runtime headers.
- **Application packaging** — choose an unused output path and keep the input, output and optional `--work` directory separate. An explicit work directory keeps a fresh `build-*` subdirectory for each invocation. Recask copies only images listed by that translation. It stages the app beside its destination, signs and verifies it unless `--no-sign` is set, and refuses to replace an existing destination.
- **Fixed addresses.** Guest images start at `0x240000000`. The C++ runtime uses `0x400000000` to `0x420000000` and import slots start at `0x1F0000000`. The guest images and their alignment gaps must fit in the 7 GiB below the runtime. If any required range is occupied, execution stops with `FATAL: guest region is not free at 0x...`.
- **CPU extensions.** The lifted code is compiled with `-mavx2 -mfma -mbmi -mbmi2 -mlzcnt -mpopcnt -mf16c -maes -mpclmul`.
- **Stacks and `pthread_get_stack*_np`.** The guest main thread gets an 8 MB stack, and `translated` is linked with a 512 MB main-thread stack. For `pthread_self()`, `pthread_get_stackaddr_np` and `pthread_get_stacksize_np` return the exact usable guest stack bounds (excluding the `PROT_NONE` guard page and the above-top variadic pad) across the main thread, guest-created worker threads (including explicit `pthread_attr_setstacksize`), nested callbacks, same-thread signal handlers, and host-created callback threads while running translated code. Caller-supplied stack buffers via `pthread_attr_setstack` or `pthread_attr_setstackaddr` are unsupported (`sp_pthread_create` copies only stack size and detach state into a Recask-managed guest stack). On a guest-created worker thread, `thread_local` and `pthread_key_t` destructors that run after the thread's start routine returns execute on a per-thread callback stack rather than the worker's freed stack, so self-queries inside those destructors report the active callback stack's bounds (and a host-created thread's callback stack is distinct from the host stack it runs on outside callbacks). Querying any `pthread_t` other than `pthread_self()` stops loudly with `FATAL: querying another thread's stack bounds is unsupported (only pthread_self() is supported)` (exit status 70) rather than returning host stack bounds or probing arbitrary thread handles.

## Extension points

These hook host libraries outside the SDK into a translation.

- **`sbt/extensions.txt`** (ignored by git, optional) lists Python module names, one per line, with `#` comments.
  `sbt/gdyld.py` imports each one; a module provides `LIB_RE`, `HEADER` and `prepare(names, keys, out_dir, sdk)`.
  For the host imports whose install name matches `LIB_RE`, `prepare()` returns their bridge-table entries, extra host compile flags and report lines, and `host.cpp` includes `HEADER`.
- **`v8/`** at the repository root is not part of this repository.
  When a program's host images include `libv8`, `libv8_libbase` or `libv8_libplatform`, `gdyld` runs the generator scripts `gen_v8_bridges.py`, `catalog_v8_entries.py` and `gen_v8_marshal.py` from it, and compiles `host.cpp` against its `fork/include` headers.
- **`host_extra`**, a parameter of `gdyld.translate()` that `tools/translate.py` does not expose, maps an install name to a C header and an x86-64 dylib for a host library outside the SDK.
