# How a translation works

`tools/translate.py <arm64 executable> <out dir>` calls `translate()` in `sbt/gdyld.py`, which runs the steps below in order.
The generated sources, the objects and `translated` go into the output directory; the Swift signature database and the object cache live under `sbt/`.

## 1. Load the image graph

`load_images()` reads the executable, then its dylib dependencies in dyld's load order: each image's direct dependencies, then a depth-first walk.
Each file must be a thin arm64 Mach-O; anything else raises `ValueError`.
Dependencies under `/usr/lib/` and `/System/` are host libraries, so the translated program calls the Intel Mac's own copies.
The C++ runtime install names are the exception: `/usr/lib/libc++.1.dylib`, `/usr/lib/libc++abi.1.dylib`, `/usr/lib/libc++abi.dylib` and `/usr/lib/libunwind.1.dylib` resolve to the arm64 builds in `guestrt/lib`, or in `GDYLD_GUESTRT`.
An image that links `libobjc` and none of those gets the guest `libc++abi` as an extra dependency, because Objective-C exceptions run through it.
Other dependencies are found through `@rpath` (the `LC_RPATH` entries of the load chain, innermost first), `@loader_path` and `@executable_path`.
As in dyld, an `@rpath` name that no `LC_RPATH` leads to binds to an image already loaded under that install name. A `--extra-dylib` plugin that depends on another one this way is loaded after it. The translated program can then open it first, while native dyld would refuse until the other plugin is open.
A dependency file with an x86-64 slice is a host image: it is bound and run natively, never translated.
A required dependency that is not found raises `FileNotFoundError`; a missing weak dependency is skipped.
Images start at `0x240000000` to avoid a host mapping observed near the second image in the previous layout. Each starts on a 16 MB boundary with at least 16 MB between images. The guest C++ runtime always sits at `0x400000000`, `0x410000000` and `0x420000000`.

## 2. Link

`link()` copies each image's segments into a flat buffer, applies its rebases, and resolves its binds through the export tries (two-level, flat, weak and interposed).
A bind to a guest image is written into the buffer; a bind to a host library becomes a host bind that `translated` fills in when it starts.
A non-weak symbol that no image exports raises `LookupError`.
Each flat image is written to `image<k>.bin`, where image 0 is the executable.

## 3. Bridge the host imports

Every host symbol the images import gets one slot and one entry for each library it is imported from in the generated `bridge.hpp`.
Darwin adapters in `sbt/gdarwin.hpp` and `sbt/gfenv.hpp` handle interfaces whose native declarations have different layouts or constants. For example, the guest FP environment holds two 64-bit fields. Recask converts them to and from x87 and SSE control and status fields. The ABI audit reads the emitted bridge table to distinguish active conversion paths from unresolved differences.
`gdyld` collects the C names declared by a fixed set of base SDK headers and by the umbrella headers of the program's host frameworks.
For each declared function, `sbt/gbridge.hpp` derives an Apple arm64 to x86-64 SysV bridge from its header prototype when `host.cpp` is compiled.
Calls with special rules have hand-written bridges, among them the `printf` and `scanf` families, `open`, `fcntl`, `ioctl`, `pthread_create`, `sigaction`, `dlopen` and `dlsym`, `setjmp` and `longjmp`, and `objc_msgSend`.
Functions that only a C view of a header can declare, such as LAPACK, curses, libedit and C complex math, are read with libclang when a program imports them and declared again with plain types. They are matched by the symbol the header gives them, so `dgesv_` serves `_dgesv$NEWLAPACK`.
On Apple arm64 `long double` is `double`, so the `long double` math functions, real and complex, are bridged to their `double` versions.
`sbt/gffi.hpp` bridges libffi, which Python's ctypes uses. `ffi_call` to guest code, an import or a function of known type builds AAPCS64 arguments from the guest's `ffi_cif` and goes through the normal dispatch. Other host functions are called by the host's libffi. A guest closure becomes a host closure that native code and guest code can both call. Guest code passed as an untyped pointer to native code, and host functions with `long double` in their signature, stop with FATAL.
While a libedit function runs, the hooks the guest stored in libedit's variables, such as `rl_startup_hook`, are typed closures. A hook that the guest installs from inside such a callback takes effect at the next call.
A C symbol that no header declares and the Swift signature database does not cover is resolved by name when `translated` starts.
Data symbols of that kind work; calling one as code stops the program with `FATAL: call to a host import with no header prototype (no bridge)`.
Swift imports are bridged with signatures from `sbt/swift_sigs.json`, a database that `sbt/gswift.py` reads from swiftc's LLVM IR for x86-64 and arm64 over the Swift corpus in `sbt/swift_corpus/` and `tests/swift/`.
Signatures the corpus lacks are derived from the SDK's `.swiftinterface` files by `sbt/gswift_iface.py`.

## 4. Lift

An image's functions start at the addresses listed in its `LC_FUNCTION_STARTS`, plus the entries of its Objective-C selector stubs.
`recompile.lift_function()` turns one function into one C function that reads and writes a CPU-state struct: `X[31]`, `SP`, the four NZCV flags and `V[32]`.
The lifter finds instructions by recursive descent from the function's entry and resume points, and words that control flow never reaches stay data.
A `br` through a jump table is decoded when the table's base, its entries and a bound on the index are proven on every path to it: the bound from a `cmp` and `b.hi`/`b.hs` (other instructions may sit between them, as clang 21 schedules a load there) or from an `and` mask, the base from straight-line code or, for a base set before a loop, by constant propagation over the function's control-flow graph.
When an indirect branch inside the function cannot be decoded, every instruction word of the function is lifted instead, and the branch becomes a switch over all of their addresses.
Such a function runs slower (an undecoded table in SQLite's bytecode loop made the whole shell 2.3 times slower), and the translation report counts them and names up to eight per image in a `WARNING: ... undecoded br` line.
Return sites of direct `setjmp`-family calls and C++ landing pads become resume points, where a function can be re-entered in the middle.
When any guest image binds a `setjmp`-family import, Recask also preserves reachable indirect-call continuations across the image graph because the pointer can be passed between functions.
The functions are written in chunks of about 6000 instructions, cut between functions, as `image<k>_<j>.cc`, or `.c` when `GDYLD_CHUNK_LANG` is set to anything but `c++`, plus `image<k>_t.c`, which maps guest addresses to the C functions.
The lift runs in forked worker processes when more than one lift job is allowed (`GDYLD_LIFT_JOBS`) and the images have at least 16 chunks in all.
An instruction with no lifter case is listed in the result and replaced by a call that stops the program if it runs; [lifter.md](lifter.md) shows how to add one.
`gdyld` then works out where the NZCV flags must be stored at calls and returns, and writes that plan to `gd_flags_<k>.h`.

Calls between lifted functions follow the AAPCS64 register contract wherever `gdyld` can show the code keeps it.
A call then stores to the CPU struct only what a callee may read (x0-x8, x16, x17, fp, lr, sp, v0-v7 and the flags), a return stores the results (x0, x1, fp, sp and v0-v3), and after a call only x0, x1, v0-v3 and the flags are read back; the callee-saved registers x19-x28 and v8-v15 stay in C locals across the call.
Hand-written assembly and machine-outlined code can pass private arguments and return values in other registers.
The lifter tracks which entry values a function reads and which callee-saved registers it changes without saving them.
A stack save leaves the incoming register live until an overwrite, and a stack restore may bring it back.
The lifter also traces register use backward from a call or return to the preceding calls whose results can reach it.
The linker propagates these requirements through direct calls, library bindings, wrappers and tail calls until the register masks stop changing.
Calls with extra requirements publish dirty registers and reload caller-saved values. Their callees publish the requested results.
The caller reloads a callee-saved register when the target can change it.

Indirect calls with a proven constant target use that target's requirements. Writable pointer slots and unresolved branches use the combined requirements of potential guest targets.
When an import stub still points at a recognized inline libc helper and tracing is off, the caller can keep callee-saved registers in locals across that operation. The helper cannot call back into guest code or change those registers. A rewritten slot or an active diagnostic uses the normal dispatch path with its register transfers.
The analysis treats a guest image without register facts conservatively. It includes relative Objective-C method pointers in both the register and flag analyses.
An image keeps full register sync at every call when one of its functions that breaks the contract can be reached through a pointer or an export (an indirect call cannot tell), when it links a Swift library (Swift passes self, errors and async contexts in x20, x21 and x22), or when `GDYLD_ABI=0` is set.
Functions with resume points also keep every store and reload, so the C++ unwinder and `longjmp` find callee-saved registers in the CPU struct.
The translation report has one `register contract` line per image.

## 5. Build

The output directory also receives these generated files:

- `gd_disp.c` — the miss path of the indirect-call caches.
- `bridge.hpp` — one entry per host import.
- `layout.hpp` — the guest images, host binds, initializers, thread-local variables and the entry point.
- `gdyld_gen.hpp` — tables for guest `dlopen` and `dlsym`, and for Objective-C method parameters that need typing.
- `swift_gen.hpp` — the Swift bridges and the guest Swift records.
- `host.cpp` — the SDK headers, `sbt/gbridge.hpp` (which includes `sbt/gobjc.hpp`, `sbt/gswift.hpp`, `sbt/gffi.hpp`, `sbt/gvarargs.h` and, with the UI guard off, `sbt/gmetal.hpp`), `bridge.hpp` and `layout.hpp`.

clang compiles the chunks for x86-64 at `-O2` and `host.cpp` as Objective-C++ at `-O1`, at most 8 at a time, and links `translated` with a 512 MB main-thread stack.
Chunk objects go through a content-addressed cache keyed by the compiler version, the SDK build, the compile flags and the source text, in `sbt/build/objcache` or `GDYLD_OBJCACHE`.
The compiler receives inline import addresses only for the stubs referenced in that chunk. Changing a referenced address invalidates the cached object. Other chunks can reuse their objects when the shared image header is unchanged.
Images with full register synchronization omit the inactive register masks from that header.
`compile_stats.json` records each compile's seconds and peak memory.
`host_link_cmds.json` keeps the `host.cpp` compile and link commands, which `tools/relink_host.py` reruns after a change to the host runtime headers.
For an out-of-range x86-64 link, [split linking](incremental.md#large-intel-links) keeps each guest image's direct calls in one library. The main executable still owns the import slots, thread-local reservation and dispatch cache. A generated loader resolves each image's lookup functions once, after guest memory has been reserved. The libraries export the shared exception type information so a non-local transfer can cross the native library boundary.
A host dylib that the program loads through `@loader_path` or `@executable_path` gets a link inside the output directory. Recask rejects paths that traverse a parent, cross a symlinked directory or collide with another entry. A link to the same target can be reused.
A guest-host incompatibility found by the host link raises `LookupError` with the message `gdyld link: ...`.

## 6. Run

When `translated` starts, its `main()` in `sbt/gbridge_main.hpp`:

1. maps import slots and loads the guest images from a single directory, checking their lengths and SHA-256 digests before binding imports,
2. resolves every host import and writes the host binds, stopping with `FATAL: symbol not found in the host` for a missing one, unless it is weak or a lazily bound function, where, as with dyld, only a call stops;
   `_dyld_register_func_for_add_image` callbacks get each open guest image, then each one a later `dlopen` brings in, before its initializers run;
3. registers the guest's Objective-C selectors, protocols, classes and categories, then its Swift records, with the host runtimes;
4. runs `+load` methods and initializers in dependency order;
5. calls the guest's `main` with `argc`, `argv`, `envp` and the apple strings on an 8 MB guest stack.

When `main` returns, the thread-local destructors run and the process exits with `main`'s return value.
Guest threads run on host threads, and each one gets a guest stack of the size its attributes ask for.
`_NSGetExecutablePath` returns the live executable path for a packaged application and the original guest path for a standalone translation. `dladdr` reports the path of each guest image by the same rule.

## Diagnostic tools

Each Python script in `tools/` states its usage in its docstring.

- `tools/import_classes.py <arm64 executable>` counts the host imports in each bridge class, and lists the dynamic, trapped and Objective-C ones, without lifting or building.
- `tools/abi_audit.py` lists prototype-bridged imports whose types the SDK lays out differently for arm64 and x86-64.
- `tools/relink_host.py <out dir>` recompiles `host.cpp` and relinks a build in place, without touching the lifted chunks.
- `tools/safe_trace.py` summarizes a crash report or a log with the frame names that carry guest addresses replaced.
- `tools/loop_run.py <exe> <n>` runs an executable `n` times and prints the runs that fail or differ from the first.
- `tools/xdis.py` disassembles one function of one Mach-O slice, at most a bounded number of instructions.
