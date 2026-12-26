# Check compatibility and reuse work

Run commands from the Recask root after the [normal setup](../README.md#install). Use trusted inputs. Keep generated code, reports and caches private. Reports can contain symbol names, paths, addresses and original instruction bytes.

## Choose the cheapest relevant check

| Question | Command after `sbtenv/bin/python` |
|---|---|
| Can the current lifter handle earlier failures? | `tools/compat.py replay out/compatibility.json` |
| What did an older build trip over? | `tools/compat.py capture out --output old.json` |
| What instructions might block this app? | `tools/compat.py analyze My.app --no-host --jobs 4 --output scan.json` |
| Can Recask generate and compile the host bridge? | `tools/compat.py analyze My.app --host-only --output host.json` |
| What related forms have reference tests? | `tools/compat.py family usdot --exercise` |
| Did a runtime header edit break a previously linked build? | `tools/relink_host.py out` |
| Can the saved objects link with a different layout? | `tools/relink_host.py out --objects-only` |

Use new filenames for `--output`. Each command prints one JSON object per input. Without either mode switch, `analyze` runs both checks. It reads a thin arm64 Mach-O or resolves the executable and plugin graph of a .app. Use `--extra-dylib=PATH` for other plugins and `--scan-bundle` when passing a bundle's executable directly. The UI guard stays enabled unless you specify `--ui-guard-off`.

The instruction screen probes distinct words in bounded blocks. It examines executable sections including padding, embedded data and unreachable paths. It counts branches separately because actual targets need function context. `unsupported` names instructions the current probe cannot emit. `trap` includes explicit runtime stops such as SVE and UDF. `undecoded` counts words the decoder cannot identify. Neither the scan nor a successful replay proves execution or output correctness.

The host check uses the actual dependency resolver, binding logic, SDK headers, Swift probes, generated host code and host compiler flags. It also runs the existing cross-target ABI audit. Inspect open layout differences, the number of declarations found on both targets and imports resolved dynamically. These are review leads. The host check skips guest lifting, final linking, launch and application tests. Its full JSON lists the imported symbols. A host-only file has no instruction sites to replay.

## Keep failures small

Normal translations write `compatibility.json` after lifting, before whole-program register planning. Bundle builds stop here on unsupported instructions because packaging already requires complete support. Give `bundle_app.py` a persistent `--work` directory to retain that report. `translate.py` still supports building diagnostic executables that trap on unsupported paths.

For older output use `capture` on the exact directory containing `image0.bin`, chunk sources and their lookup tables. Use a complete, isolated build. The importer checks chunk indices but cannot establish historical provenance. It reads the stored guest images and generated stop markers. A replay requires only the JSON and Recask's Python dependencies. It checks the saved sites, including those now supported, and cannot discover regressions at sites that were never recorded. Rescreen changed inputs.

```sh
sbtenv/bin/python tools/compat.py replay tests/compat/*.json
sbtenv/bin/python tools/compat.py replay old.json --max-pending 10 --max-seconds 5
sbtenv/bin/python tools/compat.py family usdot --exercise
```

Exit 0 means the requested checks met their budgets. Exit 1 indicates unresolved sites above the per-input limit (zero by default), a failed host check, open ABI differences, a failed family check or a timing overrun. Exit 2 indicates invalid arguments or input errors. Choose timing budgets from repeated measurements on comparable machines. A pending-count budget can hide a swap between old and new failures. Keep zero-tolerance synthetic cases for resolved bugs.

The checked-in corpus uses synthetic words from byte processing, rounding, storage and atomic operations. Add a small fixture to `tests/compat/` with source `synthetic`, one or more named images and rows of image index, unslid address, four little-endian bytes as hex and expected mnemonic. Add semantic cases to the corresponding test bed. The stabilization bed replays the corpus automatically. The implementation maps known NEON families to related forms. The byte-product catalog generates register overlaps, indexing and width combinations for independent integer comparisons. Other recognized families run the NEON Unicorn suites. An unclassified mnemonic requires review.

## Resume or rebuild

```sh
export GDYLD_LIFT_CACHE="$PWD/sbt/build/lift-cache"
export GDYLD_PROGRESS=1
sbtenv/bin/python tools/translate.py ./hello out
sbtenv/bin/python tools/bundle_app.py My.app Intel.app --work=work
```

Rerun the same command after interruption, using fresh output paths. Keep the cache directory. Recask stores completed chunks atomically with their C/C++ fragments, resume wrappers, flags and ABI facts. It checks the image bytes, placement, translation settings, decoder version and source fingerprints. Shared changes invalidate broadly. Changes isolated to eligible NEON handlers and element templates invalidate chunks using those mnemonics. Changes to an image invalidate that image, and placement changes invalidate shifted images. Images without a valid chunk plan use the streamed lifter.

Recask regenerates output paths, cross-image register and flag plans, and host bindings. The existing compiler cache checks generated source, compiler identity and flags separately. Look for `chunks` and `cache_hits` in the lift report. The lift cache is opt-in and has no automatic eviction. Unset `GDYLD_LIFT_CACHE` for a cold lift. Use a fresh `GDYLD_OBJCACHE` for a cold object build. A new process is required after translator edits.

For resource or signing changes, use the exact directory printed as `reusable build` by a successful `--work` run.

```sh
sbtenv/bin/python tools/bundle_app.py My.app Repacked.app --reuse=work/build-EXAMPLE
```

Reuse explicitly selects the previous executable. It checks guest image identities, native dependencies, the UI guard, the translated binary and each stored image. Preserve the original plugin options. Changes to compiler flags, translator code or runtime headers require a rebuild to take effect. Validate the resulting package and run a representative workload before promotion.

## Large Intel links

The default `GDYLD_LINK_MODE=auto` tries a single executable first. If the linker reports an out-of-range Intel displacement, Recask groups complete guest images into native code libraries. Each group targets 1,280 MiB of input objects. An individual image is never split across groups. A single oversized image can still exceed the linker's range.

The executable reserves guest addresses before the first lookup loads the code libraries. Keep every `RecaskCode*.dylib` beside `translated` when moving a command-line build. Bundle packaging copies and signs these libraries with the executable. Use `GDYLD_LINK_MODE=split` to test this path on small inputs or `single` to reproduce an original linker diagnostic.

To retry a failed link from an older trusted build, keep the original checkout and all its objects in place. Run `sbtenv/bin/python tools/relink_host.py out --objects-only`. This runs commands saved in the build and rewrites its output. It does not retranslate guest instructions, regenerate host bridges, validate unsupported paths or promote a failed bundle. Rebuilding changed instructions still requires a fresh translation.
