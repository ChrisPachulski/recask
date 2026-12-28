# Blender on Intel macOS

From the Recask root, after normal setup, run any of the following.

```sh
sbtenv/bin/python examples/blender/run.py latest
sbtenv/bin/python examples/blender/run.py check
sbtenv/bin/python examples/blender/run.py build 5.3.1 --window
sbtenv/bin/python examples/blender/run.py build 5.2.6
sbtenv/bin/python examples/blender/test_release.py
```

The checker reads the dotsrc Blender mirror and selects the highest stable
arm64 DMG patch in each series from 5.2 onward. It checks SHA-256 and the
Blender signing identity before translating. A change to the signing team,
archive layout or macOS architecture needs review.

`build` with `--window` makes the full application, which opens windows and
uses the GPU. Without it the headless UI guard stays on and only background
commands run. The daily check always builds the headless kind. Blender must report the expected version and create, save, clear
and reload a cube using embedded Python ([smoke.py](smoke.py)). This covers basic modeling only.
The steps are in [release.py](release.py), and [run.py](run.py) runs one at a time.

The native modules of Blender's own Python (lib-dynload and site-packages)
sit under Contents/Resources, which the bundle scan does not cover.
release.py passes each one as --extra-dylib, together with the libraries the
app opens by path: the glTF add-on's Draco, KTX and MeshOptimizer bridges and
Open Image Denoise's CPU device. After the build it prints every other native
file under Contents/Resources that was not translated, with the reason, and
writes the same list to left-out.txt. A Python module or one of those opened
libraries among them fails the build.

[check_modules.py](check_modules.py) then imports every module by name in headless Blender and
requires the bundled file and no Python fallback. It compares computed values
for math, struct, json, zlib, ctypes (calls, callbacks and struct results), the
modules over curses, libedit, ndbm, semaphores and shared memory, numpy (arithmetic, matrix products, linear
algebra, FFT, seeded random), pxr Gf and Usd, MaterialX, OpenImageIO and
PyOpenColorIO, and for openvdb, OpenEXR, zstandard, opentimelineio, oslquery
and Cython where they are bundled. It also requires the Cycles add-on to
register and accept scene settings, and the glTF add-on to write and read a
Draco compressed mesh. Nothing is rendered.

Blender starts its Python as a separate program for the extension manager, and
add-ons can do the same through sys.executable. release.py translates that
program with the lib-dynload modules into the python folder of the attempt,
then installs it at its place in the app, with its images under
Contents/Resources/recask/python3.13. The smoke test builds a small extension,
serves it from a local repository, and syncs, installs and enables it with
Blender's own commands (extensions.log). In that separate program the
site-packages modules, such as numpy, are not translated and do not import.
Extensions that bring their own arm64 native modules do not load either.

A build made with `--window` must also pass [window.py](window.py). It opens Blender's
window, draws a red cube with EEVEE and then with Cycles, and keeps a picture of
the window for each under smoke-*/window. The cube must be lit and red in both,
and the two must agree. This needs a logged-in session, and the window is on
screen for about a minute. It does not press keys or move the mouse. Sculpting and
EEVEE's planar probes are not tested.

`show` opens one of your own files in the window, waits until its camera view
is fully rendered with Cycles, saves a picture of the window and prints its path.

```sh
sbtenv/bin/python examples/blender/run.py show "$ID" scene.blend
```

Every module must import. There is no list of allowed failures. In 5.3.1,
_interpreters refers to four functions that its own executable lacks. They
are bound on first use, so the import is still required, but calling them is
not tested.

The expected values were checked on native Intel builds. Blender 4.5.18
passes every value check it has the package for, and imports 161 of its 162
modules. The other one, numpy.core._umath_tests of numpy 1.26, refuses to
load without NUMPY_EXPERIMENTAL_DTYPE_API=1. Blender 4.5.18 has no
opentimelineio or OpenEXR module, so PyPI wheels were used for those.

Each attempt has its own directory under work. Read build.log and
smoke-*/output.log, smoke-*/modules.log and smoke-*/extensions.log there.
PASS means all checks succeeded. A module failure names the module. A step that ends the process,
such as a FATAL stop, is recorded and skipped in a new run (modules1.log and
so on), so the final error lists every failing step. A candidate built without the modules fails here, and one without the translated Python program fails when it installs the extension.
Automatic checks skip versions with an attempted marker, including failed
or interrupted translations. Retry explicitly with build after fixing Recask.
Download or verification failures retry at the next check. Intel.app needs
nothing else from its directory, so you can move it anywhere. Builds require
64 GiB free to start and can use more. Retention is manual.

Use the printed directory basename as ID. Promotion runs the test again
and atomically selects a passing build. Repeat with an older ID to roll back.

```sh
sbtenv/bin/python examples/blender/run.py smoke "$ID"
sbtenv/bin/python examples/blender/run.py promote "$ID"
examples/blender/work/current/Intel.app/Contents/MacOS/Blender --background --factory-startup
```

## Schedule

Run `sbtenv/bin/python examples/blender/schedule.py` once per Mac.
The user LaunchAgent starts on load and every 86400 seconds while logged in.
It uses this checkout and its sbtenv. Keep both paths stable. Inspect
work/check.log, work/check.err and the candidate logs. A lock rejects
overlapping jobs. The agent never promotes builds or changes /Applications.

```sh
launchctl print "gui/$(id -u)/local.recask.blender.check"
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.recask.blender.check.plist"
```

The second command stops the job for the session. Move its plist out of
Library/LaunchAgents to prevent loading at the next login.
