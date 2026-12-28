"""End-to-end verification of portable image loading, bundle-wide plugin discovery (--scan-bundle),
and tools/bundle_app.py repackaging + codesign verification. Moves the packaged .app and deletes both
the original arm64 .app and the translation work directory before running, then verifies output matches
a native x86-64 oracle and codesign --verify --deep --strict succeeds.
Run bare: sbtenv/bin/python tests/dl/run_bundle_portable.py"""
###############
# imports and constants
###############
from __future__ import annotations
import os, plistlib, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "sbt"))
import gate  # noqa: E402

PY = sys.executable

DEP_SRC = r"""
#include <stdio.h>
static int dep_inited = 0;
__attribute__((constructor)) static void dep_ctor(void) { dep_inited = 1; printf("dep_ctor\n"); fflush(stdout); }
int dep_val(int x) { return dep_inited * 100 + x; }
"""

PLUG_SRC = r"""
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
extern int dep_val(int x);
static int plug_inited = 0;
/* the plugin reports its path in the moved app and finds files from there */
int plug_place(void) {
  Dl_info me;
  char near[PATH_MAX];
  if (!dladdr((void*)plug_place, &me) || !me.dli_fname) return 1;
  const char* app = strstr(me.dli_fname, "/Moved.app/Contents/PlugIns/libplug.dylib");
  printf("plug_path=%s\n", app ? app : me.dli_fname); fflush(stdout);
  snprintf(near, sizeof near, "%.*s/../Frameworks/libdep.dylib", (int)(strrchr(me.dli_fname, '/') - me.dli_fname), me.dli_fname);
  if (access(near, R_OK)) return 2;
  return dladdr((void*)dep_val, &me) && !access(me.dli_fname, R_OK) ? 0 : 3;
}
__attribute__((constructor)) static void plug_ctor(void) { usleep(100000); plug_inited++; printf("plug_ctor\n"); fflush(stdout); }
int plug_run(int x) { return dep_val(x) + plug_inited * 10; }
"""

DEMO_SRC = r"""
#include <dlfcn.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static const char* plugin = "@executable_path/../PlugIns/libplug.dylib";
static void* open_plugin(void* unused) {
  (void)unused;
  void* handle = dlopen(plugin, RTLD_NOW | RTLD_LOCAL);
  if (!handle) return NULL;
  int (*f)(int) = (int (*)(int))dlsym(handle, "plug_run");
  return f && f(7) == 117 ? handle : NULL;
}

static double fp16_check(int n) {
#if defined(__aarch64__)
  _Float16 a = (_Float16)n;
  _Float16 b = (_Float16)1.5f;
  _Float16 c = a * b + (_Float16)0.25f;
  return (double)c + (c > (_Float16)10.0f ? 1.0 : 0.0);
#else
  double c = (double)n * 1.5 + 0.25;
  return c + (c > 10.0 ? 1.0 : 0.0);
#endif
}

int main(void) {
  jmp_buf back;
  int resumed = setjmp(back);
  if (!resumed) longjmp(back, 17);
  if (resumed != 17) return 13;
  printf("main_start\n"); fflush(stdout);
  char buf[PATH_MAX]; uint32_t sz = sizeof buf;
  if (_NSGetExecutablePath(buf, &sz) != 0) { printf("NSGetExecutablePath failed\n"); return 2; }
  const char* p = strstr(buf, ".app/Contents/MacOS/Demo");
  if (!p) { printf("unexpected path: %s\n", buf); return 3; }
  const char* s = p;
  while (s > buf && s[-1] != '/') s--;
  printf("bundle=%.*s\n", (int)(p + 4 - s), s); fflush(stdout);
  if (dlsym(RTLD_DEFAULT, "plug_run")) return 6;
  if (dlopen(plugin, RTLD_NOW | RTLD_NOLOAD)) return 7;
  pthread_t thread;
  void* other = NULL;
  if (pthread_create(&thread, NULL, open_plugin, NULL)) return 11;
  void* h = open_plugin(NULL);
  if (pthread_join(thread, &other) || !other || other != h) return 12;
  if (!h) { printf("dlopen failed: %s\n", dlerror()); return 4; }
  int (*fn)(int) = (int (*)(int))dlsym(h, "plug_run");
  if (!fn) { printf("dlsym failed: %s\n", dlerror()); return 5; }
  int (*place)(void) = (int (*)(void))dlsym(h, "plug_place");
  if (!place || place()) return 14;
  if (dlsym(RTLD_DEFAULT, "plug_run")) return 8;
  if (!dlopen(plugin, RTLD_NOW | RTLD_GLOBAL)) return 9;
  if (!dlsym(RTLD_DEFAULT, "plug_run")) return 10;
  volatile int input = 7;
  printf("plug=%d fp16=%.2f\n", fn(7), fp16_check(input));
  return 0;
}
"""

CLI_SRC = r"""
#include <stdio.h>
/* Guest strings alone must not create C++ references to unavailable SDK declarations. */
__attribute__((used)) static const char candidates[] =
    "\0objc_retainedObject\0objc_unretainedObject\0objc_unretainedPointer";
int main(void) { printf("portable_cli=%d\n", 40 + 2); return 0; }
"""

###############
# helpers
###############
def run(cmd: list[str], cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run one subprocess and return its CompletedProcess."""
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)

def build_app(app_dir: str, arch: str, src_dir: str) -> str:
    """Compile Demo.app (Demo + PlugIns/libplug.dylib + Frameworks/libdep.dylib) for `arch`."""
    macos = os.path.join(app_dir, "Contents", "MacOS")
    plugins = os.path.join(app_dir, "Contents", "PlugIns")
    fws = os.path.join(app_dir, "Contents", "Frameworks")
    for d in (macos, plugins, fws): os.makedirs(d, exist_ok=True)
    plist = {"CFBundleExecutable": "Demo", "CFBundleIdentifier": "com.recask.demo",
             "CFBundleName": "Demo", "CFBundlePackageType": "APPL", "CFBundleVersion": "1"}
    with open(os.path.join(app_dir, "Contents", "Info.plist"), "wb") as f: plistlib.dump(plist, f)
    dep_c, plug_c, demo_c = [os.path.join(src_dir, n) for n in ("dep.c", "plug.c", "demo.c")]
    dep_so = os.path.join(fws, "libdep.dylib")
    plug_so = os.path.join(plugins, "libplug.dylib")
    demo_exe = os.path.join(macos, "Demo")
    extra_arch = ["-march=armv8.2-a+fp16"] if arch == "arm64" else []
    cmds = [
        ["clang", "-arch", arch, "-O2", "-dynamiclib", "-install_name", "@rpath/libdep.dylib", dep_c, "-o", dep_so],
        ["clang", "-arch", arch, "-O2", "-dynamiclib", "-install_name", "@loader_path/libplug.dylib",
         "-Wl,-rpath,@loader_path/../Frameworks", plug_c, dep_so, "-o", plug_so],
        ["clang", "-arch", arch, "-O2"] + extra_arch + [demo_c, "-o", demo_exe],
    ]
    for c in cmds:
        r = run(c)
        if r.returncode != 0: raise RuntimeError("compile failed (%s): %s" % (" ".join(c), r.stderr))
    return demo_exe

###############
# tests
###############
def verdict(name: str, ok: bool, detail: str) -> tuple[str, str]:
    """Print one test-case line and return its (name, verdict) tuple for gate.finish."""
    v = ("PASS " if ok else "FAIL ") + detail
    print("%-24s %s" % (name, v), flush=True)
    return name, v

def test_bundle_portable(tmp: str) -> list[tuple[str, str]]:
    """Package Demo.app, move it, delete original & work dirs, verify codesign and oracle output match."""
    src_dir = os.path.join(tmp, "src")
    os.makedirs(src_dir, exist_ok=True)
    for name, text in (("dep.c", DEP_SRC), ("plug.c", PLUG_SRC), ("demo.c", DEMO_SRC), ("cli.c", CLI_SRC)):
        open(os.path.join(src_dir, name), "w").write(text)

    orig_app = os.path.join(tmp, "orig", "Demo.app")
    oracle_app = os.path.join(tmp, "oracle", "Moved.app")
    build_app(orig_app, "arm64", src_dir)
    oracle_exe = build_app(oracle_app, "x86_64", src_dir)
    oracle = run([oracle_exe])
    rows: list[tuple[str, str]] = []
    rows.append(verdict("native_oracle", oracle.returncode == 0 and "plug=117 fp16=11.75" in oracle.stdout,
                        "exit=%d out=%r" % (oracle.returncode, oracle.stdout.strip())))

    work_dir = os.path.join(tmp, "work")
    built_app = os.path.join(tmp, "built", "Demo-x86_64.app")
    pkg = run(["/usr/bin/env", "GDYLD_LINK_MODE=split", PY, os.path.join(ROOT, "tools", "bundle_app.py"), orig_app, built_app, "--work=" + work_dir])
    rows.append(verdict("bundle_app_build", pkg.returncode == 0 and "plugins: 2" in pkg.stdout,
                        "exit=%d out=%r err=%r" % (pkg.returncode, pkg.stdout.strip(), pkg.stderr.strip())))
    if pkg.returncode != 0: return rows

    saved = os.path.join(work_dir, os.listdir(work_dir)[0])
    copy = os.path.join(tmp, "reused", "Demo.app")
    reuse = [PY, os.path.join(ROOT, "tools", "bundle_app.py"), orig_app, copy, "--reuse=" + saved]
    unsafe = run(reuse + ["--ui-guard-off"])
    rows.append(verdict("reject_guard_change", unsafe.returncode != 0 and not os.path.exists(copy), unsafe.stderr))
    repacked = run(reuse)
    rows.append(verdict("repack", repacked.returncode == 0 and "plugins: 2" in repacked.stdout, repacked.stderr))
    library = os.path.join(copy, "Contents", "MacOS", "RecaskCode0.dylib")
    rows.append(verdict("split_code_copied", os.path.isfile(library), library))
    if os.path.isfile(library):
        os.rename(library, library + ".missing")
        missing = run([os.path.join(copy, "Contents", "MacOS", "Demo")])
        rows.append(verdict("missing_code_refused", missing.returncode == 70 and "RecaskCode0" in missing.stderr, missing.stderr[:200]))
    with open(os.path.join(saved, "image0.bin"), "ab") as f: f.write(b"X")
    altered = run([*reuse[:3], copy + ".other.app", reuse[-1]])
    rows.append(verdict("reject_altered_build", altered.returncode != 0 and "changed" in altered.stderr, altered.stderr))

    moved_app = os.path.join(tmp, "moved", "Moved.app")
    os.makedirs(os.path.dirname(moved_app), exist_ok=True)
    shutil.move(built_app, moved_app)
    shutil.rmtree(os.path.dirname(orig_app))
    shutil.rmtree(work_dir)

    ver = run(["codesign", "--verify", "--deep", "--strict", moved_app])
    rows.append(verdict("codesign_verify", ver.returncode == 0,
                        "exit=%d err=%r" % (ver.returncode, ver.stderr.strip())))

    trans = run([os.path.join(moved_app, "Contents", "MacOS", "Demo")])
    rows.append(verdict("moved_app_match_oracle", trans.returncode == oracle.returncode and trans.stdout == oracle.stdout,
                        "exit=%d vs %d | out=%r vs %r | err=%r" % (
                            trans.returncode, oracle.returncode, trans.stdout, oracle.stdout, trans.stderr.strip())))

    nested_app = os.path.join(tmp, "Outer.app", "Contents", "Helpers", "Moved.app")
    os.makedirs(os.path.dirname(nested_app))
    shutil.move(moved_app, nested_app)
    nested = run([os.path.join(nested_app, "Contents", "MacOS", "Demo")])
    rows.append(verdict("app_inside_app", nested.returncode == 0 and nested.stdout == oracle.stdout,
                        "exit=%d out=%r err=%r" % (nested.returncode, nested.stdout, nested.stderr.strip())))

    cli_arm = os.path.join(tmp, "cli_arm64")
    cli_x86 = os.path.join(tmp, "cli_x86")
    for arch, out in (("arm64", cli_arm), ("x86_64", cli_x86)):
        r = run(["clang", "-arch", arch, "-O2", os.path.join(src_dir, "cli.c"), "-o", out])
        if r.returncode != 0: raise RuntimeError("cli compile failed: %s" % r.stderr)
    cli_out1 = os.path.join(tmp, "cli_out1")
    cli_out2 = os.path.join(tmp, "cli_out2")
    tr = run([PY, os.path.join(ROOT, "tools", "translate.py"), cli_arm, cli_out1])
    rows.append(verdict("cli_translate", tr.returncode == 0, "exit=%d err=%r" % (tr.returncode, tr.stderr.strip())))
    if tr.returncode == 0:
        shutil.move(cli_out1, cli_out2)
        os.remove(cli_arm)
        c_ora = run([cli_x86])
        c_run = run([os.path.join(cli_out2, "translated")])
        rows.append(verdict("moved_cli_out_match", c_run.returncode == c_ora.returncode and c_run.stdout == c_ora.stdout,
                            "exit=%d out=%r err=%r" % (c_run.returncode, c_run.stdout, c_run.stderr.strip())))
        image = os.path.join(cli_out2, "image0.bin")
        with open(image, "rb") as f: original = f.read()
        for label, data in (("changed", bytes([original[0] ^ 1]) + original[1:]), ("long", original + b"x"), ("short", original[:-1])):
            with open(image, "wb") as f: f.write(data)
            bad = run([os.path.join(cli_out2, "translated")])
            rows.append(verdict("image_" + label, bad.returncode == 70 and "guest image" in bad.stderr and not bad.stdout,
                                "exit=%d err=%r" % (bad.returncode, bad.stderr.strip())))
    return rows

###############
# run
###############
TMP = tempfile.TemporaryDirectory(prefix="recask_bundle_test_")
try:
    RESULTS = test_bundle_portable(TMP.name)
finally:
    TMP.cleanup()
gate.finish(RESULTS)
