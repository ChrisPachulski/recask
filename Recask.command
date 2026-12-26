#!/bin/zsh
# Finder launcher. All generated files stay in the checkout or the user's tool caches.
set -euo pipefail
cd "${0:A:h}"
export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"
mode=${1:---open}
case "$mode" in
  --check|--build-only|--open) ;;
  *) echo "Usage: Recask.command [--check|--build-only|--open]" >&2; exit 2 ;;
esac
fail() { echo "Recask: $1" >&2; exit 1; }
[[ "$(uname -s)" == Darwin && "$(uname -m)" == x86_64 && "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" != 1 ]] ||
  fail "An Intel Mac is required."
[[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 13 ]] || fail "The desktop app requires macOS 13 or newer."
features=" $(sysctl -n machdep.cpu.features machdep.cpu.leaf7_features machdep.cpu.extfeatures | tr '\n' ' ') "
for feature in AVX2 BMI1 BMI2 FMA F16C AES PCLMULQDQ POPCNT LZCNT; do
  [[ "$features" == *" $feature "* ]] || fail "The CPU lacks $feature."
done
for tool in clang clang++ swiftc swift-demangle; do
  xcrun --find "$tool" >/dev/null || fail "Install Xcode Command Line Tools, then retry."
done
xcrun --show-sdk-path >/dev/null || fail "Select a macOS SDK with xcode-select."
if [[ ! -x sbtenv/bin/python ]]; then
  [[ "$mode" != --check ]] || fail "Missing sbtenv. Run Recask.command to set up the project."
  [[ ! -e sbtenv && ! -L sbtenv ]] || fail "Existing sbtenv is incomplete. Inspect it before continuing."
  command -v uv >/dev/null || fail "Install uv or follow the virtual environment steps in README.md."
  uv venv --seed --python '>=3.9,<3.14' sbtenv
fi
[[ ! -L sbtenv ]] || fail "Use a project-local sbtenv directory."
sbtenv/bin/python -c 'import sys; sys.exit(sys.prefix == sys.base_prefix or sys.version_info < (3,9))' ||
  fail "Expected a Python 3.9+ virtual environment."
if ! sbtenv/bin/python -c 'from importlib.metadata import version; import sys; sys.exit(any(version(p)!=v for p,v in (r.strip().split("==") for r in open("requirements.txt") if r.strip())))' 2>/dev/null; then
  [[ "$mode" != --check ]] || fail "The pinned packages in requirements.txt are missing or outdated."
  sbtenv/bin/python -m pip install -r requirements.txt
fi
sbtenv/bin/python -c 'import capstone, unicorn, clang.cindex; clang.cindex.Index.create()'
for lib in libc++.1 libc++abi.1 libunwind.1; do
  if [[ ! -f "guestrt/lib/$lib.dylib" ]]; then
    [[ "$mode" != --check ]] || fail "Missing ARM64 runtime. Run guestrt/build.sh."
    command -v cmake >/dev/null || fail "Install CMake to build the ARM64 runtime."
    guestrt/build.sh
    break
  fi
done
for lib in libc++.1 libc++abi.1 libunwind.1; do
  lipo "guestrt/lib/$lib.dylib" -verify_arch arm64 || fail "Invalid ARM64 runtime library: $lib"
done
echo "Recask prerequisites verified."
[[ "$mode" != --check ]] || exit 0
tools/build_desktop.sh
if [[ "$mode" == --open ]]; then open sbt/build/Recask.app; fi
