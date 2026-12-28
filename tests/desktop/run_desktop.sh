#!/bin/zsh
# Exercise the SwiftUI session controller with locally compiled, disposable Mac applications.
set -euo pipefail
cd "${0:A:h:h:h}"
app=sbt/build/Recask.app
workspace=$(mktemp -d "$PWD/sbt/build/desktop-test.XXXXXX")
trap 'rm -r -- "$workspace"' EXIT

src="$workspace/Fixture.app/Contents"
mkdir -p "$src/MacOS"
cat > "$src/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>local.recask.fixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("fixture ok"); return 0; }' |
  clang -arch arm64 -O1 -x c - -o "$src/MacOS/Fixture"

findings="$workspace/Findings.app/Contents"
mkdir -p "$findings/MacOS"
cat > "$findings/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Findings</string>
<key>CFBundleIdentifier</key><string>local.recask.findings</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
printf '%s\n' \
  '#include <stdio.h>' \
  '__attribute__((used, noinline)) void unsupported_probe(void) { __asm__ volatile("mrs x0, TPIDRRO_EL0" ::: "x0"); }' \
  'int main(void) { puts("findings fixture"); return 0; }' |
  clang -arch arm64 -O1 -x c - -o "$findings/MacOS/Findings"

unicode_src="$workspace/Input Café/Café App.app/Contents"
mkdir -p "$unicode_src/MacOS" "$workspace/Output Café"
cat > "$unicode_src/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>local.recask.unicode.fixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("unicode fixture ok"); return 0; }' |
  clang -arch arm64 -O1 -x c - -o "$unicode_src/MacOS/Fixture"

"$app/Contents/MacOS/Recask" --test-workflow "$workspace"

target="$workspace/Fixture Intel.app"
codesign --verify --deep --strict "$target"
[[ "$(lipo -archs "$target/Contents/MacOS/Fixture")" == "x86_64" ]]
[[ "$("$target/Contents/MacOS/Fixture")" == "fixture ok" ]]

unicode_target="$workspace/Output Café/Café App Intel.app"
codesign --verify --deep --strict "$unicode_target"
[[ "$(lipo -archs "$unicode_target/Contents/MacOS/Fixture")" == "x86_64" ]]
[[ "$("$unicode_target/Contents/MacOS/Fixture")" == "unicode fixture ok" ]]
echo "Desktop workflow PASS"
