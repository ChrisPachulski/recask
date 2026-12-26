#!/bin/zsh
# Exercise the SwiftUI session controller with a locally compiled, disposable Mac application.
set -euo pipefail
cd "${0:A:h:h:h}"
app=sbt/build/Recask.app
workspace=$(mktemp -d "$PWD/sbt/build/desktop-test.XXXXXX")
trap 'rm -r -- "$workspace"' EXIT
src="$workspace/Fixture.app/Contents"
mkdir -p "$src/MacOS"
cat > "$src/Info.plist" <<'PLIST'
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>local.recask.fixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("fixture ok"); return 0; }' |
  clang -arch arm64 -O1 -x c - -o "$src/MacOS/Fixture"
"$app/Contents/MacOS/Recask" --test-workflow "$workspace"
target="$workspace/Fixture Intel.app"
codesign --verify --deep --strict "$target"
[[ "$(lipo -archs "$target/Contents/MacOS/Fixture")" == "x86_64" ]]
[[ "$("$target/Contents/MacOS/Fixture")" == "fixture ok" ]]
echo "Desktop workflow PASS"
