#!/bin/zsh
# Build the local SwiftUI frontend inside this checkout. Requires macOS 13 or newer.
set -euo pipefail
cd "${0:A:h:h}"
[[ -x sbtenv/bin/python ]] || { echo "Complete the README setup first." >&2; exit 1; }
mkdir -p sbt/build
stage=$(mktemp -d sbt/build/desktop-stage.XXXXXX)
trap 'rm -r -- "$stage"' EXIT
app=$stage/Recask.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
xcrun swiftc -parse-as-library -target x86_64-apple-macos13 -O tools/Recask.swift -o "$app/Contents/MacOS/Recask"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.recask.desktop</string>
<key>CFBundleExecutable</key><string>Recask</string>
<key>CFBundleName</key><string>Recask</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Recask.icns</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>
PLIST
mkdir "$stage/Recask.iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" docs/icon.png --out "$stage/Recask.iconset/icon_${size}x${size}.png" >/dev/null
  sips -z "$((size*2))" "$((size*2))" docs/icon.png --out "$stage/Recask.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$stage/Recask.iconset" -o "$app/Contents/Resources/Recask.icns"
codesign --sign - "$app"
codesign --verify --deep --strict "$app"
[[ ! -L sbt/build/Recask.app ]] || { echo "Refusing a linked output bundle." >&2; exit 1; }
if [[ -e sbt/build/Recask.app ]]; then
  [[ "$(plutil -extract CFBundleIdentifier raw sbt/build/Recask.app/Contents/Info.plist)" == local.recask.desktop ]] || exit 1
  mv sbt/build/Recask.app "$stage/old.app"
fi
if ! mv "$app" sbt/build/Recask.app || ! sbt/build/Recask.app/Contents/MacOS/Recask --self-test; then
  [[ ! -d sbt/build/Recask.app ]] || mv sbt/build/Recask.app "$stage/failed.app"
  [[ ! -d "$stage/old.app" ]] || mv "$stage/old.app" sbt/build/Recask.app
  exit 1
fi
echo "Run open sbt/build/Recask.app"
