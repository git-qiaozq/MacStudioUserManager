#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app=MacStudioUserManager.app
codesign --verify --strict --deep "$app"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MSUM_OFFLINE_TESTS=1
export MSUM_TEST_SAMPLE="$work/sample.pub"
/usr/bin/python3 -I -B tests/public_sample.py > "$MSUM_TEST_SAMPLE"
xcrun swiftc macOS/Connection.swift macOS/Studio.swift macOS/Session.swift macOS/Development.swift macOS/DevelopmentView.swift macOS/Restore.swift macOS/RestoreView.swift macOS/Workflow.swift macOS/Details.swift tests/StudioSmoke.swift -o "$work/test"
"$work/test" "$PWD/$app/Contents/Resources" "$@"
iconutil -c iconset "$app/Contents/Resources/AppIcon.icns" -o "$work/AppIcon.iconset"
test "$(find "$work/AppIcon.iconset" -name '*.png' | wc -l)" -eq 10
cmp "$work/AppIcon.iconset/icon_256x256.png" design/Orca.png
test "$(stat -f %z design/Orca.png)" -le 262144
cmp mac-studio-add-user "$app/Contents/Resources/mac-studio-add-user"
