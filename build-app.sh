#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
name=MacStudioUserManager
work=$(mktemp -d "$PWD/.build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/$name.app"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources/studio_manager"
cp macOS/Info.plist "$app/Contents/"
cp mac-studio-user mac-studio-add-user macOS/app_bridge.py macOS/create_home.py macOS/restore.py macOS/dev_environment.py macOS/dev_worker.py "$resources/"
cp studio_manager/*.py "$resources/studio_manager/"
chmod 755 "$resources"/mac-studio-*
icons="$work/AppIcon.iconset"
mkdir "$icons"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=""
        if [[ $scale == 2 ]]; then suffix="@2x"; fi
        pixels=$((size * scale))
        sips -z "$pixels" "$pixels" design/AppIcon.png --out "$icons/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$icons" -o "$resources/AppIcon.icns"
plutil -insert CFBundleIconFile -string AppIcon.icns "$app/Contents/Info.plist"
cp "$icons/icon_256x256.png" "$work/Orca.png"
plutil -lint "$app/Contents/Info.plist"
xcrun swiftc -target arm64-apple-macosx13.0 -O macOS/*.swift -o "$app/Contents/MacOS/$name"
codesign --sign - "$app"
codesign --verify --strict --deep --verbose=2 "$app"
if [[ -e "$name.app" ]]; then
    [[ ! -L "$name.app" && "$(plutil -extract CFBundleIdentifier raw "$name.app/Contents/Info.plist")" == "org.macstudiousermanager.app" ]] || exit 1
    mv "$name.app" "$work/previous.app"
fi
if ! mv "$app" .; then
    if [[ -d "$work/previous.app" ]]; then mv "$work/previous.app" "$name.app"; fi
    exit 1
fi
cp "$work/Orca.png" design/Orca.png
echo "$PWD/$name.app"
