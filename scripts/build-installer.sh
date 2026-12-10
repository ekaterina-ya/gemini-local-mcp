#!/bin/sh
set -eu
PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$PROJECT_DIR"
sh scripts/build-native.sh
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
NAME="Gemini-Local-MCP-$VERSION-macos-$(uname -m).dmg"
IMAGE="dist/$NAME"
hdiutil create -volname "Gemini Local MCP $VERSION" -srcfolder dist/installer-image -format UDZO -ov "$IMAGE"
hdiutil verify "$IMAGE"
(cd dist && shasum -a 256 "$NAME") > "$IMAGE.sha256"
printf 'Installer: %s/%s\n' "$PROJECT_DIR" "$IMAGE"
