#!/bin/sh
set -eu
PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$PROJECT_DIR"
case "$(uname -s)" in
  Darwin) ;;
  *) printf 'Build this bundle on macOS.\n' >&2; exit 1 ;;
esac
export MACOSX_DEPLOYMENT_TARGET=13.0
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build --remap-path-prefix=$PROJECT_DIR=/src/local-files"
cargo build --release --locked --bins
python3 scripts/package-macos.py
