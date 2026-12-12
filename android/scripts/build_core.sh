#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CORE_DIR="$ANDROID_DIR/core"
OUT_DIR="$ANDROID_DIR/app/libs"
TARGETS="${TARGETS:-android/arm64,android/arm}"

mkdir -p "$OUT_DIR"

if ! command -v gomobile >/dev/null 2>&1; then
  echo "error: gomobile not found in PATH." >&2
  echo "Install with: go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init" >&2
  exit 1
fi

cd "$CORE_DIR"
gomobile bind \
  -v \
  -target="$TARGETS" \
  -androidapi=24 \
  -javapkg=io.github.wucongkai.uuhduproxy.nativecore \
  -ldflags="-s -w" \
  -o "$OUT_DIR/uucore.aar" \
  .

echo "Built $OUT_DIR/uucore.aar successfully."
