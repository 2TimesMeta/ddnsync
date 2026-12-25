#!/bin/sh
# Build DDNSync release binaries. Set ZIG to override the zig binary.
set -eu

ZIG=${ZIG:-zig}
OUT=${1:-dist}

if ! command -v "$ZIG" >/dev/null 2>&1; then
	printf 'zig not found: %s (set ZIG=/path/to/zig)\n' "$ZIG" >&2
	exit 1
fi

"$ZIG" build test
"$ZIG" build -Doptimize=ReleaseSmall
"$ZIG" build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseSmall -p "$OUT/aarch64-linux-musl"
"$ZIG" build -Dtarget=arm-linux-musleabihf -Doptimize=ReleaseSmall -p "$OUT/arm-linux-musleabihf"

printf '\nBuilt binaries:\n'
ls -l "$OUT/aarch64-linux-musl/bin/ddnsync" "$OUT/arm-linux-musleabihf/bin/ddnsync"
