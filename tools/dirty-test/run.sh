#!/bin/sh
# Host test of src/ui/desktop/dirty.zig. Needs only the compiler.
cd "$(dirname "$0")" || exit 1
ZIG=${ZIG:-/opt/zig-x86_64-linux-0.15.2/zig}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
# dirty.zig takes the screen's size from ../gfx.zig: give it one with nothing else.
mkdir -p "$T/ui/desktop"
cp ../../src/ui/desktop/dirty.zig "$T/ui/desktop/" && cp test.zig "$T/ui/" || exit 1
printf 'pub var screen_w: u32 = 0;\npub var screen_h: u32 = 0;\n' > "$T/ui/gfx.zig"
"$ZIG" test -O ReleaseSafe "$T/ui/test.zig" --cache-dir "$T/cache" "$@"
