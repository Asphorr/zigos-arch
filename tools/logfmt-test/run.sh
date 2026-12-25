#!/bin/sh
# Host test of src/util/logfmt.zig against std.fmt. Needs only the compiler.
cd "$(dirname "$0")" || exit 1
ZIG=${ZIG:-/opt/zig-x86_64-linux-0.15.2/zig}
exec "$ZIG" test --dep logfmt -Mroot=test.zig -Mlogfmt=../../src/util/logfmt.zig "$@"
