#!/bin/sh
# Host test of src/driver/sound/mixer.zig. Needs only the compiler.
cd "$(dirname "$0")" || exit 1
ZIG=${ZIG:-/opt/zig-x86_64-linux-0.15.2/zig}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/driver/sound" "$T/mm" "$T/proc"
cp ../../src/driver/sound/mixer.zig "$T/driver/sound/" && cp test.zig "$T/" || exit 1
# What the mixer takes from the kernel: memory and a lock.
cat > "$T/mm/heap.zig" <<'STUB'
var pool: [1 << 20]u8 align(16) = undefined;
pub fn kmallocAligned(size: usize, _: usize) ?[*]u8 {
    return if (size <= pool.len) &pool else null;
}
STUB
cat > "$T/proc/spinlock.zig" <<'STUB'
pub const SpinLock = struct {
    pub fn acquire(_: *SpinLock) void {}
    pub fn release(_: *SpinLock) void {}
    pub fn acquireIrqSave(_: *SpinLock) u64 {
        return 0;
    }
    pub fn releaseIrqRestore(_: *SpinLock, _: u64) void {}
};
STUB
"$ZIG" test -O ReleaseSafe "$T/test.zig" --cache-dir "$T/cache" "$@"
