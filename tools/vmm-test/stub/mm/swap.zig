//! Stands in for src/mm/swap.zig: slots are a count of their owners, a
//! SWAPPED word carries its slot number where a frame would be.
const pte = @import("pte.zig");
const pmm = @import("pmm.zig");

pub var slots_used: i64 = 0;

/// Atomic: a fork runs beside another thread's evictions in one test.
pub fn share(word: u64) bool {
    if (pte.decode(word) != .swapped) return false;
    _ = @atomicRmw(i64, &slots_used, .Add, 1, .monotonic);
    return true;
}
pub fn unshare(_: u64) void {
    _ = @atomicRmw(i64, &slots_used, .Sub, 1, .monotonic);
}

pub fn teardownNonPresent(p: *u64) bool {
    switch (pte.decode(p.*)) {
        .swapped => unshare(p.*),
        .inflight => |f| pmm.freeFrame(f.frame),
        else => return false,
    }
    p.* = 0;
    return true;
}
