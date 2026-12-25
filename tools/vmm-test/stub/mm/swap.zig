//! Stands in for src/mm/swap.zig: slots are a count, a SWAPPED word carries
//! its slot number where a frame would be.
const pte = @import("pte.zig");
const pmm = @import("pmm.zig");

pub var slots_used: i64 = 0;

pub fn teardownNonPresent(p: *u64) bool {
    switch (pte.decode(p.*)) {
        .swapped => slots_used -= 1,
        .inflight => |f| pmm.freeFrame(f.frame),
        else => return false,
    }
    p.* = 0;
    return true;
}
