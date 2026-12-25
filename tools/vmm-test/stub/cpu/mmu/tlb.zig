//! Stands in for src/cpu/mmu/tlb.zig: remembers the last flush, and how many
//! frames were in use when it was asked for.
const Space = @import("pcid.zig").Space;
const pmm = @import("../../mm/pmm.zig");

pub const Target = union(enum) { kernel, space: Space };

pub var flushes: u32 = 0;
pub var space: Space = .none;
pub var start: u64 = 0;
/// 0: everything.
pub var pages: usize = 0;
pub var in_use: usize = 0;

pub fn flushAll(t: Target) void {
    flushRange(t, 0, 0);
}
pub fn flushRange(t: Target, va: u64, n: usize) void {
    flushes += 1;
    space = t.space;
    start = va;
    pages = n;
    in_use = pmm.tablesUsed() + pmm.pagesUsed();
}
pub fn invlpg(_: usize) void {}
