//! Stands in for src/mm/paging.zig: the entry bits, and a "physical memory"
//! that is one static array. pte.zig, copied in live, checks the bits
//! against its own at compile time.
pub const PRESENT: u64 = 1 << 0;
pub const READ_WRITE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const WRITE_THROUGH: u64 = 1 << 3;
pub const CACHE_DISABLE: u64 = 1 << 4;
pub const ACCESSED: u64 = 1 << 5;
pub const DIRTY: u64 = 1 << 6;
pub const PAGE_SIZE_FLAG: u64 = 1 << 7;
pub const PAT_BIT_4K: u64 = 1 << 7;
pub const COW: u64 = 1 << 9;
pub const PARKED: u64 = 1 << 52;
pub const NX: u64 = 1 << 63;
pub const PAGE_MASK: u64 = 0x000FFFFFFFFFF000;

pub const FRAMES = 8192;
pub const PHYSMAP_SIZE: usize = FRAMES * 4096;
pub var memory: [PHYSMAP_SIZE]u8 align(4096) = @splat(0);

pub inline fn physToVirt(phys: u64) u64 {
    return @intFromPtr(&memory) + phys;
}

/// Frame 1 is the kernel's PML4.
pub fn getKernelPML4Phys() usize {
    return 4096;
}

pub var flushes: u32 = 0;
pub fn flushTLB() void {
    flushes += 1;
}
