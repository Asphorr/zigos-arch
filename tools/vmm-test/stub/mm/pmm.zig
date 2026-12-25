//! Stands in for src/mm/pmm.zig: reference counts over the static memory.
//! Tables and program pages come from separate pools, so a test can count
//! each. A frame whose last reference goes is filled with a word that is
//! present and points outside the physmap: a walk through a freed table
//! panics instead of finding something.
const std = @import("std");
const paging = @import("paging.zig");
const Phys = @import("../util/addr.zig").Phys;

pub const DEAD: u64 = 0x000F_DEAD_DEAD_D001;
const TABLES = 2;
const PAGES = 4096;
pub const DEVICE = paging.FRAMES - 256;

pub var refs: [paging.FRAMES]u32 = @splat(0);
var lock: std.Thread.Mutex = .{};
var next_table: usize = TABLES;
var next_page: usize = PAGES;
/// Table allocations left before allocFrame fails; negative: never fails.
pub var fail_after: i64 = -1;

fn take(first: usize, end: usize, cursor: *usize) ?Phys {
    lock.lock();
    defer lock.unlock();
    for (0..end - first) |_| {
        const f = cursor.*;
        cursor.* = if (f + 1 == end) first else f + 1;
        if (refs[f] == 0) {
            refs[f] = 1;
            return Phys.of(f * 4096);
        }
    }
    return null;
}

pub fn allocFrame() ?Phys {
    if (fail_after == 0) return null;
    if (fail_after > 0) fail_after -= 1;
    return take(TABLES, PAGES, &next_table);
}
pub const allocFrameBelow4G = allocFrame;

pub fn allocFrameUser() ?Phys {
    return take(PAGES, DEVICE, &next_page);
}

pub fn freeFrame(phys: Phys) void {
    const f = phys.raw() / 4096;
    if (f >= DEVICE) return;
    lock.lock();
    defer lock.unlock();
    if (refs[f] == 0) std.debug.panic("frame {d} freed twice", .{f});
    refs[f] -= 1;
    if (refs[f] == 0) @memset(phys.toVirt().ptr(*[512]u64), DEAD);
}
pub const releaseFrame = freeFrame;

pub fn isManaged(phys: Phys) bool {
    return phys.raw() / 4096 < DEVICE;
}
pub fn frameRefCount(phys: Phys) u32 {
    return refs[phys.raw() / 4096];
}
pub fn acquireFrameIfLive(phys: Phys) bool {
    lock.lock();
    defer lock.unlock();
    const r = &refs[phys.raw() / 4096];
    if (r.* == 0) return false;
    r.* += 1;
    return true;
}

fn used(first: usize, end: usize) usize {
    var n: usize = 0;
    for (refs[first..end]) |r| n += @intFromBool(r != 0);
    return n;
}
pub fn tablesUsed() usize {
    return used(TABLES, PAGES);
}
pub fn pagesUsed() usize {
    return used(PAGES, DEVICE);
}
