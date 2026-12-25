//! Which user page a frame was, for a frame found written after it was freed
//! (pmm's canary and quarantine, the page cache's check). munmap and its kin
//! note every page they take; `report` finds the note, dumps the frame and
//! looks for a page-table entry that still points at it.

const paging = @import("../mm/paging.zig");
const tables = @import("../mm/user_tables.zig");
const process = @import("../proc/process.zig");
const serial = @import("serial.zig");
const smp = @import("../cpu/smp.zig");
const Phys = @import("../util/addr.zig").Phys;
const Space = @import("../cpu/mmu/pcid.zig").Space;

const Note = struct { phys: u64 = 0, va: u64 = 0, pid: u16 = 0, space: Space = .none };
const NOTES: u32 = 32768;
var notes: [NOTES]Note = [_]Note{.{}} ** NOTES;
var head: u32 = 0; // (a)

/// vmm.unmapUserRange took `frame` from `va`.
pub fn note(frame: Phys, va: usize, space: Space) void {
    const i = @atomicRmw(u32, &head, .Add, 1, .monotonic) % NOTES;
    const pid = smp.currentPid() orelse 0xFFFF;
    notes[i] = .{ .phys = frame.raw(), .va = va, .pid = @truncate(pid), .space = space };
}

/// Freed frame `phys` was written before its reuse: where munmap took it
/// from, what it holds, and every entry that still points at it. None left
/// means a stale TLB entry or a kernel write.
pub fn report(phys: u64) void {
    const newest = @atomicLoad(u32, &head, .monotonic);
    var last: ?Note = null;
    var k: u32 = 0;
    while (k < @min(newest, NOTES)) : (k += 1) {
        const n = notes[(newest -% 1 -% k) % NOTES];
        if (n.phys != phys) continue;
        last = n;
        serial.print("[uaf] was va 0x{X} of pid {d} (space {d}), {d} unmapped pages ago\n", .{ n.va, n.pid, @intFromEnum(n.space), k });
        break;
    } else serial.print("[uaf] not among the last {d} unmapped user pages\n", .{NOTES});

    const q: [*]const u64 = @ptrFromInt(paging.physToVirt(phys));
    var nz: u32 = 0;
    for (q[0..512]) |word| {
        if (word != 0) nz += 1;
    }
    serial.print("[uaf] {d}/512 nonzero qwords; head {X} {X} {X} {X} {X} {X} {X} {X}; tail {X} {X}\n", .{
        nz, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7], q[510], q[511],
    });

    var seen: [process.MAX_PROCS]usize = undefined;
    var n_seen: usize = 0;
    var hits: u32 = 0;
    for (&process.procs, 0..) |*p, pid| {
        const pml4 = p.page_directory orelse continue;
        const key = @intFromPtr(pml4);
        // Threads share their lead's tables.
        const dup = for (seen[0..n_seen]) |s| {
            if (s == key) break true;
        } else false;
        if (dup) continue;
        seen[n_seen] = key;
        n_seen += 1;
        hits += scan(pml4[0..1], 3, 0, phys, pid);
        if (last) |n| {
            if (p.space == n.space and n.space != .none) {
                serial.print("[uaf]   pid {d} (space {d}) maps va 0x{X} now: pte=0x{X}\n", .{ pid, @intFromEnum(p.space), n.va, tables.peekPte(pml4, n.va) });
            }
        }
    }
    serial.print("[uaf] {d} entr(ies) still point at it, {d} address spaces scanned\n", .{ hits, n_seen });
}

/// Print and count the entries that point at `phys` in a table of `level`
/// (0 = PT, 3 = PML4) whose first entry maps `base`, and in all under it.
fn scan(entries: []const u64, level: u2, base: usize, phys: u64, pid: usize) u32 {
    const is = [_][]const u8{ "still mapped at", "it is the PT of", "it is the PD of", "it is the PDPT of" };
    const shift = 12 + 9 * @as(u6, level);
    var hits: u32 = 0;
    for (entries, 0..) |e, i| {
        const va = base | i << shift;
        if (e & paging.PRESENT != 0 and tables.frameOf(e).raw() == phys) {
            serial.print("[uaf]   pid {d}: {s} va 0x{X} entry=0x{X}\n", .{ pid, is[level], va, e });
            hits += 1;
        }
        if (level == 0) continue;
        if (tables.peek(e)) |table| hits += scan(table, level - 1, va, phys, pid);
    }
    return hits;
}
