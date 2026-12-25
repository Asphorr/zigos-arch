//! Off-target tests for src/mm/vmm.zig and src/mm/user_tables.zig: the live
//! sources over stubs of the frame allocator, swap and the TLB (stub/, put
//! together by run.sh). The oracle is a model of each address space: the PTE
//! word every page must have. After every operation each page of the test
//! ranges is compared with it, and every frame's reference count with the
//! number of entries that name it.

const std = @import("std");
const vmm = @import("src/mm/vmm.zig");
const pmm = @import("src/mm/pmm.zig");
const paging = @import("src/mm/paging.zig");
const layout = @import("src/mm/layout.zig");
const swap = @import("src/mm/swap.zig");
const pte = @import("src/mm/pte.zig");
const tlb = @import("src/cpu/mmu/tlb.zig");
const Phys = @import("src/util/addr.zig").Phys;

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

const PAGE = 0x1000;
const PER = 12;
/// Runs of PER pages: the bottom of the window, over a 2 MB edge, over a
/// 1 GB edge, inside a PT of its own far away, and the top of the window.
const RUNS = [_]usize{
    layout.USER_SPACE_START,
    0x400000 - 6 * PAGE,
    0x40000000 - 6 * PAGE,
    0x2540123000,
    layout.USER_SPACE_END - PER * PAGE,
};
const PAGES = RUNS.len * PER;

fn vaOf(i: usize) usize {
    return RUNS[i / PER] + (i % PER) * PAGE;
}

const RW = paging.READ_WRITE;
const P = paging.PRESENT;
const COW = paging.COW;
const AD = paging.ACCESSED | paging.DIRTY;

const Space = struct {
    pml4: [*]align(4096) u64,
    phys: Phys,
    model: [PAGES]u64 = @splat(0),

    fn create() !Space {
        var phys = Phys.of(0);
        const pml4 = vmm.createAddressSpace(&phys) orelse return error.Oom;
        return .{ .pml4 = pml4, .phys = phys };
    }

    fn destroy(self: *Space) void {
        for (self.model) |w| release(w);
        vmm.destroyAddressSpace(self.pml4, self.phys);
    }
};

/// The model's reference counts; the stub's must equal them.
var refs: [paging.FRAMES]u32 = @splat(0);
var slots: i64 = 0;

fn frameIn(w: u64) ?usize {
    return switch (pte.decode(w)) {
        .present => |p| p.frame().raw() / PAGE,
        .inflight => |f| f.frame.raw() / PAGE,
        else => null,
    };
}
fn release(w: u64) void {
    if (frameIn(w)) |f| {
        if (f < pmm.DEVICE) refs[f] -= 1;
    } else if (w != 0) slots -= 1;
}

fn check(spaces: []const ?Space) !void {
    for (spaces) |maybe| {
        const s = maybe orelse continue;
        var present: usize = 0;
        for (s.model, 0..) |want, i| {
            const got = if (vmm.userPtePtr(s.pml4, vaOf(i))) |p| p.* else 0;
            try expectEqual(want, got);
            const phys = vmm.resolveUserPhys(s.pml4, vaOf(i));
            try expectEqual(want & P != 0, phys != null);
            if (phys) |f| try expectEqual(want & paging.PAGE_MASK, f.raw());
            present += @intFromBool(want & P != 0);
        }
        try expectEqual(present, vmm.countUserPages(s.pml4));
    }
    for (4096..pmm.DEVICE) |f| try expectEqual(refs[f], pmm.refs[f]);
    try expectEqual(slots, swap.slots_used);
}

/// The number of tables `s` has, and that none of them is empty when
/// `trimmed`; the PDPT apart.
fn countTables(s: Space, trimmed: bool) !usize {
    var n: usize = 2;
    const pdpt = Phys.of(s.pml4[0] & paging.PAGE_MASK).toVirt().ptr(*[512]u64);
    for (pdpt) |e3| {
        if (e3 == 0) continue;
        n += 1;
        const pd = Phys.of(e3 & paging.PAGE_MASK).toVirt().ptr(*[512]u64);
        if (trimmed) try expect(!std.mem.allEqual(u64, pd, 0));
        for (pd) |e2| {
            if (e2 == 0) continue;
            n += 1;
            const pt = Phys.of(e2 & paging.PAGE_MASK).toVirt().ptr(*[512]u64);
            if (trimmed) try expect(!std.mem.allEqual(u64, pt, 0));
        }
    }
    return n;
}

fn protOf(r: std.Random) u64 {
    return vmm.protToMapFlags(r.uintLessThan(u8, 8));
}

/// What reprotectUserRange must make of a word.
fn reprotected(w: u64, flags: u64) u64 {
    if (!pte.holdsUserFrame(w)) return w;
    var new = (w & (paging.PAGE_MASK | COW | AD | paging.WRITE_THROUGH | paging.CACHE_DISABLE | (1 << 7))) | flags | P;
    if (w & COW != 0) {
        new &= ~RW;
    } else if (flags & RW != 0 and w & RW == 0 and pmm.frameRefCount(Phys.of(w & paging.PAGE_MASK)) > 1) {
        new = (new & ~RW) | COW;
    }
    return new;
}

const Run = struct {
    spaces: [3]?Space = @splat(null),
    r: std.Random,

    fn step(self: *Run) !void {
        const r = self.r;
        const k = r.uintLessThan(usize, self.spaces.len);
        if (self.spaces[k] == null) {
            self.spaces[k] = try Space.create();
            return;
        }
        const s = &self.spaces[k].?;
        const i = r.uintLessThan(usize, PAGES);
        const va = vaOf(i);
        const w = &s.model[i];
        switch (r.uintLessThan(u8, 20)) {
            // A fault on a page: a new frame with the given bytes.
            0...6 => {
                const flags = protOf(r);
                var bytes: [100]u8 = undefined;
                r.bytes(&bytes);
                const off = r.uintLessThan(usize, 4096 - bytes.len);
                const got = vmm.allocFillAndMapUserPage(s.pml4, va, flags, .{ .src = &bytes, .dst_off = off, .len = bytes.len });
                if (w.* == 0) {
                    const f = try got;
                    w.* = f.raw() | flags | P;
                    refs[f.raw() / PAGE] = 1;
                    const page = f.toVirt().ptr(*[4096]u8);
                    try expect(std.mem.eql(u8, page[off..][0..bytes.len], &bytes));
                    try expect(std.mem.allEqual(u8, page[0..off], 0) and std.mem.allEqual(u8, page[off + bytes.len ..], 0));
                } else if (w.* & P != 0) {
                    try expectEqual(w.* & paging.PAGE_MASK, (try got).raw());
                } else try std.testing.expectError(error.AlreadyMapped, got);
            },
            // The same frame again with other flags, or a different one.
            7 => if (w.* & P != 0) {
                const flags = protOf(r);
                try expectEqual(false, try vmm.installUserPage(s.pml4, va, Phys.of(w.* & paging.PAGE_MASK), flags));
                w.* = (w.* & paging.PAGE_MASK) | flags | P;
                try std.testing.expectError(error.AlreadyMapped, vmm.installUserPage(s.pml4, va, Phys.of(pmm.DEVICE * PAGE), flags));
            },
            // Device memory.
            8 => if (w.* == 0) {
                const phys = Phys.of((pmm.DEVICE + r.uintLessThan(usize, 200)) * PAGE);
                try expect(try vmm.installUserPage(s.pml4, va, phys, paging.USER | RW));
                w.* = phys.raw() | paging.USER | RW | P;
            },
            9 => {
                const got = vmm.unmapUserPage(s.pml4, va);
                try expectEqual(w.* & P != 0, got != null);
                if (got) |f| {
                    release(w.*);
                    pmm.freeFrame(f);
                    w.* = 0;
                }
            },
            // The CPU, and an eviction.
            10, 11 => if (w.* & P != 0) {
                w.* |= if (r.boolean()) AD else paging.ACCESSED;
                vmm.userPtePtr(s.pml4, va).?.* = w.*;
            },
            12, 13 => if (w.* & P != 0) {
                const f = w.* & paging.PAGE_MASK;
                if (f / PAGE >= pmm.DEVICE or pmm.refs[f / PAGE] != 1) return;
                if (r.boolean()) {
                    w.* = f | pte.INFLIGHT_MARK;
                } else {
                    release(w.*);
                    pmm.freeFrame(Phys.of(f));
                    w.* = (r.uintLessThan(u64, 1000) << 12) | pte.SWAPPED_MARK;
                    slots += 1;
                    swap.slots_used += 1;
                }
                vmm.userPtePtr(s.pml4, va).?.* = w.*;
            },
            14, 15 => try self.unmapRange(s),
            16, 17 => {
                const lo, const hi = self.range();
                const flags = if (r.boolean()) protOf(r) else vmm.cacheMapFlags(r.uintLessThan(u8, 8));
                for (&s.model, 0..) |*m, j| {
                    if (vaOf(j) + PAGE > lo and vaOf(j) < hi) m.* = reprotected(m.*, flags);
                }
                vmm.reprotectUserRange(s.pml4, lo, hi, flags);
            },
            18 => try self.fork(s, r.uintLessThan(usize, self.spaces.len)),
            else => if (r.uintLessThan(u8, 4) == 0) {
                s.destroy();
                self.spaces[k] = null;
            },
        }
    }

    /// Not page aligned, from inside one run to inside the same or a later one.
    fn range(self: *Run) struct { usize, usize } {
        const a = self.r.uintLessThan(usize, PAGES);
        const b = if (self.r.boolean()) a - a % PER + self.r.uintLessThan(usize, PER) else self.r.uintLessThan(usize, PAGES);
        const lo = vaOf(@min(a, b));
        const hi = vaOf(@max(a, b)) + PAGE;
        return .{ lo + self.r.uintLessThan(usize, 2) * 0x123, hi - self.r.uintLessThan(usize, 2) * 0x321 };
    }

    fn unmapRange(self: *Run, s: *Space) !void {
        const lo, const hi = self.range();
        // Now and then there is no frame to keep the books in.
        pmm.fail_after = if (self.r.uintLessThan(u8, 4) == 0) 0 else -1;
        const starved = pmm.fail_after == 0;
        var in_flight: usize = 0;
        const before = tlb.flushes;
        const had = pmm.tablesUsed() + pmm.pagesUsed();
        var rc: vmm.Reclaim = .{ .space = @enumFromInt(42) };
        const n = vmm.unmapUserRange(s.pml4, lo, hi, &rc);
        pmm.fail_after = -1;

        var want: usize = 0;
        for (&s.model, 0..) |*m, j| {
            if (vaOf(j) + PAGE <= lo or vaOf(j) >= hi) continue;
            want += @intFromBool(m.* & P != 0);
            if (frameIn(m.*)) |f| {
                // An in-flight frame no CPU can reach goes at once.
                if (m.* & P == 0 and f < pmm.DEVICE) in_flight += 1;
            }
            release(m.*);
            m.* = 0;
        }
        try expectEqual(want, n);
        if (starved and want > 0) {
            // Flushed whole before anything was freed.
            try expect(tlb.flushes > before and tlb.pages == 0 and tlb.space == rc.space);
        } else if (!starved) try expectEqual(before, tlb.flushes);
        rc.flush();
        // One flush of the whole range, asked for with every frame still held.
        try expectEqual(lo & ~@as(usize, PAGE - 1), tlb.start);
        try expectEqual(((hi + PAGE - 1) & ~@as(usize, PAGE - 1)) - tlb.start, tlb.pages * PAGE);
        if (!starved) try expect(tlb.in_use + in_flight >= had);
    }

    fn fork(self: *Run, s: *Space, to: usize) !void {
        if (self.spaces[to] != null) return;
        const before = tlb.flushes;
        pmm.fail_after = if (self.r.boolean()) self.r.uintLessThan(u32, 14) else -1;
        var phys = Phys.of(0);
        const got = vmm.cloneAddressSpace(s.pml4, @enumFromInt(9), &phys);
        pmm.fail_after = -1;
        const pml4 = got orelse {
            if (phys.raw() != 0) vmm.destroyAddressSpace(phys.toVirt().ptr([*]align(4096) u64), phys);
            // Some of the parent's pages are copy-on-write now, no more.
            for (&s.model, 0..) |*m, i| {
                const now = if (vmm.userPtePtr(s.pml4, vaOf(i))) |p| p.* else 0;
                if (now != m.*) try expectEqual((m.* & ~RW) | COW, now);
                m.* = now;
            }
            return;
        };
        var child: Space = .{ .pml4 = pml4, .phys = phys };
        for (&s.model, &child.model) |*m, *c| {
            if (pte.decode(m.*) == .swapped) {
                c.* = m.*;
                slots += 1;
            }
            if (m.* & P == 0) continue;
            const f = (m.* & paging.PAGE_MASK) / PAGE;
            if (f >= pmm.DEVICE) continue;
            if (m.* & RW != 0) m.* = (m.* & ~RW) | COW;
            c.* = m.*;
            refs[f] += 1;
        }
        try expectEqual(before + 1, tlb.flushes);
        try expect(tlb.space == @as(@TypeOf(tlb.space), @enumFromInt(9)) and tlb.pages == 0);
        self.spaces[to] = child;
    }
};

fn kernelHalf() void {
    const k = Phys.of(paging.getKernelPML4Phys()).toVirt().ptr(*[512]u64);
    for (k, 0..) |*e, i| e.* = if (i >= 256) 0xABC000 + i * PAGE * 512 + 3 else 0;
}

test "random operations" {
    kernelHalf();
    for (0..8) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var run: Run = .{ .r = prng.random() };
        for (0..6000) |_| {
            try run.step();
            try check(&run.spaces);
        }
        for (&run.spaces) |*s| if (s.*) |*live| live.destroy();
        try expectEqual(0, pmm.tablesUsed());
        try expectEqual(0, pmm.pagesUsed());
        try expectEqual(0, swap.slots_used);
    }
}

test "a new address space: empty below, the kernel's above" {
    kernelHalf();
    var s = try Space.create();
    const k = Phys.of(paging.getKernelPML4Phys()).toVirt().ptr(*[512]u64);
    for (1..512) |i| try expectEqual(if (i == 256 or i == 258 or i == 259 or i == 511) k[i] else 0, s.pml4[i]);
    try expectEqual(0, vmm.countUserPages(s.pml4));
    try expectEqual(2, pmm.tablesUsed());
    s.destroy();
    try expectEqual(0, pmm.tablesUsed());

    for (0..2) |n| {
        pmm.fail_after = @intCast(n);
        var phys = Phys.of(0);
        try expect(vmm.createAddressSpace(&phys) == null);
        try expectEqual(0, phys.raw());
        try expectEqual(0, pmm.tablesUsed());
    }
    pmm.fail_after = -1;
}

test "unmapping takes out the tables it empties, and only those" {
    var s = try Space.create();
    defer s.destroy();
    const flags = vmm.protToMapFlags(3);
    // Two PTs under one PD, one under another.
    const at = [_]usize{ 0x400000, 0x401000, 0x600000, 0x80000000 };
    for (at) |va| _ = try vmm.allocAndMapUserPage(s.pml4, va, flags);
    try expectEqual(2 + 2 + 3, try countTables(s, true));

    const steps = [_]struct { usize, usize, usize }{
        .{ 0x400000, 0x401000, 7 }, // its PT still holds the next page
        .{ 0x401000, 0x402000, 6 },
        .{ 0x600000, 0x600001, 4 }, // the PD's last
        .{ 0x0, 0x90000000, 4 }, // starts under the window: nothing
        .{ 0x80000000, layout.USER_SPACE_END + 1, 4 }, // ends past it
        .{ 0x80001000, 0x80001000, 4 },
        .{ layout.USER_SPACE_START, layout.USER_SPACE_END, 2 },
    };
    for (steps) |step| {
        var rc: vmm.Reclaim = .{ .space = @enumFromInt(1) };
        const before = pmm.tablesUsed();
        const n = vmm.unmapUserRange(s.pml4, step[0], step[1], &rc);
        // Out of the tree, but not free yet: one more is in use, for the books.
        try expectEqual(before + @intFromBool(n > 0), pmm.tablesUsed());
        rc.flush();
        try expectEqual(step[2], try countTables(s, true));
        try expectEqual(step[2], pmm.tablesUsed());
    }
}

test "a page on swap keeps its table" {
    var s = try Space.create();
    defer s.destroy();
    for ([_]usize{ 0x400000, 0x401000 }) |va| _ = try vmm.allocAndMapUserPage(s.pml4, va, paging.USER);
    const p = vmm.userPtePtr(s.pml4, 0x401000).?;
    pmm.freeFrame(Phys.of(p.* & paging.PAGE_MASK));
    p.* = (5 << 12) | pte.SWAPPED_MARK;
    swap.slots_used += 1;
    var rc: vmm.Reclaim = .{ .space = @enumFromInt(1) };
    try expectEqual(1, vmm.unmapUserRange(s.pml4, 0x400000, 0x401000, &rc));
    rc.flush();
    try expectEqual(p.*, vmm.userPtePtr(s.pml4, 0x401000).?.*);
}

test "more pages than one Reclaim chunk holds" {
    var s = try Space.create();
    defer s.destroy();
    for (0..1200) |i| _ = try vmm.allocAndMapUserPage(s.pml4, 0x40000000 + i * PAGE, paging.USER);
    var rc: vmm.Reclaim = .{ .space = @enumFromInt(1) };
    try expectEqual(1200, vmm.unmapUserRange(s.pml4, 0x40000000, 0x40000000 + 1200 * PAGE, &rc));
    try expectEqual(1200, pmm.pagesUsed());
    rc.flush();
    try expectEqual(0, pmm.pagesUsed());
    try expectEqual(2, pmm.tablesUsed());
}

test "outside the user window" {
    var s = try Space.create();
    defer s.destroy();
    for ([_]usize{ 0, layout.USER_SPACE_START - 1, layout.USER_SPACE_END, 0xFFFFFFFF80000000 }) |va| {
        try std.testing.expectError(error.BadVA, vmm.mapUserPage(s.pml4, va, Phys.of(4096 * PAGE), 0));
        try expect(vmm.userPtePtr(s.pml4, va) == null and vmm.unmapUserPage(s.pml4, va) == null);
    }
    try expectEqual(2, pmm.tablesUsed());
}

test "faults of four threads on the same pages" {
    const THREADS = 4;
    for (0..60) |_| {
        const s = try Space.create();
        var go = std.atomic.Value(u32).init(0);
        const Worker = struct {
            fn run(pml4: [*]align(4096) u64, gate: *std.atomic.Value(u32), out: *[PAGES]u64) void {
                _ = gate.fetchAdd(1, .acq_rel);
                while (gate.load(.acquire) < THREADS) std.atomic.spinLoopHint();
                for (out, 0..) |*o, i| o.* = (vmm.allocAndMapUserPage(pml4, vaOf(i), paging.USER | RW) catch unreachable).raw();
            }
        };
        var seen: [THREADS][PAGES]u64 = undefined;
        var threads: [THREADS]std.Thread = undefined;
        for (&threads, &seen) |*t, *out| t.* = try std.Thread.spawn(.{}, Worker.run, .{ s.pml4, &go, out });
        for (threads) |t| t.join();
        // One frame a page, the same for everyone, and nothing left over.
        for (seen[1..]) |*other| try std.testing.expectEqualSlices(u64, &seen[0], other);
        try expectEqual(PAGES, vmm.countUserPages(s.pml4));
        try expectEqual(PAGES, pmm.pagesUsed());
        try expectEqual(try countTables(s, true), pmm.tablesUsed());
        vmm.destroyAddressSpace(s.pml4, s.phys);
        try expectEqual(0, pmm.tablesUsed() + pmm.pagesUsed());
    }
}

test "fork beside evictions and faults" {
    const s = try Space.create();
    for (0..PAGES) |i| _ = try vmm.allocAndMapUserPage(s.pml4, vaOf(i), paging.USER | RW);
    const Mover = struct {
        /// Takes pages away and brings them back, by CAS and with no lock.
        fn run(pml4: [*]align(4096) u64, stop: *std.atomic.Value(bool)) void {
            var i: usize = 0;
            while (!stop.load(.acquire)) : (i = (i + 7) % PAGES) {
                const p = vmm.userPtePtr(pml4, vaOf(i)).?;
                const w = @atomicLoad(u64, p, .acquire);
                const f = Phys.of(w & paging.PAGE_MASK);
                if (w & P != 0) {
                    if (pmm.frameRefCount(f) != 1) continue;
                    if (@cmpxchgStrong(u64, p, w, (3 << 12) | pte.SWAPPED_MARK, .seq_cst, .seq_cst) != null) continue;
                    _ = @atomicRmw(i64, &swap.slots_used, .Add, 1, .monotonic);
                    pmm.freeFrame(f);
                } else {
                    const new = pmm.allocFrameUser().?;
                    if (@cmpxchgStrong(u64, p, w, new.raw() | paging.USER | RW | P, .seq_cst, .seq_cst) == null) swap.unshare(w) else pmm.freeFrame(new);
                }
            }
        }
    };
    var stop = std.atomic.Value(bool).init(false);
    const mover = try std.Thread.spawn(.{}, Mover.run, .{ s.pml4, &stop });
    for (0..4000) |_| {
        var phys = Phys.of(0);
        const child = vmm.cloneAddressSpace(s.pml4, @enumFromInt(1), &phys).?;
        vmm.destroyAddressSpace(child, phys);
    }
    stop.store(true, .release);
    mover.join();
    // A reference too many leaves a frame behind, one too few frees it twice.
    vmm.destroyAddressSpace(s.pml4, s.phys);
    try expectEqual(0, pmm.tablesUsed() + pmm.pagesUsed());
    try expectEqual(0, swap.slots_used);
}
