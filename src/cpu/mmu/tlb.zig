// TLB invalidation on every CPU that may hold a translation.
//
// INVLPG and a CR3 load act on the executing CPU only; any other CPU may go
// on using a removed or changed translation, with no fault and no time
// bound. So a change is told to the CPUs that may hold it, and what the old
// translation named is freed only once they all have let go of it --
// vmm.Reclaim and vmalloc's purge keep that order for their callers.
//
// Who: for the kernel half, every CPU online; for an address space, the
// CPUs that have it loaded (pcid.zig: the others catch up at their next
// load). A space only this CPU runs costs no message.
//
// How: an xcall, unless the hypervisor does it. Hyper-V's flush hypercalls
// take an address space's flush off the guest's hands; under KVM a vCPU
// its host has preempted is flagged for the host to flush before it runs
// again, and the messages to the others leave in one hypercall
// (apic.sendIpiMany).
//
// What: up to range_max_pages pages one INVLPG each, else everything: a
// CR3 reload for a space, every entry globals included for the kernel. A
// kernel range has to be mapped global, since INVLPG drops a global entry
// under every PCID and a non-global one only under the current PCID.

const std = @import("std");
const smp = @import("../smp.zig");
const xcall = @import("../xcall.zig");
const cpuset = @import("../cpuset.zig");
const CpuSet = cpuset.CpuSet;
const pcid = @import("pcid.zig");
const protect = @import("../arch/protect.zig");
const cr = @import("../arch/cr.zig");
const hyperv = @import("../../virt/hyperv.zig");
const kvm = @import("../../virt/kvm.zig");
const apic = @import("../../irq/apic.zig");
const debug = @import("../../debug/debug.zig");
const logfmt = @import("../../util/logfmt.zig");
const perf = @import("../../debug/perf.zig");

pub const Target = union(enum) {
    /// The kernel half: every CPU online, global entries included.
    kernel,
    /// An address space: the CPUs that have it loaded.
    space: pcid.Space,
};

/// Ranges up to this many pages go page by page. selfTest measures it.
pub var range_max_pages: u32 = 32;
const RANGE_MAX_FLOOR: u32 = 8;
const RANGE_MAX_CEIL: u32 = 128;

/// The hypervisor paths, each one switchable for A/B runs.
pub var use_hyperv: bool = true;
pub var use_kvm_preempted: bool = true;
/// Global flushes by INVPCID type 2 instead of CR4.PGE off and on: selfTest
/// sets it when type 2 worked and was the faster.
var global_by_invpcid: bool = false;
/// A kernel range page by page: INVLPG must drop a global entry under
/// every PCID. selfTest clears it if it saw otherwise.
var kernel_by_invlpg: bool = true;

/// A flush that took longer is logged.
const SLOW_US: u64 = 1000;
const SLOW_LINES_MAX: u32 = 64;

const Request = struct {
    x: xcall.Request = .{ .func = &run },
    target: Target,
    /// The space's id and the generation this flush brings it to.
    id: u64 = 0,
    gen: u64 = 0,
    start: u64 = 0,
    /// 0: everything.
    pages: u32 = 0,

    fn run(x: *xcall.Request) void {
        const self: *Request = @fieldParentPtr("x", x);
        self.here();
    }

    /// This CPU's part. Interrupts off.
    fn here(self: *const Request) void {
        switch (self.target) {
            .kernel => if (self.pages == 0) flushGlobalHere() else pcid.invlpgRange(self.start, self.pages),
            .space => |s| pcid.flushLoaded(s, self.id, self.gen, self.start, self.pages),
        }
    }
};

pub const Stats = struct {
    kernel_pages: u64 = 0,
    kernel_all: u64 = 0,
    space_pages: u64 = 0,
    space_all: u64 = 0,
    /// No other CPU held it.
    local_only: u64 = 0,
    /// Done by Hyper-V's hypercall, and the time spent in it; refused by
    /// it (then by xcall).
    hypercall: u64 = 0,
    hypercall_us: u64 = 0,
    hypercall_max_us: u64 = 0,
    hypercall_refused: u64 = 0,
    /// Targets KVM's host flushes before they run again.
    host_flushed: u64 = 0,
    /// Flushes that needed an xcall, and their targets.
    xcalls: u64 = 0,
    xcall_targets: u64 = 0,
    slow: u64 = 0,
    worst_us: u64 = 0,
};
/// (a) all fields
pub var stats: Stats = .{};
var slow_lines: u32 = 0; // (a)

fn bump(field: *u64, n: u64) void {
    _ = @atomicRmw(u64, field, .Add, n, .monotonic);
}

/// One page of `t` changed.
pub fn flushPage(t: Target, va: u64) void {
    if (va & 0xFFF != 0) debug.kwarn(@src(), "tlb.flushPage va=0x{X} not page-aligned", .{va});
    flush(t, va, 1);
}

/// `pages` pages of `t` from page-aligned `start` changed.
pub fn flushRange(t: Target, start: u64, pages: usize) void {
    if (pages != 0) flush(t, start, pages);
}

/// Everything of `t` changed.
pub fn flushAll(t: Target) void {
    flush(t, 0, 0);
}

/// n == 0: everything. Returns once no CPU can use what changed.
fn flush(t: Target, start: u64, n: usize) void {
    const flags = saveAndDisable();
    defer restore(flags);
    const me = smp.myCpuId();
    if (me >= smp.MAX_CPUS) @panic("tlb: this CPU's id is past MAX_CPUS");

    const page_by_page = n != 0 and n <= range_max_pages and (t != .kernel or kernel_by_invlpg);
    var req: Request = .{
        .target = t,
        .start = start & ~@as(u64, 0xFFF),
        .pages = if (page_by_page) @intCast(n) else 0,
    };
    var targets: CpuSet = switch (t) {
        .kernel => cpuset.online(),
        .space => |s| if (s == .none) cpuset.online() else blk: {
            // The caller's page-table writes come before the bump; the
            // bump before reading who has the space (pcid.zig).
            req.id = pcid.idOf(s);
            req.gen = pcid.bumpGen(s);
            break :blk pcid.activeSet(s);
        },
    };
    targets.remove(me);
    switch (t) {
        .kernel => bump(if (req.pages == 0) &stats.kernel_all else &stats.kernel_pages, 1),
        .space => bump(if (req.pages == 0) &stats.space_all else &stats.space_pages, 1),
    }
    if (targets.isEmpty()) {
        req.here();
        bump(&stats.local_only, 1);
        return;
    }

    const t0 = perf.rdtsc();
    var remote = targets;
    if (use_hyperv and hyperv.hasHypercalls()) switch (t) {
        // Kernel flushes stay on IPIs: a hypercall flush of global entries
        // is not something Linux relies on either.
        .kernel => {},
        .space => |s| {
            const root = pcid.rootOf(s);
            if (s != .none and root != 0) {
                const h0 = perf.rdtsc();
                if (hyperv.flushSpace(me, root, remote, req.start, req.pages)) {
                    remote = .{};
                    const hus = xcall.cyclesToUs(perf.rdtsc() -% h0);
                    bump(&stats.hypercall, 1);
                    bump(&stats.hypercall_us, hus);
                    _ = @atomicRmw(u64, &stats.hypercall_max_us, .Max, hus, .monotonic);
                } else bump(&stats.hypercall_refused, 1);
            }
        },
    };
    if (!remote.isEmpty() and use_kvm_preempted) {
        const host = kvm.flushPreempted(remote);
        remote = remote.without(host);
        bump(&stats.host_flushed, host.count());
    }
    if (remote.isEmpty()) {
        req.here();
    } else {
        bump(&stats.xcalls, 1);
        bump(&stats.xcall_targets, remote.count());
        xcall.start(&req.x, remote, me);
        req.here();
        _ = xcall.finish(&req.x, me);
    }

    const us = xcall.cyclesToUs(perf.rdtsc() -% t0);
    _ = @atomicRmw(u64, &stats.worst_us, .Max, us, .monotonic);
    if (us > SLOW_US) {
        bump(&stats.slow, 1);
        if (@atomicRmw(u32, &slow_lines, .Add, 1, .monotonic) < SLOW_LINES_MAX) {
            debug.klog("[tlb] cpu{d}: {s} {d} pages to cpus 0x{X} (xcall 0x{X}) took {d} us\n", .{
                me,                                   if (t == .kernel) "kernel" else "space",
                req.pages,                            targets.bits,
                remote.bits,                          us,
            });
        }
    }
}

/// Every entry of this CPU, globals included.
fn flushGlobalHere() void {
    if (global_by_invpcid) pcid.invpcid(.all_with_globals, 0, 0) else cr.flushTlbGlobal();
}

fn saveAndDisable() u64 {
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
        :
        : .{ .memory = true });
    return flags;
}

fn restore(flags: u64) void {
    if (flags & cr.rflags.IF != 0) asm volatile ("sti" ::: .{ .memory = true });
}

// ---------------------------------------------------------------------------
// Boot self-test, on the boot CPU before the others start: what INVLPG and
// INVPCID really drop on this machine (an L2 guest under nested
// virtualization once lost type-0 invalidations), the cheaper of the two
// global flushes, and range_max_pages.
// ---------------------------------------------------------------------------

const vmalloc = @import("../../mm/vmalloc.zig");
const pmm = @import("../../mm/pmm.zig");

const PTE_PHYS: u64 = 0x000F_FFFF_FFFF_F000;
const PTE_GLOBAL: u64 = 1 << 8;
const MARK_A: u64 = 0xA11CE_A11CE_A11CE;
const MARK_B: u64 = 0xB0B_B0B_B0B_B0B;

/// The working set the range measurement refills, in pages.
const BENCH_PAGES: u32 = 256;
const BENCH_REPS: u32 = 5;
const BENCH_N = [_]u32{ 1, 2, 4, 8, 16, 24, 32, 48, 64, 96, 128 };

pub fn selfTest() void {
    const flags = saveAndDisable();
    defer restore(flags);
    if (!protect.pcid_supported) {
        debug.klog("[tlb] self-test: no PCIDs, nothing to test; range_max_pages={d}\n", .{range_max_pages});
        return;
    }
    // A failed check turns its fast path off: an INVLPG that leaves the
    // entry makes every flush a whole one.
    if (invalidationTest()) benchRange() else range_max_pages = 0;
    benchGlobal();
}

const Seen = enum { fresh, stale };

/// One check on a non-global mapping of `va`, A then B: fill an entry under
/// PCID `fill`, change the PTE to B, run `drop`, look under `fill` again.
fn seenAfter(pte: *volatile u64, va: u64, a: u64, b: u64, root: u64, cur: u64, fill: u16, comptime drop: anytype) Seen {
    const p: *volatile u64 = @ptrFromInt(va);
    pte.* = a;
    pcid.invlpgRange(va, 1);
    cr.cr3.write(root | fill); // flush `fill`, load it
    _ = p.*;
    cr.cr3.write(root | cur | cr.cr3.NOFLUSH);
    pte.* = b;
    drop.run(va, fill);
    cr.cr3.write(root | fill | cr.cr3.NOFLUSH);
    const v = p.*;
    cr.cr3.write(root | cur | cr.cr3.NOFLUSH);
    return if (v == MARK_A) .stale else .fresh;
}

const DropNothing = struct {
    fn run(_: u64, _: u16) void {}
};
/// INVLPG under the loaded PCID, for an entry made under another.
const DropInvlpg = struct {
    fn run(va: u64, _: u16) void {
        pcid.invlpgRange(va, 1);
    }
};
fn DropInvpcid(comptime ty: pcid.InvpcidType) type {
    return struct {
        fn run(va: u64, p: u16) void {
            pcid.invpcid(ty, p, va);
        }
    };
}

/// False if INVLPG left an entry of the loaded PCID: then no flush may go
/// page by page.
fn invalidationTest() bool {
    const region = vmalloc.alloc(2 * 4096) orelse return true;
    defer vmalloc.free(region);
    const va = std.mem.alignForward(u64, @intFromPtr(region), 4096);
    const pte = vmalloc.pteOf(va) orelse return true;
    const frame_b = pmm.allocFrame() orelse return true;
    defer pmm.freeFrame(frame_b);

    const orig = pte.*;
    const frame_a = orig & PTE_PHYS;
    @as(*volatile u64, @ptrFromInt(@import("../../util/addr.zig").Phys.of(frame_a).toVirt().raw())).* = MARK_A;
    @as(*volatile u64, @ptrFromInt(frame_b.toVirt().raw())).* = MARK_B;
    // The same page non-global (a process's) and global (the kernel's).
    const a = orig & ~PTE_GLOBAL;
    const b = (orig & ~(PTE_PHYS | PTE_GLOBAL)) | frame_b.raw();
    const a_g = a | PTE_GLOBAL;
    const b_g = b | PTE_GLOBAL;
    const cr3 = cr.cr3.read();
    const root = cr3 & ~cr.cr3.PCID_MASK;
    const cur = cr3 & cr.cr3.PCID_MASK;
    const T = pcid.TEST_PCID;

    // Controls: an entry made under an idle PCID outlives the PTE change.
    // Where it does not, a "fresh" on that line proves nothing.
    const kept = seenAfter(pte, va, a, b, root, cur, T, DropNothing);
    const kept_g = seenAfter(pte, va, a_g, b_g, root, cur, T, DropNothing);
    // INVLPG on the loaded PCID.
    const p: *volatile u64 = @ptrFromInt(va);
    pte.* = a;
    pcid.invlpgRange(va, 1);
    _ = p.*;
    pte.* = b;
    pcid.invlpgRange(va, 1);
    const invlpg_ok = p.* == MARK_B;
    // INVLPG under the loaded PCID of a global entry made under another:
    // what a kernel range flush relies on.
    const invlpg_g = seenAfter(pte, va, a_g, b_g, root, cur, T, DropInvlpg);

    var t0: Seen = .fresh;
    var t1: Seen = .fresh;
    var t2: Seen = .fresh;
    var t2_g: Seen = .fresh;
    if (protect.invpcid_supported) {
        t0 = seenAfter(pte, va, a, b, root, cur, T, DropInvpcid(.address));
        t1 = seenAfter(pte, va, a, b, root, cur, T, DropInvpcid(.single_context));
        t2 = seenAfter(pte, va, a, b, root, cur, T, DropInvpcid(.all_with_globals));
        t2_g = seenAfter(pte, va, a_g, b_g, root, cur, T, DropInvpcid(.all_with_globals));
    }

    // Back as it was, and nothing left under the test PCID nor as a global
    // entry (an INVLPG that failed above may have left one on frame_b).
    pte.* = orig;
    pcid.invlpgRange(va, 1);
    cr.cr3.write(root | T);
    cr.cr3.write(root | cur | cr.cr3.NOFLUSH);
    cr.flushTlbGlobal();

    if (kept_g == .stale and invlpg_g == .stale) kernel_by_invlpg = false;
    global_ok = protect.invpcid_supported and kept == .stale and kept_g == .stale and
        t2 == .fresh and t2_g == .fresh;
    debug.klog("[tlb] self-test: idle PCID keeps entries={s}/global {s}; invlpg={s}, of a global made under another PCID={s}; invpcid addr={s} context={s} all={s}/global {s}\n", .{
        if (kept == .stale) "yes" else "NO",  if (kept_g == .stale) "yes" else "NO",
        if (invlpg_ok) "ok" else "STALE",     if (invlpg_g == .fresh) "ok" else "STALE",
        word(t0),                             word(t1),
        word(t2),                             word(t2_g),
    });
    if (!invlpg_ok) debug.kwarn(@src(), "tlb: INVLPG left a stale entry; every flush is a whole one", .{});
    if (!kernel_by_invlpg) debug.kwarn(@src(), "tlb: INVLPG left a global entry made under another PCID; kernel ranges flush everything", .{});
    return invlpg_ok;
}

/// INVPCID type 2 did drop an idle PCID's entry.
var global_ok: bool = false;

fn word(s: Seen) []const u8 {
    if (!protect.invpcid_supported) return "-";
    return if (s == .fresh) "ok" else "STALE";
}

/// CR4.PGE off/on against INVPCID type 2: the same effect, an exit or not
/// depending on the hypervisor.
fn benchGlobal() void {
    const N = 64;
    var t = perf.rdtsc();
    for (0..N) |_| cr.flushTlbGlobal();
    const pge = (perf.rdtsc() -% t) / N;
    var inv: u64 = 0;
    if (global_ok) {
        t = perf.rdtsc();
        for (0..N) |_| pcid.invpcid(.all_with_globals, 0, 0);
        inv = (perf.rdtsc() -% t) / N;
        global_by_invpcid = inv < pge;
    }
    debug.klog("[tlb] global flush: cr4.pge {d} cycles, invpcid type 2 {d}{s} -> {s}\n", .{
        pge,                                    inv,
        if (global_ok) "" else " (not used)",   if (global_by_invpcid) "invpcid" else "cr4.pge",
    });
}

/// Page by page against all of it: after dropping N pages of a working set
/// of BENCH_PAGES, refilling it costs N misses; after a CR3 reload, all of
/// them. range_max_pages is the largest N still cheaper, within bounds.
/// The refill chases pointers through the pages in a scrambled order, so
/// each miss waits for the one before, as in code that follows pointers.
fn benchRange() void {
    const region = vmalloc.alloc(@as(usize, BENCH_PAGES + 1) * 4096) orelse return;
    defer vmalloc.free(region);
    const base = std.mem.alignForward(u64, @intFromPtr(region), 4096);
    // Non-global for the measurement, as a process's pages are.
    for (0..BENCH_PAGES) |i| {
        const pte = vmalloc.pteOf(base + i * 4096) orelse return;
        pte.* &= ~PTE_GLOBAL;
    }
    // Page order(i) points at page order(i + 1); 97 is prime to 256.
    for (0..BENCH_PAGES) |i| {
        const from = (i * 97) % BENCH_PAGES;
        const to = ((i + 1) * 97) % BENCH_PAGES;
        @as(*volatile u64, @ptrFromInt(base + from * 4096)).* = base + to * 4096;
    }
    defer {
        for (0..BENCH_PAGES) |i| {
            if (vmalloc.pteOf(base + i * 4096)) |pte| pte.* |= PTE_GLOBAL;
            pcid.invlpgRange(base + i * 4096, 1);
        }
    }
    pcid.invlpgRange(base, BENCH_PAGES);

    var whole: u64 = std.math.maxInt(u64);
    var part = [_]u64{std.math.maxInt(u64)} ** BENCH_N.len;
    for (0..BENCH_REPS) |_| {
        touch(base);
        var t = perf.rdtsc();
        cr.flushTlb();
        touch(base);
        whole = @min(whole, perf.rdtsc() -% t);
        for (BENCH_N, 0..) |n, k| {
            touch(base);
            t = perf.rdtsc();
            pcid.invlpgRange(base, n);
            touch(base);
            part[k] = @min(part[k], perf.rdtsc() -% t);
        }
    }
    var best: u32 = RANGE_MAX_FLOOR;
    for (BENCH_N, 0..) |n, k| {
        if (part[k] < whole) best = @max(best, n);
    }
    range_max_pages = @min(best, RANGE_MAX_CEIL);
    debug.klog("[tlb] range ceiling: reload+refill of {d} pages {d} cycles; invlpg N+refill:", .{ BENCH_PAGES, whole });
    for (BENCH_N, 0..) |n, k| debug.klog(" {d}:{d}", .{ n, part[k] });
    debug.klog(" -> range_max_pages={d}\n", .{range_max_pages});
}

fn touch(base: u64) void {
    var p: u64 = base;
    for (0..BENCH_PAGES) |_| p = @as(*volatile u64, @ptrFromInt(p)).*;
}

/// One line for a log or /proc: what the flushes cost and how they went.
pub fn render(buf: []u8) []const u8 {
    const s = stats;
    const x = xcall.stats;
    return logfmt.bufPrint(buf, "tlb: kernel {d} pages/{d} all, space {d} pages/{d} all; local only {d}; hypercall {d} in {d} us, max {d} (refused {d}); host-flushed {d}; xcalls {d} to {d} cpus, answered by ipi {d} poll {d}, gone {d}, silent {d}; wait {d} us total, {d} max; slow {d}, worst {d} us; pv ipi {d} in {d} calls; range_max {d}\n", .{
        s.kernel_pages,     s.kernel_all,   s.space_pages,       s.space_all,    s.local_only,
        s.hypercall,        s.hypercall_us, s.hypercall_max_us,  s.hypercall_refused,
        s.host_flushed,     s.xcalls,       s.xcall_targets,     x.by_ipi,       x.by_poll,
        x.gone,             x.silent,       x.wait_us,           x.wait_max_us,  s.slow,
        s.worst_us,         apic.pv_ipis,   apic.pv_ipi_calls,   range_max_pages,
    }) catch buf[0..0];
}
