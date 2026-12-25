//! Task slots: which are taken, and the memory behind them.
//!
//! A task is known in the kernel by its slot, a small number that every table
//! about tasks is indexed by. There are addresses for MAX_PROCS slots and
//! memory only for as many as have been in use at once: each table is an
//! array in a window of its own in the kernel's half (layout.TASKS_BASE),
//! and `grow` puts frames under all of them, STEP slots at a time. So
//! `procs[slot]` is plain indexing, whatever the number of tasks, and a
//! machine that runs forty pays for forty.
//!
//! What is under a table stays: an entry may be read without a lock after its
//! task has ended (a waker with a stale number, a dump), and finds an unused
//! slot. Slots from `count()` on have no memory: loops end there, and an
//! index is checked against it. NO_PID is past every count.
//!
//! A task's kernel stack and its two page buffers are big and nobody else's,
//! so they come and go: `backStack` maps them when the slot is given to a
//! task, and they stay with the slot for the next one, up to KEEP_STACKS free
//! slots' worth (trim). The addresses are the slot's for good, 64 KB each:
//!
//!     +0      not mapped
//!     +4K     the I/O scratch page   (process.currentIoScratch)
//!     +8K     the copy buffer        (process.currentCopyBuf)
//!     +12K    not mapped: what an overflow runs into
//!     +32K    the stack, KSTACK_SIZE
//!
//! None of this memory is in the physmap: paging.virtToPhys knows no address
//! of it, and a device cannot be pointed at it. DMA goes through the
//! drivers' own buffers.

const std = @import("std");
const config = @import("../config.zig");
const layout = @import("../mm/layout.zig");
const paging = @import("../mm/paging.zig");
const pmm = @import("../mm/pmm.zig");
const tlb = @import("../cpu/mmu/tlb.zig");
const debug = @import("../debug/debug.zig");
const SpinLock = @import("spinlock.zig").SpinLock;
const process = @import("process.zig");
const Phys = @import("../util/addr.zig").Phys;

/// A slot number.
pub const Pid = u16;
/// No task.
pub const NO_PID: Pid = 0xFFFF;

pub const MAX_PROCS: usize = config.MAX_PROCS;
comptime {
    // wait targets, dumps and a few packed words keep a pid in 16 bits
    // beside NO_PID and other values up there (spinlock.NO_TASK_OWNER).
    if (MAX_PROCS > 0x8000) @compileError("tasks: slot numbers must stay below 0x8000");
}

// ── The windows ─────────────────────────────────────────────────────────────

const WINDOW: usize = 1 << 32;

/// The tables by slot. Fresh memory is zeros; what must start otherwise is
/// set in `initSlots`.
pub const Table = enum(u8) {
    stacks,
    pcb,
    /// What the kernel's modules keep about a task outside its PCB (Part).
    record,
    fpu,
    fpu_start,
    stack_shadow,
    spaces,
};

fn elemSize(t: Table) usize {
    return switch (t) {
        .stacks => 0, // backStack's
        .pcb => @sizeOf(process.PCB),
        .record => RECORD.size,
        .fpu => @sizeOf(@import("../cpu/arch/fp.zig").Area),
        .fpu_start => 512,
        .stack_shadow => @import("../debug/kasan.zig").STACK_SHADOW,
        // Two for a slot: execve builds the new address space beside the old.
        .spaces => 2 * @sizeOf(@import("../cpu/mmu/pcid.zig").Entry),
    };
}

/// The parts of a task's record. All of it is one stretch of memory, so a
/// switch or a wake touches a page or two of a task and not one of each
/// module's. A new part: a name here, its type below, and in the module that
/// has it `const x = tasks.Field(.x);`. Those every switch needs come first.
pub const Part = enum {
    sched,
    rq_nodes,
    expected_top,
    wakelat,
    save_trace,
    links,
    pid_act,
    poll_interest,
    deadlines,
    rw_tasks,
    yield_loop,
    group_heads,
    child_heads,
    pid_nodes,
    lock_waits,
    gui_fb,
    witness_held,
    bpf_count,
    prof_other,
};

fn PartType(comptime p: Part) type {
    return switch (p) {
        .sched => @import("sched.zig").Slot,
        .rq_nodes => @import("runqueue.zig").Node,
        .expected_top => usize,
        .wakelat => @import("../debug/wakelat.zig").PerTask,
        .save_trace => @import("../debug/save_trace.zig").Last,
        .links => @import("task_lists.zig").Links,
        .pid_act => @import("../debug/pid_act.zig").Ring,
        .poll_interest => @import("../ipc/fdpoll.zig").Interest,
        .deadlines => @import("deadlines.zig").Node,
        .rw_tasks => @import("spinlock.zig").RwTask,
        .yield_loop => @import("../debug/yield_loop.zig").Slot,
        .group_heads => @import("task_lists.zig").List(.group),
        .child_heads => @import("task_lists.zig").List(.siblings),
        .pid_nodes => @import("pid_nr.zig").Node,
        .lock_waits => ?@import("../fs/locks.zig").Request,
        .gui_fb => paging.GuiFb,
        .witness_held => u32,
        .bpf_count, .prof_other => u64,
    };
}

/// Where each part is in a record, and how big the record is: whole cache
/// lines, so no two tasks share one.
const RECORD = blk: {
    const parts = std.enums.values(Part);
    var at: [parts.len]usize = undefined;
    var end: usize = 0;
    for (parts) |p| {
        const T = PartType(p);
        end = std.mem.alignForward(usize, end, @alignOf(T));
        at[@intFromEnum(p)] = end;
        end += @sizeOf(T);
    }
    break :blk .{ .at = at, .size = std.mem.alignForward(usize, end, 64) };
};

/// Part `p` of the records: `at(slot)`.
pub fn Field(comptime p: Part) type {
    return struct {
        pub inline fn at(slot: usize) *PartType(p) {
            return @ptrFromInt(windowBase(.record) + slot * RECORD.size + RECORD.at[@intFromEnum(p)]);
        }

        /// The slot whose part `x` is.
        pub fn slotOf(x: *const PartType(p)) Pid {
            return @intCast((@intFromPtr(x) - windowBase(.record)) / RECORD.size);
        }
    };
}

/// The slot whose record `addr` is in.
pub fn recordAddr(addr: usize) ?Pid {
    const base = windowBase(.record);
    return if (addr >= base and addr < base + count() * RECORD.size) @intCast((addr - base) / RECORD.size) else null;
}

/// Slots `from`..`to` have just got their memory, all zeros.
fn initSlots(from: usize, to: usize) void {
    for (from..to) |i| {
        process.procs[i] = .{ .tgid = @intCast(i) };
        @import("sched.zig").initSlot(i);
        @import("task_lists.zig").initSlot(i);
        @import("spinlock.zig").initSlot(i);
        @import("deadlines.zig").initSlot(i);
        @import("runqueue.zig").initSlot(i);
        @import("pid_nr.zig").initSlot(i);
        @import("../fs/locks.zig").initSlot(i);
        @import("../cpu/arch/fp.zig").resetExtended(i);
        @import("../debug/pid_act.zig").initSlot(i);
        @import("../debug/save_trace.zig").initSlot(i);
        @import("../debug/yield_loop.zig").initSlot(i);
    }
}

pub fn windowBase(t: Table) usize {
    return layout.TASKS_BASE + @as(usize, @intFromEnum(t)) * WINDOW;
}

/// Table `t` as the array it is. An element past count() must not be touched.
pub fn slotArray(comptime t: Table, comptime T: type) *[MAX_PROCS]T {
    comptime {
        if (@sizeOf(T) * MAX_PROCS > WINDOW) @compileError("tasks: a table outgrows its window");
    }
    return @ptrFromInt(windowBase(t));
}

comptime {
    const windows = @typeInfo(Table).@"enum".fields.len;
    if (windows * WINDOW > layout.TASKS_SIZE) @compileError("tasks: too many tables for TASKS_SIZE");
}

// ── Memory under them ───────────────────────────────────────────────────────

const PRESENT = paging.PRESENT;
const RW = paging.READ_WRITE;
/// Kernel data, the same in every address space, never executed.
const LEAF: u64 = PRESENT | RW | (1 << 8) | paging.NX;

/// Slots that get their memory together.
const STEP: usize = 16;

/// Guards the page tables of the windows, `counted` going up, and the two
/// maps below. Taken with interrupts off; pmm's locks are taken under it.
var lock: SpinLock = .{};
/// (a) Slots with memory. Only grows.
var counted: usize = 0;

const WORDS = MAX_PROCS / 64;
/// (p:lock) Slots a task has.
var taken: [WORDS]u64 = @splat(0);
/// (p:lock) Slots with a stack mapped.
var stacked: [WORDS]u64 = @splat(0);
/// (a, p:lock to change) How many bits each of them has.
var in_use: u32 = 0;
var stacks_mapped: u32 = 0;
/// (p:lock) No free slot below this one.
var lowest: usize = 0;
/// Most tasks at once here: what a quarter of the memory holds (init).
var limit: u32 = 0;
/// `task_first=N` on the command line: all but the first two tasks (slots 0
/// and 1 have meanings) are put in slots from N up, as if N were running. For
/// tests: everything then runs with slot numbers past a byte.
var floor: usize = 0;
const FLOOR_MAX: u32 = 4096;

/// Slots that have memory: loops over slots end here, and a number is a slot
/// if it is below.
pub inline fn count() usize {
    return @atomicLoad(usize, &counted, .acquire);
}

/// Tasks there are now, and the most there may be.
pub fn inUse() u32 {
    return @atomicLoad(u32, &in_use, .monotonic);
}
pub fn maxTasks() u32 {
    return limit;
}
pub fn stacksMapped() u32 {
    return @atomicLoad(u32, &stacks_mapped, .monotonic);
}

inline fn bitOf(slot: usize) u64 {
    return @as(u64, 1) << @intCast(slot & 63);
}
inline fn has(map: *const [WORDS]u64, slot: usize) bool {
    return @atomicLoad(u64, &map[slot >> 6], .monotonic) & bitOf(slot) != 0;
}
inline fn put(map: *[WORDS]u64, slot: usize, on: bool) void {
    const w = map[slot >> 6];
    @atomicStore(u64, &map[slot >> 6], if (on) w | bitOf(slot) else w & ~bitOf(slot), .monotonic);
}

/// The PTE of `va`, whose tables are made on the way if `make`. Under `lock`.
fn pteOf(va: usize, make: bool) ?*volatile u64 {
    var table: [*]volatile u64 = @ptrFromInt(paging.physToVirt(paging.getKernelPML4Phys()));
    var shift: u6 = 39;
    while (shift > 12) : (shift -= 9) {
        const e = &table[(va >> shift) & 0x1FF];
        if (e.* & PRESENT == 0) {
            if (!make) return null;
            const frame = zeroedFrame() orelse return null;
            e.* = frame.raw() | PRESENT | RW;
        }
        table = @ptrFromInt(paging.physToVirt(e.* & paging.PAGE_MASK));
    }
    return &table[(va >> 12) & 0x1FF];
}

fn zeroedFrame() ?Phys {
    const frame = pmm.allocFrame() orelse return null;
    @memset(frame.toVirt().ptr([*]u8)[0..4096], 0);
    return frame;
}

/// A frame at every page of [from, to) that has none. An address that had
/// none is in no TLB, so nothing is flushed.
fn mapSpan(from: usize, to: usize) bool {
    var va = from & ~@as(usize, 0xFFF);
    while (va < to) : (va += 4096) {
        const pte = pteOf(va, true) orelse return false;
        if (pte.* & PRESENT != 0) continue;
        const frame = zeroedFrame() orelse return false;
        pte.* = frame.raw() | LEAF;
    }
    return true;
}

/// Memory for the slots up to `to` in every table. Out of frames, what was
/// mapped stays for the next try, and the count is as it was. Under `lock`.
fn growTo(to: usize) bool {
    const from = counted;
    const end = @min(std.mem.alignForward(usize, to, STEP), MAX_PROCS);
    if (end <= from) return true;
    for (std.enums.values(Table)) |t| {
        const size = elemSize(t);
        if (size == 0) continue;
        const base = windowBase(t);
        if (!mapSpan(base + from * size, base + end * size)) return false;
    }
    initSlots(from, end);
    @atomicStore(usize, &counted, end, .release);
    return true;
}

/// Bytes a slot takes for good, and with its stack.
pub fn bytesPerSlot() usize {
    var n: usize = 0;
    for (std.enums.values(Table)) |t| n += elemSize(t);
    return n;
}

/// Once, at boot: after pmm and paging, before the first process (whose
/// address space takes over the kernel's PML4 entries) and the first task.
pub fn init() void {
    const frames = pmm.managedFrameCount();
    // Its slot, its stack, and as much again for a small program's own pages
    // and tables.
    const each = 2 * (bytesPerSlot() + STACK_PAGES * 4096) / 4096;
    limit = @intCast(std.math.clamp(frames / 4 / each, 128, MAX_PROCS));
    const f = lock.acquireIrqSave();
    const ok = growTo(STEP);
    lock.releaseIrqRestore(f);
    if (!ok) @panic("tasks: no memory for the first task slots");
    if (@import("../boot/cmdline.zig").valueU32("task_first")) |n| floor = @min(n, FLOOR_MAX);
    pmm.registerReclaim(reclaim);
    debug.klog("[tasks] up to {d} at once ({d} slots have addresses), {d} KB a slot, {d} KB with its stack\n", .{
        limit, MAX_PROCS, bytesPerSlot() / 1024, (bytesPerSlot() + STACK_PAGES * 4096) / 1024,
    });
    if (floor != 0) debug.klog("[tasks] slots from {d} up\n", .{floor});
}

// ── Taking and giving back a slot ───────────────────────────────────────────

/// A free slot for a new task, the lowest there is, with its stack mapped;
/// the caller's alone until it goes back with `release`. Null when there are
/// too many tasks or no memory for one more.
pub fn claim() ?Pid {
    const slot = blk: {
        const f = lock.acquireIrqSave();
        defer lock.releaseIrqRestore(f);
        if (in_use >= limit) return null;
        var i = if (lowest < 2) lowest else @max(lowest, floor);
        while (true) : (i += 1) {
            if (i >= MAX_PROCS) return null;
            if (i >= counted and !growTo(i + 1)) return null;
            const word = ~taken[i >> 6] & (@as(u64, std.math.maxInt(u64)) << @intCast(i & 63));
            if (word == 0) {
                i |= 63;
                continue;
            }
            i = (i & ~@as(usize, 63)) + @ctz(word);
            if (i >= counted) {
                i -= 1; // the same one, with memory
                continue;
            }
            // A task that tore itself down gives its slot back before its
            // last schedule() leaves the stack, and that switch clears
            // on_cpu. Nothing sets it on a free slot.
            if (!@atomicLoad(bool, &process.procs[i].on_cpu, .acquire)) break;
        }
        put(&taken, i, true);
        @atomicStore(u32, &in_use, in_use + 1, .monotonic);
        if (i == lowest) lowest = i + 1;
        break :blk i;
    };
    if (!backStack(slot)) {
        release(slot);
        return null;
    }
    return @intCast(slot);
}

/// The slot is free for another task: its state is .unused, and nothing names
/// it any more.
pub fn release(slot: usize) void {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    if (!has(&taken, slot)) @panic("tasks: a free slot given back");
    put(&taken, slot, false);
    @atomicStore(u32, &in_use, in_use - 1, .monotonic);
    if (slot < lowest) lowest = slot;
}

/// The slots taken now, lowest first. No lock: a slot taken or given back
/// meanwhile may be seen or not, so the caller looks at its state, as with
/// any slot it does not hold.
pub fn live() Live {
    return .{ .end = count() };
}

pub const Live = struct {
    end: usize,
    word: u64 = 0,
    next_word: usize = 0,

    pub fn next(self: *Live) ?usize {
        while (self.word == 0) {
            if (self.next_word * 64 >= self.end) return null;
            self.word = @atomicLoad(u64, &taken[self.next_word], .acquire);
            self.next_word += 1;
        }
        const slot = (self.next_word - 1) * 64 + @ctz(self.word);
        self.word &= self.word - 1;
        return if (slot < self.end) slot else null;
    }
};

// ── Stacks ──────────────────────────────────────────────────────────────────

const STACK_BASE = windowBase(.stacks);
pub const STACK_STRIDE: usize = config.KSTACK_SLOT_SIZE;
const SCRATCH_AT: usize = 0x1000;
const COPY_BUF_AT: usize = 0x2000;
const STACK_PAGES: usize = 2 + config.KSTACK_SIZE / 4096;
comptime {
    if (COPY_BUF_AT + 2 * 4096 > config.KSTACK_GUARD_SIZE) @compileError("tasks: no unmapped page under the kernel stack");
}

/// Free slots that keep their stack.
const KEEP_STACKS: u32 = 32;

pub fn stackTop(slot: usize) usize {
    return STACK_BASE + (slot + 1) * STACK_STRIDE;
}
pub fn scratchOf(slot: usize) *[4096]u8 {
    return @ptrFromInt(STACK_BASE + slot * STACK_STRIDE + SCRATCH_AT);
}
pub fn copyBufOf(slot: usize) *[4096]u8 {
    return @ptrFromInt(STACK_BASE + slot * STACK_STRIDE + COPY_BUF_AT);
}

/// The slot whose stack window `addr` is in, and how far into it.
pub const StackAddr = struct { slot: usize, off: usize };
pub fn stackAddr(addr: usize) ?StackAddr {
    if (addr < STACK_BASE or addr >= STACK_BASE + MAX_PROCS * STACK_STRIDE) return null;
    return .{ .slot = (addr - STACK_BASE) / STACK_STRIDE, .off = (addr - STACK_BASE) % STACK_STRIDE };
}

/// `slot`'s i-th stack page.
fn stackPage(slot: usize, i: usize) usize {
    const base = STACK_BASE + slot * STACK_STRIDE;
    return switch (i) {
        0 => base + SCRATCH_AT,
        1 => base + COPY_BUF_AT,
        else => base + config.KSTACK_GUARD_SIZE + (i - 2) * 4096,
    };
}

/// A stack under `slot`, which the caller holds. The one its last task had
/// is there still, mostly.
fn backStack(slot: usize) bool {
    if (has(&stacked, slot)) return true;
    // The frames first: `lock` is held for the tables only.
    var frames: [STACK_PAGES]Phys = undefined;
    for (&frames, 0..) |*fr, i| {
        fr.* = zeroedFrame() orelse {
            for (frames[0..i]) |back| pmm.freeFrame(back);
            return false;
        };
    }
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    for (frames, 0..) |fr, i| {
        const pte = pteOf(stackPage(slot, i), true) orelse {
            // Never used, so in no TLB.
            for (0..i) |k| pteOf(stackPage(slot, k), false).?.* = 0;
            for (frames) |back| pmm.freeFrame(back);
            return false;
        };
        pte.* = fr.raw() | LEAF;
    }
    put(&stacked, slot, true);
    @atomicStore(u32, &stacks_mapped, stacks_mapped + 1, .monotonic);
    return true;
}

/// Give back the stacks of free slots past `keep` of them, highest slots
/// first; returns the frames freed. Flushes every CPU: no spinlock may be
/// held.
pub fn trim(keep: u32) u32 {
    const BATCH = 16;
    var freed: u32 = 0;
    while (true) {
        var slots: [BATCH]usize = undefined;
        var n: usize = 0;
        {
            // Taken for the time it takes: nobody claims a slot whose stack
            // is going.
            const f = lock.acquireIrqSave();
            defer lock.releaseIrqRestore(f);
            var spare = stacks_mapped -| in_use;
            var i = counted;
            while (i > 0 and spare > keep and n < BATCH) {
                i -= 1;
                if (stacked[i >> 6] & ~taken[i >> 6] == 0) {
                    i &= ~@as(usize, 63);
                    continue;
                }
                if (has(&taken, i) or !has(&stacked, i)) continue;
                if (@atomicLoad(bool, &process.procs[i].on_cpu, .acquire)) continue;
                put(&taken, i, true);
                @atomicStore(u32, &in_use, in_use + 1, .monotonic);
                slots[n] = i;
                n += 1;
                spare -= 1;
            }
        }
        if (n == 0) return freed;
        var frames: [BATCH * STACK_PAGES]Phys = undefined;
        var nf: usize = 0;
        {
            const f = lock.acquireIrqSave();
            defer lock.releaseIrqRestore(f);
            for (slots[0..n]) |s| {
                for (0..STACK_PAGES) |i| {
                    const pte = pteOf(stackPage(s, i), false).?;
                    frames[nf] = Phys.of(pte.* & paging.PAGE_MASK);
                    nf += 1;
                    pte.* = 0;
                }
                put(&stacked, s, false);
                @atomicStore(u32, &stacks_mapped, stacks_mapped - 1, .monotonic);
            }
        }
        // Then the TLBs, then the frames: until the flush a stale entry
        // still leads to them.
        for (slots[0..n]) |s| tlb.flushRange(.kernel, STACK_BASE + s * STACK_STRIDE, STACK_STRIDE / 4096);
        for (frames[0..nf]) |fr| pmm.freeFrame(fr);
        for (slots[0..n]) |s| release(s);
        freed += @intCast(nf);
        if (n < BATCH) return freed;
    }
}

/// From a kernel thread, now and then.
pub fn trimSome() void {
    if (stacksMapped() -| inUse() > KEEP_STACKS) _ = trim(KEEP_STACKS);
}

/// pmm's hook: memory has run out.
fn reclaim(_: u32) u32 {
    return trim(0);
}
