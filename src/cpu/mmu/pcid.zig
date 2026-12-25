// Address spaces as the TLB sees them: the PCID one has on each CPU, the
// CPUs that have it loaded, and the CR3 load itself.
//
// PCIDs are per CPU (Linux's model). Each CPU keeps SLOTS address spaces it
// loaded recently, slot k under PCID k + 1; PCID 0 is the kernel tables'.
// A `Space` names an address space for its life. Its generation counts the
// flushes asked for it, and a slot remembers which space it holds (by an id
// never reused) and the generation its entries are good for. Loading a
// space whose slot is current keeps the entries (CR3 NOFLUSH); a stale or
// new slot is flushed by the load itself.
//
// So a flush has to reach only the CPUs that have the space loaded now
// (`active`). The others hold its entries under a PCID they are not using,
// where nothing reads them, and the generation the flush bumped makes their
// next load flush. The order is a Dekker pair: a loader joins `active`, then
// reads the generation; a flusher bumps the generation, then reads
// `active` (all seq_cst). One of the two sees the other.
//
// Without CR4.PCIDE every CR3 load flushes and the slots go unused; the
// active sets still tell a flush who runs what.

const std = @import("std");
const protect = @import("../arch/protect.zig");
const cr = @import("../arch/cr.zig");
const smp = @import("../smp.zig");
const debug = @import("../../debug/debug.zig");
const spinlock = @import("../../proc/spinlock.zig");
const tasks = @import("../../proc/tasks.zig");
const cpuset = @import("../cpuset.zig");

/// Address spaces each CPU keeps tagged. The TLB holds a few spaces' worth
/// of entries at most, and every load scans the slots.
pub const SLOTS: u8 = 8;
/// Outside the slots, for the boot self-test (tlb.selfTest).
pub const TEST_PCID: u16 = 0xFFF;
/// Address spaces there is room for now: two for each task slot that has
/// memory (exec holds two while it swaps images).
pub fn maxSpaces() u16 {
    return @intCast(@min(2 * tasks.count(), std.math.maxInt(u16)));
}

comptime {
    if (SLOTS == 0 or @as(u16, SLOTS) + 1 > TEST_PCID) @compileError("pcid: slots must fit below TEST_PCID");
}

pub const Space = enum(u16) {
    /// Untracked: loaded under PCID 0 and flushed by every load, like the
    /// kernel tables. Only when the table has run dry; a flush of it goes to
    /// every CPU.
    none = 0,
    _,
};

pub const Entry = struct {
    /// Never reused; 0 while the entry is free. (p:alloc_lock) to change.
    id: std.atomic.Value(u64) align(64) = std.atomic.Value(u64).init(0),
    /// Flushes asked for this space. Never goes back, also when the entry
    /// passes to a new space: a late flush of the old one then carries a
    /// generation no slot of the new one is behind.
    gen: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// CPUs with it in CR3.
    active: cpuset.AtomicCpuSet = .{},
    /// Its PML4, for Hyper-V's flush hypercalls. Set by every load.
    root: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};
/// Space s is entry s - 1: 0 stands for .none.
const entries = tasks.slotArray(.spaces, [2]Entry);
var alloc_lock: spinlock.SpinLock = .{};
var next_id: u64 = 1; // (p:alloc_lock)
var next_hint: u16 = 1; // (p:alloc_lock)

const Slot = struct { id: u64 = 0, gen: u64 = 0 };

/// Per CPU, on its own cache lines; changed only by that CPU with
/// interrupts off (load, flushLoaded).
const CpuTlb = struct {
    /// The space in CR3: .none for the kernel tables or an untracked one.
    loaded: std.atomic.Value(u16) align(64) = std.atomic.Value(u16).init(0),
    /// `loaded`'s slot, while it is tracked and PCIDs are on.
    slot: u8 = 0,
    /// The slot a space with none here takes next.
    victim: u8 = 0,
    /// A load is half done: `loaded` and `slot` may not match CR3. Only an
    /// NMI can see it set (a poll from a spinlock in its path).
    loading: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// A flush came in while `loading`; the load redoes it.
    missed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    slots: [SLOTS]Slot = [_]Slot{.{}} ** SLOTS,
};
var cpu_tlb: [smp.MAX_CPUS]CpuTlb = [_]CpuTlb{.{}} ** smp.MAX_CPUS;

/// Per CPU: the PML4 in CR3 and the caller of the load that put it there.
var cr3_pml4: [smp.MAX_CPUS]std.atomic.Value(u64) = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** smp.MAX_CPUS;
var cr3_loader: [smp.MAX_CPUS]usize = [_]usize{0} ** smp.MAX_CPUS;

// Stats for /proc/pcid. (a) all.
pub var alloc_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var free_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
/// Loads that kept the slot's entries.
pub var kept: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
/// Loads that flushed a slot a flush or migration had made stale.
pub var stale: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
/// Loads that took a slot from another space.
pub var evictions: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
/// Allocations that found the table full.
pub var untracked: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

fn entryOf(s: Space) *Entry {
    const i: usize = @intFromEnum(s);
    std.debug.assert(i != 0 and i <= maxSpaces());
    return &entries[(i - 1) / 2][(i - 1) % 2];
}

/// A new address space, or .none when the table is full -- which works,
/// slowly. No CPU's slot has its id yet, so its first load anywhere flushes.
pub fn alloc() Space {
    alloc_lock.acquire();
    defer alloc_lock.release();
    var i = next_hint;
    var tries: u16 = 0;
    const max = maxSpaces();
    while (tries < max) : (tries += 1) {
        if (i == 0 or i > max) i = 1;
        const e = entryOf(@enumFromInt(i));
        if (e.id.load(.monotonic) == 0) {
            e.active.store(.{}, .monotonic);
            e.root.store(0, .monotonic);
            e.id.store(next_id, .release);
            next_id += 1;
            next_hint = i +% 1;
            _ = alloc_count.fetchAdd(1, .monotonic);
            return @enumFromInt(i);
        }
        i +%= 1;
    }
    if (untracked.fetchAdd(1, .monotonic) == 0)
        debug.kwarn(@src(), "pcid: all {d} address spaces in use; this one goes untracked", .{max});
    return .none;
}

/// The space is gone. Nothing has to be flushed: no slot will match its id
/// again. No CPU may have it loaded (destroyAddressSpace's rule): such a
/// CPU walks freed page tables, and would miss the next owner's flushes.
pub fn free(s: Space) void {
    if (s == .none) return;
    const e = entryOf(s);
    if (!e.active.load(.acquire).isEmpty()) @panic("pcid: an address space freed while a CPU has it loaded");
    alloc_lock.acquire();
    defer alloc_lock.release();
    e.id.store(0, .release);
    _ = free_count.fetchAdd(1, .monotonic);
}

/// Who has `s` loaded. After `bumpGen`, for a flush.
pub fn activeSet(s: Space) cpuset.CpuSet {
    if (s == .none) return .{};
    return entryOf(s).active.load(.seq_cst);
}

/// A flush of `s` begins, after its page-table writes and before the flusher
/// reads `activeSet`: every slot holding `s` is now stale. Returns the
/// generation the flush brings `s` to.
pub fn bumpGen(s: Space) u64 {
    if (s == .none) return 0;
    return entryOf(s).gen.fetchAdd(1, .seq_cst) + 1;
}

/// Make every CPU flush `s` at its next load, with no flush now. For a
/// migrating task: the fault paths that flush only locally assume its
/// address space stays on this CPU.
pub fn invalidateForMigration(s: Space) void {
    _ = bumpGen(s);
}

/// The id a flush of `s` carries (flushLoaded); 0 for .none.
pub fn idOf(s: Space) u64 {
    if (s == .none) return 0;
    return entryOf(s).id.load(.monotonic);
}

/// cpu_state's `identity`, on a CPU out of reset (boot, S3 resume): its TLB
/// is empty and CR3 is whatever the bring-up loaded, so it has no space
/// loaded and its slots hold nothing.
pub fn cpuReset(me: u8) void {
    if (me >= smp.MAX_CPUS) return;
    const c = &cpu_tlb[me];
    const old: Space = @enumFromInt(c.loaded.load(.monotonic));
    if (old != .none) entryOf(old).active.remove(me, .release);
    c.loaded.store(0, .seq_cst);
    c.slots = [_]Slot{.{}} ** SLOTS;
    c.victim = 0;
    c.loading.store(false, .seq_cst);
    c.missed.store(false, .seq_cst);
}

/// The PML4 `s` was last loaded with; 0 if never.
pub fn rootOf(s: Space) u64 {
    if (s == .none) return 0;
    return entryOf(s).root.load(.monotonic);
}

/// CR3 = `root`, tagged for `s` on this CPU. Interrupts off inside: `loaded`
/// has to name what is in THIS CPU's CR3.
pub fn load(root: u64, s: Space) void {
    const flags = saveAndDisable();
    defer restore(flags);
    const me = smp.myCpuId();
    const aligned = root & ~cr.cr3.PCID_MASK;
    if (me >= smp.MAX_CPUS) return cr.cr3.write(aligned);
    const c = &cpu_tlb[me];
    c.loading.store(true, .seq_cst);
    loadOn(c, me, aligned, s);
    c.loading.store(false, .seq_cst);
    if (c.missed.swap(false, .seq_cst)) {
        // Which slot that flush was for could not be told mid-load: all of
        // what is loaded now, generation read first.
        const now: Space = @enumFromInt(c.loaded.load(.monotonic));
        if (now != .none and protect.pcid_supported) {
            const gen = entryOf(now).gen.load(.acquire);
            cr.flushTlb();
            c.slots[c.slot].gen = gen;
        } else cr.flushTlb();
    }
    // After the CR3 write: until then the old PML4 is still in use.
    cr3_pml4[me].store(aligned, .seq_cst);
    cr3_loader[me] = @returnAddress();
}

fn loadOn(c: *CpuTlb, me: u8, aligned: u64, s: Space) void {
    const old: Space = @enumFromInt(c.loaded.load(.monotonic));
    if (s == .none) {
        cr.cr3.write(aligned);
        c.loaded.store(0, .seq_cst);
        // Out of `old`'s set only now: until CR3 left its tables, a flush
        // of it had to reach this CPU.
        if (old != .none) entryOf(old).active.remove(me, .release);
        return;
    }
    const e = entryOf(s);
    const id = e.id.load(.monotonic);
    if (id == 0) @panic("pcid: loading an address space that was freed");
    e.root.store(aligned, .monotonic);
    if (old != s) {
        e.active.add(me, .seq_cst);
        c.loaded.store(@intFromEnum(s), .seq_cst);
    } else std.debug.assert(e.active.load(.monotonic).has(me));
    const gen = e.gen.load(.seq_cst);
    if (!protect.pcid_supported) {
        cr.cr3.write(aligned);
    } else {
        const k = slotFor(c, id);
        const keep = c.slots[k].id == id and c.slots[k].gen == gen;
        if (c.slots[k].id != id) {
            _ = evictions.fetchAdd(1, .monotonic);
        } else if (!keep) {
            _ = stale.fetchAdd(1, .monotonic);
        } else {
            _ = kept.fetchAdd(1, .monotonic);
        }
        c.slots[k] = .{ .id = id, .gen = gen };
        c.slot = k;
        cr.cr3.write(aligned | (@as(u64, k) + 1) | (if (keep) cr.cr3.NOFLUSH else 0));
    }
    if (old != .none and old != s) entryOf(old).active.remove(me, .release);
}

/// The slot holding `id` here, or the one it takes over.
fn slotFor(c: *CpuTlb, id: u64) u8 {
    for (c.slots, 0..) |sl, k| {
        if (sl.id == id) return @intCast(k);
    }
    const k = c.victim;
    c.victim = if (k + 1 == SLOTS) 0 else k + 1;
    return k;
}

/// The kernel tables, PCID 0.
pub fn loadKernel(kernel_root: u64) void {
    load(kernel_root, .none);
}

/// What is loaded here, to go back to after an excursion.
pub const Saved = struct { root: u64, space: Space };

pub fn save() Saved {
    const flags = saveAndDisable();
    defer restore(flags);
    const me = smp.myCpuId();
    const s: Space = if (me < smp.MAX_CPUS) @enumFromInt(cpu_tlb[me].loaded.load(.monotonic)) else .none;
    return .{ .root = cr.cr3.read() & ~cr.cr3.PCID_MASK, .space = s };
}

pub fn restoreSaved(v: Saved) void {
    load(v.root, v.space);
}

/// This CPU's part of a flush of `s` (id `id`) that brought it to generation
/// `gen`: `pages` pages from `start`, or all of it (pages 0). Interrupts
/// off. A CPU that does not have `s` loaded does nothing: its next load
/// flushes.
///
/// Answered as "missed" in the middle of a load (an NMI's poll), the flush
/// is done when the load ends, after the sender has gone on. That is safe
/// because the rest of the load and the NMI handler touch no user memory.
pub fn flushLoaded(s: Space, id: u64, gen: u64, start: u64, pages: u32) void {
    const me = smp.myCpuId();
    if (me >= smp.MAX_CPUS) return cr.flushTlb();
    const c = &cpu_tlb[me];
    if (c.loading.load(.seq_cst)) return c.missed.store(true, .seq_cst);
    if (c.loaded.load(.monotonic) != @intFromEnum(s)) return;
    if (s == .none or !protect.pcid_supported) {
        // Every load flushes: only what is loaded can be stale.
        if (pages == 0) cr.flushTlb() else invlpgRange(start, pages);
        return;
    }
    const sl = &c.slots[c.slot];
    // A late flush of a space gone since, its entry passed on: not ours.
    if (sl.id != id) return;
    if (gen <= sl.gen) return; // a full flush here since covered it
    if (pages != 0 and gen == sl.gen + 1) {
        invlpgRange(start, pages);
        sl.gen = gen;
        return;
    }
    // Some flush in between did not reach this slot (a migration's bump, a
    // hypercall): all of it. The generation is read first, so the flush
    // covers every change made before the read.
    const now = entryOf(s).gen.load(.acquire);
    cr.flushTlb();
    sl.gen = now;
}

pub fn invlpgRange(start: u64, pages: u32) void {
    var k: u32 = 0;
    while (k < pages) : (k += 1) {
        asm volatile ("invlpg (%[v])"
            :
            : [v] "r" (start + @as(u64, k) * 0x1000),
            : .{ .memory = true });
    }
}

/// The space CPU `cpu` has loaded (.none: kernel tables), for diagnostics.
pub fn loadedOn(cpu: u8) Space {
    if (cpu >= smp.MAX_CPUS) return .none;
    return @enumFromInt(cpu_tlb[cpu].loaded.load(.monotonic));
}

/// pmm tripwire: `frame` is being freed by the caller at `freer_ra`. If it is
/// some CPU's PML4, the free-frame canary is about to land on that CPU's
/// kernel-half entries, and its next TLB miss in the kernel triple-faults.
/// Say who holds it and who loaded it, straight to the port: that CPU and
/// often the klog drain die next.
pub fn reportIfLoaded(frame: u64, freer_ra: usize) void {
    var i: u8 = 0;
    while (i < smp.MAX_CPUS) : (i += 1) {
        if (cr3_pml4[i].load(.monotonic) != frame) continue;
        const symbols = @import("../../debug/symbols.zig");
        const loader = symbols.resolveKernelNearest(cr3_loader[i]);
        const freer = symbols.resolveKernelNearest(freer_ra);
        const cur = smp.cpus[i].current_pid;
        const name: []const u8 = if (cur) |p| std.mem.sliceTo(&@import("../../proc/process.zig").procs[p].name, 0) else "-";
        @import("../../debug/serial.zig").emergencyPrint("[pml4-busy] freeing 0x{X}, cpu{d}'s CR3 (pid {d} '{s}', loaded by {s}+0x{X}); freer pid {d} at {s}+0x{X}\n", .{
            frame,                                         i,
            cur orelse 0xFFFF,                             name,
            if (loader) |r| r.name else "?",               if (loader) |r| r.offset else cr3_loader[i],
            smp.currentPid() orelse 0xFFFF,                if (freer) |r| r.name else "?",
            if (freer) |r| r.offset else freer_ra,
        });
    }
}

// ---------------------------------------------------------------------------
// INVPCID (SDM Vol 2). The descriptor is 16 bytes: the PCID in bits 11:0 of
// the first qword (the rest reserved), the linear address in the second.
// The kernel flushes with INVLPG and CR3 loads; INVPCID serves the global
// flush (type 2) once tlb.selfTest has seen it work, and the self-test.
// ---------------------------------------------------------------------------

pub const InvpcidType = enum(u64) {
    /// One (PCID, address) mapping.
    address = 0,
    /// Every entry of the PCID except globals.
    single_context = 1,
    /// Everything, globals included.
    all_with_globals = 2,
    /// Everything but globals.
    all_except_globals = 3,
};

const InvpcidDescriptor = extern struct {
    pcid_and_reserved: u64,
    linear_address: u64,
};

/// #UD without protect.invpcid_supported: the caller checks.
pub inline fn invpcid(t: InvpcidType, p: u16, va: u64) void {
    var desc: InvpcidDescriptor = .{
        .pcid_and_reserved = @as(u64, p) & 0xFFF,
        .linear_address = va,
    };
    const ty: u64 = @intFromEnum(t);
    asm volatile ("invpcid (%[d]), %[t]"
        :
        : [d] "r" (&desc),
          [t] "r" (ty),
        : .{ .memory = true });
}

inline fn saveAndDisable() u64 {
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
        :
        : .{ .memory = true });
    return flags;
}

inline fn restore(flags: u64) void {
    if (flags & cr.rflags.IF != 0) asm volatile ("sti" ::: .{ .memory = true });
}
