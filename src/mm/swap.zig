// src/mm/swap.zig — swap: the backing store, the page-slot allocator, and
// the evict / swap-in / discard transitions of a user PTE (fault.zig picks
// the victims and calls in).
//
// The device is a whole NVMe disk that says it is swap: its serial number
// is SWAP_SERIAL, which the run scripts give swap.img. A disk is never
// taken for its position among the controllers — whatever sits third on a
// real machine is somebody's data.
//
// Layout: the device is a flat array of 4 KiB slots, as many as it holds.
// Slot N occupies LBAs [N*8, N*8+8) (8 × 512-byte sectors per page). A
// bitmap tracks which slots currently hold a live evicted page. Nothing on
// the device outlives a boot.
//
// Backing-store choice: a dedicated disk (not a swap file on ext2) so there's
// zero filesystem-corruption risk and no FS dependency.

const std = @import("std");
const debug = @import("../debug/debug.zig");
const pmm = @import("pmm.zig");
const paging = @import("paging.zig");
const nvme = @import("../driver.zig").nvme;
const tlb = @import("../cpu/mmu/tlb.zig");
const Space = @import("../cpu/mmu/pcid.zig").Space;
const smp = @import("../cpu/smp.zig");
const process = @import("../proc/process.zig");
const spinlock = @import("../proc/spinlock.zig");
const Guarded = @import("../util/guarded.zig").Guarded;
const Phys = @import("../util/addr.zig").Phys;
const pte_mod = @import("pte.zig");
const race_delay = @import("../debug/race_delay.zig");

/// The serial number of a disk that is swap (`-device nvme,serial=…` in the
/// run scripts).
const SWAP_SERIAL = "zigos-swap";
const PAGE_SIZE: usize = 4096;
const SECTORS_PER_PAGE: u32 = 8; // 4096 / 512; nvme.zig takes no other sector size

/// What the SWAPPED PTE's slot field and nvme's 32-bit LBA both hold.
const MAX_SLOTS: usize = std.math.maxInt(u32) / SECTORS_PER_PAGE;

/// `-Dswap-trace`: every step of every eviction and swap-in goes to the log,
/// a dozen lines per page moved. Off unless asked for — with it on, swap
/// runs at the speed of the serial port.
pub const TRACE: bool = @import("build_options").swap_trace;

/// One step of the evict / swap-in protocol, to the log when TRACE is on.
pub inline fn trace(comptime fmt: []const u8, args: anytype) void {
    if (TRACE) {
        const pid: u32 = if (smp.currentPid()) |p| @intCast(p) else 0xFFFF;
        debug.klog("[mtswap-trace] pid={d} cpu{d} " ++ fmt ++ "\n", .{ pid, smp.myCpu().cpu_id } ++ args);
    }
}

pub var available: bool = false; // (c) set in init() once a swap device is found; RO afterwards
var ctrl_idx: usize = 0; // (c) the device's NVMe controller
var num_slots: usize = 0; // (c) slots on the device
var used_count: usize = 0; // (a) bumped by alloc/freeSlot; consumers may read outside slots.lock
// Per-slot generation tag, embedded in every SWAPPED PTE (see makeSwapPte) and
// bumped on every freeSlot. Kills the slot-reuse ABA in swapInFrame: it loads
// the PTE (slot S), does a BLOCKING readPage(S), then commit-CASes — if in that
// window another thread swapped the page in (freeing S), the user modified the
// page, and it was re-evicted INTO S again (round-robin wrap), the PTE would be
// bit-identical and the stale CAS would install pre-modification bytes: silent
// user-data corruption. With the tag, a freed+reused slot can never reproduce
// the old PTE, so the stale commit loses and the loser re-faults. A u8 wraps
// only after 256 free+reuse cycles of the SAME slot within one load-to-CAS
// window (each cycle a full evict+swap-in round trip) — not physical.
// Writes are atomic RMW under slots.lock; makeSwapPte reads with @atomicLoad
// monotonic (the slot's owner allocSlot'd it through the lock, which publishes
// every prior bump; nobody can bump an owned slot's gen). Stays OUTSIDE the
// Guarded blob: its readers are deliberately lock-free. One byte per slot,
// sized in init().
var slot_gen: []u8 = &.{};

comptime {
    // SlotMap.more counts address spaces, one a task at most.
    std.debug.assert(@import("../config.zig").MAX_PROCS <= std.math.maxInt(@typeInfo(@FieldType(SlotMap, "more")).pointer.child));
}

/// Everything the slot lock protects, behind the lock (util/guarded.zig):
/// the free-slot bitmap + the round-robin scan hint. Evict / swap-in run in
/// the page-fault handler on any CPU, so allocSlot/freeSlot must be
/// serialized. NVMe I/O is done OUTSIDE this lock (no I/O is held under it).
/// The bit helpers are methods here: reaching them needs the token's
/// `*SlotMap`, which is the compile-time form of the old assertHeld calls.
const SlotMap = struct {
    /// Bit set = slot in use. Sized in init(); the bits past the device's
    /// last slot are set for good.
    used: []u64 = &.{},
    /// Owners of a slot in use beyond the first: a fork gives the child the
    /// pages its parent has on swap by naming the same slots (share). At most
    /// one an address space.
    more: []u16 = &.{},
    next_scan: usize = 0, // round-robin hint for allocSlot

    inline fn bit(slot: usize) u64 {
        return @as(u64, 1) << @intCast(slot & 63);
    }
    inline fn bitGet(self: *const SlotMap, slot: usize) bool {
        return self.used[slot >> 6] & bit(slot) != 0;
    }
    inline fn bitSet(self: *SlotMap, slot: usize) void {
        self.used[slot >> 6] |= bit(slot);
    }
    inline fn bitClear(self: *SlotMap, slot: usize) void {
        self.used[slot >> 6] &= ~bit(slot);
    }

    /// The first free slot at or after `next_scan`, wrapping; a word at a
    /// time. The word `next_scan` is in is visited twice: from `next_scan`
    /// up at the start, below it at the end.
    fn firstFree(self: *const SlotMap) ?usize {
        const words = self.used.len;
        if (words == 0) return null;
        const start = self.next_scan >> 6;
        const below: u64 = bit(self.next_scan) - 1;
        var step: usize = 0;
        while (step <= words) : (step += 1) {
            const w = (start + step) % words;
            var free = ~self.used[w];
            if (step == 0) free &= ~below;
            if (step == words) free &= below;
            if (free != 0) return w * 64 + @ctz(free);
        }
        return null;
    }
};

var slots: Guarded(SlotMap) = .init(.{});

// Stats. All bumped from multi-CPU evict/swap-in/discard/reclaim — atomic RMW
// only, never plain `+=`. Milestone klog lines use the fetchAdd return value so
// the "every 4096th" trigger is per-callsite stable.
pub var pages_out: u64 = 0;            // (a) eviction counter; multi-CPU
pub var pages_in: u64 = 0;             // (a) swap-in counter; multi-CPU
pub var pages_second_chance: u64 = 0;  // (a) clock skips; bumped from fault.zig reclaimViaSwap
pub var pages_discarded: u64 = 0;      // (a) discardFrame counter; multi-CPU

/// Reserve a free swap slot. Returns its index, or null if swap is full or
/// unavailable. Locking: acquires the slot lock internally.
pub fn allocSlot() ?u32 {
    if (!available) return null;
    const h = slots.acquire();
    defer h.release();
    const s = h.ptr.firstFree() orelse return null;
    h.ptr.bitSet(s);
    _ = @atomicRmw(usize, &used_count, .Add, 1, .monotonic);
    h.ptr.next_scan = (s + 1) % num_slots;
    return @intCast(s);
}

/// One more owner for the page the SWAPPED entry `pte` names: the entry can
/// go into another address space as it is, and each gives its share back by
/// freeSlot. False when `pte` is not one, or its slot is free by now: the entry
/// is out of date. A slot freed and taken again since is a stranger's: look at
/// the entry once more after this, and `unshare` if it changed.
pub fn share(pte: u64) bool {
    if (!pteIsSwapped(pte)) return false;
    const slot = pteSlot(pte);
    const h = slots.acquire();
    defer h.release();
    if (slot >= num_slots or !h.ptr.bitGet(slot)) return false;
    h.ptr.more[slot] += 1;
    return true;
}

/// What `share` took, back.
pub fn unshare(pte: u64) void {
    freeSlot(pteSlot(pte));
}

/// Release a swap slot (after its page was read back in, or its owner died):
/// this owner's share of it, and the slot itself with the last one.
/// Locking: acquires the slot lock internally. Out-of-range and double-free
/// paths warn via `kwarn` so a caller's bookkeeping bug is observable rather
/// than silently absorbed (mtswap-style stress would otherwise hide drift).
pub fn freeSlot(slot: u32) void {
    if (slot >= num_slots) {
        debug.kwarn(@src(), "freeSlot out-of-range slot={d} of {d}", .{ slot, num_slots });
        return;
    }
    const h = slots.acquire();
    defer h.release();
    if (!h.ptr.bitGet(slot)) {
        debug.kwarn(@src(), "freeSlot double-free slot={d}", .{slot});
        return;
    }
    if (h.ptr.more[slot] != 0) {
        h.ptr.more[slot] -= 1;
        return;
    }
    h.ptr.bitClear(slot);
    // Retire this slot's SWAPPED-PTE encoding (ABA guard — see slot_gen).
    _ = @atomicRmw(u8, &slot_gen[slot], .Add, 1, .monotonic);
    _ = @atomicRmw(usize, &used_count, .Sub, 1, .monotonic);
}

/// Write a 4 KiB physical frame out to swap slot `slot`. `frame_phys` is a
/// PMM frame's physical address. Returns false if swap is unavailable or the
/// NVMe write reports failure. Locking: holds no kernel lock; may block on
/// async NVMe completion.
pub fn writePage(slot: u32, frame_phys: Phys) bool {
    if (!available or slot >= num_slots) return false;
    const va = frame_phys.toVirt().raw();
    return nvme.writeSectorsOn(ctrl_idx, slot * SECTORS_PER_PAGE, SECTORS_PER_PAGE, @ptrFromInt(va));
}

/// Read swap slot `slot` back into a 4 KiB physical frame. Locking: same as
/// `writePage`.
pub fn readPage(slot: u32, frame_phys: Phys) bool {
    if (!available or slot >= num_slots) return false;
    const va = frame_phys.toVirt().raw();
    return nvme.readSectorsOn(ctrl_idx, slot * SECTORS_PER_PAGE, SECTORS_PER_PAGE, @ptrFromInt(va));
}

pub fn slotsUsed() usize {
    return @atomicLoad(usize, &used_count, .monotonic);
}
pub fn slotsTotal() usize {
    return num_slots;
}

/// The NVMe controller whose disk says it is swap.
fn findDevice() ?usize {
    for (0..nvme.controllerCount()) |i| {
        if (std.mem.eql(u8, nvme.serialNumber(i), SWAP_SERIAL)) return i;
    }
    return null;
}

/// `n` zeroed items of `T` in frames of their own, for a table whose size
/// follows the device's.
fn allocTable(comptime T: type, n: usize) ?[]T {
    const frames = (n * @sizeOf(T) + PAGE_SIZE - 1) / PAGE_SIZE;
    const phys = pmm.allocContiguous(@intCast(frames)) orelse return null;
    const table = phys.toVirt().ptr([*]T)[0..n];
    @memset(table, 0);
    return table;
}

/// One-shot init. Call after nvme.init(). No-op (available stays false) if no
/// disk says it is swap. Runs a round-trip self-test.
pub fn init() void {
    const idx = findDevice() orelse {
        debug.klog("[swap] no disk with serial \"{s}\" among {d} NVMe controller(s) — swap disabled\n", .{ SWAP_SERIAL, nvme.controllerCount() });
        return;
    };
    const n: usize = @intCast(@min(nvme.namespaceSectors(idx) / SECTORS_PER_PAGE, MAX_SLOTS));
    if (n == 0) {
        debug.klog("[swap] nvme{d} is smaller than a page — swap disabled\n", .{idx});
        return;
    }
    const gens = allocTable(u8, n);
    const words = allocTable(u64, (n + 63) / 64);
    const more = allocTable(u16, n);
    if (gens == null or words == null or more == null) {
        debug.klog("[swap] no memory for the tables of {d} slots — swap disabled\n", .{n});
        return;
    }
    {
        const h = slots.acquire();
        defer h.release();
        h.ptr.used = words.?;
        h.ptr.more = more.?;
        var past = n;
        while (past < words.?.len * 64) : (past += 1) h.ptr.bitSet(past);
    }
    slot_gen = gens.?;
    ctrl_idx = idx;
    num_slots = n;
    available = true;
    // WITNESS: track the slot-allocator lock (taken in the page-fault evict /
    // swap-in path) vs other subsystem locks. Registered only when swap is
    // actually live — past the no-device early return above.
    spinlock.registerLock("swap.slots", &slots.lock);
    // Self-test runs SYNCHRONOUSLY because nvme.enableAsync() hasn't fired yet
    // at this point in init — async_mode is false on every controller. Once
    // enableAsync() flips this controller too (we no longer markSyncOnly), all
    // post-boot swap I/O routes through ioCommandAsync → blockOn(.nvme_io).
    //
    // Why async is safe here even though swap I/O runs in the page-fault path:
    //   1. Ring-3 user faults hold no kernel spinlock, so blockOn parks the
    //      thread cleanly and the NVMe IRQ reaper wakes it (same shape as a
    //      blocking read() syscall on the FS controllers — proven pattern).
    //   2. Kernel-context swap-ins (validateUserPtr → prefaultUserRange) run
    //      at syscall entry BEFORE the handler takes any lock, so blocking
    //      there is equivalent to a normal blocking syscall.
    //   3. evictFrame/swapInFrame hold no lock across writePage/readPage (the
    //      slots.lock is taken inside allocSlot/freeSlot only, never spanning
    //      the I/O). So eviction during reclaim can yield freely.
    // The single narrow concern — a mid-syscall kernel access to a user page
    // that was re-evicted between prefault and access — is bounded by the
    // refcount==1 guard in evictFrame (won't touch shared pages) and the fact
    // that syscall handlers don't hold spinlocks across user copies. Reviewed.
    debug.klog("[swap] swap device = nvme{d} (serial \"{s}\"), {d} slots ({d} MiB), async I/O\n", .{ idx, SWAP_SERIAL, n, n * PAGE_SIZE / (1024 * 1024) });
    selfTest();
}

/// Alloc a slot, write a known pattern from one frame, read it back into a
/// second frame, verify byte-for-byte, then free everything: the whole
/// NVMe-backed page path, before eviction relies on it under memory
/// pressure.
fn selfTest() void {
    const src = pmm.allocFrame() orelse {
        debug.klog("[swap] self-test skipped — no frame for src\n", .{});
        return;
    };
    defer pmm.freeFrame(src);
    const dst = pmm.allocFrame() orelse {
        debug.klog("[swap] self-test skipped — no frame for dst\n", .{});
        return;
    };
    defer pmm.freeFrame(dst);

    // Fill src with a recognizable, position-dependent pattern.
    const src_bytes = src.toVirt().ptr([*]u8);
    var i: usize = 0;
    while (i < PAGE_SIZE) : (i += 1) src_bytes[i] = @truncate(i *% 31 +% 7);

    const slot = allocSlot() orelse {
        debug.klog("[swap] self-test FAILED — allocSlot returned null\n", .{});
        return;
    };
    defer freeSlot(slot);

    // Poison dst so a no-op read can't accidentally "pass".
    const dst_bytes = dst.toVirt().ptr([*]u8);
    @memset(dst_bytes[0..PAGE_SIZE], 0xA5);

    if (!writePage(slot, src) or !readPage(slot, dst)) {
        debug.klog("[swap] self-test FAILED — NVMe I/O error on slot {d}\n", .{slot});
        return;
    }

    i = 0;
    while (i < PAGE_SIZE) : (i += 1) {
        if (src_bytes[i] != dst_bytes[i]) {
            debug.klog("[swap] self-test FAILED — mismatch at byte {d}: wrote 0x{X} read 0x{X}\n", .{ i, src_bytes[i], dst_bytes[i] });
            return;
        }
    }
    debug.klog("[swap] self-test PASSED — 4 KiB round-trip through slot {d} verified\n", .{slot});
}

// --- Swapped-PTE encoding + evict / swap-in mechanism --------------------
//
// PTE state machine for a swap-eligible user page:
//
//   PRESENT       (bit 0  set)   = mapped, addressable by user.
//   SWAP_INFLIGHT (bit 11 set, PRESENT=0) = evict-in-progress. Frame phys is
//                                            in the top bits. Any user access
//                                            faults; the handler waits on
//                                            .swap_evict until the eviction
//                                            CASes the PTE to SWAPPED.
//   SWAPPED       (bit 10 set, PRESENT=0) = page is on the swap disk. Slot
//                                            index in bits 12+, slot generation
//                                            tag above it (ABA guard, slot_gen).
//   0                            = never faulted / discarded; first-fault path.
//
// COW is bit 9 — never collides with SWAPPED (10) or SWAP_INFLIGHT (11). The
// CPU ignores all bits when PRESENT=0, so the markers are software-only.
// The marker bits and the state DISCRIMINATION live in mm/pte.zig (typed
// decode, partition-proved at comptime); the slot+gen PAYLOAD codec below
// stays private to this file — its geometry is SLOT_BITS below and the
// gen tag is only ever consumed by CAS bit-equality.
//
// CAS-on-every-PTE-rewrite (added 2026-05-23 for MT hardening): every state
// transition in evict/swap-in/discard uses @cmpxchgStrong on the PTE so two
// CPUs racing on the same VA can't both "win" — exactly one transition
// succeeds, the loser unwinds (free slot, free local frame) and bails.
const SWAPPED: u64 = pte_mod.SWAPPED_MARK;
const SWAP_INFLIGHT: u64 = pte_mod.INFLIGHT_MARK;
const SLOT_SHIFT: u6 = 12;

// The slot index takes 32 bits, which holds any slot of any device (MAX_SLOTS);
// with the tag above it the encoding stays inside the architectural 52-bit
// physical-address field, where the SWAPPED PTE encoding lives.
const SLOT_BITS: u6 = 32;
const SLOT_MASK: u64 = (@as(u64, 1) << SLOT_BITS) - 1;
// The slot's generation tag sits directly above the slot field (see slot_gen).
// Only PTE bit-equality consumes it — nothing ever decodes it back out.
const GEN_SHIFT: u6 = SLOT_SHIFT + SLOT_BITS;
comptime {
    std.debug.assert(GEN_SHIFT + 8 <= 52); // gen tag inside the 52-bit phys field
    std.debug.assert((@as(u64, 1) << SLOT_BITS) >= MAX_SLOTS);
}

inline fn makeSwapPte(slot: u32) u64 {
    // Gen read is lock-free: the caller OWNS `slot` (between its allocSlot and
    // freeSlot), and only freeSlot bumps a slot's gen — so the value is stable
    // here. allocSlot's lock acquire published any prior owner's bump.
    const gen = @atomicLoad(u8, &slot_gen[slot], .monotonic);
    return (@as(u64, gen) << GEN_SHIFT) | (@as(u64, slot) << SLOT_SHIFT) | SWAPPED;
}

inline fn makeInflightPte(frame_phys: usize) u64 {
    // Frame is page-aligned (low 12 bits zero) so SWAP_INFLIGHT (bit 11) and
    // the frame address don't overlap. PRESENT (bit 0) stays 0 by construction.
    return frame_phys | SWAP_INFLIGHT;
}

inline fn inflightFrame(pte: u64) usize {
    return @intCast(pte & paging.PAGE_MASK);
}

/// True if `pte` encodes a page that is currently out on swap. Routed
/// through pte.decode so a corrupt word (both markers, or unmarked garbage)
/// reads as NEITHER state instead of whichever mask happened to match —
/// teardownNonPresent then leaves it alone rather than freeing a garbage
/// slot index.
pub inline fn pteIsSwapped(pte: u64) bool {
    return pte_mod.decode(pte) == .swapped;
}

/// True if `pte` encodes a page that is mid-eviction (writePage in flight).
/// Faulters that hit this state must wait on `.swap_evict` until the
/// evicting thread CASes the PTE to SWAPPED (or back, on I/O failure).
pub inline fn pteIsInflight(pte: u64) bool {
    return pte_mod.decode(pte) == .inflight;
}

/// Wait-target encoding for `.swap_evict`. Each leaf PTE lives at a unique
/// kernel VA (per-process page tables), so truncating that VA to u32 gives a
/// stable identifier for the (process, page) pair. Cross-VA collisions only
/// cause spurious wakes — the faulter re-reads the PTE on resume and rolls
/// back into blockOn if the eviction hasn't completed.
pub inline fn evictWaitTarget(pte_ptr: *const u64) u32 {
    return @truncate(@intFromPtr(pte_ptr));
}

inline fn pteSlot(pte: u64) u32 {
    return @intCast((pte >> SLOT_SHIFT) & SLOT_MASK);
}

/// Race-aware teardown for non-PRESENT PTEs. CAS-claims the PTE to 0 and
/// releases the backing resource (slot for SWAPPED, frame for SWAP_INFLIGHT).
/// Retries on CAS loss until the PTE is 0 or in an encoding we don't manage.
/// Returns true if any work was done.
///
/// Why CAS instead of plain store: an evicting thread may concurrently flip
/// SWAP_INFLIGHT → SWAPPED on the same PTE (or restore it on I/O failure).
/// Without CAS, teardown could (a) freeFrame on the in-flight frame, then
/// evictor's CAS succeeds and it tries to freeFrame again from a stale read,
/// or (b) overwrite SWAPPED with 0 between evictor's CAS and teardown's
/// release-slot, leaking the slot. The CAS-winner pattern ensures exactly one
/// party performs each cleanup.
pub fn teardownNonPresent(pte_ptr: *u64) bool {
    while (true) {
        const cur = @atomicLoad(u64, pte_ptr, .acquire);
        if (cur == 0) return false;
        if ((cur & paging.PRESENT) != 0) return false; // caller handles
        if (!pteIsSwapped(cur) and !pteIsInflight(cur)) return false;
        race_delay.point();
        if (@cmpxchgStrong(u64, pte_ptr, cur, 0, .seq_cst, .seq_cst) != null) {
            continue; // CAS lost — re-read
        }
        if (pteIsSwapped(cur)) {
            freeSlot(pteSlot(cur));
        } else { // pteIsInflight
            pmm.freeFrame(Phys.of(inflightFrame(cur)));
        }
        return true;
    }
}

/// Evict one present user page to swap, freeing its physical frame. `pte_ptr`
/// points at the live (present) leaf PTE; `va` is its user virtual address;
/// `space` is the owning address space (for the TLB flush). Returns
/// true iff the frame was freed and the PTE rewritten to a swapped entry; on
/// any failure (swap full / NVMe error / lost CAS race) the PTE and frame are
/// left in a consistent state and the caller can retry.
///
/// Three-phase MT-safe sequence (added 2026-05-23):
///   1. CAS the live PTE to SWAP_INFLIGHT encoding (frame_phys + marker bit,
///      PRESENT=0). Shootdown so peers can no longer write via stale TLB.
///      Any thread that now touches the page faults and waits on .swap_evict
///      via `blockOnSwapEvict` until phase 3 completes.
///   2. writePage may block (async NVMe). The frame's contents are stable
///      because no PTE in any AS still maps the frame (refcount==1 guard +
///      shootdown).
///   3. CAS the in-flight PTE to SWAPPED (slot index). Wake waiters and free
///      the frame.
///
/// Failure paths:
///   - allocSlot returns null → no PTE change, return false.
///   - Phase-1 CAS fails → another CPU is evicting (or the PTE changed e.g.
///     teardown). freeSlot, return false. PTE untouched by us.
///   - writePage fails → CAS the PTE back to its original value; freeSlot;
///     wake waiters; return false. If the back-CAS itself fails the process
///     was torn down — the inflight teardown handler already freed the frame.
///   - Phase-3 CAS fails → teardownNonPresent (or unmapUserRange's racing
///     PRESENT-branch) wiped the PTE and already freed the frame. freeSlot,
///     wake waiters, return false — no freeFrame here.
///
/// Slot ownership (the rule the phases exist to preserve): the slot is named by
/// exactly ONE owner at every instant — this stack frame before phase 1's CAS,
/// the PCB channel (`swap_inflight_slot`) across the blocking writePage, the
/// SWAPPED PTE after phase 3. Two simultaneous names means a kill frees the
/// slot twice and can hand a live slot back to the allocator; zero names means
/// it leaks. Each handoff therefore runs under `spinlock.pinPreemption` —
/// this code IS preemptible (device-IRQ epilogue → check_and_preempt_dynirq →
/// schedule), and a thread demoted to .ready is torn down by
/// killProcessWithStatus's case 3 without waiting for it to finish.
pub fn evictFrame(pte_ptr: *u64, va: usize, space: Space) bool {
    // Non-atomic snapshot is fine because the CAS below rejects a stale
    // sample, but promote to atomicLoad for consistency with the sibling
    // @atomicLoad sites in teardownNonPresent / swapInFrame's CAS-loss path.
    const original = @atomicLoad(u64, pte_ptr, .acquire);
    if ((original & paging.PRESENT) == 0) return false; // nothing present to evict
    const frame = Phys.of(original & paging.PAGE_MASK);
    // Refcount guard: only evict a frame this address space SOLELY owns. A
    // refcount > 1 means the frame is dual-owned — e.g. the GUI framebuffer
    // (mapped into the app AND held by the kernel compositor via
    // pmm.acquireFrame). Evicting it would mark the app's PTE swapped while
    // the compositor keeps using the physical frame; swap-in would then hand
    // the app a fresh frame with stale contents -> silent FB corruption. Same
    // refcount==1 predicate the COW handler trusts. (zig-osdev-reviewer catch.)
    if (pmm.frameRefCount(frame) != 1) return false;
    const slot = allocSlot() orelse {
        trace("evict_no_slot va=0x{X}", .{va});
        return false;
    };

    // --- Phase 1: claim the page via CAS to the in-flight encoding ---
    const inflight = makeInflightPte(frame.raw());
    // Pin across [CAS, setInflightSlot]. In that gap the slot is named ONLY by
    // this stack frame while the PTE already reads in-flight, so a kill landing
    // there leaks it: teardownNonPresent takes the in-flight branch and frees
    // the FRAME, and nothing frees the slot. Kernel code is preemptible here —
    // a device IRQ (most often our own NVMe) sets dynirq_preempt_pending and
    // check_and_preempt_dynirq calls schedule() from the stub epilogue; no
    // spinlock is held across swap I/O by design, so the pin is otherwise 0.
    const pin1 = spinlock.pinPreemption();
    race_delay.point();
    if (@cmpxchgStrong(u64, pte_ptr, original, inflight, .seq_cst, .seq_cst)) |_| {
        // Lost the race — another CPU evicted, the page was unmapped, or it
        // got modified between the read and the CAS. Bail with no side effects
        // beyond the slot bookkeeping.
        freeSlot(slot);
        spinlock.unpinPreemption(pin1);
        trace("evict_p1_cas_lost va=0x{X}", .{va});
        return false;
    }
    // Publish the in-flight slot to the calling thread's PCB so process
    // teardown can free it if this thread is killed mid-writePage. Cleared
    // again at phase-3 commit / writePage-fail rollback.
    process.setInflightSlot(slot);
    spinlock.unpinPreemption(pin1);
    trace("evict_p2_shootdown_begin va=0x{X} slot={d}", .{ va, slot });
    // Flush BEFORE writePage so peers' TLBs can't satisfy writes via the
    // pre-CAS PRESENT entry. After flushPage returns, every CPU has
    // observed PRESENT=0; further writes fault and the handler will block.
    tlb.flushPage(.{ .space = space }, va);
    trace("evict_p2_shootdown_end va=0x{X}", .{va});

    // --- Phase 2: write the frame contents to swap (may block under async) ---
    trace("evict_p2_writePage_begin slot={d} frame=0x{X}", .{ slot, frame.raw() });
    const wok = writePage(slot, frame);
    trace("evict_p2_writePage_end ok={any}", .{wok});
    if (!wok) {
        // Restore the PTE so userspace re-enters with the page resident. If
        // a concurrent writer (teardownNonPresent or unmapUserRange's
        // PRESENT-branch race) wiped our in-flight entry while we were in
        // writePage, they already freed the frame and the back-CAS fails —
        // bail without double-freeing.
        race_delay.point();
        if (@cmpxchgStrong(u64, pte_ptr, inflight, original, .seq_cst, .seq_cst) == null) {
            tlb.flushPage(.{ .space = space }, va);
        }
        // Clear + free as one indivisible step. Between them the slot is named
        // by nobody — the PTE is PRESENT again and the PCB channel is already
        // empty — so a kill in that gap leaks it. (Before the clear the pair is
        // consistent: reclaimInflightSlot frees the slot, destroyAddressSpace
        // frees the frame via the PRESENT path.) The flush stays OUTSIDE
        // the pin — it waits for other CPUs.
        const pin_rb = spinlock.pinPreemption();
        process.clearInflightSlot();
        freeSlot(slot);
        spinlock.unpinPreemption(pin_rb);
        wakeSwapEvictWaiters(evictWaitTarget(pte_ptr));
        return false;
    }

    // --- Phase 3: commit by transitioning in-flight → SWAPPED ---
    trace("evict_p3_commit_begin", .{});
    // Hand the slot from the PCB channel to the PTE: clear the channel BEFORE
    // the CAS publishes the slot, and pin across the handoff.
    //
    // Ordering is the whole point. Clearing AFTER the CAS leaves a window where
    // the slot is named TWICE — by the freshly-written SWAPPED PTE and by the
    // still-populated PCB field. A kill landing there frees it twice:
    // reclaimInflightSlot releases it from the PCB, then destroyAddressSpace →
    // teardownNonPresent sees the SWAPPED PTE and releases the SAME slot again.
    // If any CPU ran allocSlot in between, that second free un-allocates a LIVE
    // slot belonging to its new owner — two pages then share 4 KiB of swap and
    // swap-in hands back another process's data, plus used_count drifts toward
    // a premature SwapFull. freeSlot's double-free kwarn does NOT catch that
    // case: the bit has been set again by the new owner, so the second free
    // looks legitimate and passes silently. Only the harmless interleaving
    // (nobody re-allocated) trips the warning.
    //
    // Clearing first makes the slot named by exactly one owner at every
    // instant, and the pin covers the gap where it is named by neither. The
    // pin is honoured by check_and_preempt_dynirq, which DEFERS the reschedule
    // rather than dropping it.
    const pin3 = spinlock.pinPreemption();
    process.clearInflightSlot();
    race_delay.point();
    if (@cmpxchgStrong(u64, pte_ptr, inflight, makeSwapPte(slot), .seq_cst, .seq_cst)) |_| {
        // Phase-3 CAS failed → PTE was cleared by either teardownNonPresent or
        // unmapUserRange's PRESENT-branch race (which already freed the frame).
        // Don't double-free. The slot holds data nobody will ever read; free it.
        freeSlot(slot);
        spinlock.unpinPreemption(pin3);
        trace("evict_p3_cas_lost", .{});
        wakeSwapEvictWaiters(evictWaitTarget(pte_ptr));
        return false;
    }
    spinlock.unpinPreemption(pin3);
    // Frame is no longer referenced by any PTE; release it. No shootdown
    // needed here — phase 1's shootdown already cleared the present mapping,
    // and the in-flight→SWAPPED transition keeps PRESENT=0.
    pmm.freeFrame(frame);
    wakeSwapEvictWaiters(evictWaitTarget(pte_ptr));
    trace("evict_done slot={d}", .{slot});
    const out = @atomicRmw(u64, &pages_out, .Add, 1, .monotonic) + 1;
    if (out == 1 or out % 4096 == 0)
        debug.klog("[swap] out={d} in={d} sc={d} dc={d} slots={d}/{d}\n", .{
            out,
            @atomicLoad(u64, &pages_in, .monotonic),
            @atomicLoad(u64, &pages_second_chance, .monotonic),
            @atomicLoad(u64, &pages_discarded, .monotonic),
            @atomicLoad(usize, &used_count, .monotonic),
            num_slots,
        });
    return true;
}

/// Wake every thread blocked on `.swap_evict` with this target. Mirrors
/// `wakeMutexWaiters`; thin dispatch into the proc subsystem.
fn wakeSwapEvictWaiters(target: u32) void {
    process.wakeSwapEvictWaiters(target);
}

/// Discard a clean, file-backed page: zero the PTE, shootdown, free the frame.
/// No swap I/O — the lazy-fault path will re-read from the region's `source`
/// buffer on next touch (handleUserPageFault loads the file image just as on
/// the first fault). Returns false (PTE untouched) if the frame is shared
/// (refcount > 1) — same conservatism as `evictFrame`, to keep the dual-owned
/// frame class (GUI framebuffer pages, etc.) out of reclaim.
///
/// Caller must have already verified that (a) the page is file-backed (the
/// owning lazy_region has `source != null`) and (b) the PTE's DIRTY bit is
/// clear. With those preconditions the page is byte-identical to what
/// re-loading from `source` would produce, so dropping it is lossless. If
/// DIRTY is set the page has user modifications and MUST go through
/// `evictFrame` (preserve via swap) instead of being discarded.
pub fn discardFrame(pte_ptr: *u64, va: usize, space: Space) bool {
    const original = @atomicLoad(u64, pte_ptr, .acquire);
    if ((original & paging.PRESENT) == 0) return false;
    // Re-check DIRTY on OUR sample, not just the caller's. The caller
    // (fault.zig's reclaim sweep) tested DIRTY on a different, earlier read;
    // in the gap a user thread on another CPU can write the page and the CPU
    // sets DIRTY with a locked RMW. We would then load an already-dirty PTE
    // into `original`, CAS it against itself successfully, and drop a page
    // holding a user write — the next fault reloads the stale image from
    // `source` and the write is silently gone. A caller-side check cannot
    // close this: there is always a gap between its read and ours (with
    // mtswap-trace on, a klog sits in it). Re-checking here IS airtight,
    // because from this load onward any write must set DIRTY, which changes
    // the PTE and makes the CAS below fail.
    if ((original & paging.DIRTY) != 0) return false;
    const frame = Phys.of(original & paging.PAGE_MASK);
    if (pmm.frameRefCount(frame) != 1) return false;
    // CAS to 0 so a concurrent evictor / teardown of the same VA can't both
    // try to free the frame. Loser of the race returns false without touching
    // anything. PTE = 0 returns the slot to the "never-faulted" state;
    // handleUserPageFault will reload from `source` on next touch.
    race_delay.point();
    if (@cmpxchgStrong(u64, pte_ptr, original, 0, .seq_cst, .seq_cst)) |_| {
        return false;
    }
    tlb.flushPage(.{ .space = space }, va);
    pmm.freeFrame(frame);
    const dc = @atomicRmw(u64, &pages_discarded, .Add, 1, .monotonic) + 1;
    if (dc == 1 or dc % 4096 == 0)
        debug.klog("[swap] out={d} in={d} sc={d} dc={d} slots={d}/{d}\n", .{
            @atomicLoad(u64, &pages_out, .monotonic),
            @atomicLoad(u64, &pages_in, .monotonic),
            @atomicLoad(u64, &pages_second_chance, .monotonic),
            dc,
            @atomicLoad(usize, &used_count, .monotonic),
            num_slots,
        });
    return true;
}

/// Page a swapped-out entry back in. `pte_ptr` must satisfy pteIsSwapped();
/// `flags` are the leaf flags to OR with PRESENT (USER | RW? | NX, from the
/// region's prot). Allocates a fresh frame, reads the slot into it, installs
/// the present mapping, frees the slot, and flushes the VA. Returns false
/// (PTE untouched, slot retained) if no frame is available or the read fails —
/// the caller should free a frame (evict) and retry, or fall through.
pub fn swapInFrame(pte_ptr: *u64, va: usize, flags: u64, space: Space) bool {
    const original = @atomicLoad(u64, pte_ptr, .acquire);
    if (!pteIsSwapped(original)) {
        // Race-with-winner: between trySwapInPage's pteIsSwapped check
        // and our re-read here, another thread completed the swap-in
        // (PTE now PRESENT) or the process is tearing down (PTE → 0).
        // Either way, NOT an OOM — caller's PF-handler-retry path will
        // re-attempt the user access and find a usable mapping (or
        // re-fault into the lazy-region path on PTE=0).
        //
        // This is the SAME class of bug fixed for the CAS-loser case
        // below 2026-05-23 — the early-exit here was missed in that
        // sweep. Caught 2026-05-24 by [mtswap-trace] when pid 5 won
        // the CAS for va=0x713D000 and pid 6's swapInFrame returned
        // false here → trySwapInPage → .oom → OOM-killed pid 6.
        return true;
    }
    const slot = pteSlot(original);
    trace("swapIn slot={d} alloc...", .{slot});
    // allocFrame (not allocFrameUser): swap-in is high priority — failing it
    // means data loss / a killed process — so it may use the reserve the
    // user allocator protects. Deliberate.
    const frame = pmm.allocFrame() orelse {
        trace("swapIn FAIL_NO_FRAME", .{});
        return false;
    };
    // Publish the frame before readPage parks us in blockOn(.nvme_io). Until
    // the CAS below installs it, this PCB field is the ONLY name for it: the
    // PTE still reads SWAPPED, so a teardown frees the slot and would walk
    // straight past the frame. Same channel discipline as the evict path's
    // swap_inflight_slot — see evictFrame's ownership note.
    process.setInflightFrame(frame);
    trace("swapIn readPage frame=0x{X}...", .{frame.raw()});
    if (!readPage(slot, frame)) {
        const pin_rf = spinlock.pinPreemption();
        process.clearInflightFrame();
        pmm.freeFrame(frame);
        spinlock.unpinPreemption(pin_rf);
        trace("swapIn readPage FAILED", .{});
        return false;
    }
    trace("swapIn readPage OK, CAS...", .{});
    // CAS so two threads racing to swap-in the same VA don't both install
    // PTEs / free the slot. The loser frees its freshly-read frame; the
    // slot was already freed by whoever moved the PTE on.
    const new_pte = (frame.raw() & paging.PAGE_MASK) | flags | paging.PRESENT;
    // Hand the frame from the PCB channel to the PTE, clearing first and
    // pinning across the handoff — exactly the phase-3 ordering rule, and for
    // the same reason: while both name the frame, a kill frees it twice
    // (reclaimInflightFrame from the channel, then destroyAddressSpace from the
    // now-PRESENT PTE), and a double-freed frame comes back out of the PMM to a
    // second owner.
    const pin_in = spinlock.pinPreemption();
    process.clearInflightFrame();
    race_delay.point();
    if (@cmpxchgStrong(u64, pte_ptr, original, new_pte, .seq_cst, .seq_cst)) |_| {
        pmm.freeFrame(frame);
        spinlock.unpinPreemption(pin_in);
        trace("swapIn CAS_LOST post=0x{X}", .{@atomicLoad(u64, pte_ptr, .acquire)});
        // CAS loss ⇒ another thread made progress on this PTE since our read.
        // Every possible current state resolves through the caller's re-fault:
        // PRESENT (winner installed — access just works), 0 (teardown/munmap —
        // lazy reload or SIGSEGV, both correct), SWAPPED again (winner + user
        // write + re-evict — next fault swaps it back in), SWAP_INFLIGHT
        // (re-evict in progress — faulter blocks on .swap_evict). So report
        // success unconditionally; only OUR OWN alloc/IO failures may return
        // false. The old `post & PRESENT` filter wrongly cascaded the 0 and
        // re-SWAPPED shapes to trySwapInPage → .oom → OOM-kill of an innocent
        // process — the same CAS-loss regression class as 2026-05-23/24, one
        // more spot those sweeps missed.
        return true;
    }
    // Before the unpin too: the entry names the slot no more, only this
    // frame does, and a kill would leave it taken for good.
    freeSlot(slot);
    spinlock.unpinPreemption(pin_in);
    trace("swapIn CAS_WON shootdown va=0x{X}", .{va});
    // Flush peers and this CPU so the freshly-installed frame is visible
    // at once on the faulting CPU.
    tlb.flushPage(.{ .space = space }, va);
    trace("swapIn DONE", .{});
    const in_n = @atomicRmw(u64, &pages_in, .Add, 1, .monotonic) + 1;
    if (in_n == 1 or in_n % 4096 == 0)
        debug.klog("[swap] out={d} in={d} sc={d} dc={d} slots={d}/{d}\n", .{
            @atomicLoad(u64, &pages_out, .monotonic),
            in_n,
            @atomicLoad(u64, &pages_second_chance, .monotonic),
            @atomicLoad(u64, &pages_discarded, .monotonic),
            @atomicLoad(usize, &used_count, .monotonic),
            num_slots,
        });
    return true;
}
