//! A process's address space: which frame each user page maps to, and with
//! what rights. Makes, forks and destroys address spaces; installs, removes
//! and reprotects their pages. The tables themselves, and the way down them,
//! are user_tables.zig.
//!
//! Callers hold the owner's as_lock: the read side to install a page (faults
//! run beside each other, so a PTE is installed by CAS), the write side to
//! unmap, reprotect, fork or destroy. Eviction and swap-in run inside a
//! fault, under the read side too, so none is under way when the write side
//! is held. What it can leave behind is a SWAPPED entry, or an in-flight one
//! whose thread was killed: swap.teardownNonPresent takes both.

const std = @import("std");
const layout = @import("layout.zig");
const memmap = @import("memmap.zig");
const paging = @import("paging.zig");
const pmm = @import("pmm.zig");
const pte_mod = @import("pte.zig");
const swap = @import("swap.zig");
const tasks = @import("../proc/tasks.zig");
const tables = @import("user_tables.zig");
const tlb = @import("../cpu/mmu/tlb.zig");
const Space = @import("../cpu/mmu/pcid.zig").Space;
const race_delay = @import("../debug/race_delay.zig");
const unmap_trace = @import("../debug/unmap_trace.zig");
const Phys = @import("../util/addr.zig").Phys;

const PRESENT = paging.PRESENT;
const READ_WRITE = paging.READ_WRITE;
const USER = paging.USER;
const PAGE_MASK = paging.PAGE_MASK;
pub const NX = paging.NX;

const Root = tables.Root;

pub const MapError = error{
    /// Outside the user window: a bad address from the program. Fail the
    /// call, or SIGSEGV.
    BadVA,
    /// No frame for the page or for a table on the way. Reclaim and retry.
    Oom,
    /// The page is bound to something else: another frame, or a page on
    /// swap. Installing over it would leak that frame or lose those bytes. A
    /// fault takes it as handled: the access, tried again, finds what is there.
    AlreadyMapped,
};

/// Drop this CPU's TLB entry for `virt`. Other CPUs keep theirs: whoever
/// takes pages away flushes them once, for the whole batch.
inline fn invlpg(virt: usize) void {
    asm volatile ("invlpg (%[addr])"
        :
        : [addr] "r" (virt),
        : .{ .memory = true });
}

// ── Address spaces ──────────────────────────────────────────────────────────

/// The slots every address space shares with the kernel's own PML4: the
/// physmap, the vmalloc arena, the task tables and the kernel image. Shared by reference, so
/// what the kernel changes under them is every process's at once.
const KERNEL_SLOTS = [_]usize{
    layout.pml4Index(layout.PHYSMAP_BASE),
    layout.pml4Index(@as(usize, @import("vmalloc.zig").VMALLOC_BASE)),
    layout.pml4Index(layout.TASKS_BASE),
    layout.pml4Index(layout.KERNEL_VIRT_BASE),
};

/// An address space with an empty user half. Null when out of frames; then
/// `phys_out` is left as it was and there is nothing to destroy.
pub fn createAddressSpace(phys_out: *Phys) ?Root {
    // Below 4 GiB: resuming from S3 loads the suspending task's CR3 in the
    // real-mode trampoline, before the register is 64 bits wide.
    const frame = pmm.allocFrameBelow4G() orelse return null;
    _ = tables.zeroed(frame);
    const pml4 = frame.toVirt().ptr(Root);
    _ = tables.tableAt(&pml4[0]) catch {
        pmm.freeFrame(frame);
        return null;
    };
    const kernel_pml4: [*]const u64 = @ptrFromInt(paging.physToVirt(paging.getKernelPML4Phys()));
    for (KERNEL_SLOTS) |i| pml4[i] = kernel_pml4[i];

    phys_out.* = frame;
    return pml4;
}

/// Free an address space: a reference to every frame it maps, what it has on
/// swap, its tables. The kernel's half is not its own and stays.
///
/// `pml4` must be in no CPU's CR3, this one's included: the free-frame canary
/// lands on its kernel-half entries, and a TLB miss in the kernel would then
/// walk them (pmm.freeFrame reports such a free).
pub fn destroyAddressSpace(pml4: Root, pml4_phys: Phys) void {
    if (tables.below(pml4[0])) |pdpt| {
        var spans = tables.Spans.all(pml4);
        while (spans.next()) |span| {
            for (span.ptes) |*pte| {
                if (pte_mod.holdsUserFrame(pte.*)) {
                    pmm.releaseFrame(tables.frameOf(pte.*));
                } else _ = swap.teardownNonPresent(pte);
            }
            pmm.freeFrame(tables.frameOf(span.pde.*));
        }
        for (pdpt) |pdpte| {
            if (tables.below(pdpte) != null) pmm.freeFrame(tables.frameOf(pdpte));
        }
        pmm.freeFrame(tables.frameOf(pml4[0]));
        // Every user entry goes: until the caller loads another CR3, a stray
        // access to a user address would reach frames that are free now.
        paging.flushTLB();
    }
    pmm.freeFrame(pml4_phys);
}

/// A copy of `parent` for fork: tables of its own, and every page shared with
/// the parent, copy-on-write on both sides if it can be written.
///
/// Null when out of frames. If `phys_out` was set by then, the child is there
/// in part: the caller destroys it, which gives back every reference taken.
/// Parent pages made copy-on-write by then stay so; the next write to one
/// finds a single owner and makes it writable again. No flush is needed
/// for that either: a stale writable entry leads to a frame the parent owns alone.
///
/// A page the parent has on swap stays there, with both as its owners
/// (swap.share): whoever touches it first reads a copy of its own.
pub fn cloneAddressSpace(parent: Root, parent_space: Space, phys_out: *Phys) ?Root {
    const child = createAddressSpace(phys_out) orelse return null;
    var spans = tables.Spans.all(parent);
    while (spans.next()) |span| {
        const child_pt = tables.leafTableAlloc(child, span.va) catch return null;
        for (span.ptes, child_pt) |*from, *to| to.* = shareLeaf(from);
    }
    // On every CPU: another thread of the parent would go on writing through
    // its stale writable entries, into frames the child now reads.
    tlb.flushAll(.{ .space = parent_space });
    return child;
}

/// Take a reference to the page `pte` maps, make the entry copy-on-write if
/// it was writable, and return it for the other address space. A page on swap
/// gets one more owner there. 0 when there is no page to share.
///
/// The CPU sets accessed and dirty bits meanwhile, so the entry is changed by
/// CAS and tried again. The rest of the care is for an entry that changes
/// hands, which the write side of as_lock rules out today: a reference counts
/// only if the entry still names the frame once it is held, else it may be to
/// a stranger's.
fn shareLeaf(pte: *u64) u64 {
    while (true) {
        const old = @atomicLoad(u64, pte, .acquire);
        if (!pte_mod.holdsUserFrame(old)) {
            if (swap.share(old)) {
                if (@atomicLoad(u64, pte, .acquire) == old) return old;
                swap.unshare(old);
            } else if (@atomicLoad(u64, pte, .acquire) == old) return 0;
            continue;
        }
        const frame = tables.frameOf(old);
        // Device memory (a DAX window, a GPU blob) has no count to share it
        // by, and its driver ends the mapping with its owner.
        if (!pmm.isManaged(frame)) return 0;
        // Free already: `old` is out of date, whoever freed the frame
        // rewrote the entry first.
        if (!pmm.acquireFrameIfLive(frame)) continue;

        if (old & READ_WRITE == 0) {
            // Read-only, copy-on-write already, or parked by PROT_NONE
            // (reprotectUserRange makes that one copy-on-write if either side
            // gets to write it).
            if (@atomicLoad(u64, pte, .acquire) == old) return old;
        } else {
            const cow = (old & ~READ_WRITE) | paging.COW;
            race_delay.point();
            if (@cmpxchgStrong(u64, pte, old, cow, .seq_cst, .seq_cst) == null) return cow;
        }
        pmm.releaseFrame(frame);
    }
}

// ── One page ────────────────────────────────────────────────────────────────

/// Pointer to the PTE of `virt`, null when there is no table for it. The
/// entry itself need not be present: swap and the fault path look at what is
/// there instead.
pub fn userPtePtr(pml4: Root, virt: usize) ?*u64 {
    if (virt < layout.USER_SPACE_START or virt >= layout.USER_SPACE_END) return null;
    const pt = tables.leafTable(pml4, virt) orelse return null;
    return &pt[layout.ptIndex(virt)];
}

/// The frame mapped at `virt`, null when no page is present there.
pub fn resolveUserPhys(pml4: Root, virt: usize) ?Phys {
    const pte = (userPtePtr(pml4, virt) orelse return null).*;
    return if (pte & PRESENT != 0) tables.frameOf(pte) else null;
}

/// Map `phys` at `virt` with `flags` (PRESENT is added). See installUserPage.
pub fn mapUserPage(pml4: Root, virt: usize, phys: Phys, flags: u64) MapError!void {
    _ = try installUserPage(pml4, virt, phys, flags);
}

/// mapUserPage that tells whether this call made the mapping: false when the
/// same frame was mapped there already (its flags are brought to `flags`).
/// A caller that took a frame reference for the mapping gives it back then.
pub fn installUserPage(pml4: Root, virt: usize, phys: Phys, flags: u64) MapError!bool {
    if (!memmap.isUserDataAddr(virt)) return error.BadVA;
    const pt = try tables.leafTableAlloc(pml4, virt);
    const pte = &pt[layout.ptIndex(virt)];
    const new = (phys.raw() & PAGE_MASK) | flags | PRESENT;

    const made = while (true) {
        const old = @atomicLoad(u64, pte, .acquire);
        if (old == new) return false;
        // Nonzero and not present is a page on swap, or on its way there.
        if (old != 0 and (old & PRESENT == 0 or (old ^ new) & PAGE_MASK != 0)) return error.AlreadyMapped;
        race_delay.point();
        // Lost to another fault on this page: look at what it put there.
        if (@cmpxchgStrong(u64, pte, old, new, .seq_cst, .seq_cst) != null) continue;
        break old == 0;
    };
    if (!made) invlpg(virt);

    // For the autopsy's "who mapped this address?".
    const pid: tasks.Pid = if (@import("../cpu/smp.zig").currentPid()) |p| @intCast(p) else tasks.NO_PID;
    @import("../debug/kdbg.zig").mmapEvent(pid, virt, phys.raw() & PAGE_MASK, flags);
    return made;
}

/// Initial contents of a page about to be published: `src[0..len]` at
/// `dst_off`, zeros everywhere else. The default is an all-zero page.
pub const PageFill = struct {
    src: [*]const u8 = undefined,
    dst_off: usize = 0,
    len: usize = 0,
};

/// Map a new zeroed frame at `virt`. See allocFillAndMapUserPage.
pub fn allocAndMapUserPage(pml4: Root, virt: usize, flags: u64) MapError!Phys {
    return allocFillAndMapUserPage(pml4, virt, flags, .{});
}

/// Map a new frame at `virt`, holding `fill`, and return it. The frame is
/// filled BEFORE its PTE is published: from then on another thread can read
/// the page, and a later fill would show it the previous owner's bytes or a
/// half-copied file page.
///
/// When another CPU's fault on the same page wins, this frame goes back and
/// the winner's is returned: it was filled the same before it was published.
/// AlreadyMapped is left for a binding that is not a present frame: a page
/// on swap.
pub fn allocFillAndMapUserPage(pml4: Root, virt: usize, flags: u64, fill: PageFill) MapError!Phys {
    // Leaves the PMM's reserve to the kernel.
    const frame = pmm.allocFrameUser() orelse return error.Oom;
    const page = frame.toVirt().ptr([*]u8);
    @memset(page[0..4096], 0);
    if (fill.len != 0) @memcpy(page[fill.dst_off..][0..fill.len], fill.src[0..fill.len]);
    mapUserPage(pml4, virt, frame, flags) catch |e| {
        pmm.freeFrame(frame);
        if (e != error.AlreadyMapped) return e;
        return resolveUserPhys(pml4, virt) orelse e;
    };
    return frame;
}

/// Unmap the page at `virt` and return its frame, which is the caller's to
/// release; null if none was present. Flushes this CPU only: the caller
/// flushes the others. A range goes through unmapUserRange.
pub fn unmapUserPage(pml4: Root, virt: usize) ?Phys {
    const pte = userPtePtr(pml4, virt) orelse return null;
    const old = pte.*;
    if (old & PRESENT == 0) return null;
    pte.* = 0;
    invlpg(virt);
    return tables.frameOf(old);
}

// ── Ranges ──────────────────────────────────────────────────────────────────

/// Unmap every page in [start, end), with what it has on swap, and take out
/// the tables that leaves empty; returns how many pages were present. The PDPT
/// stays until the address space goes.
///
/// Nothing is flushed here, the range is covered in `rc`: the caller's
/// `rc.flush()` flushes it once and only then gives the frames and tables back.
pub fn unmapUserRange(pml4: Root, start: usize, end: usize, rc: *Reclaim) usize {
    var freed: usize = 0;
    var spans = tables.Spans.init(pml4, start, end);
    rc.cover(spans.va, spans.end);
    while (spans.next()) |span| {
        for (span.ptes, 0..) |*pte, i| {
            const old = pte.*;
            if (!pte_mod.holdsUserFrame(old)) {
                _ = swap.teardownNonPresent(pte);
                continue;
            }
            pte.* = 0;
            rc.add(tables.frameOf(old));
            unmap_trace.note(tables.frameOf(old), span.vaOf(i), rc.space);
            freed += 1;
        }
        if (tables.unlinkEmpty(span.pde)) |pt| {
            rc.add(pt);
            if (tables.unlinkEmpty(span.pdpte)) |pd| rc.add(pd);
        }
    }
    return freed;
}

/// What unmapUserRange took out of an address space -- frames, page tables,
/// and the span of addresses -- until `flush`: every CPU drops the span
/// first, then the frames go. Before that a thread on another CPU can still
/// reach them through a stale entry and write into a frame that already
/// belongs to someone else. Kept in kernel pages chained through their last
/// slot, never in the frames themselves, which such a write would hit too.
pub const Reclaim = struct {
    space: Space,
    /// Newest chunk's phys, 0 = none. Its last slot holds the previous one's.
    chunk: u64 = 0,
    /// Slots used in `chunk`.
    n: usize = 0,
    /// Addresses whose PTEs changed since the last flush: [lo, hi).
    lo: u64 = std.math.maxInt(u64),
    hi: u64 = 0,

    const SLOTS = 511;

    fn slots(phys: u64) [*]u64 {
        return Phys.of(phys).toVirt().ptr([*]u64);
    }

    /// PTEs in [lo, hi) changed: the flush has to reach them.
    pub fn cover(self: *Reclaim, lo: u64, hi: u64) void {
        if (lo >= hi) return;
        self.lo = @min(self.lo, lo & ~@as(u64, 0xFFF));
        self.hi = @max(self.hi, (hi + 0xFFF) & ~@as(u64, 0xFFF));
    }

    /// `frame` is out of the tables already: with no frame for bookkeeping
    /// the whole space is flushed here and everything freed at once. The span
    /// stays: what is unmapped after this still waits for `flush`.
    fn add(self: *Reclaim, frame: Phys) void {
        if (self.chunk == 0 or self.n == SLOTS) {
            const page = pmm.allocFrame() orelse {
                tlb.flushAll(.{ .space = self.space });
                self.free();
                pmm.freeFrame(frame);
                return;
            };
            slots(page.raw())[SLOTS] = self.chunk;
            self.chunk = page.raw();
            self.n = 0;
        }
        slots(self.chunk)[self.n] = frame.raw();
        self.n += 1;
    }

    /// Every CPU drops the covered span, then what was collected is freed.
    /// The one way out of a Reclaim.
    pub fn flush(self: *Reclaim) void {
        if (self.hi > self.lo) tlb.flushRange(.{ .space = self.space }, self.lo, (self.hi - self.lo) >> 12);
        self.lo = std.math.maxInt(u64);
        self.hi = 0;
        self.free();
    }

    fn free(self: *Reclaim) void {
        var c = self.chunk;
        var n = self.n;
        while (c != 0) {
            const s = slots(c);
            for (s[0..n]) |p| pmm.freeFrame(Phys.of(p));
            const prev = s[SLOTS];
            pmm.freeFrame(Phys.of(c));
            c = prev;
            n = SLOTS;
        }
        self.chunk = 0;
        self.n = 0;
    }
};

/// Give every page in [start, end) that holds a frame the protection `flags`
/// (protToMapFlags / cacheMapFlags output). A page that is not there (never
/// faulted in, on swap) comes back with its region's prot. Nothing is
/// flushed: the caller flushes the range once. The write side of as_lock
/// also keeps a fork from raising a frame's count under reprotected's check.
pub fn reprotectUserRange(pml4: Root, start: usize, end: usize, flags: u64) void {
    var spans = tables.Spans.init(pml4, start, end);
    while (spans.next()) |span| {
        for (span.ptes) |*pte| {
            // By CAS: the CPU sets accessed and dirty bits under us.
            while (true) {
                const old = @atomicLoad(u64, pte, .acquire);
                if (!pte_mod.holdsUserFrame(old)) break;
                race_delay.point();
                if (@cmpxchgStrong(u64, pte, old, reprotected(old, flags), .seq_cst, .seq_cst) == null) break;
            }
        }
    }
}

/// `pte` with the protection `flags`. It keeps its frame, accessed and dirty
/// bits, caching type, and copy-on-write: such a page stays read-only, so its
/// first write still copies. A page that gains write while another address
/// space maps its frame (it was read-only when a fork shared it) becomes
/// copy-on-write too.
fn reprotected(pte: u64, flags: u64) u64 {
    const KEEP = PAGE_MASK | paging.COW | paging.ACCESSED | paging.DIRTY |
        paging.WRITE_THROUGH | paging.CACHE_DISABLE | paging.PAT_BIT_4K;
    const new = (pte & KEEP) | flags | PRESENT;
    const gains_write = flags & READ_WRITE != 0 and pte & READ_WRITE == 0;
    if (pte & paging.COW != 0 or (gains_write and pmm.frameRefCount(tables.frameOf(pte)) > 1))
        return (new & ~READ_WRITE) | paging.COW;
    return new;
}

/// How many pages of the user half are present.
pub fn countUserPages(pml4: Root) usize {
    var n: usize = 0;
    var spans = tables.Spans.all(pml4);
    while (spans.next()) |span| {
        for (span.ptes) |pte| n += @intFromBool(pte_mod.holdsUserFrame(pte));
    }
    return n;
}

// ── Protection to PTE flags ─────────────────────────────────────────────────

/// Translate a Linux-style prot bitmask (bit 0 = PROT_READ, bit 1 = PROT_WRITE,
/// bit 2 = PROT_EXEC) into the PTE-flag bits to OR with `PRESENT` when mapping
/// a user page. PROT_READ has no representation — pages are readable as soon
/// as PRESENT is set; PROT_NONE = 0 gives a parked page (paging.PARKED, no
/// USER), which no user access reaches. Zero-cost for the common RWX case.
pub fn protToMapFlags(prot: u8) u64 {
    if (prot & 0x07 == 0) return paging.PARKED | NX;
    var f: u64 = USER;
    if ((prot & 0x02) != 0) f |= READ_WRITE;
    if ((prot & 0x04) == 0) f |= NX;
    return f;
}

/// Map flags for a page served from the unified page cache (file-backed mmap).
/// A cache frame is SHARED across mappers, so it must NEVER be mapped directly
/// writable. If the region permits writes we map it READ-ONLY + COW: the first
/// write faults into handleCowFault, which — because the cache's own reference
/// keeps the frame's refcount >= 2 — always copies into a private frame and
/// drops one ref back to the cache (never steals the shared page). If the region
/// is read-only we map plain RO so a write genuinely faults (SIGSEGV) instead of
/// silently COW-succeeding, honoring PROT_READ. Used by BOTH the fault path and
/// sysMprotect (so an mprotect can't strip the COW bit off a live cache page).
pub fn cacheMapFlags(prot: u8) u64 {
    const base = protToMapFlags(prot);
    if ((prot & 0x02) != 0) return (base & ~READ_WRITE) | paging.COW;
    return base;
}
