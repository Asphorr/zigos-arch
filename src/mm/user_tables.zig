//! The page tables under a process's PML4[0], and the one way down them:
//! PML4 → PDPT → PD → PT, whose entries are the PTEs of 4 KB pages. Whoever
//! needs one PTE asks `leafTable`, whoever maps a page `leafTableAlloc`,
//! whoever goes over a range `Spans`. What a PTE says and what becomes of it
//! is vmm.zig's and swap.zig's business; nothing here looks inside one.
//!
//! The user half has no huge pages: an address space starts from an empty
//! PDPT and only tables are linked under it. A walk takes a huge entry for
//! "no table here"; an install that meets one panics.
//!
//! Locking is the owner's as_lock. Tables appear under its read side, where
//! faults run beside each other: so an entry is linked by CAS, and read once,
//! as the word that is then followed. Tables go only under the write side, so
//! one that a walk has reached stays for as long as the caller holds the lock.

const std = @import("std");
const layout = @import("layout.zig");
const paging = @import("paging.zig");
const pmm = @import("pmm.zig");
const race_delay = @import("../debug/race_delay.zig");
const Phys = @import("../util/addr.zig").Phys;

const PRESENT = paging.PRESENT;
const HUGE = paging.PAGE_SIZE_FLAG;

/// An entry above the PTE allows everything: the PTE decides alone.
const TABLE_FLAGS: u64 = PRESENT | paging.READ_WRITE | paging.USER;

const PAGE: usize = 1 << 12;
/// What one table of each level maps.
const PT_SPAN: usize = 1 << 21;
const PD_SPAN: usize = 1 << 30;
const PDPT_SPAN: usize = 1 << 39;

pub const Root = [*]align(4096) u64;
pub const Table = [512]u64;

pub inline fn frameOf(entry: u64) Phys {
    return Phys.of(entry & paging.PAGE_MASK);
}

/// `frame`, cleared to be a table.
pub fn zeroed(frame: Phys) *Table {
    const table = frame.toVirt().ptr(*Table);
    @memset(table, 0);
    return table;
}

/// The table `entry` points to, null if it points to none. An entry that
/// leads out of the physmap is a corrupt table page: panics with the entry,
/// which the overflow in physToVirt would not name.
pub inline fn below(entry: u64) ?*Table {
    if (entry & (PRESENT | HUGE) != PRESENT) return null;
    const frame = frameOf(entry);
    if (frame.raw() >= paging.PHYSMAP_SIZE) corrupt(entry);
    return frame.toVirt().ptr(*Table);
}

fn corrupt(entry: u64) noreturn {
    @branchHint(.cold);
    @import("../debug/serial.zig").print("[vmm] table entry 0x{X} points outside the physmap: its table page is corrupt\n", .{entry});
    @panic("user page tables: entry outside the physmap");
}

/// `below` for a report that reads dying and damaged tables: never panics.
pub fn peek(entry: u64) ?*const Table {
    if (frameOf(entry).raw() >= paging.PHYSMAP_SIZE) return null;
    return below(entry);
}

inline fn load(slot: *const u64) u64 {
    return @atomicLoad(u64, slot, .acquire);
}

/// The PT that holds the PTE of `va` (at layout.ptIndex), null when there is none.
pub inline fn leafTable(pml4: Root, va: usize) ?*Table {
    const pdpt = below(load(&pml4[layout.pml4Index(va)])) orelse return null;
    const pd = below(load(&pdpt[layout.pdptIndex(va)])) orelse return null;
    return below(load(&pd[layout.pdIndex(va)]));
}

/// leafTable that links the tables missing on the way. On Oom the ones it
/// did link stay: empty, and the address space's like any other.
pub fn leafTableAlloc(pml4: Root, va: usize) error{Oom}!*Table {
    const pdpt = try tableAt(&pml4[layout.pml4Index(va)]);
    const pd = try tableAt(&pdpt[layout.pdptIndex(va)]);
    return tableAt(&pd[layout.pdIndex(va)]);
}

/// The table `slot` points to, a new empty one if it had none.
pub fn tableAt(slot: *u64) error{Oom}!*Table {
    const cur = load(slot);
    if (cur & PRESENT != 0) return below(cur) orelse @panic("user page tables: a huge page where a table belongs");
    const frame = pmm.allocFrame() orelse return error.Oom;
    const fresh = zeroed(frame);
    race_delay.point();
    const winner = @cmpxchgStrong(u64, slot, cur, frame.raw() | TABLE_FLAGS, .acq_rel, .acquire) orelse return fresh;
    // A fault on another page of the same span linked its table first. A
    // plain store here would drop that table with every PTE put into it since.
    pmm.freeFrame(frame);
    return below(winner) orelse error.Oom;
}

/// The part of a range that one PT holds.
pub const Span = struct {
    ptes: []u64,
    /// The address ptes[0] maps; each next one maps the page after.
    va: usize,
    /// The entries that lead to this PT and to its PD, for unlinkEmpty.
    pde: *u64,
    pdpte: *u64,

    pub inline fn vaOf(self: Span, i: usize) usize {
        return self.va + i * PAGE;
    }
};

/// The PTs that exist under a range, lowest first. Where a table is missing,
/// all it would map is stepped over at once. Each step starts from the root,
/// so the caller may take out or free the tables of a span it was given.
pub const Spans = struct {
    pml4: Root,
    va: usize,
    end: usize,

    /// [start, end), widened to whole pages. Empty for a range that is not
    /// inside the user window.
    pub fn init(pml4: Root, start: usize, end: usize) Spans {
        const none: Spans = .{ .pml4 = pml4, .va = 0, .end = 0 };
        if (start >= end or start < layout.USER_SPACE_START or end > layout.USER_SPACE_END) return none;
        return .{ .pml4 = pml4, .va = start & ~(PAGE - 1), .end = (end + PAGE - 1) & ~(PAGE - 1) };
    }

    /// Everything there is: PML4[0] whole.
    pub fn all(pml4: Root) Spans {
        return .{ .pml4 = pml4, .va = 0, .end = PDPT_SPAN };
    }

    pub fn next(self: *Spans) ?Span {
        while (self.va < self.end) {
            const va = self.va;
            self.va = after(va, PDPT_SPAN);
            const pdpt = below(load(&self.pml4[layout.pml4Index(va)])) orelse continue;
            const pdpte = &pdpt[layout.pdptIndex(va)];
            self.va = after(va, PD_SPAN);
            const pd = below(load(pdpte)) orelse continue;
            const pde = &pd[layout.pdIndex(va)];
            self.va = after(va, PT_SPAN);
            const pt = below(load(pde)) orelse continue;

            const pages = (@min(self.va, self.end) - va) / PAGE;
            return .{ .ptes = pt[layout.ptIndex(va)..][0..pages], .va = va, .pde = pde, .pdpte = pdpte };
        }
        return null;
    }

    /// The first address past the `span`-sized block `va` is in.
    inline fn after(va: usize, span: usize) usize {
        return (va | (span - 1)) + 1;
    }
};

comptime {
    // all() is the whole user window.
    std.debug.assert(layout.USER_SPACE_END == PDPT_SPAN);
}

/// Take the table `slot` points to out of the tree if nothing is left in it,
/// and return its frame. The caller frees it after the TLB flush: another
/// CPU's paging-structure cache may still lead there. A swapped-out page's
/// entry is not present but not zero either, and keeps its table.
pub fn unlinkEmpty(slot: *u64) ?Phys {
    const entry = load(slot);
    const table = below(entry) orelse return null;
    if (!std.mem.allEqual(u64, table, 0)) return null;
    @atomicStore(u64, slot, 0, .release);
    return frameOf(entry);
}

/// The PTE of `va`, 0 when there is none, for a report (see peek).
pub fn peekPte(pml4: Root, va: usize) u64 {
    const pdpt = peek(pml4[layout.pml4Index(va)]) orelse return 0;
    const pd = peek(pdpt[layout.pdptIndex(va)]) orelse return 0;
    const pt = peek(pd[layout.pdIndex(va)]) orelse return 0;
    return pt[layout.ptIndex(va)];
}
