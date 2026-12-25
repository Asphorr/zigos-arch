// x86_64 long mode virtual memory manager
// 4-level paging: PML4 → PDPT → PD → PT
// Each table has 512 entries of u64 (8 bytes each, 4096 bytes per table)

const pmm = @import("pmm.zig");
const paging = @import("paging.zig");
const debug = @import("../debug/debug.zig");
const heap = @import("heap.zig");
const memmap = @import("memmap.zig");
const swap = @import("swap.zig");
const tlb = @import("../cpu/mmu/tlb.zig");
const Space = @import("../cpu/mmu/pcid.zig").Space;
const pte_mod = @import("pte.zig");
const Phys = @import("../util/addr.zig").Phys;
const race_delay = @import("../debug/race_delay.zig");
const std = @import("std");

const PRESENT: u64 = paging.PRESENT;
const READ_WRITE: u64 = paging.READ_WRITE;
const USER: u64 = paging.USER;
const PAGE_SIZE_FLAG: u64 = paging.PAGE_SIZE_FLAG;
const PAGE_MASK: u64 = paging.PAGE_MASK;

// Gap #14 (2026-05-20): the local `const PAGE_SIZE: u64 = 4096;` was
// dead code — never referenced anywhere in this file. Deleted.
pub const USER_SPACE_START: u64 = memmap.USER_SPACE_START;
pub const USER_SPACE_END: u64 = memmap.USER_SPACE_END;

/// Errors `mapUserPage` can return. Replacing the previous `void` signature
/// is a load-bearing change: silent rejection was the bug class behind the
/// 2026-05-20 Q1 lazy-fault leak (the PF handler called mapUserPage,
/// assumed success, fault re-fired forever — leaking 200 MB of frames
/// before OOM). Each variant names a distinct caller-policy outcome:
///   BadVA         — virt outside USER_SPACE_START..USER_SPACE_END.
///                   Programmer bug or malicious user-VA in syscall arg.
///                   Caller should fail the syscall with E_FAULT / SIGSEGV.
///   Oom           — PT/PD/PDPT alloc failed under PMM pressure. Caller
///                   should run reclaim + retry, then OOM-kill if still
///                   short. Not a programmer bug.
///   AlreadyMapped — virt already has a binding that isn't ours to
///                   overwrite: a *different* physical frame installed
///                   (a two-CPU same-page fault race, or a double-mmap
///                   caller bug), or a swap-marked non-present PTE
///                   (SWAPPED/SWAP_INFLIGHT — blind-installing would leak
///                   the slot and destroy the swapped bytes).
///                   `allocAndMapUserPage` resolves the present case to
///                   the winning frame and propagates the rest; fault
///                   paths treat it as "handled, retry the access".
/// (History: a `KernelHeap` variant existed pre-Phase-3; the heap-collision
/// check it reported was removed 2026-05-20 — see mapUserPage's body.)
pub const MapError = error{ BadVA, Oom, AlreadyMapped };

/// Invalidate the TLB entry for a single virtual address on the local
/// CPU only. Used inside vmm by single-page mutators; other CPUs need a
/// tlb flush, one per batch.
inline fn invlpg(virt: usize) void {
    asm volatile ("invlpg (%[addr])"
        :
        : [addr] "r" (virt),
        : .{ .memory = true });
}

/// Extract the physical address from a page table entry.
inline fn entryPhys(entry: u64) usize {
    return @intCast(entry & PAGE_MASK);
}

/// Convert a physical address to a page table pointer through the kernel
/// physmap (high-half VA, kernel-only). Replaces the old phys==virt
/// identity reliance — works regardless of whether PML4[0] is still alive.
///
/// Gap #9 (2026-05-20): panic if PRESENT is clear. Every current caller
/// already checks PRESENT first; the panic catches future callers that
/// forget. Without it, a `tableFromEntry(non_present)` returns
/// `physToVirt(0)` — which lands on the BIOS area, and a stray non-zero
/// bit in the BIOS data could overflow u64 inside the next physToVirt
/// (ReleaseSafe panics on integer overflow, masking the real cause).
inline fn tableFromEntry(entry: u64) [*]u64 {
    if (entry & PRESENT == 0) @panic("tableFromEntry: entry not present");
    const phys = entryPhys(entry);
    // Validate phys is within physmap-covered range. A garbage PD entry
    // (corrupted table page) can have bit 51 set in the phys field; the
    // next `physToVirt(phys) = PHYSMAP_BASE + phys` then overflows u64
    // and ReleaseSafe panics on integer overflow without telling us the
    // original PTE was the problem. With this guard, the panic message
    // points at the corrupt PTE directly so the autopsy ring lookup in
    // pmm.freeFrame's underflow path lines up with the right phys.
    if (phys >= paging.PHYSMAP_SIZE) {
        @import("../debug/serial.zig").print(
            "[vmm] tableFromEntry: out-of-physmap PTE=0x{X} phys=0x{X} — table page is corrupt\n",
            .{ entry, phys },
        );
        @panic("tableFromEntry: phys outside physmap (corrupt PTE)");
    }
    return @ptrFromInt(paging.physToVirt(phys));
}

/// Allocate a zeroed page frame and return it as a table pointer (via the
/// physmap so the kernel can write zeros without depending on PML4[0]).
const TableAlloc = struct { ptr: [*]u64, phys: Phys };

fn allocZeroedTable() ?TableAlloc {
    return zeroed(pmm.allocFrame() orelse return null);
}

/// A PML4. Below 4 GiB: resuming from S3 loads the suspending task's CR3 in
/// the real-mode trampoline, before the register is 64 bits wide.
fn allocZeroedRoot() ?TableAlloc {
    return zeroed(pmm.allocFrameBelow4G() orelse return null);
}

fn zeroed(phys: Phys) TableAlloc {
    const ptr = phys.toVirt().ptr([*]u64);
    @memset(ptr[0..512], 0);
    return .{ .ptr = ptr, .phys = phys };
}

/// Build a page table entry from physical address and flags.
inline fn makeEntry(phys: Phys, flags: u64) u64 {
    return phys.raw() | flags;
}

/// Create a new per-process address space (PML4).
///
/// Phase 2d simplified layout:
///   PML4[0]    fresh empty PDPT — user owns the entire low half. mapUserPage
///              fills entries lazily as the process faults pages in. The kernel
///              never accesses low VAs from user CR3 (post-Phase-2c sweep —
///              see paging.physToVirt callers); inheriting kernel low-identity
///              entries here used to be necessary but now is dead weight.
///   PML4[256]  inherited from kernel master — physmap (kernel-only).
///              Required because the kernel's page-table walkers and DMA
///              accesses run under whatever CR3 happens to be loaded.
///   PML4[511]  inherited from kernel master — kernel image at -2 GB.
///              LSTAR / IDT / .text live here, so syscall/IRQ entry needs it.
pub fn createAddressSpace(phys_out: *Phys) ?[*]align(4096) u64 {
    const alloc = allocZeroedRoot() orelse return null;
    const pml4: [*]align(4096) u64 = @alignCast(alloc.ptr);

    // PML4[0]: fresh empty PDPT. User-owned; mapUserPage will populate as
    // the process touches pages. USER bit on the pointer so user-mode walks
    // can traverse it.
    const pdpt_alloc = allocZeroedTable() orelse {
        pmm.freeFrame(alloc.phys);
        return null;
    };
    pml4[0] = makeEntry(pdpt_alloc.phys, PRESENT | READ_WRITE | USER);

    // Inherit the kernel high-half mappings by reference. Any kernel-side
    // change (e.g., installWriteWatch splitting a 1 GB page) propagates to
    // every process automatically because we share the underlying PDPT pages.
    // [256] = physmap, [258] = vmalloc arena, [511] = kernel image.
    const kernel_pml4: [*]const u64 = @ptrFromInt(paging.physToVirt(paging.getKernelPML4Phys()));
    pml4[256] = kernel_pml4[256];
    pml4[258] = kernel_pml4[258];
    pml4[511] = kernel_pml4[511];

    phys_out.* = alloc.phys;
    return pml4;
}

// Every CR3 load goes through cpu/mmu/pcid.zig (load, loadKernel): its
// bookkeeping of who has which address space loaded is what TLB flushes
// are sent by.

/// Map a 4KB user page at the given virtual address in the given PML4.
/// Walks PML4→PDPT→PD→PT, allocating intermediate tables as needed.
/// Handles splitting 1GB pages (UEFI bootloader) at the PDPT level and 2MB
/// pages at the PD level into smaller pages on first user write.
///
/// Returns `MapError` on rejection (see the enum doc-comment for the policy
/// each variant implies). The previous `void` signature swallowed every
/// failure mode silently — see the 2026-05-20 Q1 lazy-fault-leak post-mortem.
/// Callers MUST handle the error union; the PF handler in particular needs
/// `BadVA` / `KernelHeap` to deliver SIGSEGV instead of looping.
///
/// `AlreadyMapped` is returned ONLY when the PTE points at a different phys
/// than the one being installed. Same-phys + new-flags is a no-op (we'd be
/// installing the same mapping) and is reported as success after a local
/// invlpg to make sure the flag change is visible. This keeps the contract
/// idempotent under multi-CPU lazy-fault races.
pub fn mapUserPage(pml4: [*]align(4096) u64, virt: usize, phys: Phys, flags: u64) MapError!void {
    _ = try installUserPage(pml4, virt, phys, flags);
}

/// mapUserPage that tells whether this call made the mapping: false when the
/// same frame was mapped there already (its flags are brought to `flags`).
/// A caller that took a frame reference for the mapping gives it back then.
pub fn installUserPage(pml4: [*]align(4096) u64, virt: usize, phys: Phys, flags: u64) MapError!bool {
    if (!memmap.isUserDataAddr(virt)) return error.BadVA;
    // Historical note: this used to also reject any user VA falling inside
    // [KERNEL_HEAP_BASE, KERNEL_HEAP_BASE+KERNEL_HEAP_SIZE) as a defense
    // against user/kernel low-half aliasing. That check was vestigial
    // post-Phase-3 (kernel master PML4[0] is dropped to 0 — kernel reaches
    // every low-PA frame through the high-half physmap, never through
    // a low-half VA, so a user mapping at user-VA 0xA00000 in a per-process
    // PT cannot collide with the kernel's heap PHYS at the same number).
    // It crashed Quake1 (region[3] spans 0x56E000..0x1622000, straddling
    // the heap range) on its first BSS page-fault inside the forbidden
    // window. Removed 2026-05-20.

    const vaddr: u64 = @intCast(virt);
    const paddr: u64 = phys.raw();

    // Extract indices for each level
    const pml4_idx = (vaddr >> 39) & 0x1FF;
    const pdpt_idx = (vaddr >> 30) & 0x1FF;
    const pd_idx = (vaddr >> 21) & 0x1FF;
    const pt_idx = (vaddr >> 12) & 0x1FF;

    // --- Level 1: PML4 → PDPT (always private per-process) ---
    const pdpt = tableFromEntry(pml4[pml4_idx]);

    // --- Level 1.5: 1 GB huge-page split (Phase 3 unreachable) ---
    // Gap #11 (2026-05-20): under Phase 3 the kernel master PML4[0] is
    // zero (see paging.dropKernelLowHalf), and `createAddressSpace` gives
    // every process a fresh empty PDPT. There's no inheritance path that
    // could put a 1 GB huge in user PDPT[*]. Pre-Phase 3 this branch
    // existed to handle UEFI's 1 GB identity map leaking into the user
    // PDPT by reference; that vector is closed. If we ever hit this
    // panic, the boot-time PML4 layout has regressed — we'd rather know
    // than silently split kernel-owned memory into user-accessible pages.
    if (pdpt[pdpt_idx] & PRESENT != 0 and pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) {
        @panic("mapUserPage: 1 GB huge in user PDPT — Phase 3 invariant violated");
    }

    // --- Level 2: PDPT → PD ---
    // Phase 3: per-process PML4[0]'s PDPT is fully user-owned (created
    // empty by createAddressSpace; kernel master's PML4[0] is zero). No
    // aliasing of kernel low-half tables, so no COW comparison needed.
    const pd = try resolveOrAlloc(pdpt, pdpt_idx);

    // --- Level 3: PD → PT ---
    // Gap #11 (2026-05-20): same Phase 3 reasoning as the 1 GB branch
    // above — a 2 MB huge under user PD can only exist if a 1 GB split
    // installed it, and the 1 GB split is now unreachable. Panic if it
    // fires; we'd rather catch the regression than silently install
    // 511 kernel-only sibling PTEs that the user then re-faults through
    // one at a time (and which would also collide with the new
    // gap #2 AlreadyMapped check, producing spurious lazy-fault rejects).
    if (pd[pd_idx] & PRESENT != 0 and pd[pd_idx] & PAGE_SIZE_FLAG != 0) {
        @panic("mapUserPage: 2 MB huge in user PD — Phase 3 invariant violated");
    }
    // Same CAS-guarded resolve as the PDPT level (this used to be a hand-
    // rolled copy of resolveOrAlloc minus the race handling).
    const pt = try resolveOrAlloc(pd, pd_idx);

    // --- Level 4: Check the 4KB PTE, then write ---
    // Gap #2 fix: detect double-install. The previous `pt[pt_idx] = ...`
    // unconditionally overwrote any prior frame, leaking it. The kdbg
    // mmap-ring's "same virt twice with different phys" autopsy was
    // pointing at THIS line.
    //
    // Multi-CPU lazy-fault race policy:
    //   - Same phys, same flags: idempotent. Treat as success.
    //   - Same phys, different flags: flag update (mprotect-via-remap).
    //     Write the new flags + local invlpg so the CPU sees them.
    //   - Different phys: error.AlreadyMapped. Caller (typically
    //     allocAndMapUserPage) frees its newly-allocated frame and
    //     uses the winner's mapping.
    // The whole policy runs as a CAS loop: faults hold only the read side of
    // as_lock, so two CPUs installing the SAME page used to both pass the not-present
    // check and plain-store — last writer won and the loser's frame leaked
    // WITHOUT the AlreadyMapped protocol ever firing (it only caught losers
    // that arrived after the winner's store became visible). A CAS makes
    // exactly one installer win; the loser re-reads and takes the
    // present-branch policy against the winner's PTE.
    const new_pte: u64 = (paddr & PAGE_MASK) | flags | PRESENT;
    var installed = true;
    while (true) {
        const old_pte = @atomicLoad(u64, &pt[pt_idx], .acquire);
        if (old_pte & PRESENT != 0) {
            // Compare phys in u64 form on both sides to dodge usize/u64
            // mismatch. Same-phys → flag update or no-op; different phys →
            // AlreadyMapped.
            if ((old_pte & PAGE_MASK) != (paddr & PAGE_MASK)) return error.AlreadyMapped;
            if (old_pte == new_pte) return false; // already exactly what we want
            race_delay.point();
            if (@cmpxchgStrong(u64, &pt[pt_idx], old_pte, new_pte, .seq_cst, .seq_cst) != null) continue;
            invlpg(virt);
            installed = false;
            break;
        }
        if (old_pte != 0) {
            // Non-present but nonzero: SWAPPED or SWAP_INFLIGHT. Blind-
            // installing here would leak the swap slot and REPLACE the
            // swapped-out bytes with a fresh frame (silent data loss) — the
            // shape is reachable when a full map+evict cycle completes
            // inside our fault window (host vCPU pauses make such windows
            // arbitrarily long on this rig). The VA has a live binding that
            // isn't ours to overwrite: report AlreadyMapped and let the
            // caller's retried access resolve through the swap-in path.
            return error.AlreadyMapped;
        }
        race_delay.point();
        if (@cmpxchgStrong(u64, &pt[pt_idx], 0, new_pte, .seq_cst, .seq_cst) != null) continue;
        break;
    }

    // kdbg: record the install so post-mortem can answer "who mapped CR2?".
    // Only the success path lands here — the error returns above don't
    // pollute the ring with would-be-installs that bounced.
    const cur_pid: u8 = if (@import("../cpu/smp.zig").currentPid()) |p| @intCast(p) else 0xFF;
    @import("../debug/kdbg.zig").mmapEvent(cur_pid, virt, paddr & PAGE_MASK, flags);
    return installed;
}

/// Resolve an existing table entry or allocate a new one.
///
/// Phase 3: the COW-from-kernel-master path is gone. User PML4[0] is
/// fully private (createAddressSpace allocates a fresh PDPT); no kernel
/// table is ever aliased into the user low half, so there's nothing to
/// copy-on-write. If the entry is present we hand back the existing
/// table; if not we alloc a fresh one.
fn resolveOrAlloc(table: [*]u64, idx: u64) MapError![*]u64 {
    const cur = @atomicLoad(u64, &table[idx], .acquire);
    if (cur & PRESENT != 0) {
        return tableFromEntry(cur);
    }
    const alloc = allocZeroedTable() orelse return error.Oom;
    const new = makeEntry(alloc.phys, PRESENT | READ_WRITE | USER);
    // CAS the install: faults hold only the read side of as_lock, so concurrent lazy
    // faults on two DIFFERENT pages of the same span both used to pass the
    // not-present check and plain-store their fresh table — last writer won,
    // and the loser's table page plus every PTE subsequently installed into
    // it leaked (the mapping silently vanished; the page re-faulted later
    // with a new frame). Exactly one installer wins the CAS; the loser frees
    // its table and continues through the winner's.
    race_delay.point();
    if (@cmpxchgStrong(u64, &table[idx], cur, new, .acq_rel, .acquire)) |winner| {
        pmm.freeFrame(alloc.phys);
        // A non-present rewrite (munmap's empty-table reclaim racing us) —
        // pre-existing fault-vs-munmap class; fail the map rather than walk
        // a freed table.
        if (winner & PRESENT == 0) return error.Oom;
        return tableFromEntry(winner);
    }
    return alloc.ptr;
}

/// Read-only walk: return the physical frame currently mapped at `virt`,
/// or null if not present / outside the user range / under a huge page.
/// Does NOT allocate intermediate tables — purely diagnostic / race-resolution
/// (`allocFillAndMapUserPage` calls this on the `AlreadyMapped` branch to
/// return the winner's phys).
pub fn resolveUserPhys(pml4: [*]align(4096) u64, virt: usize) ?Phys {
    if (virt < USER_SPACE_START or virt >= USER_SPACE_END) return null;
    const vaddr: u64 = @intCast(virt);
    const pml4_idx = (vaddr >> 39) & 0x1FF;
    const pdpt_idx = (vaddr >> 30) & 0x1FF;
    const pd_idx = (vaddr >> 21) & 0x1FF;
    const pt_idx = (vaddr >> 12) & 0x1FF;

    if (pml4[pml4_idx] & PRESENT == 0) return null;
    const pdpt = tableFromEntry(pml4[pml4_idx]);
    if (pdpt[pdpt_idx] & PRESENT == 0 or pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pd = tableFromEntry(pdpt[pdpt_idx]);
    if (pd[pd_idx] & PRESENT == 0 or pd[pd_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pt = tableFromEntry(pd[pd_idx]);
    if (pt[pt_idx] & PRESENT == 0) return null;
    return Phys.of(entryPhys(pt[pt_idx]));
}

/// Pointer to the leaf PTE for `virt` in `pml4`, or null if the page tables
/// down to the PT don't exist (an upper level not present, or a huge page).
/// Unlike resolveUserPhys, this returns the pointer EVEN when the leaf itself
/// is not present — so the swap subsystem can read/rewrite a swapped-out
/// (not-present) entry, and the page-fault handler can test for one.
pub fn userPtePtr(pml4: [*]align(4096) u64, virt: usize) ?*u64 {
    if (virt < USER_SPACE_START or virt >= USER_SPACE_END) return null;
    const vaddr: u64 = @intCast(virt);
    const pml4_idx = (vaddr >> 39) & 0x1FF;
    const pdpt_idx = (vaddr >> 30) & 0x1FF;
    const pd_idx = (vaddr >> 21) & 0x1FF;
    const pt_idx = (vaddr >> 12) & 0x1FF;

    if (pml4[pml4_idx] & PRESENT == 0) return null;
    const pdpt = tableFromEntry(pml4[pml4_idx]);
    if (pdpt[pdpt_idx] & PRESENT == 0 or pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pd = tableFromEntry(pdpt[pdpt_idx]);
    if (pd[pd_idx] & PRESENT == 0 or pd[pd_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pt = tableFromEntry(pd[pd_idx]);
    return &pt[pt_idx];
}

/// Bit 63 of a 64-bit PTE — when set (and EFER.NXE=1), executing from this
/// page traps as a page fault. We enable NXE in `syscall_entry.init` so this
/// bit takes effect.
pub const NX: u64 = @as(u64, 1) << 63;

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

/// Initial contents of a page about to be published: `src[0..len]` at
/// `dst_off`, zeros everywhere else. The default is an all-zero page.
pub const PageFill = struct {
    src: [*]const u8 = undefined,
    dst_off: usize = 0,
    len: usize = 0,
};

/// Allocate a physical frame, zero it, and map it at the given virtual
/// address with the supplied flags. `flags` is the OR of the bits the page-fault
/// resolution path wants — typically `protToMapFlags(region.prot)`. PRESENT
/// is set inside `mapUserPage`; callers don't need to include it.
pub fn allocAndMapUserPage(pml4: [*]align(4096) u64, virt: usize, flags: u64) MapError!Phys {
    return allocFillAndMapUserPage(pml4, virt, flags, .{});
}

/// allocAndMapUserPage with initial contents. The frame is zeroed and
/// filled BEFORE mapUserPage publishes the PTE: once its CAS lands, a
/// sibling thread can read the page, so a later fill would show it the
/// previous owner's bytes or a half-copied file page.
///
/// Returns the mapped frame. Under the multi-CPU lazy-fault race (two CPUs
/// page-fault on the same virt at the same time), the loser sees
/// `AlreadyMapped` from mapUserPage, frees its own frame and returns the
/// winner's phys — filled with the same contents before it was published.
///
/// Errors:
///   Oom           — pmm has no free user frame, OR a page-table alloc failed
///                   while walking down. Caller should run reclaim + retry.
///   BadVA/KernelHeap — virt is not a valid user-mappable address. Caller
///                      should SIGSEGV.
///   AlreadyMapped — the PTE is bound but not to a present frame (swap-
///                   marked, or the winner's mapping is being torn down);
///                   the caller's retried access resolves it.
pub fn allocFillAndMapUserPage(pml4: [*]align(4096) u64, virt: usize, flags: u64, fill: PageFill) MapError!Phys {
    // User-data frame: respects the PMM reserve so a user-driven lazy
    // fault can't eat into the kernel emergency pool.
    const frame = pmm.allocFrameUser() orelse return error.Oom;
    const page = frame.toVirt().ptr([*]u8);
    @memset(page[0..4096], 0);
    if (fill.len != 0) @memcpy(page[fill.dst_off..][0..fill.len], fill.src[0..fill.len]);
    mapUserPage(pml4, virt, frame, flags) catch |e| switch (e) {
        // Race resolved — another CPU faulted in this page while we were
        // allocating. Give our frame back; tell the caller to use the
        // existing one. resolveUserPhys can fail here when the winner's
        // mapping is already being torn down, or when the PTE is swap-marked
        // (mapUserPage's non-present-nonzero guard). Neither is OOM —
        // propagate AlreadyMapped so the fault handler reports the fault
        // handled and the retried access resolves through the right path
        // (the old `orelse error.Oom` OOM-killed the process on this
        // benign race).
        error.AlreadyMapped => {
            pmm.freeFrame(frame);
            return resolveUserPhys(pml4, virt) orelse error.AlreadyMapped;
        },
        // Genuine failures — give the frame back, propagate the cause.
        // (Including Oom-from-PT-alloc-deep-in-mapUserPage: our user
        // frame is fine but a page-table page wasn't, so the address
        // space couldn't grow to hold the PTE.)
        else => {
            pmm.freeFrame(frame);
            return e;
        },
    };
    return frame;
}

/// Unmap a 4KB user page. Returns the previously-mapped physical frame so the
/// caller can `pmm.freeFrame` it; null if the page wasn't present (e.g. a lazy
/// region that never faulted in). Walks read-only — no table allocation, no
/// huge-page splits. Used by `sysMunmap`.
pub fn unmapUserPage(pml4: [*]align(4096) u64, virt: usize) ?Phys {
    if (virt < USER_SPACE_START or virt >= USER_SPACE_END) return null;

    const vaddr: u64 = @intCast(virt);
    const pml4_idx = (vaddr >> 39) & 0x1FF;
    const pdpt_idx = (vaddr >> 30) & 0x1FF;
    const pd_idx = (vaddr >> 21) & 0x1FF;
    const pt_idx = (vaddr >> 12) & 0x1FF;

    if (pml4[pml4_idx] & PRESENT == 0) return null;
    const pdpt = tableFromEntry(pml4[pml4_idx]);
    // 1GB huge page (UEFI bootloader) — we don't unmap into one of those.
    if (pdpt[pdpt_idx] & PRESENT == 0 or pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pd = tableFromEntry(pdpt[pdpt_idx]);
    // 2MB huge page (kernel identity map) — same; only 4KB PTEs are unmappable.
    if (pd[pd_idx] & PRESENT == 0 or pd[pd_idx] & PAGE_SIZE_FLAG != 0) return null;
    const pt = tableFromEntry(pd[pd_idx]);
    if (pt[pt_idx] & PRESENT == 0) return null;

    const frame = pt[pt_idx] & PAGE_MASK;
    pt[pt_idx] = 0;

    // Local-only invalidate. Callers that unmap a batch of pages should
    // use `unmapUserRange` (gap #7) — it shares the PT pointer across
    // the whole batch and reclaims empty intermediate tables (gap #8).
    // Single-page callers must still flush other CPUs themselves (tlb.zig;
    // this routine doesn't know batch boundaries).
    invlpg(virt);

    return Phys.of(frame);
}

/// Unmap every present 4 KB user PTE in `[start, end)`. Hands each released
/// frame to `rc`; returns how many.
///
/// Gap #7 (2026-05-20): replacement for the sysMunmap pattern
///     `while (...) if (unmapUserPage(...)) |f| pmm.freeFrame(f);`
/// which did a full PML4→PT walk per page. Here we walk to the PT once
/// per 2 MB span and iterate the per-PT slice inline — ~100× fewer
/// indirections on a 64 MB munmap.
///
/// Gap #8 (2026-05-20): when a PT becomes empty after our unmap pass
/// (no present entries from anyone, not just our range), we free the
/// PT page and clear the PD entry; if the PD goes empty, free it and
/// clear the PDPT entry. The cascade stops at PDPT — the per-process
/// PML4[0]'s PDPT is owned by `createAddressSpace` and reclaimed only
/// by `destroyAddressSpace`. Without this, a long-running process that
/// allocates and frees large heap regions keeps every page-table page
/// it ever touched, fragmenting the user-half page-table tree forever.
///
/// Does NOT invalidate any TLB entry: it covers the range in `rc`, and the
/// caller's `rc.flush()` flushes it once for the whole batch and only then
/// frees the frames and tables taken.
pub fn unmapUserRange(pml4: [*]align(4096) u64, start: usize, end: usize, rc: *Reclaim) usize {
    if (start >= end) return 0;
    const range_start = start & ~@as(usize, 0xFFF);
    const range_end = (end + 0xFFF) & ~@as(usize, 0xFFF);
    if (range_start < USER_SPACE_START or range_end > USER_SPACE_END) return 0;
    rc.cover(range_start, range_end);

    var freed: usize = 0;
    var span = range_start & ~@as(usize, 0x1FFFFF); // 2 MB aligned

    while (span < range_end) : (span += 0x200000) {
        const pml4_idx = (span >> 39) & 0x1FF;
        const pdpt_idx = (span >> 30) & 0x1FF;
        const pd_idx = (span >> 21) & 0x1FF;

        // Skip 2 MB spans whose tables aren't allocated. Huge-page spans
        // (1 GB at PDPT or 2 MB at PD) are also skipped — sysMunmap can't
        // legitimately unmap into one since they're either kernel
        // identity or UEFI bootloader leftovers.
        if (pml4[pml4_idx] & PRESENT == 0) continue;
        const pdpt = tableFromEntry(pml4[pml4_idx]);
        if (pdpt[pdpt_idx] & PRESENT == 0 or pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) continue;
        const pd = tableFromEntry(pdpt[pdpt_idx]);
        if (pd[pd_idx] & PRESENT == 0 or pd[pd_idx] & PAGE_SIZE_FLAG != 0) continue;
        const pt = tableFromEntry(pd[pd_idx]);

        // Clamp the range to the intersection of [span, span+2M) and
        // [range_start, range_end). For the middle of a large munmap
        // this is the full 512 PTEs; for the head/tail span it's a
        // partial slice.
        const lo = @max(span, range_start);
        const hi = @min(span + 0x200000, range_end);
        const pt_idx_lo: usize = (lo >> 12) & 0x1FF;
        const pt_idx_hi_excl: usize = pt_idx_lo + ((hi - lo) >> 12);

        var i: usize = pt_idx_lo;
        while (i < pt_idx_hi_excl) : (i += 1) {
            const pte = pt[i];
            if (pte_mod.holdsUserFrame(pte)) {
                pt[i] = 0;
                rc.add(pte & PAGE_MASK);
                noteUnmap(pte & PAGE_MASK, span + (i << 12), rc.space);
                freed += 1;
            } else {
                // Non-PRESENT: may be SWAPPED, SWAP_INFLIGHT (mid-eviction on
                // another thread), or 0. teardownNonPresent CAS-claims the PTE
                // and releases the right resource (slot or pinned frame). The
                // CAS is needed because a concurrent evictor may flip
                // SWAP_INFLIGHT → SWAPPED at any moment; without CAS we'd
                // race and either double-free or leak.
                _ = swap.teardownNonPresent(&pt[i]);
            }
        }

        // Gap #8: empty-PT reclamation. Scan all 512 slots — if none
        // remain present, free the PT and clear the parent PD entry.
        // Then cascade: if the PD itself is now empty, free it and
        // clear the parent PDPT entry. Don't touch the PDPT — it's
        // the per-process root that destroyAddressSpace owns.
        // Any nonzero entry keeps the table: a swapped-out page outside our
        // range is not PRESENT but still lives there.
        var pt_used = false;
        for (0..512) |j| {
            if (pt[j] != 0) { pt_used = true; break; }
        }
        if (!pt_used) {
            // The table goes after the flush too: a peer's paging-
            // structure cache may still walk through it. Unlink it first, so
            // rc.add's out-of-frames flush can't leave it reachable.
            const pt_phys = entryPhys(pd[pd_idx]);
            pd[pd_idx] = 0;
            rc.add(pt_phys);

            var pd_used = false;
            for (0..512) |j| {
                if (pd[j] & PRESENT != 0) { pd_used = true; break; }
            }
            if (!pd_used) {
                const pd_phys = entryPhys(pdpt[pdpt_idx]);
                pdpt[pdpt_idx] = 0;
                rc.add(pd_phys);
            }
        }
    }
    return freed;
}

/// What an unmap took out of an address space -- frames, page tables, and
/// the span of addresses -- until `flush`: every CPU drops the span first,
/// then the frames go. Before that a thread on another CPU can still reach
/// them through a stale entry and write into a frame that already belongs
/// to someone else. Kept in kernel pages chained through their last slot,
/// never in the frames themselves, which such a write would hit too.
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

    pub fn add(self: *Reclaim, phys: u64) void {
        if (self.chunk == 0 or self.n == SLOTS) {
            const page = pmm.allocFrame() orelse {
                // No frame for bookkeeping: flush the whole space now and
                // free directly.
                tlb.flushAll(.{ .space = self.space });
                self.lo = std.math.maxInt(u64);
                self.hi = 0;
                self.release();
                pmm.freeFrame(Phys.of(phys));
                return;
            };
            slots(page.raw())[SLOTS] = self.chunk;
            self.chunk = page.raw();
            self.n = 0;
        }
        slots(self.chunk)[self.n] = phys;
        self.n += 1;
    }

    /// Every CPU drops the covered span, then what was collected is freed.
    /// The one way out of a Reclaim.
    pub fn flush(self: *Reclaim) void {
        if (self.hi > self.lo) {
            tlb.flushRange(.{ .space = self.space }, self.lo, (self.hi - self.lo) >> 12);
        } else if (self.chunk != 0) {
            // Frames with no span told: whatever they were mapped at.
            tlb.flushAll(.{ .space = self.space });
        }
        self.lo = std.math.maxInt(u64);
        self.hi = 0;
        self.release();
    }

    fn release(self: *Reclaim) void {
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

/// The last user pages unmapUserRange took, for the pmm canary's UAF report:
/// which address of which process a reused frame was.
const UnmapNote = struct { phys: u64 = 0, va: u64 = 0, pid: u16 = 0, space: Space = .none };
const UNMAP_NOTES: u32 = 32768;
var unmap_notes: [UNMAP_NOTES]UnmapNote = [_]UnmapNote{.{}} ** UNMAP_NOTES;
var unmap_head: u32 = 0; // (a)

fn noteUnmap(phys: u64, va: u64, space: Space) void {
    const i = @atomicRmw(u32, &unmap_head, .Add, 1, .monotonic) % UNMAP_NOTES;
    const pid = @import("../cpu/smp.zig").currentPid() orelse 0xFFFF;
    unmap_notes[i] = .{ .phys = phys, .va = va, .pid = @truncate(pid), .space = space };
}

/// Table an entry points to, if it is a present non-huge one inside the
/// physmap. Never panics: the report below reads live and dying tables.
fn peekTable(e: u64) ?[*]const u64 {
    if (e & PRESENT == 0 or e & PAGE_SIZE_FLAG != 0) return null;
    const p = entryPhys(e);
    if (p >= paging.PHYSMAP_SIZE) return null;
    return @ptrFromInt(paging.physToVirt(p));
}

/// Every user PTE and table entry under `pml4` that points at `phys`.
fn scanFor(pml4: [*]align(4096) u64, phys: u64, pid: usize) u32 {
    const serial = @import("../debug/serial.zig");
    var hits: u32 = 0;
    if (entryPhys(pml4[0]) == phys and pml4[0] & PRESENT != 0) {
        serial.print("[uaf]   pid {d}: it is the PDPT\n", .{pid});
        hits += 1;
    }
    const pdpt = peekTable(pml4[0]) orelse return hits;
    for (0..512) |a| {
        const e3 = pdpt[a];
        if (e3 & PRESENT != 0 and entryPhys(e3) == phys) {
            serial.print("[uaf]   pid {d}: it is the PD of va 0x{X}\n", .{ pid, a << 30 });
            hits += 1;
        }
        const pd = peekTable(e3) orelse continue;
        for (0..512) |b| {
            const e2 = pd[b];
            if (e2 & PRESENT != 0 and entryPhys(e2) == phys) {
                serial.print("[uaf]   pid {d}: it is the PT of va 0x{X}\n", .{ pid, (a << 30) | (b << 21) });
                hits += 1;
            }
            const pt = peekTable(e2) orelse continue;
            for (0..512) |c| {
                const e1 = pt[c];
                if (e1 & PRESENT == 0 or entryPhys(e1) != phys) continue;
                serial.print("[uaf]   pid {d}: still mapped at va 0x{X} pte=0x{X}\n", .{ pid, (a << 30) | (b << 21) | (c << 12), e1 });
                hits += 1;
            }
        }
    }
    return hits;
}

/// What `va` maps to under `pml4` now: the PTE, 0 when none.
fn pteOf(pml4: [*]align(4096) u64, va: u64) u64 {
    const pdpt = peekTable(pml4[0]) orelse return 0;
    const pd = peekTable(pdpt[(va >> 30) & 0x1FF]) orelse return 0;
    const pt = peekTable(pd[(va >> 21) & 0x1FF]) orelse return 0;
    return pt[(va >> 12) & 0x1FF];
}

/// A freed frame was written before its reuse (pmm canary): where munmap
/// took it from, what it holds, and every user PTE that still maps it. No
/// PTE left means a stale TLB entry or a kernel write.
pub fn reportUafFrame(phys: u64) void {
    const serial = @import("../debug/serial.zig");
    const process = @import("../proc/process.zig");
    const head = @atomicLoad(u32, &unmap_head, .monotonic);
    var note: ?UnmapNote = null;
    var k: u32 = 0;
    while (k < @min(head, UNMAP_NOTES)) : (k += 1) {
        const n = unmap_notes[(head -% 1 -% k) % UNMAP_NOTES];
        if (n.phys != phys) continue;
        note = n;
        serial.print("[uaf] was va 0x{X} of pid {d} (space {d}), {d} unmapped pages ago\n", .{ n.va, n.pid, @intFromEnum(n.space), k });
        break;
    } else serial.print("[uaf] not among the last {d} unmapped user pages\n", .{UNMAP_NOTES});

    const q: [*]const u64 = @ptrFromInt(paging.physToVirt(phys));
    var nz: u32 = 0;
    for (0..512) |j| {
        if (q[j] != 0) nz += 1;
    }
    serial.print("[uaf] {d}/512 nonzero qwords; head {X} {X} {X} {X} {X} {X} {X} {X}; tail {X} {X}\n", .{
        nz, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7], q[510], q[511],
    });

    var seen: [process.MAX_PROCS]usize = undefined;
    var n_seen: usize = 0;
    var hits: u32 = 0;
    for (&process.procs, 0..) |*p, pid| {
        const pd = p.page_directory orelse continue;
        const key = @intFromPtr(pd);
        var dup = false;
        for (seen[0..n_seen]) |s| {
            if (s == key) dup = true;
        }
        if (dup) continue;
        seen[n_seen] = key;
        n_seen += 1;
        hits += scanFor(pd, phys, pid);
        if (note) |n| {
            if (p.space == n.space and n.space != .none) {
                serial.print("[uaf]   pid {d} (space {d}) maps va 0x{X} now: pte=0x{X}\n", .{ pid, @intFromEnum(p.space), n.va, pteOf(pd, n.va) });
            }
        }
    }
    serial.print("[uaf] {d} entr(ies) still point at it, {d} address spaces scanned\n", .{ hits, n_seen });
}

/// Give every 4 KB user page in [start, end) that holds a frame the
/// protection `flags` (protToMapFlags / cacheMapFlags output), keeping its
/// frame, its accessed and dirty bits, its caching type, and copy-on-write:
/// a COW page stays read-only, so its first write still copies. A page that
/// gains write while another address space maps its frame — it was read-only
/// when a fork shared it — becomes copy-on-write too. Not-present entries
/// (never faulted, swapped out) are left alone; they come back with their
/// region's prot. One walk per 2 MB span, like unmapUserRange, and no TLB
/// invalidation — the caller shoots the range down once. Caller holds the
/// write side of the owner's as_lock, which keeps a fork of this address
/// space from raising a frame's count under the check.
pub fn reprotectUserRange(pml4: [*]align(4096) u64, start: usize, end: usize, flags: u64) void {
    // Bit 7 of a 4 KB PTE is PAT.
    const KEEP: u64 = PAGE_MASK | paging.COW | paging.ACCESSED | paging.DIRTY |
        paging.WRITE_THROUGH | paging.CACHE_DISABLE | (1 << 7);
    if (start >= end) return;
    const range_start = start & ~@as(usize, 0xFFF);
    const range_end = (end + 0xFFF) & ~@as(usize, 0xFFF);
    if (range_start < USER_SPACE_START or range_end > USER_SPACE_END) return;

    var span = range_start & ~@as(usize, 0x1FFFFF);
    while (span < range_end) : (span += 0x200000) {
        const pml4_idx = (span >> 39) & 0x1FF;
        const pdpt_idx = (span >> 30) & 0x1FF;
        const pd_idx = (span >> 21) & 0x1FF;
        if (pml4[pml4_idx] & PRESENT == 0) continue;
        const pdpt = tableFromEntry(pml4[pml4_idx]);
        if (pdpt[pdpt_idx] & PRESENT == 0 or pdpt[pdpt_idx] & PAGE_SIZE_FLAG != 0) continue;
        const pd = tableFromEntry(pdpt[pdpt_idx]);
        if (pd[pd_idx] & PRESENT == 0 or pd[pd_idx] & PAGE_SIZE_FLAG != 0) continue;
        const pt = tableFromEntry(pd[pd_idx]);

        const lo = @max(span, range_start);
        const hi = @min(span + 0x200000, range_end);
        var i: usize = (lo >> 12) & 0x1FF;
        const i_end: usize = i + ((hi - lo) >> 12);
        while (i < i_end) : (i += 1) {
            // CAS: the hardware sets A/D under us.
            while (true) {
                const pte = @atomicLoad(u64, &pt[i], .acquire);
                if (!pte_mod.holdsUserFrame(pte)) break;
                var new = (pte & KEEP) | flags | PRESENT;
                if (pte & paging.COW != 0) {
                    new &= ~READ_WRITE;
                } else if (flags & READ_WRITE != 0 and pte & READ_WRITE == 0 and
                    pmm.frameRefCount(Phys.of(pte & PAGE_MASK)) > 1)
                {
                    new = (new & ~READ_WRITE) | paging.COW;
                }
                race_delay.point();
                if (@cmpxchgStrong(u64, &pt[i], pte, new, .seq_cst, .seq_cst) == null) break;
            }
        }
    }
}

/// Gap #12 (2026-05-20): public iterator over every present 4 KB user PTE
/// under `pml4`. Calls `callback(ctx, virt, phys, flags)` per page. Skips
/// huge pages (none should exist in user space under Phase 3 — see gap
/// #11 — but we defensively skip rather than panic so iteration is safe
/// to call from autopsy paths). Read-only: never mutates the tree.
///
/// Two use cases this unlocks without duplicating the descent loop:
///   - "count user-mapped pages of pid N" for RSS reporting
///   - "find all writable mappings in range" for security audits
/// Existing single-VA walker `kdbg.walkUserPT` is unaffected; this is the
/// all-pages variant.
pub fn forEachUserPage(
    pml4: [*]align(4096) u64,
    ctx: anytype,
    comptime callback: anytype,
) void {
    if (pml4[0] & PRESENT == 0) return;
    const pdpt = tableFromEntry(pml4[0]);
    for (0..512) |pdpt_i| {
        const pdpte = pdpt[pdpt_i];
        if (pdpte & PRESENT == 0) continue;
        if (pdpte & PAGE_SIZE_FLAG != 0) continue;
        const pd = tableFromEntry(pdpte);
        for (0..512) |pd_i| {
            const pde = pd[pd_i];
            if (pde & PRESENT == 0) continue;
            if (pde & PAGE_SIZE_FLAG != 0) continue;
            const pt = tableFromEntry(pde);
            for (0..512) |pt_i| {
                const pte = pt[pt_i];
                if (!pte_mod.holdsUserFrame(pte)) continue;
                // pml4_i is always 0 for user space (PML4[0]'s subtree).
                const virt: usize = (pdpt_i << 30) | (pd_i << 21) | (pt_i << 12);
                callback(ctx, virt, entryPhys(pte), pte & 0xFFF);
            }
        }
    }
}

/// Convenience built on `forEachUserPage`: count present 4 KB user PTEs.
/// O(populated entries), not O(262144) — short-circuits at every level.
pub fn countUserPages(pml4: [*]align(4096) u64) usize {
    const Counter = struct {
        n: usize = 0,
        fn cb(self: *@This(), _: usize, _: usize, _: u64) void {
            self.n += 1;
        }
    };
    var c: Counter = .{};
    forEachUserPage(pml4, &c, Counter.cb);
    return c.n;
}

/// Destroy a per-process address space.
/// Frees user-mapped frames and all private page tables.
///
/// Phase 3 layout: PML4[0] is fully user-owned — `createAddressSpace`
/// allocates a fresh empty PDPT for every new process, and the kernel
/// master's own PML4[0] is zero. There's no aliasing of kernel low-half
/// tables in user space, so the old COW comparison against
/// `kernel_pml4[0]` is dead weight (and after Phase 3 it's actively
/// harmful: `physToVirt(0)` lands on the BIOS area; if a stray bit-51
/// in the BIOS data sneaks through `entryPhys` the next `physToVirt`
/// overflows u64 and ReleaseSafe panics on integer overflow). We simply
/// walk and free everything under PML4[0].
///
/// PML4[256] (physmap) and PML4[511] (kernel image) are inherited by
/// reference and never freed here — the kernel master owns them.
pub fn destroyAddressSpace(pml4: [*]align(4096) u64, pml4_phys: Phys) void {
    if (pml4[0] & PRESENT == 0) {
        pmm.freeFrame(pml4_phys);
        return;
    }

    // Walk the private PDPT.
    //
    // Gap #16 (2026-05-20): the walk is O(populated entries) because each
    // level short-circuits on `PRESENT == 0`. A process that did proper
    // munmap before exit has already triggered gap #8's empty-PT/PD
    // reclamation, so most of the tree is already gone — destroy just
    // sweeps the kernel-half-inherited skeleton plus whatever pages were
    // still live at exit. Sparse-bitmap optimization (track populated
    // PDPT entries to skip whole 512-byte subtrees) would speed up
    // pathological cases but adds memory + complexity for negligible
    // wins on the realistic workload.
    const pdpt: [*]u64 = tableFromEntry(pml4[0]);

    for (0..512) |pdpt_i| {
        if (pdpt[pdpt_i] & PRESENT == 0) continue;
        if (pdpt[pdpt_i] & PAGE_SIZE_FLAG != 0) continue; // 1GB huge — never installed by user

        const pd: [*]u64 = tableFromEntry(pdpt[pdpt_i]);

        for (0..512) |pd_i| {
            if (pd[pd_i] & PRESENT == 0 or pd[pd_i] & PAGE_SIZE_FLAG != 0) continue;

            const pt: [*]u64 = tableFromEntry(pd[pd_i]);

            // Drop one reference per user-mapped 4 KB frame. For non-shared
            // (refcount==1) pages this triggers the actual bitmap free; for
            // COW-shared pages (refcount>1, e.g. parent and child after fork)
            // the surviving address space keeps the frame mapped until its
            // own teardown drops the last reference.
            for (0..512) |pt_i| {
                const pte = pt[pt_i];
                if (pte_mod.holdsUserFrame(pte)) {
                    pmm.releaseFrame(Phys.of(entryPhys(pte)));
                } else {
                    // Evicted page (SWAPPED) or in-flight eviction
                    // (SWAP_INFLIGHT) held by this dying address space: release
                    // the slot OR the pinned frame respectively. teardownNonPresent
                    // CAS-claims the PTE so it can't race with a concurrent
                    // evictor finishing on another CPU. PT is freed right after,
                    // so the CAS-to-0 side effect is harmless.
                    _ = swap.teardownNonPresent(&pt[pt_i]);
                }
            }

            // Free the page table itself
            pmm.freeFrame(Phys.of(entryPhys(pd[pd_i])));
        }

        // Free the private PD
        pmm.freeFrame(Phys.of(entryPhys(pdpt[pdpt_i])));
    }

    // Free the private PDPT
    pmm.freeFrame(Phys.of(entryPhys(pml4[0])));

    // Gap #4 (2026-05-20): TLB hygiene at teardown. We just freed every
    // user-mapped frame and every private page-table page. If anything
    // in the kernel touches a user VA between now and the caller's next
    // CR3 load (context switch), the TLB still holds the old translations
    // → it reaches into now-recycled PMM frames. A full CR3 reload flushes
    // the entire user half cheaply; invlpg per freed page would loop tens
    // of thousands of times for a healthy process. PCID-preserve bit 63 is
    // deliberately NOT set: we WANT every user-VA TLB entry gone.
    //
    // `pml4` itself must be in no CPU's CR3, this one's included: the
    // free-frame canary lands on its kernel-half entries, and a TLB miss
    // in the kernel then walks them (pmm.freeFrame reports such a free).
    paging.flushTLB();

    // Free the PML4 itself
    pmm.freeFrame(pml4_phys);
}

/// Clone an address space for fork(). Walks parent's PML4[0] tree, allocates
/// fresh PDPT/PD/PT pages for the child, and shares each user 4 KB data frame
/// between parent and child via copy-on-write: both PTEs marked R/O + COW, and
/// the PMM refcount bumped so the frame stays alive until both sides release.
///
/// Kernel half (PML4[256] = physmap, PML4[511] = kernel image) is inherited by
/// reference — same as createAddressSpace.
///
/// On OOM partway through, returns null with `phys_out` set to the partial
/// child PML4's phys. The caller MUST then call destroyAddressSpace on the
/// partial child — that path drops every refcount we bumped (releaseFrame on
/// each present user PTE) and frees every child page-table page we allocated.
/// Parent's already-marked-COW PTEs stay COW; the next parent write will
/// fault, see refcount==1, and resolve cleanly via the COW handler.
///
/// After a successful clone, this function flushes the parent's whole space
/// on every CPU (tlb.flushAll) — the parent's old R/W TLB entries would
/// otherwise let writes bypass the new R/O+COW marking: a sibling thread on
/// another CPU writing through one would leak post-fork stores into frames
/// the child shares (fork-snapshot corruption).
/// On the OOM abort paths the flush is skipped: the caller's
/// destroyAddressSpace cleanup drops every child ref, so parent frames are
/// sole-owned again and stale R/W entries are benign (the COW bit resolves
/// in place on the next fault).
///
/// Gap #13 (2026-05-20, deferred): the all-R/O PT case (text segments,
/// PROT_READ mmaps) currently allocates a fresh child PT and copies entries
/// individually even though every entry is identical. A real "PT-sharing"
/// optimization would point child's PD[pd_i] at the parent's PT directly
/// (with a PT-page refcount); first child write that touches an R/O page
/// in such a shared PT would also trigger a PT-page-break before installing
/// the writable copy. Real saving: ~4 KB per shared PT (~32 KB per fork of
/// a 16 MB text mapping). Implementation requires per-page-table-page
/// refcounting + a "shared PT" PTE bit, plus matching unmap-side awareness.
/// Worth doing if/when fork-heavy workloads appear (none today — Doom and
/// Quake load via exec, not fork). Documented here as the architectural
/// next step.
///
/// SWAPPED PAGES: a parent PTE that is out on swap (PRESENT=0 + SWAPPED marker)
/// is SKIPPED by the present-check below — the child does NOT inherit it. So a
/// fork-without-exec child that reads a page the parent had swapped before the
/// fork sees a fresh zero page (anon) or a re-read of `source` (file-backed),
/// not the parent's copy. Harmless in practice (fork is ~always followed by
/// exec, which tears down PML4[0]); a complete fix would swap the parent's
/// pages in before cloning. Tracked as a swap follow-up.
pub fn cloneAddressSpace(parent_pml4: [*]align(4096) u64, parent_space: Space, phys_out: *Phys) ?[*]align(4096) u64 {
    const pml4_alloc = allocZeroedRoot() orelse return null;
    const child_pml4: [*]align(4096) u64 = @alignCast(pml4_alloc.ptr);
    phys_out.* = pml4_alloc.phys;

    // Kernel-half by-reference inheritance (same as createAddressSpace).
    // [256] = physmap, [258] = vmalloc arena, [511] = kernel image.
    const kernel_pml4: [*]const u64 = @ptrFromInt(paging.physToVirt(paging.getKernelPML4Phys()));
    child_pml4[256] = kernel_pml4[256];
    child_pml4[258] = kernel_pml4[258];
    child_pml4[511] = kernel_pml4[511];

    // PML4[0]: child gets a private PDPT. Two cases:
    //  - parent has no user mappings (PML4[0] absent): give child an empty PDPT
    //    and we're done.
    //  - parent has mappings: walk parent's PDPT and clone each present entry.
    if (parent_pml4[0] & PRESENT == 0) {
        const child_pdpt_alloc = allocZeroedTable() orelse return null;
        child_pml4[0] = makeEntry(child_pdpt_alloc.phys, PRESENT | READ_WRITE | USER);
        return child_pml4;
    }

    const parent_pdpt: [*]u64 = tableFromEntry(parent_pml4[0]);
    const child_pdpt_alloc = allocZeroedTable() orelse return null;
    const child_pdpt: [*]u64 = child_pdpt_alloc.ptr;
    child_pml4[0] = makeEntry(child_pdpt_alloc.phys, PRESENT | READ_WRITE | USER);

    for (0..512) |pdpt_i| {
        const parent_pdpte = parent_pdpt[pdpt_i];
        if (parent_pdpte & PRESENT == 0) continue;
        if (parent_pdpte & PAGE_SIZE_FLAG != 0) continue; // 1 GB huge — never under user

        const parent_pd: [*]u64 = tableFromEntry(parent_pdpte);
        const child_pd_alloc = allocZeroedTable() orelse return null;
        const child_pd: [*]u64 = child_pd_alloc.ptr;
        child_pdpt[pdpt_i] = makeEntry(child_pd_alloc.phys, parent_pdpte & 0xFFF);

        for (0..512) |pd_i| {
            const parent_pde = parent_pd[pd_i];
            if (parent_pde & PRESENT == 0) continue;
            if (parent_pde & PAGE_SIZE_FLAG != 0) continue; // 2 MB huge — kernel identity, not user

            const parent_pt: [*]u64 = tableFromEntry(parent_pde);
            const child_pt_alloc = allocZeroedTable() orelse return null;
            const child_pt: [*]u64 = child_pt_alloc.ptr;
            child_pd[pd_i] = makeEntry(child_pt_alloc.phys, parent_pde & 0xFFF);

            for (0..512) |pt_i| {
                // CAS-clean per-PTE snapshot. The parent's OTHER threads keep
                // running during fork (fork-from-worker is a supported path),
                // and the fault/reclaim machinery rewrites PTEs lock-free: a
                // concurrent COW resolution CASes in a private frame, an
                // eviction flips PRESENT → SWAP_INFLIGHT and then FREES the
                // frame. The old plain read-acquire-store here (a) could call
                // acquireFrame on a phys a completed eviction had already
                // freed — a panic on the free frame, or a silent refcount
                // bump on a reallocated STRANGER's frame the child then maps —
                // and (b) stomped concurrent PTE rewrites: overwriting a
                // just-resolved COW PTE threw away the writer's private copy,
                // so its post-fork stores landed in the frame the child now
                // shares (fork-snapshot corruption).
                while (true) {
                    const parent_pte = @atomicLoad(u64, &parent_pt[pt_i], .acquire);
                    // Never-faulted, SWAPPED, or SWAP_INFLIGHT: child skips
                    // (see the SWAPPED PAGES note above).
                    if (parent_pte & PRESENT == 0) break;
                    // A parked page (PROT_NONE) is copied as one: read-only,
                    // so it is shared below, and reprotectUserRange makes it
                    // copy-on-write if either side gets to write it again.
                    if (!pte_mod.holdsUserFrame(parent_pte)) break; // not a user frame: shouldn't appear

                    const phys = Phys.of(entryPhys(parent_pte));
                    // Device memory (a DAX window, a GPU blob) is not
                    // inherited: it has no refcount to share it by, and the
                    // driver that mapped it ends the mapping with its owner.
                    if (!pmm.isManaged(phys)) break;
                    // Refuse a frame whose refcount already hit 0 — our PTE
                    // sample is stale (eviction completed and freed it). The
                    // re-read is guaranteed to see a different PTE: every
                    // freeing path rewrites the PTE before dropping its ref.
                    if (!pmm.acquireFrameIfLive(phys)) continue;

                    if (parent_pte & READ_WRITE != 0) {
                        // Writable page: mark BOTH sides R/O+COW. First write
                        // on either side faults into the COW handler, which
                        // allocs a private copy and clears COW for that side.
                        // The CAS doubles as post-acquire validation: if the
                        // PTE moved since the sample, undo the ref and
                        // re-decide from fresh state.
                        const cow_pte = (parent_pte & ~READ_WRITE) | paging.COW;
                        race_delay.point();
                        if (@cmpxchgStrong(u64, &parent_pt[pt_i], parent_pte, cow_pte, .seq_cst, .seq_cst) != null) {
                            pmm.releaseFrame(phys);
                            continue;
                        }
                        child_pt[pt_i] = cow_pte;
                    } else {
                        // Already read-only (text/rodata, PROT_READ mmap, or
                        // COW from an earlier fork, whose promote-in-place
                        // handleCowFault keeps off while a fork can run
                        // beside it): no COW marking needed — but the parent
                        // PTE isn't rewritten either, so validate the sample explicitly
                        // in place of the CAS. Unchanged PTE + successful
                        // IfLive-acquire proves the frame stayed continuously
                        // owned by this mapping.
                        if (@atomicLoad(u64, &parent_pt[pt_i], .acquire) != parent_pte) {
                            pmm.releaseFrame(phys);
                            continue;
                        }
                        child_pt[pt_i] = parent_pte;
                    }
                    break;
                }
            }
        }
    }

    // The parent's stale R/W entries, on this CPU and every other (see the
    // doc-comment).
    tlb.flushAll(.{ .space = parent_space });

    return child_pml4;
}
