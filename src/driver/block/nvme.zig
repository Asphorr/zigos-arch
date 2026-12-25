// NVMe (Non-Volatile Memory Express) — modern PCIe SSD driver.
//
// Most desktop/laptop boot drives shipped after ~2018 are NVMe (M.2
// PCIe form factor) rather than SATA. This driver gives ZigOS access
// to those — same code path on real hardware as in QEMU's `-device
// nvme`. Combined with the AHCI driver, storage coverage spans the
// last ~20 years of consumer PCs.
//
// Reference: NVMe Base Specification 1.4. We use only:
//   - Admin queue (CREATE_CQ, CREATE_SQ, IDENTIFY)
//   - One I/O queue pair per controller (qid=1)
//   - Read / Write commands with single-PRP transfers (one sector at a
//     time, bounce-buffered through a 4 KiB-aligned per-controller
//     scratch page so user buffers can be any alignment).
// No interrupts (we poll). No NCQ, no fused commands, no SGL, no
// metadata, no fabrics. Just enough to read and write a disk.
//
// Surface mirrors ahci.zig — readSector/readSectors/writeSector split
// into "primary" / "secondary". `block.zig` dispatches between NVMe,
// AHCI, and legacy ATA in that order. To exercise the NVMe path in
// QEMU, swap your `-drive` lines to `-device nvme,drive=...`.

const std = @import("std");
const endian = @import("../../util/endian.zig");
const io = @import("../../io.zig");
const pci = @import("../bus/pci.zig");
const iommu = @import("../iommu.zig");
const pmm = @import("../../mm/pmm.zig");
const paging = @import("../../mm/paging.zig");
const msix = @import("../../irq/msix.zig");
const debug = @import("../../debug/debug.zig");
const Guarded = @import("../../util/guarded.zig").Guarded;
const Deadline = @import("../../util/deadline.zig").Deadline;
const pause = @import("../../time/pause.zig");
const mmio = @import("../../util/mmio.zig");
const addrmod = @import("../../util/addr.zig");
const tasks = @import("../../proc/tasks.zig");
const Phys = addrmod.Phys;

// PCI class for "Mass Storage Controller / NVM Subsystem / NVMe I/O".
const PCI_CLASS_STORAGE: u8 = 0x01;
const PCI_SUBCLASS_NVM: u8 = 0x08;
const PCI_PROGIF_NVME: u8 = 0x02;

// --- Controller registers (BAR0-relative), as a typed mmio window ---
// Offsets come from the struct layout, asserted once below, instead of
// being re-derived at every access; Ro cells reject writes at compile
// time, and ASQ/ACQ being Split64 makes "some PCIe controllers fault on
// a quad-word MMIO access" a property of the type, not a comment.

/// Controller Configuration (0x14). Spec: NVMe 1.x §3.1.5.
const Cc = packed struct(u32) {
    en: bool = false,
    _r1: u3 = 0,
    css: u3 = 0, // command set: 0 = NVM
    mps: u4 = 0, // page size: 0 = 4 KiB
    ams: u3 = 0, // arbitration: 0 = round-robin
    shn: u2 = 0,
    iosqes: u4 = 0, // log2 submission entry size (6 = 64 B)
    iocqes: u4 = 0, // log2 completion entry size (4 = 16 B)
    _r2: u8 = 0,
};

/// Controller Status (0x1C).
const Csts = packed struct(u32) {
    rdy: bool,
    /// Controller Fatal Status. Set when the device has hit an
    /// unrecoverable internal error and is refusing all subsequent
    /// commands. Without checking this we just time out on every I/O
    /// while the controller silently sits in a dead state. Gap #4
    /// (2026-05-20).
    cfs: bool,
    shst: u2,
    nssro: bool,
    pp: bool,
    _r: u26,
};

const Regs = extern struct {
    cap_lo: mmio.Ro(u32),
    cap_hi: mmio.Ro(u32),
    vs: mmio.Ro(u32),
    intms: mmio.Rw(u32),
    intmc: mmio.Rw(u32),
    cc: mmio.Rw(Cc),
    _r18: u32,
    csts: mmio.Ro(Csts),
    _r20: u32, // NSSR
    aqa: mmio.Rw(u32),
    asq: mmio.Split64,
    acq: mmio.Split64,
};
comptime {
    const a = std.debug.assert;
    a(@offsetOf(Regs, "cap_lo") == 0x00);
    a(@offsetOf(Regs, "vs") == 0x08);
    a(@offsetOf(Regs, "cc") == 0x14);
    a(@offsetOf(Regs, "csts") == 0x1C);
    a(@offsetOf(Regs, "aqa") == 0x24);
    a(@offsetOf(Regs, "asq") == 0x28);
    a(@offsetOf(Regs, "acq") == 0x30);
}

/// The typed window over this controller's BAR0. Derived on each use
/// rather than cached on Controller: mmio_base is (c) after init, but
/// S3 resume re-establishes the BAR — deriving keeps the two trivially
/// consistent.
inline fn regs(c: *const Controller) *volatile Regs {
    return mmio.window(Regs, addrmod.Virt.of(c.mmio_base));
}

// CC/CSTS bit constants died with the typed window above — the bits live
// as named fields on Cc/Csts now (the CFS story is on its field doc).

// The queue geometry both CC writes program: log2 entry sizes.
const CC_IOSQES_LOG2: u4 = 6; // 64 B submission entries
const CC_IOCQES_LOG2: u4 = 4; // 16 B completion entries

// Wall budget for CSTS.RDY transitions on enable/disable. The spec's own
// figure is CAP.TO (units of 500 ms, up to 127.5 s); QEMU flips RDY
// immediately and reports a small TO. 5 s covers every controller we run
// on without letting a dead one wedge boot for minutes.
const CSTS_RDY_BUDGET_MS: u64 = 5000;

// --- Admin command opcodes ---
const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;

// --- I/O command opcodes ---
const IO_FLUSH: u8 = 0x00;
const IO_WRITE: u8 = 0x01;
const IO_READ: u8 = 0x02;
// Gap #8 (2026-05-20): Write Zeroes — no data transfer, device zero-fills
// the specified LBA range internally. Massively cheaper than write(zeros)
// because no bus traffic. cdw10/11 = starting LBA, cdw12 = num_lbas-1 + flags.
const IO_WRITE_ZEROES: u8 = 0x08;
// Gap #7 (2026-05-20): Dataset Management. With AD (Deallocate) bit set
// in cdw11, this is the NVMe equivalent of SATA TRIM — tells the SSD's
// flash translation layer the named LBA ranges are no longer in use, so
// it can avoid preserving them through garbage collection. Big perf +
// lifespan win on real hardware once the disk has been filled once.
const IO_DSM: u8 = 0x09;
const DSM_ATTR_AD: u32 = 1 << 2; // Deallocate (cdw11 bit 2)

/// One range descriptor in the DSM Range structure block pointed to by
/// PRP1. The block is up to NR+1 of these (NR encoded in cdw10[7:0]).
/// We currently emit exactly one range per call — block.zig's munmap /
/// file-delete hooks can batch multiple LBAs into one call by extending
/// `trim*` to accept a slice.
/// NVMe Dataset Management Range descriptor. Canonical exemplar for the
/// `LE(T)` endian-typed-field pattern (docs/STYLE.md): every wire field
/// is wrapped so direct `.length = n` is a compile error and callers
/// must go through `.length.set(n)` which does the host-to-LE swap
/// (no-op on x86_64, correct on any future BE port).
const DsmRange = extern struct {
    context_attributes: endian.LE(u32) = endian.LE(u32).init(0),
    length: endian.LE(u32) = endian.LE(u32).init(0), // in LBAs
    starting_lba: endian.LE(u64) = endian.LE(u64).init(0),
};
comptime {
    // NVMe spec — Dataset Management Range, 16 bytes per range. The LE
    // wrapper preserves size + alignment so these asserts still hold.
    const a = std.debug.assert;
    a(@sizeOf(DsmRange) == 16);
    a(@offsetOf(DsmRange, "context_attributes") == 0);
    a(@offsetOf(DsmRange, "length") == 4);
    a(@offsetOf(DsmRange, "starting_lba") == 8);
}

// --- Identify CNS values ---
const CNS_NAMESPACE: u32 = 0x00;
const CNS_CONTROLLER: u32 = 0x01;
const CNS_ACTIVE_NS_LIST: u32 = 0x02;

// --- Submission queue entry (64 bytes) ---
const SqEntry = extern struct {
    opcode: u8,
    flags: u8,
    cid: u16 align(1),
    nsid: u32 align(1),
    _rsv0: u64 align(1),
    mptr: u64 align(1),
    prp1: u64 align(1),
    prp2: u64 align(1),
    cdw10: u32 align(1),
    cdw11: u32 align(1),
    cdw12: u32 align(1),
    cdw13: u32 align(1),
    cdw14: u32 align(1),
    cdw15: u32 align(1),
};
comptime {
    // NVMe spec — submission queue entry is exactly 64 bytes.
    const a = std.debug.assert;
    a(@sizeOf(SqEntry) == 64);
    a(@offsetOf(SqEntry, "opcode") == 0);
    a(@offsetOf(SqEntry, "flags") == 1);
    a(@offsetOf(SqEntry, "cid") == 2);
    a(@offsetOf(SqEntry, "nsid") == 4);
    a(@offsetOf(SqEntry, "mptr") == 16);
    a(@offsetOf(SqEntry, "prp1") == 24);
    a(@offsetOf(SqEntry, "prp2") == 32);
    a(@offsetOf(SqEntry, "cdw10") == 40);
    a(@offsetOf(SqEntry, "cdw15") == 60);
}

// --- Completion queue entry (16 bytes) ---
const CqEntry = extern struct {
    result: u32 align(1),
    _rsv: u32 align(1),
    sq_head: u16 align(1),
    sq_id: u16 align(1),
    cid: u16 align(1),
    status: u16 align(1), // bit 0 = phase, bits 15:1 = status code
};
comptime {
    // NVMe spec — completion queue entry is exactly 16 bytes.
    const a = std.debug.assert;
    a(@sizeOf(CqEntry) == 16);
    a(@offsetOf(CqEntry, "result") == 0);
    a(@offsetOf(CqEntry, "sq_head") == 8);
    a(@offsetOf(CqEntry, "sq_id") == 10);
    a(@offsetOf(CqEntry, "cid") == 12);
    a(@offsetOf(CqEntry, "status") == 14);
}

const Q_DEPTH: u16 = 16;

/// Max commands the host may keep in flight at once. An NVMe Submission
/// Queue created with QSIZE entries can hold at most QSIZE-1 *outstanding*
/// SQEs: the ring is "full" when `(tail + 1) % QSIZE == head`, so writing
/// all QSIZE entries makes `io_sq_tail` wrap to EQUAL the controller's SQ
/// head — a state the controller cannot tell apart from "empty", at which
/// point it silently stops fetching and the wrapped commands are lost
/// (their CQEs are never written, so the waiters park forever). We size the
/// I/O SQ/CQ at Q_DEPTH entries (see CREATE_SQ/CREATE_CQ, qsize = Q_DEPTH-1)
/// and gate concurrency on the CID-slot count, so capping in-flight CIDs at
/// Q_DEPTH-1 keeps the SQ tail from ever lapping the SQ head:
///   active_cids <= Q_DEPTH-1  ⟹  (io_sq_tail − sq_head) <= Q_DEPTH-1
///                             ⟹  io_sq_tail ≠ sq_head  (never full).
/// (Active CIDs is an upper bound on un-fetched SQEs — the device advances
/// its SQ head as soon as it *fetches*, well before it *completes* — so the
/// CID cap is a sufficient, if slightly conservative, ring-overflow guard.)
///
/// Hit under the 100k-iter redteam fuzzer (2026-06-04): with all 16 slots
/// in flight the 16th submit lapped the SQ head, the controller dropped the
/// wrapped commands, and the reading processes wedged on `nvme_io` with no
/// completion ever arriving. Pre-fix `allocCid` scanned `i < Q_DEPTH`.
const MAX_INFLIGHT: u16 = Q_DEPTH - 1;

const MAX_CONTROLLERS: usize = 4; // 0 = tarfs, 1 = ext2 root, 2 = swap, 3 = install target
const SECTOR_SIZE: u32 = 512;

/// Compile-time toggle for the async I/O path. When **true** (default
/// since 2026-05-19's Q_DEPTH=16 maturation), every read/write submits
/// + yields, the IRQ handler reaps + wakes blocked processes, and we
/// get Q_DEPTH=16-way parallelism. When false, `ioCommand` and the IRQ
/// handler take the polled / sync path that was the original driver
/// shape. Gap #16 (2026-05-20) corrected the prior comment that
/// claimed `false` was the default — it never was post-mat.
///
/// SAFETY: async requires `process.blockOn` to work, which requires a
/// current_pid on this CPU. Early-boot reads (ext2.init reading the
/// superblock from main.zig:407 before enterFirstTask at line 565) run
/// before any scheduled task exists — async path would dead-lock. The
/// per-controller flag stays false until the FIRST scheduled task
/// runs, then flips on. See `enableAsync` below.
const ASYNC_BUILD_ENABLED: bool = true;

/// One async I/O in flight. The externally-visible CID we write into the
/// SQE is NOT just the slot index — it's `(gen << 4) | slot_idx` (gap #2,
/// 2026-05-20). The generation counter lets `reapCq` detect completions
/// for already-abandoned slots: a CID with `expected_gen != waiters[slot].gen`
/// is an orphan from a previous timed-out command and gets dropped with
/// an explicit klog instead of falsely waking the slot's current owner.
/// Q_DEPTH=16 → 4 bits of slot, 12 bits of generation = 4096 generations
/// before wrap. At realistic ZigOS I/O rates (~100 ops/sec total = ~6
/// per slot per sec), the 30s timeout window covers <200 generations,
/// well under wrap. `gen` is bumped on every alloc; we never use gen=0,
/// so pre-async-flip sync CIDs (which never set the high 12 bits) can't
/// false-match a freshly-allocated slot.
/// Per-CID completion notification. Two flavors:
///   .pid   — IRQ reaper calls process.wake(pid). Used by sync-style
///            blockOn(.nvme_io) waiters: ioCommandAsync, submitDatalessAsync.
///   .cb    — IRQ reaper invokes the callback in IRQ context with
///            (ctx, success, status_code). Used by io_uring's per-IRQ
///            async path: callback marks the io_uring PendingOp done and
///            wakes the worker. Callback MUST be brief — runs at IRQ
///            context (still cli/iretq window), but cq_lock has already
///            been released by the time dispatch runs. Deferred work
///            (user-buffer copy, posting CQE) happens in the woken task.
const WakeMode = union(enum) {
    pid: tasks.Pid,
    cb: struct {
        callback: *const fn (ctx: usize, success: bool, sc: u16) callconv(.c) void,
        ctx: usize,
    },
};

const NvmeWaiter = struct {
    // Access-tag legend (see docs/STYLE.md). Two-tier discipline:
    //   (a) atomic — `active`, `gen`, `completed`. allocCid uses
    //       @cmpxchgStrong(active) + @atomicStore(gen, .release) +
    //       @atomicStore(completed, .release). reapCq + waiters use
    //       @atomicLoad. Cross-CPU visible without io_lock or cq_lock.
    //   Doorbell-fenced — `success`/`status_code`/`wake`/`sq_slot`.
    //   The submitter writes these *before* the SQ doorbell MMIO write;
    //   the device can't generate a completion until after the doorbell;
    //   reapCq reads them under cq_lock once a completion arrives, so
    //   the doorbell write acts as the release fence. No explicit atomic.
    active: bool = false, // (a) CAS-flipped by allocCid, plain-cleared by waiter on completion
    completed: bool = false, // (a) flipped true by reapCq
    success: bool = false, // doorbell-fenced — see top comment
    status_code: u16 = 0, // doorbell-fenced
    wake: WakeMode = .{ .pid = tasks.NO_PID }, // doorbell-fenced
    gen: u16 = 0, // (a) generation counter for CID disambiguation
    /// Gap #11 (2026-05-20): SQ ring slot index (in [0, Q_DEPTH)) where
    /// the SQE for this command was written. Lets `dumpWaiterForTarget`
    /// dump the actual SQE the device should be processing, so the
    /// autopsy can confirm "yes, our cmd is sitting at io_sq[N] waiting"
    /// vs "the SQ has someone else's cmd in our slot." Set in
    /// `ioCommandAsync` between alloc and doorbell; 0xFFFF = never set.
    sq_slot: u16 = 0xFFFF, // doorbell-fenced
    /// TSC at the doorbell and when reapCq saw the completion (latency stats).
    submit_tsc: u64 = 0, // doorbell-fenced
    reap_tsc: u64 = 0, // written before `completed` (release)
    /// The owner died with the command in the device: reapCq frees the slot
    /// on its completion, so the bounce buffer stays the device's till then.
    abandoned: bool = false, // cq_lock
};

/// Command latency split, for the I/O probes: doorbell -> reapCq sees the
/// CQE (the device and the interrupt), and reapCq -> the waiter running
/// again (the wakeup). Racy sums; diagnostics only.
pub var lat_device_cycles: u64 = 0;
pub var lat_wake_cycles: u64 = 0;
pub var lat_count: u64 = 0;
/// Of lat_device_cycles: doorbell -> the MSI-X handler, the rest being the
/// handler -> reapCq hop.
pub var lat_irq_cycles: u64 = 0;
/// When the MSI-X handler last ran (any controller).
var last_irq_tsc: u64 = 0;

fn noteLatency(w: *const NvmeWaiter, woke_tsc: u64) void {
    if (w.submit_tsc == 0 or w.reap_tsc < w.submit_tsc or woke_tsc < w.reap_tsc) return;
    lat_device_cycles +%= w.reap_tsc - w.submit_tsc;
    lat_wake_cycles +%= woke_tsc - w.reap_tsc;
    const irq = @atomicLoad(u64, &last_irq_tsc, .monotonic);
    lat_irq_cycles +%= if (irq > w.submit_tsc and irq <= w.reap_tsc) irq - w.submit_tsc else w.reap_tsc - w.submit_tsc;
    lat_count +%= 1;
}

/// Pack a slot index + generation counter into the 16-bit CID we write
/// into the SQE. The device echoes this back unchanged in the CQE.
inline fn packCid(slot_idx: u16, gen: u16) u16 {
    // gen must stay within 12 bits — the cid is u16 with 4 bits of slot
    // and 12 bits of gen. Without the mask, a stray gen=4096 (= 0x1000)
    // would shift to 0x10000 and silently truncate to 0, making packCid
    // collide with packCid(slot, 0). nextGen wraps to keep us in 12-bit
    // range; the mask here is belt-and-suspenders for callers and for
    // any future code path that might compute gen out-of-band.
    return ((gen & 0xFFF) << 4) | (slot_idx & 0xF);
}

inline fn cidSlot(cid: u16) u16 {
    return cid & 0xF;
}

inline fn cidGen(cid: u16) u16 {
    return cid >> 4;
}

/// Bump the generation counter, skipping 0 on wrap so any future CQE
/// with gen=0 (which can only happen from a never-issued or sync-era
/// CID) is always an orphan rather than a false match.
inline fn nextGen(g: u16) u16 {
    // Wrap at 12 bits — that's the gen field width inside the packed
    // cid (4 bits slot + 12 bits gen = u16). Pre-fix this used u16
    // wraparound, letting gen drift up to 65535 even though packCid
    // could only echo 12 bits. After 4096 commands per slot, the
    // 13th bit set in `g` would shift out of the cid, packCid
    // produced cid=`slot` (gen-bits all zero), and the matching
    // reaper saw expected_gen=0 vs w.gen=4096 → "orphan" + never
    // wake the waiter. Reproduced 2026-05-20 after ~65k NVMe
    // commands during a boot+launch session.
    const g1 = (g + 1) & 0xFFF;
    return if (g1 == 0) 1 else g1;
}

/// Submit-side I/O-queue state, behind what the lock registry still calls
/// "io_lock" (util/guarded.zig). Serializes SQE-slot claim + doorbell
/// across CPUs: the tail bump must atomically pair with the SQE write, and
/// doorbell writes must land in tail order. The admin/sync paths draw CIDs
/// from next_cid too — BSP-only contexts (boot init, S3 resume) take the
/// token all the same: uncontended there, and one protection story.
const SqState = struct {
    /// I/O SQ tail — next SQE slot to write.
    tail: u16 = 0,
    /// CID counter for the admin/sync paths (allocCid's packed CIDs are a
    /// separate, lockless per-slot scheme).
    next_cid: u16 = 1,
};

/// Reap-side I/O-CQ state, behind "cq_lock". Held by reapCq (IRQ context)
/// and by the polling paths that consume CQEs; distinct from the submit
/// lock so submitters can release after ringing the doorbell without
/// blocking IRQ reapers on other CPUs. Lock order: the sync path nests
/// sq -> cq (waitCompletion runs under both); nothing acquires sq while
/// holding cq, so the graph stays acyclic.
const CqState = struct {
    head: u16 = 0,
    phase: bool = true,
    /// Per-controller count of CQEs reapCq processed (gap #12). Pairs with
    /// the global irq_count to split "IRQs arrived but CQ was empty" from
    /// "IRQs arrived AND drained completions".
    drained: u64 = 0,
};

const Controller = struct {
    // Access-tag legend (see docs/STYLE.md). The admin queues are
    // BSP-only at boot; I/O-queue state lives behind its locks in the
    // `sq` (submit side) and `cq` (IRQ reaper side) Guarded blobs above.
    mmio_base: usize = 0, // (c) set at initController
    doorbell_stride_log: u8 = 0, // (c)

    // PCI identity + BAR snapshot for S3 (suspend-to-RAM) resume. Across S3
    // the controller is powered down: its six BARs are zeroed and the command
    // register cleared (left in D3), so MMIO stops decoding and the controller
    // is reset. `resumeController` restores these before re-binding the device.
    // Snapshotted (raw config dwords, so the low type/prefetch bits survive the
    // write-back) at the end of a successful initController. See resumeFromS3.
    pci_dev: pci.PciDevice = undefined, // (c)
    saved_bars: [6]u32 = [_]u32{0} ** 6, // (c) config 0x10..0x27 snapshot
    saved_pci_valid: bool = false, // (c) true once snapshotted

    admin_sq: usize = 0, // (c) phys addr of the admin SQ ring; BSP-only at boot
    admin_cq: usize = 0, // (c)
    admin_sq_tail: u16 = 0, // BSP-only at boot
    admin_cq_head: u16 = 0, // BSP-only at boot
    admin_cq_phase: bool = true, // BSP-only at boot

    io_sq: usize = 0, // (c) phys addr of the I/O SQ ring
    io_cq: usize = 0, // (c)
    sq: Guarded(SqState) = .init(.{}),
    cq: Guarded(CqState) = .init(.{}),

    // Per-CID bounce buffers (BOUNCE_PAGES_PER_SLOT * 4 KiB each, contiguous).
    // Async submitters claim a CID via `allocCid`, use bounce_bufs[cid] for
    // the PRP1 (and PRP2 / prp_list_phys for larger transfers). Each entry
    // is the PHYSICAL base address; pages are contiguous in physical memory.
    // 16 * 32 KiB = 512 KiB per controller after the bump.
    bounce_bufs: [Q_DEPTH]usize = [_]usize{0} ** Q_DEPTH, // (c) phys-addr table; mutable buf contents are owner-cid
    // Per-CID PRP list pages. NVMe requires a PRP list when a transfer
    // spans more than 2 pages: PRP1 = page0, PRP2 = phys of a list page
    // containing u64 entries for page1, page2, ... For ≤ 2 pages PRP2 is
    // the page1 phys directly and this list page is unused. One page each,
    // 16 * 4 KiB = 64 KiB per controller.
    prp_list_phys: [Q_DEPTH]usize = [_]usize{0} ** Q_DEPTH, // (c)
    // Deliberately OUTSIDE both Guarded blobs: per-field split protection —
    // (a) CAS-claimed slot ownership + doorbell-fenced payload fields; see
    // NvmeWaiter's banner for the two-tier discipline.
    waiters: [Q_DEPTH]NvmeWaiter = [_]NvmeWaiter{.{}} ** Q_DEPTH,

    nsid: u32 = 0, // (c) first active namespace ID
    block_size: u32 = SECTOR_SIZE, // (c)
    /// (c) Namespace size in `block_size` units — Identify Namespace NSZE.
    ns_sectors: u64 = 0,
    /// (c) Identify Controller SN: ASCII, space-padded.
    serial: [20]u8 = @splat(' '),

    initialized: bool = false, // (c) flipped true at end of initController, RO after

    // MSI-X: when present, I/O completions wake the kernel via `hlt`
    // instead of busy-spinning the polled clflush loop. The admin queue
    // stays polled because it's only used during init.
    use_msix: bool = false, // (c) probed at init
    msix_cap: msix.Cap = undefined, // (c)

    // When true, IRQs scan the I/O CQ + wake waiters. When false, IRQs
    // only bump irq_count and ioCommand polls the CQ inline. Phase C
    // flips this to true after migrating all readers/writers off the
    // synchronous path. Read by `nvmeIrqHandler` on every IRQ.
    async_mode: bool = false, // (a) read in IRQ context

    /// Counter for `if (cid_opt == null)` retries inside the async
    /// queue-full retry loop (gap #6). Bumped each time allocCid
    /// returned null and we yielded. Diagnostic only. (a): the bumps run
    /// in the retry loop BEFORE the submit lock is taken — the old
    /// (p:io_lock) tag was wrong about its own async sites; atomic RMW
    /// makes the label true.
    queue_full_retries: u64 = 0, // (a) diagnostic counter
};

// Derived from MAX_CONTROLLERS rather than spelled out per element, so
// raising the cap doesn't need a matching edit here (it did once, and the
// mismatch is a build error rather than anything subtle — but a build error
// is still churn this shape avoids).
var controllers: [MAX_CONTROLLERS]Controller = [_]Controller{.{}} ** MAX_CONTROLLERS;
var num_controllers: usize = 0;
pub var irq_count: u64 = 0;

/// MSI-X top-half. Bumps the diagnostic IRQ counter, then — if any controller
/// is in async mode — RAISES the NVMe softirq and requests a reschedule so this
/// CPU's ksoftirqd runs reapCq in normal task context (IF=1). The heavy work
/// (Increment 2) no longer runs here: the top-half is now just "ack + raise +
/// kick".
///
/// Why defer rather than reap inline: reapCq takes cq_lock and then dispatches
/// a burst of proc.wake — each taking sched_lock — for every completed CID.
/// Doing that with IF=0 on the per-CPU isr_stack stretched interrupt-disabled
/// time and put the sched_lock storm in the sharpest cross-stack context (the
/// kesp+48 hazard the Shape D trampoline guards). The bottom-half (ksoftirqd,
/// whose .nvme handler is `tickSweep` → reapCq) does it in a preemptible task
/// instead. raise() also wakes that ksoftirqd; if it doesn't exist yet (very
/// early boot), the IRQ0-tick backstop's inline-sweep fallback covers the gap.
///
/// dynirq_preempt_pending is still set (Shape C): the DynIrqStub epilogue
/// schedules from its OWN frame (never from here — IRQ-inherited RSP may not be
/// current_pid's, the cross-stack-aliasing window caught 2026-05-19), picking
/// ksoftirqd (.interactive) promptly so a completion still wakes its blocked
/// waiter within a couple of context switches rather than a timer tick (~10 ms;
/// inline-reap measured ~18 ms/call before deferral fixed the slice penalty).
fn nvmeIrqHandler() callconv(.c) void {
    irq_count +%= 1;
    @atomicStore(u64, &last_irq_tsc, @import("../../debug/perf.zig").rdtsc(), .monotonic);
    if (!ASYNC_BUILD_ENABLED) return;
    // Only kick the bottom-half when there's async work to reap. In sync mode
    // the submit path polls the CQ itself (waitCompletion), and ksoftirqd's
    // .nvme handler would no-op (tickSweep skips non-async controllers).
    var any_async = false;
    var i: usize = 0;
    while (i < num_controllers) : (i += 1) {
        if (@atomicLoad(bool, &controllers[i].async_mode, .acquire)) {
            any_async = true;
            break;
        }
    }
    if (any_async) {
        _ = @import("../../irq/softirq.zig").raise(.nvme);
        @import("../../cpu/smp.zig").myCpu().dynirq_preempt_pending = true;
    }
}


/// Submission-queue tail doorbell for queue `qid`.
fn sqDoorbell(c: *const Controller, qid: u16) *volatile u32 {
    const stride: u32 = @as(u32, 4) << @intCast(c.doorbell_stride_log);
    return @ptrFromInt(c.mmio_base + 0x1000 + (2 * @as(u32, qid)) * stride);
}

/// Completion-queue head doorbell for queue `qid`.
fn cqDoorbell(c: *const Controller, qid: u16) *volatile u32 {
    const stride: u32 = @as(u32, 4) << @intCast(c.doorbell_stride_log);
    return @ptrFromInt(c.mmio_base + 0x1000 + (2 * @as(u32, qid) + 1) * stride);
}

/// Find every NVMe controller via the PCI cache and try to init each.
/// Stops at MAX_CONTROLLERS.
fn scanAndInit() void {
    var found: [MAX_CONTROLLERS]pci.PciDevice = undefined;
    const n = pci.findAllByClass(PCI_CLASS_STORAGE, PCI_SUBCLASS_NVM, PCI_PROGIF_NVME, &found);
    for (found[0..n]) |dev| {
        if (num_controllers >= MAX_CONTROLLERS) break;
        debug.klog("[nvme] found ctrl#{d} at {x}:{x}.{d} vendor=0x{x} dev=0x{x}\n", .{
            num_controllers, dev.bus, dev.dev, dev.func, dev.vendor_id, dev.device_id,
        });
        if (initController(&controllers[num_controllers], dev, num_controllers)) {
            num_controllers += 1;
        }
    }
}

/// Gap #5 (2026-05-20): track every PMM page initController allocates so
/// any failure on the path frees them all. Pre-fix, a `create IO CQ`
/// failure on line ~435 leaked ~20 pages (admin SQ/CQ, scratch bounce,
/// 16 per-CID bounces, ns_list, IO SQ/CQ) — ~80 KB per failed init,
/// which on the 256 MB QEMU build was enough to cascade subsequent
/// allocations into pressure within seconds. `commit()` flips the
/// committed flag once the controller is fully ready; if `commit()`
/// is never reached, `deinit()` frees everything tracked. Mirrors the
/// pci.BoundHandle pattern (gap pci#3) used by every other DMA driver.
const InitState = struct {
    // Each tracked allocation is (base, page_count). page_count > 1 means
    // an `allocContiguous(count)` block that has to be freed via
    // freeContiguous(base, count), not freeFrame.
    pages: [48]usize = [_]usize{0} ** 48,
    counts: [48]u32 = [_]u32{0} ** 48,
    n: usize = 0,
    committed: bool = false,

    /// Allocate one PMM page and track it. Returns null on alloc
    /// failure; caller propagates that up via the usual `orelse return
    /// false` pattern.
    fn trackAlloc(self: *@This()) ?usize {
        return self.trackAllocN(1);
    }

    /// Allocate `count` contiguous PMM pages and track them as one
    /// block. deinit frees the whole block via freeContiguous on the
    /// abort path. Returns the physical base address of page 0.
    fn trackAllocN(self: *@This(), count: u32) ?usize {
        const p = (pmm.allocContiguous(count) orelse return null).raw();
        if (self.n < self.pages.len) {
            self.pages[self.n] = p;
            self.counts[self.n] = count;
            self.n += 1;
        }
        return p;
    }

    fn commit(self: *@This()) void {
        self.committed = true;
    }

    fn deinit(self: *@This()) void {
        if (self.committed) return;
        var i: usize = 0;
        while (i < self.n) : (i += 1) {
            if (self.pages[i] == 0) continue;
            if (self.counts[i] <= 1) {
                pmm.freeFrame(Phys.of(self.pages[i]));
            } else {
                pmm.freeContiguous(Phys.of(self.pages[i]), self.counts[i]);
            }
        }
    }
};

fn initController(c: *Controller, dev: pci.PciDevice, idx: usize) bool {
    if (dev.bars[0] == 0) {
        debug.klog("[nvme] ctrl#{d} BAR0 unassigned\n", .{idx});
        return false;
    }
    var bind = pci.bindDevice(dev);
    defer bind.deinit();
    var init_state = InitState{};
    defer init_state.deinit();
    // Store the kernel-side VA (physmap). Hardware never sees mmio_base; only
    // CPU-side register reads/writes through it. NOTE: this is a physmap VA, so
    // BAR0 is WB-mapped, NOT UC — we rely on the BAR being an EPT/softmmu MMIO
    // region that TRAPS every access out to QEMU's device model (the PTE cache
    // type is moot under virtualization). A bare-metal port MUST route this
    // through pci.mapBar / mapMMIO (UC) or the doorbell + register writes can
    // sit in cache and never reach a real controller. See storeBarrier for the
    // submit-ordering consequence this enables.
    c.mmio_base = paging.physToVirt(@intCast(dev.bars[0]));

    // Probe MSI-X up front (before CC.EN). If the cap is missing or
    // there's no free dynamic IRQ vector, `use_msix` stays false and we
    // fall back to the original busy-spin polled completion path.
    // Admin queue at entry 0 stays polled; arm entry 1 for the I/O CQ.
    if (msix.armOne(dev, 1, nvmeIrqHandler)) |armed| {
        c.msix_cap = armed.cap;
        c.use_msix = true;
        debug.klog("[nvme] ctrl#{d} MSI-X armed: tbl_sz={d} IDT vec=0x{x} dest=0x{x}\n", .{
            idx, armed.cap.table_size, armed.vector.irq_vector, armed.vector.addr,
        });
    } else {
        debug.klog("[nvme] ctrl#{d} MSI-X unavailable, polled mode\n", .{idx});
    }

    const cap_hi = regs(c).cap_hi.read();
    c.doorbell_stride_log = @truncate(cap_hi & 0xF); // CAP[35:32]
    debug.klog("[nvme] ctrl#{d} mmio=0x{x} dstrd_log={d}\n", .{ idx, c.mmio_base, c.doorbell_stride_log });

    // Disable the controller before reprogramming AQ pointers.
    var cc = regs(c).cc.read();
    if (cc.en) {
        cc.en = false;
        regs(c).cc.write(cc);
        var d = Deadline.ms(CSTS_RDY_BUDGET_MS, "nvme csts.rdy clear (init)");
        while (regs(c).csts.read().rdy and d.live()) {}
    }

    // Allocate one page each for admin SQ (1 KiB used) + admin CQ (256 B).
    const a_sq = init_state.trackAlloc() orelse return false;
    const a_cq = init_state.trackAlloc() orelse return false;
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(a_sq)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(a_cq)))[0..4096], 0);
    c.admin_sq = a_sq;
    c.admin_cq = a_cq;

    // AQA[27:16] = ACQS-1, AQA[11:0] = ASQS-1.
    const aqa: u32 = (@as(u32, Q_DEPTH - 1) << 16) | @as(u32, Q_DEPTH - 1);
    regs(c).aqa.write(aqa);
    // Split64: the "some PCIe controllers fault on a quad-word access"
    // constraint is the register's type now — there is no 64-bit write.
    regs(c).asq.writeSplit(a_sq);
    regs(c).acq.writeSplit(a_cq);

    // IOMMU Phase 3: switch this device onto its own isolated SL page
    // table and explicitly map the admin queues BEFORE CC.EN flips. From
    // CC.EN onward the controller can DMA to anything we've mapped (and
    // ONLY that) — an OOB write hits the fault recording register.
    // Order matters: enableIsolation MUST precede the dmaMap calls (a
    // no-op when IOMMU isn't running; safe to call unconditionally).
    _ = iommu.enableIsolation(dev.bus, dev.dev, dev.func);
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, a_sq, 4096, .{});
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, a_cq, 4096, .{});

    // Set SQ/CQ entry sizes, leave CSS=NVM, MPS=0 (4 KiB), then enable.
    regs(c).cc.write(.{ .iosqes = CC_IOSQES_LOG2, .iocqes = CC_IOCQES_LOG2 });
    regs(c).cc.write(.{ .iosqes = CC_IOSQES_LOG2, .iocqes = CC_IOCQES_LOG2, .en = true });

    var d_rdy = Deadline.ms(CSTS_RDY_BUDGET_MS, "nvme csts.rdy set (init)");
    while (!regs(c).csts.read().rdy and d_rdy.live()) {}
    if (!regs(c).csts.read().rdy) {
        debug.klog("[nvme] ctrl#{d} not RDY after {d} ms (csts=0x{x})\n", .{ idx, d_rdy.elapsedMs(), @as(u32, @bitCast(regs(c).csts.read())) });
        return false;
    }

    resetNextCid(c);
    // The legacy single-page `c.bounce_buf` was dropped 2026-05-20 with
    // the PRP-list bump — `ioCommandSync` now reuses `bounce_bufs[0]`,
    // and the field on Controller is gone. No allocation needed here.

    // Per-CID bounce buffers + PRP list pages for the async path.
    // BOUNCE_PAGES_PER_SLOT contiguous pages per slot so a single command
    // can transfer up to MAX_SECTORS_PER_CMD sectors; one extra page per
    // slot for the PRP list when the transfer spans > 2 pages. IOMMU-map
    // both ranges so the device can DMA.
    var ci: usize = 0;
    while (ci < Q_DEPTH) : (ci += 1) {
        const bb = init_state.trackAllocN(BOUNCE_PAGES_PER_SLOT) orelse return false;
        c.bounce_bufs[ci] = bb;
        _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, bb, BOUNCE_BYTES_PER_SLOT, .{});
        const list_pg = init_state.trackAlloc() orelse return false;
        c.prp_list_phys[ci] = list_pg;
        _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, list_pg, 4096, .{});
    }

    const ns_list_phys = init_state.trackAlloc() orelse return false;
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, ns_list_phys, 4096, .{});
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ns_list_phys)))[0..4096], 0);

    // Step 0: the controller's serial number (Identify Controller bytes
    // 4..23, ASCII, space-padded): how a disk is told from its neighbours
    // by something other than the slot it sits in. Not fatal: a controller
    // that will not say stays nameless — not named as whichever controller
    // failed to come up in this slot before it.
    c.serial = @splat(' ');
    if (adminCommand(c, .{
        .opcode = ADMIN_IDENTIFY,
        .nsid = 0,
        .prp1 = ns_list_phys,
        .cdw10 = CNS_CONTROLLER,
    })) {
        const id_ctrl: [*]const u8 = @ptrFromInt(paging.physToVirt(ns_list_phys));
        @memcpy(&c.serial, id_ctrl[4..24]);
    } else {
        debug.klog("[nvme] ctrl#{d} identify controller failed — no serial\n", .{idx});
    }

    // Step 1: list active namespaces. NSID 0 is "no specific NS" for the
    // CNS=2 query. Result is a u32[1024] table of NSIDs (zero-terminated).
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ns_list_phys)))[0..4096], 0);
    if (!adminCommand(c, .{
        .opcode = ADMIN_IDENTIFY,
        .nsid = 0,
        .prp1 = ns_list_phys,
        .cdw10 = CNS_ACTIVE_NS_LIST,
    })) {
        debug.klog("[nvme] ctrl#{d} identify nslist failed\n", .{idx});
        return false;
    }
    const ns_list: *const [1024]u32 = @ptrFromInt(paging.physToVirt(ns_list_phys));
    if (ns_list[0] == 0) {
        debug.klog("[nvme] ctrl#{d} no active namespaces\n", .{idx});
        return false;
    }
    c.nsid = ns_list[0];

    // Step 2: identify the namespace to learn its block size. The Identify
    // Namespace structure has FLBAS at byte 26 (low 4 bits = LBA Format
    // index), and an array of 16 LBAFx entries starting at byte 128 — each
    // 4 bytes, with byte 2 carrying LBADS (block size = 2^LBADS).
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ns_list_phys)))[0..4096], 0);
    if (!adminCommand(c, .{
        .opcode = ADMIN_IDENTIFY,
        .nsid = c.nsid,
        .prp1 = ns_list_phys,
        .cdw10 = CNS_NAMESPACE,
    })) {
        debug.klog("[nvme] ctrl#{d} identify ns failed\n", .{idx});
        return false;
    }
    const id_ns: [*]const u8 = @ptrFromInt(paging.physToVirt(ns_list_phys));
    // NSZE (namespace size in logical blocks) is the first 8 bytes of the
    // Identify Namespace structure, little-endian. Read before FLBAS so the
    // size is recorded even on controllers we go on to refuse below.
    {
        var nsze: u64 = 0;
        var b: u6 = 0;
        while (b < 8) : (b += 1) nsze |= @as(u64, id_ns[b]) << (@as(u6, b) * 8);
        c.ns_sectors = nsze;
    }
    const flbas = id_ns[26];
    const lbaf_idx: usize = flbas & 0x0F;
    const lbads = id_ns[128 + lbaf_idx * 4 + 2];
    // LBADS is a device-reported exponent (block size = 2^LBADS), read raw out
    // of the Identify Namespace DMA payload. `1 << lbads` shifts a u32, whose
    // shift-amount type is u5 — so a corrupt or exotic payload reporting
    // LBADS >= 32 makes `@intCast(lbads)` a checked out-of-range cast that
    // PANICS the kernel at boot under ReleaseSafe (the build oracle), turning a
    // bad disk into a hang instead of a clean refusal. Reject the impossible
    // exponent up front; the only value we ultimately accept is 9 (512 B),
    // enforced by the SECTOR_SIZE check just below.
    if (lbads >= 32) {
        debug.klog("[nvme] ctrl#{d} bogus LBADS={d} (block size 2^{d} overflows u32) — refusing\n", .{ idx, lbads, lbads });
        return false;
    }
    c.block_size = @as(u32, 1) << @intCast(lbads);
    debug.klog("[nvme] ctrl#{d} nsid={d} block_size={d}\n", .{ idx, c.nsid, c.block_size });

    if (c.block_size != SECTOR_SIZE) {
        debug.klog("[nvme] ctrl#{d} block_size {d} != 512, refusing\n", .{ idx, c.block_size });
        return false;
    }

    // Step 3: allocate I/O queue pair (qid=1). One page each.
    const io_sq = init_state.trackAlloc() orelse return false;
    const io_cq = init_state.trackAlloc() orelse return false;
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(io_sq)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(io_cq)))[0..4096], 0);
    c.io_sq = io_sq;
    c.io_cq = io_cq;
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, io_sq, 4096, .{});
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, io_cq, 4096, .{});

    // Create I/O completion queue first — the SQ creation command needs
    // to reference an existing CQ. cdw11 layout: IV[31:16] | IEN[1] | PC[0].
    // With MSI-X armed, IV=1 (matches the table entry we wrote in
    // initController) and IEN=1; otherwise IEN=0 and the device never
    // asserts an interrupt.
    const cq_cdw11: u32 = if (c.use_msix) (@as(u32, 1) << 16) | (@as(u32, 1) << 1) | 1 else 1;
    if (!adminCommand(c, .{
        .opcode = ADMIN_CREATE_CQ,
        .prp1 = io_cq,
        .cdw10 = (@as(u32, Q_DEPTH - 1) << 16) | 1, // qsize-1 << 16 | qid
        .cdw11 = cq_cdw11,
    })) {
        debug.klog("[nvme] ctrl#{d} create IO CQ failed\n", .{idx});
        return false;
    }

    if (!adminCommand(c, .{
        .opcode = ADMIN_CREATE_SQ,
        .prp1 = io_sq,
        .cdw10 = (@as(u32, Q_DEPTH - 1) << 16) | 1,
        .cdw11 = (1 << 16) | 1, // CQID=1 << 16 | PC=1
    })) {
        debug.klog("[nvme] ctrl#{d} create IO SQ failed\n", .{idx});
        return false;
    }

    c.initialized = true;

    // Snapshot PCI identity + BARs for the S3 resume restore. Stable once
    // firmware programmed them; resumeController writes the BARs back after S3
    // zeroes them. Read raw config dwords (not dev.bars[]) so the low type/
    // prefetch bits are preserved for an exact write-back.
    c.pci_dev = dev;
    {
        var bi: u8 = 0;
        while (bi < 6) : (bi += 1) {
            c.saved_bars[bi] = pci.configRead(dev.bus, dev.dev, dev.func, 0x10 + bi * 4);
        }
        c.saved_pci_valid = true;
    }

    debug.klog("[nvme] ctrl#{d} ready\n", .{idx});
    init_state.commit();
    bind.commit();
    return true;
}

/// Issue an admin command. Caller fills opcode + the relevant fields;
/// we set cid and post the command. Polls to completion.
const AdminArgs = struct {
    opcode: u8,
    nsid: u32 = 0,
    prp1: u64 = 0,
    prp2: u64 = 0,
    cdw10: u32 = 0,
    cdw11: u32 = 0,
    cdw12: u32 = 0,
    // Gap #17 (2026-05-20): the original struct stopped at cdw12, leaving
    // no way to issue admin commands that need the upper command-data
    // words (Get Log Page's LOL/LOU dword pair, certain Get Features
    // selectors). Adding them as zero-defaulted keeps every existing
    // caller untouched.
    cdw13: u32 = 0,
    cdw14: u32 = 0,
    cdw15: u32 = 0,
};

// --- Token-window helpers for the giant init/resume bodies -------------------
// Named file-scope fns, NOT inline blocks: generic method calls (the Guarded
// acquire) injected inline into a huge fn body dense with klog tuples trip
// the LLVM 'Invalid type' bitcode fault — the e1000.init lesson (see
// reference-llvm-anon-struct-bitcode-bug, round 3). Byte-identical logic in
// a small named helper passes.

/// Reset the sync/admin CID counter (init + S3 resume, BSP-only).
fn resetNextCid(c: *Controller) void {
    const sqh = c.sq.acquire();
    defer sqh.release();
    sqh.ptr.next_cid = 1;
}

/// Reset the I/O queue-pair SW state (S3 resume, BSP-only, world quiesced).
fn resetIoQueueState(c: *Controller) void {
    {
        const sqh = c.sq.acquire();
        defer sqh.release();
        sqh.ptr.next_cid = 1;
        sqh.ptr.tail = 0;
    }
    {
        const cqh = c.cq.acquire();
        defer cqh.release();
        cqh.ptr.head = 0;
        cqh.ptr.phase = true;
    }
}

/// Draw one CID for an admin/sync command through the sq token. Admin
/// contexts are BSP-only (boot init, S3 resume) so the acquire is
/// uncontended — taken anyway so next_cid has exactly one access story.
/// IrqSave flavor even though both callers run at IF=0 today (the flags
/// save/restore is then a no-op): every other sq window is IrqSave, and
/// a future IF=1 caller with async on must not let the IRQ0-context
/// reap chain (inline tickSweep → reapCq → .cb → submitAsyncCallback →
/// sq) interrupt a plain-held sq on this CPU — that is a self-deadlock.
fn drawCid(c: *Controller) u16 {
    const sqh = c.sq.acquireIrqSave();
    defer sqh.release();
    const v = sqh.ptr.next_cid;
    sqh.ptr.next_cid +%= 1;
    return v;
}

/// The submit critical section every async path shares (and the fourth
/// copy the old code asked to "keep in sync" by hand): SQE write at the
/// tail slot + tail bump + doorbell, under the sq token. Callers run
/// buildPrp and all waiter setup OUTSIDE the window — that is per-slot
/// state owned via the allocCid CAS, so the hold stays exactly "order the
/// shared tail + doorbell".
///
/// The I/O vector stays on the CPU it was armed for; a waiter elsewhere is
/// woken by the reaper. Steering it to each submitter instead cost a table
/// rewrite (mask, read-back, addr, data, unmask: an exit each, plus the
/// host rebuilding its interrupt routes) whenever the submitting CPU
/// changed, with IRQs off.
fn submitSqeLocked(c: *Controller, slot_idx: u16, cid: u16, opcode: u8, prp1: u64, prp2: u64, cdw10: u32, cdw11: u32, cdw12: u32) void {
    const sqh = c.sq.acquireIrqSave();
    defer sqh.release();
    const sq_tail_at_submit = sqh.ptr.tail;
    c.waiters[slot_idx].sq_slot = sq_tail_at_submit;
    const slot_addr = c.io_sq + @as(usize, sq_tail_at_submit) * 64;
    const slot32: [*]volatile u32 = @ptrFromInt(paging.physToVirt(slot_addr));
    writeSqe(slot32, opcode, cid, c.nsid, prp1, prp2, cdw10, cdw11, cdw12);
    storeBarrier();
    sqh.ptr.tail = (sq_tail_at_submit + 1) % Q_DEPTH;
    sqDoorbell(c, 1).* = @as(u32, sqh.ptr.tail);
}

fn adminCommand(c: *Controller, args: AdminArgs) bool {
    const cid = drawCid(c);
    const slot_addr = c.admin_sq + @as(usize, c.admin_sq_tail) * 64;
    const slot32: [*]volatile u32 = @ptrFromInt(paging.physToVirt(slot_addr));
    writeSqe(slot32, args.opcode, cid, args.nsid, args.prp1, args.prp2, args.cdw10, args.cdw11, args.cdw12);
    // Gap #17: overlay cdw13/14/15 on top of writeSqe's zero-fill so
    // callers that set the new AdminArgs fields actually transmit them.
    // Skipping the writes when zero keeps the common path unchanged.
    if (args.cdw13 != 0) slot32[13] = args.cdw13;
    if (args.cdw14 != 0) slot32[14] = args.cdw14;
    if (args.cdw15 != 0) slot32[15] = args.cdw15;
    storeBarrier();
    c.admin_sq_tail = (c.admin_sq_tail + 1) % Q_DEPTH;
    sqDoorbell(c, 0).* = @as(u32, c.admin_sq_tail);
    // Admin queue stays polled (init-only path; no MSI-X entry is armed
    // for it).
    return waitCompletion(c, c.admin_cq, &c.admin_cq_head, &c.admin_cq_phase, 0, false);
}

/// Drain prior WB stores (the SQE bytes) so the controller's read of the
/// SQ sees our just-written command, not zero-initialized memory.
///
/// Why `mfence` alone is the ordering point: EVERY caller of storeBarrier()
/// follows it (within one non-device statement — a plain tail-index bump) with
/// the `sqDoorbell` MMIO write that the device reads the SQ *in response to*.
/// x86 TSO never reorders a store with an older store, so the SQE stores are
/// published ahead of the doorbell store regardless of cache type; and because
/// BAR0 is an EPT/softmmu MMIO region, the doorbell store TRAPS to QEMU's device
/// model synchronously — after the vCPU's stores have committed — so the
/// iothread re-reads the SQ from already-coherent guest RAM. (The doorbell is
/// WB-mapped, NOT UC — see initController; the trap, not a cache type, is what
/// serializes here.) `mfence` is thus redundant for this StoreStore case; it is
/// kept as cheap, self-documenting insurance for the StoreLoad edge.
///
/// HISTORY: this additionally did `outb(0x80, 0)` — a port-I/O write whose
/// VM-exit was believed necessary because "mfence alone wasn't enough" (the
/// device read zero-initialized SQ memory). That diagnosis doesn't survive the
/// analysis above: the real device->guest staleness is CQ-side (handled by the
/// clflush in waitCompletion/reapCq), and a port-0x80 OUT does nothing
/// architecturally to publish WB stores TSO hasn't already published — so its
/// "fix" was coincidental timing. The OUT cost one forced VM-exit on EVERY
/// command (~1-3 µs), which dominates small single-command I/O (swap pages at
/// 8 sectors, ext2 metadata blocks). Gated off below; flip back to true if a
/// stale-SQ regression ever appears (symptom: waitCompletion timeouts /
/// CSTS.CFS under heavy I/O, or a failed controller init at boot). TCG is if
/// anything safer here than KVM (no cross-host-CPU hazard; the doorbell's
/// mmio_write callback runs synchronously on the emulation thread).
const STORE_BARRIER_PORT_IO: bool = false;

inline fn storeBarrier() void {
    asm volatile ("mfence" ::: .{ .memory = true });
    if (STORE_BARRIER_PORT_IO) io.outb(0x80, 0);
}

/// Lay an SQ entry as 16 explicit volatile u32 writes. Volatile keeps
/// the compiler from reordering the SQE writes past the volatile
/// doorbell write (without it Zig was free to hoist the doorbell up,
/// since the SQ memory and the MMIO doorbell don't alias). The format
/// is the NVMe 64-byte command structure (NVMe spec §4.2):
///   dword 0  : cid<<16 | flags<<8 | opcode
///   dword 1  : nsid
///   dword 2-3: reserved
///   dword 4-5: mptr (metadata pointer)
///   dword 6-7: prp1
///   dword 8-9: prp2
///   dword 10 : cdw10
///   dword 11 : cdw11
///   dword 12-15: cdw12..15 (zeroed for the commands we issue today)
/// Compute PRP1/PRP2 for a transfer of `n_bytes` starting at the named
/// slot's bounce buffer. Used by both sync and async I/O paths.
///
/// NVMe's PRP rules:
///   * `n_bytes <= 4096`: PRP1 = bounce, PRP2 = 0.
///   * `n_bytes <= 8192`: PRP1 = bounce (page0), PRP2 = bounce + 4096
///     (page1). No PRP list needed for exactly 2 pages.
///   * `n_bytes >  8192`: PRP1 = bounce (page0), PRP2 = `prp_list_phys`
///     (phys addr of a 4 KiB page whose first (n_pages - 1) u64 entries
///     point to page1, page2, ..., page(N-1)). One PRP list page covers
///     up to 512 entries × 4 KiB = 2 MiB — far past our 32 KiB ceiling.
///
/// `bounce_bufs[slot_idx]` is contiguous in physical memory across
/// `BOUNCE_PAGES_PER_SLOT` pages (allocated via `pmm.allocContiguous`),
/// so the PRP list is just a flat `bounce + i*4096` sequence — no
/// scatter/gather complexity.
const Prp = struct { prp1: u64, prp2: u64 };
fn buildPrp(c: *Controller, slot_idx: u16, n_bytes: u32) Prp {
    const bounce = c.bounce_bufs[slot_idx];
    if (n_bytes <= 4096) return .{ .prp1 = bounce, .prp2 = 0 };
    if (n_bytes <= 8192) return .{ .prp1 = bounce, .prp2 = bounce + 4096 };
    const list_va: [*]volatile u64 = @ptrFromInt(paging.physToVirt(c.prp_list_phys[slot_idx]));
    const n_pages: u32 = (n_bytes + 4095) / 4096;
    var i: u32 = 0;
    while (i + 1 < n_pages) : (i += 1) {
        list_va[i] = bounce + @as(u64, i + 1) * 4096;
    }
    return .{ .prp1 = bounce, .prp2 = c.prp_list_phys[slot_idx] };
}

fn writeSqe(s: [*]volatile u32, opcode: u8, cid: u16, nsid: u32, prp1: u64, prp2: u64, cdw10: u32, cdw11: u32, cdw12: u32) void {
    s[0] = @as(u32, opcode) | (@as(u32, cid) << 16);
    s[1] = nsid;
    s[2] = 0;
    s[3] = 0;
    s[4] = 0;
    s[5] = 0;
    s[6] = @truncate(prp1);
    s[7] = @truncate(prp1 >> 32);
    s[8] = @truncate(prp2);
    s[9] = @truncate(prp2 >> 32);
    s[10] = cdw10;
    s[11] = cdw11;
    s[12] = cdw12;
    s[13] = 0;
    s[14] = 0;
    s[15] = 0;
}

fn waitCompletion(c: *const Controller, cq_phys: usize, head_ptr: *u16, phase_ptr: *bool, qid: u16, use_irq: bool) bool {
    _ = use_irq;
    const cq: [*]volatile CqEntry = @ptrFromInt(paging.physToVirt(cq_phys));
    // rdtsc-based deadline. The old sti+hlt path relied on the LAPIC timer
    // to wake hlt every 10ms — if LAPIC IRQ delivery to this CPU stops
    // working (which redteam tripped on the secondary controller), hlt
    // parks forever and no post-hlt counter helps. Pause-spin with an
    // rdtsc deadline is bounded regardless of interrupt state.
    //
    // NVMe normal completion latency is <100µs; pause-spinning for that
    // long is essentially free (~hundreds of µs of CPU).
    // Both clocks at the start of the wait — the deadlines below run on the
    // GUEST-RUN ruler (2026-09-16, steal-aware time): ep.runElapsed() is
    // the TSC minus the host pause accrued since, so a kill -STOP / Hyper-V
    // pause stretches the wall wait without spending the budget.
    var ep = pause.Epoch.now();
    // Two deadlines (2026-08-22, the "waitCompletion timeout" root cause).
    // The old single 2e9-cycle deadline is ~0.55 s of WALL-clock TSC on this
    // host — guest TSC keeps counting while the vCPU isn't running — and
    // host-side stalls provably exceed it (SMI hits measured up to 773 ms;
    // nested-Hyper-V vCPU deschedules are unbounded; a kill -STOP repro
    // reproduced the 2026-07-26 mkfs timeout exactly: healthy csts=0x1,
    // CQE posted the instant the world resumed). So for I/O commands the
    // old deadline is now a DIAGNOSTIC CHECKPOINT — log and keep waiting —
    // and the hard failure sits at ~30 s (Linux nvme io_timeout parity).
    // Admin commands (qid 0) keep the fast deadline: they run at init on
    // an otherwise-idle machine, where 0.5 s of silence really does mean
    // a broken controller, and boot must not hang 30 s to say so.
    // With the guest-run ruler the soft checkpoint fires only when the
    // GUEST has waited 0.5 s — a pure host pause no longer trips it (the
    // pre-2026-09-16 expectation in tools/nvme_freeze_test.sh); the hard
    // figure keeps Linux parity, now in guest seconds.
    const SOFT_CYC: u64 = 2_000_000_000;
    const HARD_CYC: u64 = if (qid == 0) 2_000_000_000 else 120_000_000_000;
    var soft_warned = false;
    while (true) {
        const elapsed = ep.runElapsed();
        if (qid != 0 and !soft_warned and elapsed > SOFT_CYC) {
            soft_warned = true;
            debug.klog("[nvme] slow completion on qid={d}: >{d} Mcyc guest-run and still waiting ({d} Mcyc host-paused not counted)\n", .{ qid, SOFT_CYC / 1_000_000, ep.pausedSince() / 1_000_000 });
        }
        if (elapsed > HARD_CYC) {
            const csts: u32 = @bitCast(regs(c).csts.read());
            debug.klog("[nvme] waitCompletion timeout (qid={d} head={d} csts=0x{x}; {d} Mcyc host-paused subtracted)\n", .{ qid, head_ptr.*, csts, ep.pausedSince() / 1_000_000 });
            // Post-mortem for the dropped-completion hunt (2026-08-22): dump
            // the raw CQ ring so the failure mode is readable from serial —
            // a CQE at head with the WRONG phase bit = our phase/head
            // tracking desynced from the device; all-stale entries = the
            // device never posted (command never fetched or wedged); a fresh
            // CQE at head+1 = head desync. Also record the submit-side state.
            // racyPeek: for the io-queue caller these are exact (it holds
            // the sq token); for the admin caller they're the io side's
            // values, same as before — report-only either way.
            const sqv = c.sq.racyPeek();
            debug.klog("[nvme]   expected phase={d} io_sq_tail={d} next_cid={d}\n", .{
                @intFromBool(phase_ptr.*), sqv.tail, sqv.next_cid,
            });
            var dump_i: u16 = 0;
            while (dump_i < Q_DEPTH) : (dump_i += 1) {
                const e = &cq[dump_i];
                asm volatile ("clflush (%[ptr])"
                    :
                    : [ptr] "r" (@intFromPtr(e)),
                    : .{ .memory = true });
                asm volatile ("mfence" ::: .{ .memory = true });
                debug.klog("[nvme]   cq[{d:0>2}] status=0x{x:0>4} cid={d} sq_head={d} res=0x{x}{s}\n", .{
                    dump_i, e.status, e.cid, e.sq_head, e.result,
                    if (dump_i == head_ptr.*) " <-- head" else "",
                });
            }
            // Gap #4 (2026-05-20): CSTS.CFS = controller fatal status.
            // If set, the device has irrecoverably failed and is dropping
            // every command. Call it out explicitly — otherwise the
            // recurring timeouts look like SW bugs.
            if (regs(c).csts.read().cfs) {
                debug.klog("[nvme] ===> CSTS.CFS set: CONTROLLER IN FATAL STATE — all subsequent commands will fail\n", .{});
                return false;
            }
            // Late-arrival scan + queue resync (2026-08-22). Even past the
            // hard deadline, keep polling a few more seconds: a CQE that
            // shows up now is logged with HOW late it was — and CONSUMED,
            // keeping the ring in sync. Without the consume, the abandoned
            // CQE is read by the NEXT command's wait as its own completion
            // (the phase matches), i.e. a success reported for the wrong
            // command, and head/phase are off-by-one from there on. The
            // kill -STOP repro drove exactly this branch before the soft/
            // hard split existed: timeout, then the CQE consumed 3490 Mcyc
            // late, textbook-consistent ring in the dump.
            const LATE_SCAN_CYC: u64 = 12_000_000_000; // ~3 s past the hard fail
            while (ep.runElapsed() <= HARD_CYC + LATE_SCAN_CYC) {
                asm volatile ("clflush (%[ptr])"
                    :
                    : [ptr] "r" (@intFromPtr(&cq[head_ptr.*])),
                    : .{ .memory = true });
                asm volatile ("mfence" ::: .{ .memory = true });
                const late_status = cq[head_ptr.*].status;
                if (((late_status & 1) != 0) == phase_ptr.*) {
                    debug.klog("[nvme] LATE completion after {d} extra Mcyc guest-run (status=0x{x:0>4}) — consumed, queue resynced\n", .{
                        (ep.runElapsed() -| HARD_CYC) / 1_000_000, late_status,
                    });
                    head_ptr.* = (head_ptr.* + 1) % Q_DEPTH;
                    if (head_ptr.* == 0) phase_ptr.* = !phase_ptr.*;
                    cqDoorbell(c, qid).* = head_ptr.*;
                    return false;
                }
                asm volatile ("pause");
            }
            debug.klog("[nvme] no late completion within the scan window — genuinely lost\n", .{});
            return false;
        }

        // QEMU's NVMe iothread writes completions on a different host
        // CPU; the guest's L1 keeps a stale (zero) copy of the cache line
        // unless we explicitly invalidate it. clflush + mfence guarantees
        // each load goes to actual memory.
        //
        // clflush takes a *virtual* address — the CPU walks paging to find
        // the cache line. Passing cq_phys directly used to work back when
        // PML4[0] held the 1:1 low-identity map, but that was dropped in
        // Phase 3 (see project_phase3_pml4_drop). Use the already-translated
        // virtual cq pointer instead.
        const slot_vaddr = @intFromPtr(&cq[head_ptr.*]);
        asm volatile ("clflush (%[ptr])"
            :
            : [ptr] "r" (slot_vaddr),
            : .{ .memory = true });
        asm volatile ("mfence" ::: .{ .memory = true });
        const status_word = cq[head_ptr.*].status;
        const phase_bit = (status_word & 1) != 0;
        if (phase_bit == phase_ptr.*) {
            // Slow-but-successful diagnostic (2026-08-22): a wait that ran
            // >200 Mcyc (~55 ms) yet completed is the host-stall signature
            // in its sub-deadline form — log it so stalls are visible even
            // when they don't blow the timeout.
            const waited = ep.runElapsed();
            const paused = ep.pausedSince();
            if (waited > 200_000_000) {
                debug.klog("[nvme] slow completion: {d} Mcyc guest-run on qid={d} ({d} Mcyc host-paused not counted)\n", .{ waited / 1_000_000, qid, paused / 1_000_000 });
            } else if (paused > 200_000_000) {
                // The positive evidence for steal-aware time: a wait whose
                // WALL time would have read as a host stall (≥55 ms) but
                // whose guest-run time stayed under the diagnostic floor.
                // tools/nvme_freeze_test.sh greps for this line.
                debug.klog("[nvme] host pause absorbed: {d} Mcyc paused, {d} Mcyc guest-run on qid={d} (IF={s})\n", .{ paused / 1_000_000, waited / 1_000_000, qid, if (ep.irqs_off) "0" else "1" });
            }
            const sc = status_word >> 1;
            head_ptr.* = (head_ptr.* + 1) % Q_DEPTH;
            // Phase flips each time the head wraps the queue.
            if (head_ptr.* == 0) phase_ptr.* = !phase_ptr.*;
            cqDoorbell(c, qid).* = head_ptr.*;
            if (sc != 0) {
                debug.klog("[nvme] cmd error sc=0x{x}\n", .{sc});
                return false;
            }
            return true;
        }
        asm volatile ("pause");
    }
}

// Aggregate counters for read-path investigation. Diff'd by callers to
// attribute spend to a specific load (vfs.loadFileFresh).
pub var io_call_count: u64 = 0;
pub var io_total_cycles: u64 = 0;
pub var io_wait_cycles: u64 = 0;
pub var io_max_wait_cycles: u64 = 0;

/// Invalidate the guest CPU's cached copy of a device-DMA'd buffer before the
/// CPU reads it. QEMU's NVMe iothread writes the data on a *different host CPU*,
/// so the guest L1 can hold a STALE line — the exact hazard waitCompletion /
/// reapCq already clflush around for the CQ (see waitCompletion ~line 865).
/// The read copyout paths (sync / async / pipelined) bounce DMA into
/// bounce_bufs[slot] then @memcpy it to the destination; WITHOUT this, a
/// *successful* read can copy the bounce buffer's stale cache content (old or
/// never-written kernel bytes) instead of the freshly-DMA'd file data —
/// surfaced as garbage ELF headers / silent data corruption under heavy
/// concurrent load (redteam: a 225-page redteam.elf read came back with kernel
/// pointers where \x7fELF should be). clflush takes a virtual address; the
/// trailing mfence orders the invalidates before the copy.
fn invalidateDmaRange(virt: usize, len: usize) void {
    if (len == 0) return;
    var p = virt & ~@as(usize, 63); // align down to the 64-byte cache line
    const end = virt + len;
    while (p < end) : (p += 64) {
        asm volatile ("clflush (%[ptr])"
            :
            : [ptr] "r" (p),
            : .{ .memory = true });
    }
    asm volatile ("mfence" ::: .{ .memory = true });
}

/// Bounce buffer size per CID slot, in 4 KiB pages. Contiguous in
/// physical memory so the SQE can describe it with one PRP page list.
/// 32 pages × 4 KiB = 128 KiB per slot → MAX_SECTORS_PER_CMD = 256.
/// 16 slots × 128 KiB = 2 MiB per controller. A command costs ~0.3-1 ms
/// under nested virtualization whatever its size, so fewer, bigger ones win;
/// QEMU's NVMe takes up to 512 KiB (MDTS 7).
const BOUNCE_PAGES_PER_SLOT: u32 = 32;
const BOUNCE_BYTES_PER_SLOT: u32 = BOUNCE_PAGES_PER_SLOT * 4096;

/// Max sectors per NVMe command: what fits the bounce buffer at the
/// hardware-mandated 512 B sector size. Larger transfers split at the
/// caller via readSectorsSecondary's loop.
const MAX_SECTORS_PER_CMD: u32 = BOUNCE_BYTES_PER_SLOT / 512;

/// Issue an N-sector I/O (1..MAX_SECTORS_PER_CMD). Bounce-buffers the
/// data through the per-controller scratch page so the user buffer can
/// be any alignment.
fn ioCommand(c: *Controller, opcode: u8, lba: u32, user_buf: usize, sectors: u32) bool {
    if (!c.initialized) return false;
    if (sectors == 0 or sectors > MAX_SECTORS_PER_CMD) return false;
    // Route to async path if this controller has been switched over.
    // ctrl_idx = pointer arithmetic into the global controllers[] array
    // so blockOn's wait_target is unambiguous.
    if (ASYNC_BUILD_ENABLED and @atomicLoad(bool, &c.async_mode, .acquire)) {
        const idx_offset = (@intFromPtr(c) - @intFromPtr(&controllers[0])) / @sizeOf(Controller);
        return ioCommandAsync(c, @intCast(idx_offset), opcode, lba, user_buf, sectors);
    }
    const t_call_start = @import("../../debug/perf.zig").rdtsc();

    // Serialize across CPUs — bounce_buf, SQ tail, CQ head/phase, and the
    // MSI-X table entry retarget below all assume single-issuer state.
    //
    // IRQ-disabled acquire: if a timer/NVMe IRQ fires on this CPU while
    // we hold io_lock, its handler can set `dynirq_preempt_pending` which
    // makes the IRQ stub's epilogue call `schedule()`, parking us .ready
    // with the lock STILL HELD. The newly-dispatched task on this CPU
    // then spins forever in io_lock.acquire — classic
    // SpinLock-held-across-schedule deadlock, reproduced 2026-05-20
    // (single-CPU lock-spin dump, holder and spinner both at this site).
    // acquireIrqSave keeps timer/NVMe IRQs queued at the LAPIC until we
    // release; the critical section is short (SQE write + doorbell), so
    // queue depth is bounded by one tick.
    //
    // Stale comment removed: the pre-2026-05-20 path used `sti; hlt` in
    // waitCompletion and needed IRQs on — that path is gone (see
    // waitCompletion's `_ = use_irq;` at line ~667), and pause-spin
    // works regardless of IF state.
    const sqh = c.sq.acquireIrqSave();
    defer sqh.release();

    const xfer_bytes: u32 = sectors * c.block_size;
    // Sync path reuses bounce_bufs[0] (legacy single-page bounce_buf was
    // dropped — the per-slot array is now BOUNCE_BYTES_PER_SLOT-sized and
    // sync is serialized by io_lock, so picking a fixed slot is safe and
    // gives us the same 64-sector ceiling as async without parallel
    // submitter concerns).
    const sync_slot: u16 = 0;
    const sync_bounce_phys = c.bounce_bufs[sync_slot];
    if (opcode == IO_WRITE) {
        const dst: [*]u8 = @ptrFromInt(paging.physToVirt(sync_bounce_phys));
        const src: [*]const u8 = @ptrFromInt(user_buf);
        @memcpy(dst[0..xfer_bytes], src[0..xfer_bytes]);
    }

    const cid = sqh.ptr.next_cid;
    sqh.ptr.next_cid +%= 1;
    const slot_addr = c.io_sq + @as(usize, sqh.ptr.tail) * 64;
    const slot32: [*]volatile u32 = @ptrFromInt(paging.physToVirt(slot_addr));
    const prp = buildPrp(c, sync_slot, xfer_bytes);
    writeSqe(slot32, opcode, cid, c.nsid, prp.prp1, prp.prp2, lba, 0, sectors - 1);
    // cdw10=LBA[31:0], cdw11=LBA[63:32]=0, cdw12 num_lbas-1.

    storeBarrier();


    sqh.ptr.tail = (sqh.ptr.tail + 1) % Q_DEPTH;
    sqDoorbell(c, 1).* = @as(u32, sqh.ptr.tail);

    const t_wait_start = @import("../../debug/perf.zig").rdtsc();
    // The sync path consumes the CQ itself (async_mode=false keeps the IRQ
    // reaper out of reapCq), so it advances head/phase under the cq token.
    // This is the lock graph's ONLY sq -> cq nesting; reapCq never touches
    // sq state under cq, so no cycle exists. Uncontended by construction:
    // every sync-era CQ consumer already serializes on the sq lock first.
    const wc_ok = blk: {
        const cqh = c.cq.acquireIrqSave();
        defer cqh.release();
        break :blk waitCompletion(c, c.io_cq, &cqh.ptr.head, &cqh.ptr.phase, 1, c.use_msix);
    };
    if (!wc_ok) return false;
    const t_wait_end = @import("../../debug/perf.zig").rdtsc();
    const wait_dt = t_wait_end -% t_wait_start;
    io_wait_cycles +%= wait_dt;
    if (wait_dt > io_max_wait_cycles) io_max_wait_cycles = wait_dt;

    if (opcode == IO_READ) {
        const src_va = paging.physToVirt(sync_bounce_phys);
        invalidateDmaRange(src_va, xfer_bytes); // guest L1 may hold a stale pre-DMA line
        const dst: [*]u8 = @ptrFromInt(user_buf);
        const src: [*]const u8 = @ptrFromInt(src_va);
        @memcpy(dst[0..xfer_bytes], src[0..xfer_bytes]);
    }
    const t_call_end = @import("../../debug/perf.zig").rdtsc();
    io_call_count += 1;
    io_total_cycles +%= t_call_end -% t_call_start;
    return true;
}

// ============================================================
// Async I/O path (Phase B — dead code until `async_mode` flipped)
// ============================================================
//
// Submit-and-yield model. `ioCommandAsync` allocates a free CID via
// allocCid, writes the SQE using bounce_bufs[cid] as PRP1, rings the
// doorbell, then `blockOn(.nvme_io, packed_target)`. The NVMe IRQ
// handler (`nvmeIrqHandler`) calls `reapCq` for each controller,
// which advances io_cq_head, finds the matching waiter by CID, sets
// completed/status_code, and `process.wake(waiter.pid)`. The woken
// process reads its waiter slot, copies bounce → user for IO_READ,
// frees the CID, and returns.
//
// Concurrency:
//   - Multiple submitters race on cid allocation + SQ tail bump. Both
//     happen inside io_lock (short critical section, no waitCompletion).
//   - Reaper holds cq_lock while advancing io_cq_head; submitters never
//     touch io_cq_head in async mode, so cq_lock and io_lock are
//     non-overlapping.
//   - Waiter slot transition active→completed is atomic-release; reader
//     in waiter's wake-up path uses atomic-acquire.

/// Allocate a free waiter slot, bump its generation counter, and return
/// the packed CID `(new_gen << 4) | slot_idx`. Lockless (per-slot CAS on
/// `.active`). Returns null if MAX_INFLIGHT (= Q_DEPTH-1) commands are
/// already in flight — reserving one slot keeps the SQ tail from lapping
/// the SQ head (see MAX_INFLIGHT).
///
/// The packed CID is what gets written into the SQE and echoed by the
/// device in the CQE. `reapCq` decodes both halves to detect orphan
/// completions (gen mismatch == slot was abandoned + reused since this
/// command was issued).
fn allocCid(c: *Controller) ?u16 {
    // Lockless slot claim via per-slot CAS on `active`. Pre-rework this
    // was a linear scan under `io_lock`; the lock was the dominant cost
    // in ioCommand's cli-hold (8-28 ms). Multiple submitters can claim
    // different free slots in parallel here without ANY locking.
    //
    // Ordering: gen MUST be bumped AFTER winning the CAS (so we know we
    // own the slot exclusively) and BEFORE returning the cid (so the
    // submitter writes the new gen into the SQE, and any late CQE from
    // the previous occupant orphan-misses on gen mismatch in reapCq).
    // A late CQE arriving in the (CAS-win, gen-bump) window would match
    // the OLD gen — reapCq would set `completed=true` on us spuriously.
    // We reset `completed` after the gen bump so the submitter never
    // sees that stale write when it starts polling.
    // Scan only MAX_INFLIGHT slots, not all Q_DEPTH: the reserved slot caps
    // outstanding commands at Q_DEPTH-1 so io_sq_tail can never lap the
    // controller's SQ head (see MAX_INFLIGHT — the "wedge" root cause).
    var i: u16 = 0;
    while (i < MAX_INFLIGHT) : (i += 1) {
        if (@atomicLoad(bool, &c.waiters[i].active, .acquire)) continue;
        if (@cmpxchgStrong(bool, &c.waiters[i].active, false, true, .acq_rel, .acquire)) |_| {
            // CAS lost — another CPU just claimed this slot.
            continue;
        }
        // Own the slot. Bump gen atomically, then reset state.
        const new_gen = nextGen(@atomicLoad(u16, &c.waiters[i].gen, .acquire));
        @atomicStore(u16, &c.waiters[i].gen, new_gen, .release);
        @atomicStore(bool, &c.waiters[i].completed, false, .release);
        c.waiters[i].success = false;
        c.waiters[i].status_code = 0;
        c.waiters[i].wake = .{ .pid = tasks.NO_PID };
        c.waiters[i].sq_slot = 0xFFFF;
        c.waiters[i].abandoned = false;
        return packCid(i, new_gen);
    }
    return null;
}

/// CQ scanner. Advances io_cq_head over every CQE whose phase bit
/// matches our expected value, finds the matching waiter by CID, sets
/// completion fields, and wakes the blocked process. Returns true iff
/// at least one waiter was woken.
///
/// Callable from both IRQ context (primary path, via nvmeIrqHandler)
/// and task context (defensive safety-net call from ioCommandAsync's
/// wait loop, to recover from lost MSI-X messages caused by mask races
/// during mid-flight retargeting or PCIe posted-write ordering hiding
/// the CQE from the IRQ-side read). `acquireIrqSave` ensures the lock
/// is safe to take from either side without recursive-deadlock if an
/// IRQ arrives mid-section in task context.
fn reapCq(c: *Controller) bool {
    if (!c.initialized) return false;

    // Wakes are STAGED inside the cq_lock window and DISPATCHED outside.
    // Each proc.wake takes sched_lock; inlining 16 of them under cq_lock
    // gave us [cli-hold] reapCq+0x34 holds of 5-39 ms under mtswap
    // (2026-05-24). Pulling dispatch out shortens cq_lock to "drain CQEs
    // + advance head + ring doorbell" — pure device-state work. Waiter
    // slot is pinned by `gen`, so a TIMEOUT path racing to free between
    // release and dispatch is safe: the wake still goes to the right pid
    // (and that pid's blockOn returns whether or not we woke it).
    const PendingWake = struct {
        wake: WakeMode,
        success: bool,
        sc: u16,
    };
    var pending: [Q_DEPTH]PendingWake = undefined;
    var pending_count: usize = 0;
    var any_woken = false;

    {
        const cqh = c.cq.acquireIrqSave();
        defer cqh.release();
        const cq: [*]volatile CqEntry = @ptrFromInt(paging.physToVirt(c.io_cq));
        var any = false;
        while (true) {
            const slot_vaddr = @intFromPtr(&cq[cqh.ptr.head]);
            asm volatile ("clflush (%[ptr])"
                :
                : [ptr] "r" (slot_vaddr),
                : .{ .memory = true });
            asm volatile ("mfence" ::: .{ .memory = true });
            const status_word = cq[cqh.ptr.head].status;
            const phase_bit = (status_word & 1) != 0;
            if (phase_bit != cqh.ptr.phase) break;
            const cid = cq[cqh.ptr.head].cid;
            const sc = status_word >> 1;
            // Gap #2+#3 (2026-05-20): decode the slot + generation. The slot
            // tells us which waiter to wake; the generation tells us this
            // completion is for the CURRENT occupant of that slot. A gen
            // mismatch means the original submitter timed out and abandoned;
            // the slot may now hold a different waiter that we MUST NOT
            // mistakenly wake with this stale completion.
            const slot_idx = cidSlot(cid);
            const expected_gen = cidGen(cid);
            const w = &c.waiters[slot_idx];
            if (w.active and w.gen == expected_gen and w.abandoned) {
                // Its task died; nobody waits. The slot comes free.
                w.abandoned = false;
                @atomicStore(bool, &w.active, false, .release);
            } else if (w.active and w.gen == expected_gen) {
                w.status_code = sc;
                w.success = (sc == 0);
                w.reap_tsc = @import("../../debug/perf.zig").rdtsc();
                @atomicStore(bool, &w.completed, true, .release);
                // Stage — dispatch below, outside cq_lock.
                pending[pending_count] = .{
                    .wake = w.wake,
                    .success = w.success,
                    .sc = sc,
                };
                pending_count += 1;
                any_woken = true;
            } else {
                // Orphan: either the slot was already freed (a TIMEOUT path
                // abandoned it), or the slot was reused under a new gen
                // (active=true but gen has moved on). Either way the
                // completion is not for any current waiter — log it and
                // drop. Without this branch the orphan would be silently
                // swallowed; the previous code path even risked falsely
                // waking the slot's CURRENT owner with stale status data.
                debug.klog(
                    "[nvme] orphan CQE: cid=0x{X:0>4} (slot={d} gen={d}) sc=0x{X} — current slot active={any} gen={d}\n",
                    .{ cid, slot_idx, expected_gen, sc, w.active, w.gen },
                );
            }
            cqh.ptr.head = (cqh.ptr.head + 1) % Q_DEPTH;
            if (cqh.ptr.head == 0) cqh.ptr.phase = !cqh.ptr.phase;
            cqh.ptr.drained +%= 1; // gap #12
            any = true;
        }
        if (any) cqDoorbell(c, 1).* = cqh.ptr.head;
    }

    // Dispatch — cq_lock released, still in IRQ context. proc.wake
    // takes sched_lock; the staging above keeps that out of our cli
    // window. .cb path is io_uring's IRQ callback (same constraints as
    // before minus the cq_lock-held claim).
    if (pending_count > 0) {
        const proc = @import("../../proc/process.zig");
        var i: usize = 0;
        while (i < pending_count) : (i += 1) {
            const p = pending[i];
            switch (p.wake) {
                .pid => |pid| proc.wake(pid),
                .cb => |hook| hook.callback(hook.ctx, p.success, p.sc),
            }
        }
    }

    return any_woken;
}

/// Introspection helper used by the yield-loop detector. `wait_target`
/// is the same encoding as `PCB.wait_target` for `WaitKind.nvme_io`:
/// (ctrl_idx << 16) | cid. Dumps the waiter slot, the SW-side CQ state,
/// and peeks the CQE at `io_cq_head` — if its phase bit matches the
/// SW-expected phase, the hardware has already written a completion
/// there and the IRQ-reaper has failed to pick it up. That single line
/// is the root-cause discriminator between "HW stuck" and "SW missed
/// the wake".
pub fn dumpWaiterForTarget(wait_target: u32) void {
    const ctrl_idx: usize = @intCast((wait_target >> 16) & 0xFFFF);
    const packed_cid: u16 = @intCast(wait_target & 0xFFFF);
    if (ctrl_idx >= num_controllers) {
        debug.klog("  nvme: ctrl_idx={d} out of range (num_controllers={d})\n", .{ ctrl_idx, num_controllers });
        return;
    }
    // Gap #1 follow-up (2026-05-20): the wait_target embeds the
    // *packed* cid (gen<<4 | slot), not the bare slot index. Pre-fix
    // this function rejected every async cid with the "out of range"
    // message because slot+gen always exceeded Q_DEPTH=16. Decode both
    // halves so the dump actually fires.
    const slot_idx: u16 = cidSlot(packed_cid);
    const expected_gen: u16 = cidGen(packed_cid);
    const c = &controllers[ctrl_idx];
    const w = &c.waiters[slot_idx];
    debug.klog("  nvme{d}.waiters[slot={d} expected_gen={d} packed_cid=0x{X:0>4}]:\n", .{ ctrl_idx, slot_idx, expected_gen, packed_cid });
    debug.klog("    active     = {any}\n", .{w.active});
    debug.klog("    completed  = {any}\n", .{w.completed});
    debug.klog("    success    = {any}\n", .{w.success});
    debug.klog("    status     = 0x{X:0>4}\n", .{w.status_code});
    switch (w.wake) {
        .pid => |p| debug.klog("    wake       = pid({d})\n", .{p}),
        .cb => |hook| debug.klog("    wake       = cb(fn=0x{X:0>16} ctx=0x{X:0>16})\n", .{ @intFromPtr(hook.callback), hook.ctx }),
    }
    debug.klog("    current_gen= {d}{s}\n", .{
        w.gen,
        if (w.gen == expected_gen) "" else " (MISMATCH — slot was reused since this command issued)",
    });
    // Gap #11 (2026-05-20): dump the SQE for this waiter so the autopsy
    // can confirm "our cmd really is queued at sq_slot N with the right
    // opcode/nsid/lba". Skips when sq_slot is 0xFFFF (never set —
    // shouldn't happen for an active waiter).
    if (w.sq_slot < Q_DEPTH) {
        const sqe_addr = c.io_sq + @as(usize, w.sq_slot) * 64;
        const sqe: [*]const volatile u32 = @ptrFromInt(paging.physToVirt(sqe_addr));
        debug.klog("  nvme{d}.io_sq[{d}] (the SQE for this waiter):\n", .{ ctrl_idx, w.sq_slot });
        debug.klog("    dword0=0x{X:0>8} (opcode=0x{X} cid=0x{X:0>4})\n", .{ sqe[0], sqe[0] & 0xFF, sqe[0] >> 16 });
        debug.klog("    nsid={d} prp1=0x{X:0>8}_{X:0>8} cdw10/lba=0x{X}\n", .{ sqe[1], sqe[7], sqe[6], sqe[10] });
        debug.klog("    cdw12=0x{X} (num_lbas-1 + flags)\n", .{sqe[12]});
        const cid_in_sqe: u16 = @intCast(sqe[0] >> 16);
        if (cid_in_sqe != packed_cid) {
            debug.klog("    ===> SQE.cid 0x{X} != waiter packed_cid 0x{X} — slot was REUSED\n", .{ cid_in_sqe, packed_cid });
        }
    }
    // racyPeek (both blobs): a wedge autopsy must not acquire — the wedged
    // holder may be the thing being dumped. Values may be torn; report-only.
    const sqv = c.sq.racyPeek();
    const cqv = c.cq.racyPeek();
    debug.klog("  nvme{d}.cq:\n", .{ctrl_idx});
    debug.klog("    sw_head     = {d}\n", .{cqv.head});
    debug.klog("    sw_phase    = {any}\n", .{cqv.phase});
    debug.klog("    sw_sq_tail  = {d}\n", .{sqv.tail});
    debug.klog("    async_mode  = {any}\n", .{@atomicLoad(bool, &c.async_mode, .acquire)});
    debug.klog("    cqe_drained = {d} (per-ctrl, gap #12)\n", .{cqv.drained});
    debug.klog("    queue_full_retries = {d}\n", .{@atomicLoad(u64, &c.queue_full_retries, .monotonic)});

    const cq: [*]volatile CqEntry = @ptrFromInt(paging.physToVirt(c.io_cq));
    // clflush head slot so we read whatever HW DMA'd most recently, not
    // a stale cache line. Same pattern reapCq uses on its scan.
    const slot_vaddr = @intFromPtr(&cq[cqv.head]);
    asm volatile ("clflush (%[ptr])"
        :
        : [ptr] "r" (slot_vaddr),
        : .{ .memory = true });
    const head_cqe = cq[cqv.head];
    const hw_phase = (head_cqe.status & 1) != 0;
    debug.klog("    cq[head].cid    = {d}\n", .{head_cqe.cid});
    debug.klog("    cq[head].status = 0x{X:0>4}\n", .{head_cqe.status});
    debug.klog("    cq[head].phase  = {any}\n", .{hw_phase});
    if (hw_phase == cqv.phase) {
        debug.klog("    ===> HW completion present at head; SW reaper missed it\n", .{});
    } else {
        debug.klog("    (HW phase != SW expected; no pending completion at head)\n", .{});
    }
    debug.klog("  nvme{d}.irq_count = {d}\n", .{ ctrl_idx, irq_count });
}

/// Async I/O command — submit and block until IRQ wakes us. Caller
/// passes the user-side virtual buffer; we bounce through bounce_bufs
/// for alignment + IOMMU containment. Returns true on success.
fn ioCommandAsync(c: *Controller, ctrl_idx: u32, opcode: u8, lba: u32, user_buf: usize, sectors: u32) bool {
    if (!c.initialized) return false;
    if (sectors == 0 or sectors > MAX_SECTORS_PER_CMD) return false;
    const t_call_start = @import("../../debug/perf.zig").rdtsc();

    // ---- Submit phase: lockless prep + narrow lock for SQ tail+doorbell ----
    // Step 2 (2026-05-24): allocCid is now lockless (per-slot CAS on
    // .active). Step 3 narrows io_lock to just the SQE write + tail bump
    // + doorbell — the writes that MUST be ordered across submitters
    // because they all target io_sq[io_sq_tail] and the single doorbell
    // register. Everything else (waiter setup, bounce copy, MSI-X
    // retarget, build PRP) is per-slot or per-controller-but-already-
    // synchronized state and runs lock-free in parallel across CPUs.
    const MAX_QUEUE_FULL_RETRIES: u32 = 8;
    const proc = @import("../../proc/process.zig");
    const smp = @import("../../cpu/smp.zig");
    const cid: u16 = blk_alloc: {
        var attempts: u32 = 0;
        while (true) : (attempts += 1) {
            if (allocCid(c)) |c_packed| break :blk_alloc c_packed;
            if (attempts >= MAX_QUEUE_FULL_RETRIES) {
                debug.klog("[nvme] queue full after {d} retries on ctrl#{d} (pid={d}, opcode=0x{X}, lba={d})\n", .{
                    attempts, ctrl_idx, smp.currentPid() orelse tasks.NO_PID, opcode, lba,
                });
                return false;
            }
            _ = @atomicRmw(u64, &c.queue_full_retries, .Add, 1, .monotonic);
            // Yield so the IRQ reaper (or tickSweep) gets a chance to
            // drain in-flight completions.
            @import("../../proc/sched_asm.zig").softYield();
        }
    };
    // Gap #2: `cid` is now a packed (gen << 4) | slot value. The slot
    // index — which we use to index `bounce_bufs`, `waiters`, etc. — is
    // the low 4 bits; the gen is upper bits and goes into the SQE as-is.
    const slot_idx: u16 = cidSlot(cid);
    const bounce_phys = c.bounce_bufs[slot_idx];
    const xfer_bytes: u32 = sectors * c.block_size;

    // Mark the waiter as belonging to the current process so the IRQ
    // handler knows whom to wake. allocCid already CAS-claimed the slot
    // exclusively to us — no lock needed for these per-slot writes.
    const cur_pid: tasks.Pid = if (smp.currentPid()) |p| @intCast(p) else tasks.NO_PID;
    c.waiters[slot_idx].wake = .{ .pid = cur_pid };

    // For IO_WRITE, copy user → bounce. Slot is ours via CAS until we
    // free it; the bounce buffer at bounce_bufs[slot_idx] is per-slot
    // so no other submitter touches it. Lock-free.
    if (opcode == IO_WRITE) {
        const dst: [*]u8 = @ptrFromInt(paging.physToVirt(bounce_phys));
        const src: [*]const u8 = @ptrFromInt(user_buf);
        @memcpy(dst[0..xfer_bytes], src[0..xfer_bytes]);
    }

    // ---- Narrow critical section: submitSqeLocked (SQE at tail + tail bump
    // + doorbell). What it does NOT protect stays lockless: allocCid /
    // waiter setup / bounce copy above, and buildPrp here —
    // prp_list_phys[slot_idx] is per-slot state owned via the allocCid CAS,
    // so the hold covers only the genuinely shared tail + doorbell.
    const prp = buildPrp(c, slot_idx, xfer_bytes);
    c.waiters[slot_idx].submit_tsc = @import("../../debug/perf.zig").rdtsc();
    submitSqeLocked(c, slot_idx, cid, opcode, prp.prp1, prp.prp2, lba, 0, sectors - 1);

    // ---- Wait phase: yield until IRQ reaper wakes us ----
    const t_wait_start = @import("../../debug/perf.zig").rdtsc(); // wall, for the io_wait stats
    var wait_ep = pause.Epoch.now(); // guest-run, for the timeout
    const wait_target: u32 = (ctrl_idx << 16) | @as(u32, cid);
    // Gap #2 (2026-05-20): wall-clock timeout. The pre-2026-05-20 loop
    // spun until `completed` flipped — under a full IRQ-loss event
    // (device sent the CQE but MSI-X delivery failed AND the per-tick
    // sweeper of gap #1 also couldn't see the CQE, e.g. controller fatal
    // state) we'd park forever. 30s is generous for any legitimate I/O;
    // exceeding it means the device is misbehaving badly enough that
    // we'd rather surface the error than hide it. Slot is abandoned via
    // the gen counter (allocCid bumps on next reuse), so even if the
    // CQE arrives much later it lands in the orphan-log branch of
    // reapCq rather than spuriously waking the slot's next occupant.
    // Measured on the guest-run ruler (pause.Epoch): a host pause of the
    // whole VM or of this vCPU does not spend the 30 s.
    const TIMEOUT_CYC_ASYNC: u64 = 30_000_000_000; // ~30 s at 1 GHz
    // Block until completion. The IRQ reaper sets w.completed and calls
    // proc.wake(w.pid). blockOn handles the wake-pending handshake.
    //
    // Idle-task fast path: when an AP idle is doing the wait (typical
    // for `apProcessLoadQueue` app-load reads), there's nothing else to
    // schedule on this CPU — going through blockOn → softYield →
    // schedule → self-dispatch just busy-spins. Instead, MONITOR the
    // completion byte and MWAIT until the IRQ reaper writes it (or any
    // interrupt arrives). Same latency as blockOn for true completion
    // but zero schedule churn while we wait. Measured 2026-05-19:
    // calc.elf load on AP avg_wait was 42 ms/call from the spin; with
    // MWAIT, drops to the IRQ-latency floor.
    const cur_is_idle = blk: {
        if (smp.currentPid()) |p| break :blk proc.procs[p].is_idle;
        break :blk false;
    };
    const mwait_mod = @import("../../cpu/arch/mwait.zig");
    var timed_out = false;
    while (!@atomicLoad(bool, &c.waiters[slot_idx].completed, .acquire)) {
        if (wait_ep.runElapsed() > TIMEOUT_CYC_ASYNC) {
            timed_out = true;
            break;
        }
        if (cur_is_idle and mwait_mod.mwait_supported) {
            const a = @intFromPtr(&c.waiters[slot_idx].completed);
            asm volatile (
                \\sti
                \\monitor
                :
                : [a] "{rax}" (a),
                  [cx] "{rcx}" (@as(u64, 0)),
                  [d] "{rdx}" (@as(u64, 0)),
            );
            asm volatile (
                \\mwait
                :
                : [a] "{rax}" (mwait_mod.default_hint),
                  [cx] "{rcx}" (@as(u64, 1)),
            );
        } else {
            proc.blockOn(.nvme_io, wait_target);
        }
        // Safety net: opportunistically drain the CQ in case the
        // IRQ-driven reapCq missed our completion. Two known race
        // classes converge here — (1) MSI-X message lost during a
        // mid-flight mask/unmask retarget (PBA replay isn't always
        // reliable under QEMU contention), and (2) PCIe posted-write
        // ordering letting the MSI-X land at the CPU before the CQE
        // DMA is globally visible, so the IRQ-context read saw a
        // stale phase bit and broke. In both cases HW thinks the IRQ
        // was delivered and won't refire; without this drain the
        // waiter would park forever. No-op when the CQ is empty;
        // single MMIO + cq_lock acquire when it isn't.
        _ = reapCq(c);
    }
    const t_wait_end = @import("../../debug/perf.zig").rdtsc();
    const wait_dt = t_wait_end -% t_wait_start;
    io_wait_cycles +%= wait_dt;
    if (wait_dt > io_max_wait_cycles) io_max_wait_cycles = wait_dt;

    if (timed_out) {
        debug.klog(
            "[nvme] ASYNC TIMEOUT cid=0x{X:0>4} (slot={d} gen={d}) ctrl#{d} pid={d} opcode=0x{X} lba={d} sectors={d}\n",
            .{ cid, slot_idx, cidGen(cid), ctrl_idx, cur_pid, opcode, lba, sectors },
        );
        // Dump the waiter + CQ state so the autopsy can tell "device
        // never completed" vs "device completed but reapCq missed."
        dumpWaiterForTarget(wait_target);
        // Check CSTS for the controller-fatal bit. If set, the device is
        // permanently dead — log it once so the user sees something
        // other than "everything froze."
        const csts = regs(c).csts.read();
        if (csts.cfs) {
            debug.klog("[nvme] ctrl#{d} CONTROLLER FATAL STATUS (csts=0x{X})\n", .{ ctrl_idx, @as(u32, @bitCast(csts)) });
        }
        // Abandon the slot. The gen counter (which allocCid bumped on
        // entry) is what makes this safe — if the CQE arrives after we
        // free, reapCq's gen check will catch it as an orphan and the
        // slot's NEXT occupant (different gen) won't be falsely woken.
        @atomicStore(bool, &c.waiters[slot_idx].active, false, .release);
        return false;
    }

    const success = c.waiters[slot_idx].success;
    noteLatency(&c.waiters[slot_idx], t_wait_end);

    // Copy bounce → user for reads BEFORE freeing the CID, otherwise a
    // racing submitter could reuse the bounce buffer.
    if (opcode == IO_READ and success) {
        const src_va = paging.physToVirt(bounce_phys);
        invalidateDmaRange(src_va, xfer_bytes); // guest L1 may hold a stale pre-DMA line
        const dst: [*]u8 = @ptrFromInt(user_buf);
        const src: [*]const u8 = @ptrFromInt(src_va);
        @memcpy(dst[0..xfer_bytes], src[0..xfer_bytes]);
    }

    // Free the CID slot. Release-ordered so a subsequent allocCid sees
    // the prior fields cleared.
    @atomicStore(bool, &c.waiters[slot_idx].active, false, .release);

    const t_call_end = @import("../../debug/perf.zig").rdtsc();
    io_call_count += 1;
    io_total_cycles +%= t_call_end -% t_call_start;
    return success;
}

/// Gap #7+#8 (2026-05-20): async submit/wait helper for commands that
/// don't transfer user data. Used by TRIM (DSM Deallocate) and Write
/// Zeroes — both need the same submit + wait + free-slot machinery as
/// `ioCommandAsync` but without the user-buffer copies. `payload` is
/// optional bytes copied into the slot's bounce buffer (used as PRP1) —
/// DSM uses this for the range structure block; Write Zeroes passes an
/// empty slice and we send prp1=0.
///
/// Why async-only: post-`enableAsync`, sync `next_cid` values can decode
/// to the same packed (gen << 4) | slot as a current async waiter,
/// causing `reapCq` to either falsely wake the wrong pid or steal the
/// CQE from the sync poller's view of `io_cq_head`. Routing these
/// through the async path uses real `allocCid`/`waiters[]` bookkeeping
/// and avoids the collision entirely.
fn submitDatalessAsync(
    c: *Controller,
    ctrl_idx: u32,
    opcode: u8,
    payload: []const u8,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) bool {
    if (!c.initialized) return false;
    if (!@atomicLoad(bool, &c.async_mode, .acquire)) {
        // Pre-async-enable callers would need a sync variant; not
        // exercised in current code (TRIM and WZ are called from user
        // paths long after enableAsync). Surface the impossibility.
        debug.klog("[nvme] dataless opcode 0x{X} attempted pre-async-enable\n", .{opcode});
        return false;
    }
    if (payload.len > 4096) return false;

    const proc = @import("../../proc/process.zig");
    const smp = @import("../../cpu/smp.zig");

    // Same queue-full retry pattern as ioCommandAsync (gap #6) — allocCid
    // is lockless since step 2 so the retry loop no longer hangs onto
    // io_lock across the soft-yield.
    const MAX_QUEUE_FULL_RETRIES: u32 = 8;
    const cid: u16 = blk_alloc: {
        var attempts: u32 = 0;
        while (true) : (attempts += 1) {
            if (allocCid(c)) |c_packed| break :blk_alloc c_packed;
            if (attempts >= MAX_QUEUE_FULL_RETRIES) {
                debug.klog("[nvme] dataless 0x{X}: queue full after {d} retries ctrl#{d}\n", .{ opcode, attempts, ctrl_idx });
                return false;
            }
            _ = @atomicRmw(u64, &c.queue_full_retries, .Add, 1, .monotonic);
            @import("../../proc/sched_asm.zig").softYield();
        }
    };
    const slot_idx: u16 = cidSlot(cid);

    // Copy payload into bounce. Per-slot ownership via the allocCid CAS
    // means no other submitter touches bounce_bufs[slot_idx]; no lock.
    var prp1: u64 = 0;
    if (payload.len > 0) {
        prp1 = c.bounce_bufs[slot_idx];
        const bounce: [*]volatile u8 = @ptrFromInt(paging.physToVirt(prp1));
        @memcpy(bounce[0..payload.len], payload);
    }

    const cur_pid: tasks.Pid = if (smp.currentPid()) |p| @intCast(p) else tasks.NO_PID;
    c.waiters[slot_idx].wake = .{ .pid = cur_pid };

    // Narrow critical section: submitSqeLocked — see ioCommandAsync.
    submitSqeLocked(c, slot_idx, cid, opcode, prp1, 0, cdw10, cdw11, cdw12);

    // Wait phase — same shape as ioCommandAsync (guest-run ruler).
    var wait_ep = pause.Epoch.now();
    const wait_target: u32 = (ctrl_idx << 16) | @as(u32, cid);
    const TIMEOUT_CYC_ASYNC: u64 = 30_000_000_000;

    const cur_is_idle = blk: {
        if (smp.currentPid()) |p| break :blk proc.procs[p].is_idle;
        break :blk false;
    };
    const mwait_mod = @import("../../cpu/arch/mwait.zig");
    var timed_out = false;
    while (!@atomicLoad(bool, &c.waiters[slot_idx].completed, .acquire)) {
        if (wait_ep.runElapsed() > TIMEOUT_CYC_ASYNC) {
            timed_out = true;
            break;
        }
        if (cur_is_idle and mwait_mod.mwait_supported) {
            const a = @intFromPtr(&c.waiters[slot_idx].completed);
            asm volatile (
                \\sti
                \\monitor
                :
                : [a] "{rax}" (a),
                  [cx] "{rcx}" (@as(u64, 0)),
                  [d] "{rdx}" (@as(u64, 0)),
            );
            asm volatile (
                \\mwait
                :
                : [a] "{rax}" (mwait_mod.default_hint),
                  [cx] "{rcx}" (@as(u64, 1)),
            );
        } else {
            proc.blockOn(.nvme_io, wait_target);
        }
        _ = reapCq(c);
    }

    if (timed_out) {
        debug.klog("[nvme] dataless ASYNC TIMEOUT cid=0x{X:0>4} (slot={d}) ctrl#{d} opcode=0x{X}\n", .{ cid, slot_idx, ctrl_idx, opcode });
        dumpWaiterForTarget(wait_target);
        @atomicStore(bool, &c.waiters[slot_idx].active, false, .release);
        return false;
    }

    const success = c.waiters[slot_idx].success;
    @atomicStore(bool, &c.waiters[slot_idx].active, false, .release);
    return success;
}

/// NVMe Flush (opcode 0x00). Tells the controller to commit all writes
/// for `nsid` to non-volatile storage. Without this, writes can sit in
/// the device write cache and be lost on power loss / hard reset.
///
/// Routes through `submitDatalessAsync` (same machinery as TRIM/WZ) so the
/// async CQ reaper sees a proper packed-CID waiter rather than a raw
/// `next_cid` value. Pre-fix this used the sync path with raw next_cid:
/// post-enableAsync, the MSI-X for the flush could land on a peer CPU, get
/// reaped by `reapCq`, fail the CID→waiter lookup (because raw next_cid
/// rarely decodes to a live `(gen<<4)|slot`), advance `io_cq_head` past
/// the flush CQE, and leave the sync poller spinning for the 2s timeout
/// while shutdown silently misses the actual flush. Closes a race the
/// reviewer caught on 2026-05-23 surfaced by the swap-async flip.
fn flushController(c: *Controller) bool {
    if (!c.initialized) return false;
    const idx_offset = (@intFromPtr(c) - @intFromPtr(&controllers[0])) / @sizeOf(Controller);
    return submitDatalessAsync(c, @intCast(idx_offset), IO_FLUSH, &[_]u8{}, 0, 0, 0);
}

// === Public surface ===

pub fn init() bool {
    scanAndInit();
    if (num_controllers == 0) return false;
    const spinlock = @import("../../proc/spinlock.zig");
    if (num_controllers >= 1) spinlock.registerLock("nvme0.io_lock", &controllers[0].sq.lock);
    if (num_controllers >= 2) spinlock.registerLock("nvme1.io_lock", &controllers[1].sq.lock);
    debug.klog("[nvme] {d} controller(s) ready (primary={s}, secondary={s})\n", .{
        num_controllers,
        if (num_controllers >= 1) "yes" else "no",
        if (num_controllers >= 2) "yes" else "no",
    });
    return true;
}

pub fn isReady() bool {
    return num_controllers > 0;
}

/// Re-initialize a single NVMe controller after an S3 (suspend-to-RAM) resume.
///
/// Like the virtio-gpu and xHCI, an NVMe controller is a PCI device S3 powers
/// down: its BARs are zeroed, the command register cleared (D3), and the
/// controller reset (CC.EN drops, the admin/I-O queues are forgotten). Guest
/// RAM survives, so every DMA structure this driver allocated at init — the
/// admin SQ/CQ, the I/O SQ/CQ, the per-CID bounce + PRP-list pages — is still
/// present, and (proven by the GPU resume working) the IOMMU's isolation domain
/// + DMA mappings for this BDF survive too. So we restore the BARs, re-bind to
/// wake D3->D0, reset + re-enable the controller pointing the admin queues at
/// the surviving frames, and re-create the I/O queue pair on its surviving
/// frames. No re-IDENTIFY (nsid/block_size already known) and no re-map.
///
/// MSI-X lived in the device's BAR space and is gone; rather than re-arm (which
/// burns another dynamic IRQ vector), we drop to use_msix=false and let the
/// IRQ0-tick `tickSweep` -> `reapCq` path — which already backstops every
/// completion regardless of MSI-X — wake blocked I/O. async_mode is untouched.
/// Runs on the BSP with IF=0, so adminCommand's pause-spin completion wait is
/// the right (and only safe) path here.
///
/// The host-side waiters array is intentionally left alone: a command in flight
/// across the suspend is lost with the controller reset, but its waiter
/// self-heals via the submit-side rdtsc timeout (and the slot-reuse invariant —
/// allocCid CASes on `active` — stays intact, so we must NOT force-clear it).
/// In the normal case (suspend from an idle desktop) there are no such waiters.
fn resumeController(c: *Controller, idx: usize) bool {
    if (!c.initialized) return false;
    if (!c.saved_pci_valid) return false;
    if (c.mmio_base == 0) return false;
    const dev = c.pci_dev;

    // Restore the BARs S3 zeroed (disable decode first, then write all six
    // low-then-high); bindDevice then re-enables Memory + Bus Master + wakes D0.
    {
        const cmd_before = pci.configRead16(dev.bus, dev.dev, dev.func, 0x04);
        pci.configWrite16(dev.bus, dev.dev, dev.func, 0x04, cmd_before & ~@as(u16, 0x0003));
        var bi: u8 = 0;
        while (bi < 6) : (bi += 1) {
            pci.configWrite(dev.bus, dev.dev, dev.func, 0x10 + bi * 4, c.saved_bars[bi]);
        }
        debug.klog("[nvme] ctrl#{d} S3 resume: BARs restored (cmd was 0x{X})\n", .{ idx, cmd_before });
    }
    var bind = pci.bindDevice(dev);
    defer bind.deinit();

    // MSI-X table is gone with the BAR; fall back to the IRQ0-tick reaper.
    c.use_msix = false;

    // Disable the controller (defensive — power loss already dropped CC.EN)
    // then re-program the admin queues onto their SURVIVING frames.
    var cc = regs(c).cc.read();
    if (cc.en) {
        cc.en = false;
        regs(c).cc.write(cc);
        var d = Deadline.ms(CSTS_RDY_BUDGET_MS, "nvme csts.rdy clear (s3)");
        while (regs(c).csts.read().rdy and d.live()) {}
    }

    // Re-zero the admin rings (stale phase bits from the boot session would
    // false-match) and reset our head/tail/phase to the post-reset device state.
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(c.admin_sq)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(c.admin_cq)))[0..4096], 0);
    c.admin_sq_tail = 0;
    c.admin_cq_head = 0;
    c.admin_cq_phase = true;

    const aqa: u32 = (@as(u32, Q_DEPTH - 1) << 16) | @as(u32, Q_DEPTH - 1);
    regs(c).aqa.write(aqa);
    regs(c).asq.writeSplit(c.admin_sq);
    regs(c).acq.writeSplit(c.admin_cq);

    regs(c).cc.write(.{ .iosqes = CC_IOSQES_LOG2, .iocqes = CC_IOCQES_LOG2 });
    regs(c).cc.write(.{ .iosqes = CC_IOSQES_LOG2, .iocqes = CC_IOCQES_LOG2, .en = true });
    var d_rdy = Deadline.ms(CSTS_RDY_BUDGET_MS, "nvme csts.rdy set (s3)");
    while (!regs(c).csts.read().rdy and d_rdy.live()) {}
    if (!regs(c).csts.read().rdy) {
        debug.klog("[nvme] ctrl#{d} S3 resume: not RDY after {d} ms (csts=0x{x})\n", .{ idx, d_rdy.elapsedMs(), @as(u32, @bitCast(regs(c).csts.read())) });
        return false;
    }

    // Re-create the I/O queue pair on its surviving frames. Re-zero (phase) +
    // reset head/tail/phase, then CREATE_CQ/CREATE_SQ via the now-live admin
    // queue. nsid/block_size are already known — no re-IDENTIFY needed.
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(c.io_sq)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(c.io_cq)))[0..4096], 0);
    resetIoQueueState(c);

    const cq_cdw11: u32 = if (c.use_msix) (@as(u32, 1) << 16) | (@as(u32, 1) << 1) | 1 else 1;
    if (!adminCommand(c, .{
        .opcode = ADMIN_CREATE_CQ,
        .prp1 = c.io_cq,
        .cdw10 = (@as(u32, Q_DEPTH - 1) << 16) | 1,
        .cdw11 = cq_cdw11,
    })) {
        debug.klog("[nvme] ctrl#{d} S3 resume: create IO CQ failed\n", .{idx});
        return false;
    }
    if (!adminCommand(c, .{
        .opcode = ADMIN_CREATE_SQ,
        .prp1 = c.io_sq,
        .cdw10 = (@as(u32, Q_DEPTH - 1) << 16) | 1,
        .cdw11 = (1 << 16) | 1, // CQID=1 << 16 | PC=1
    })) {
        debug.klog("[nvme] ctrl#{d} S3 resume: create IO SQ failed\n", .{idx});
        return false;
    }

    bind.commit();
    debug.klog("[nvme] ctrl#{d} S3 resume: re-initialized\n", .{idx});
    return true;
}

/// Re-initialize every NVMe controller after an S3 resume (root fs + swap).
/// Best-effort and idempotent-per-call: a controller that fails to come back
/// leaves its disk dead but doesn't block the others or the resume. Called once
/// from the S3 resume path (acpi/s3.zig) on the BSP with IF=0, before the GPU/
/// xHCI re-init — disk is the most foundational (an app launch's ELF read wedges
/// on a dead controller, which is exactly the post-resume freeze this fixes).
pub fn resumeFromS3() bool {
    if (num_controllers == 0) return false;
    var all_ok = true;
    var i: usize = 0;
    while (i < num_controllers) : (i += 1) {
        if (!resumeController(&controllers[i], i)) all_ok = false;
    }
    return all_ok;
}

/// Gap #1 (2026-05-20): per-tick CQ sweeper. Wired into `handleIRQ0`
/// (BSP only) so the entire system gets at least one `reapCq` call per
/// LAPIC timer tick (~10 ms), regardless of MSI-X delivery.
///
/// Why this is necessary: the async path's `reapCq` is normally driven
/// by the device's MSI-X message. Two races silently lose that message:
///   1. MSI-X mask/unmask retarget mid-flight — PBA replay isn't reliable
///      under QEMU contention, so a message can be discarded.
///   2. PCIe posted-write ordering — the MSI-X can land at the CPU
///      BEFORE the CQE DMA is globally visible, so the IRQ handler's
///      clflush'd read sees a stale phase bit and breaks, and the device
///      never re-fires (it thinks the IRQ was delivered).
/// In both cases the blocked task's `blockOn` never returns, the
/// safety-net `reapCq` inside `ioCommandAsync` never runs, and the task
/// parks forever — the recurring wedge the yield-loop detector caught
/// on 2026-05-19 and again 2026-05-20.
///
/// Cost: one clflush + ~one MMIO read per controller per tick when the
/// CQ is empty; one full drain per tick if completions are pending.
/// Negligible for ZigOS's I/O rates.
/// Whether irq0's backstop has anything for tickSweep: a lost completion
/// needs a command in flight on an async-mode controller. RAM reads only.
pub fn sweepWanted() bool {
    if (!ASYNC_BUILD_ENABLED) return false;
    for (controllers[0..num_controllers]) |*c| {
        if (!@atomicLoad(bool, &c.async_mode, .acquire)) continue;
        for (&c.waiters) |*w| {
            if (@atomicLoad(bool, &w.active, .acquire)) return true;
        }
    }
    return false;
}

pub fn tickSweep() void {
    if (!ASYNC_BUILD_ENABLED) return;
    var i: usize = 0;
    while (i < num_controllers) : (i += 1) {
        if (@atomicLoad(bool, &controllers[i].async_mode, .acquire)) _ = reapCq(&controllers[i]);
    }
}

pub fn hasSecondary() bool {
    return num_controllers >= 2;
}

pub fn readSectorPrimary(lba: u32, dest: [*]u8) void {
    if (num_controllers < 1) return;
    _ = ioCommand(&controllers[0], IO_READ, lba, @intFromPtr(dest), 1);
}

// Returns false on a failed read — same contract as readSectorsSecondary's
// BUG 2 fix (2026-06-04), which hardened only the secondary path because the
// primary was believed caller-less. It isn't: tarfs/fat32 import block.zig
// under the alias `ata`, so tarfs's bulk loads land HERE when the backend is
// NVMe, and a swallowed error served stale buffer bytes as valid file data —
// the same silent-corruption class as the ext2 garbage-ELF.
pub fn readSectorsPrimary(lba: u32, count: u16, dest: [*]u8) bool {
    if (num_controllers < 1) return false;
    const c = &controllers[0];
    const total: u32 = if (count == 0) 256 else @as(u32, count);
    if (ASYNC_BUILD_ENABLED and total > MAX_SECTORS_PER_CMD and @atomicLoad(bool, &c.async_mode, .acquire)) {
        return readSectorsPipelined(c, 0, lba, total, @intFromPtr(dest));
    }
    var done: u32 = 0;
    while (done < total) {
        const chunk: u32 = @min(total - done, MAX_SECTORS_PER_CMD);
        if (!ioCommand(c, IO_READ, lba + done, @intFromPtr(dest) + done * c.block_size, chunk)) return false;
        done += chunk;
    }
    return true;
}

pub fn readSectorSecondary(lba: u32, dest: [*]u8) void {
    if (num_controllers < 2) return;
    _ = ioCommand(&controllers[1], IO_READ, lba, @intFromPtr(dest), 1);
}

pub fn readSectorsSecondary(lba: u32, count: u16, dest: [*]u8) bool {
    if (num_controllers < 2) return false;
    const c = &controllers[1];
    const total: u32 = if (count == 0) 256 else @as(u32, count);
    // QD>1 fast path: ext2's cache fills (CACHE_SECTORS sectors) land here.
    // Multi-chunk reads pipeline across the ring; single-chunk / pre-async
    // reads fall through to the serial path.
    //
    // BUG 2 fix (2026-06-04): RETURN the read result instead of swallowing it
    // with `_ =`. A failed block read used to leave stale bytes in `dest` and
    // ext2 handed them back as valid — the redteam "garbage ELF" silent
    // corruption (only redteam tripped it: it's the one app big enough to get
    // partially evicted from ext2's block cache and re-read from disk; smaller
    // apps stay fully cached and never re-read). Now the failure propagates:
    // ext2's ensureCacheLoaded sees false -> readBlock false -> readInodeBytes
    // short -> loadFile short read -> clean null, so the ELF loader gets an
    // honest error instead of executing garbage.
    if (ASYNC_BUILD_ENABLED and total > MAX_SECTORS_PER_CMD and @atomicLoad(bool, &c.async_mode, .acquire)) {
        return readSectorsPipelined(c, 1, lba, total, @intFromPtr(dest));
    }
    var done: u32 = 0;
    while (done < total) {
        const chunk: u32 = @min(total - done, MAX_SECTORS_PER_CMD);
        if (!ioCommand(c, IO_READ, lba + done, @intFromPtr(dest) + done * c.block_size, chunk)) return false;
        done += chunk;
    }
    return true;
}

/// Generic indexed sector I/O for callers that aren't the FS primary/secondary
/// — currently the swap subsystem on its own disk. Chunks by
/// MAX_SECTORS_PER_CMD. Returns false if `idx` isn't an initialized controller.
/// `dest`/`src` is a kernel VA; a physmap VA is fine (ioCommand does the DMA
/// translation), which is how swap passes physToVirt(frame).
pub fn readSectorsOn(idx: usize, lba: u32, count: u32, dest: [*]u8) bool {
    if (idx >= num_controllers) return false;
    const c = &controllers[idx];
    if (ASYNC_BUILD_ENABLED and count > MAX_SECTORS_PER_CMD and @atomicLoad(bool, &c.async_mode, .acquire)) {
        return readSectorsPipelined(c, @intCast(idx), lba, count, @intFromPtr(dest));
    }
    var done: u32 = 0;
    while (done < count) {
        const chunk: u32 = @min(count - done, MAX_SECTORS_PER_CMD);
        if (!ioCommand(c, IO_READ, lba + done, @intFromPtr(dest) + done * c.block_size, chunk)) return false;
        done += chunk;
    }
    return true;
}

pub fn writeSectorsOn(idx: usize, lba: u32, count: u32, src: [*]const u8) bool {
    if (idx >= num_controllers) return false;
    const c = &controllers[idx];
    var done: u32 = 0;
    while (done < count) {
        const chunk: u32 = @min(count - done, MAX_SECTORS_PER_CMD);
        if (!ioCommand(c, IO_WRITE, lba + done, @intFromPtr(src) + done * c.block_size, chunk)) return false;
        done += chunk;
    }
    return true;
}

// === Per-IRQ async path (io_uring A1) ===
//
// `ioCommandAsync` blocks the caller until the IRQ reaper calls
// `proc.wake(w.pid)` and the caller observes `completed=true`. That model
// serializes ops within a single caller — a 4-op io_uring submit
// dispatches one at a time because the worker can only park on one CID.
//
// `submitAsyncCallback` is the same submit half WITHOUT the wait. The
// caller registers a completion callback; the IRQ reaper invokes it from
// IRQ context when the CQE arrives. This lets io_uring's worker submit
// N ops, return immediately, park on a single .iouring_complete wait,
// and have every callback wake it when any op finishes — true per-IRQ
// concurrency.
//
// Bounce buffer ownership: the per-CID `bounce_bufs[slot_idx]` is used
// as the DMA target, same as the sync path. Caller copies user→bounce
// before submit (for WRITE) and bounce→user after callback (for READ),
// via `bounceBufPhys(ctrl_idx, packed_cid)`. The CID stays allocated
// (waiter.active=true) from submit until the caller invokes
// `releaseAsyncCid` — this prevents the slot's bounce buffer from being
// reused mid-flight.

pub const AsyncCompletionFn = *const fn (ctx: usize, success: bool, sc: u16) callconv(.c) void;

/// Submit an async I/O with a completion callback. Returns true on submit;
/// false on controller-not-ready / bad args / queue-full (caller decides
/// whether to retry). On success, `out_packed_cid` receives the CID the
/// caller passes back to `bounceBufPhys` and `releaseAsyncCid`.
///
/// IRQ-context contract: the callback runs from `reapCq` in IRQ
/// context (cli/iretq window) but with `cq_lock` ALREADY RELEASED as
/// of step-1 of the lockless-rework (2026-05-24 — see reapCq). Keep
/// it brief — atomic stores and a single `proc.wake` are fine;
/// anything that might yield is not.
pub fn submitAsyncCallback(
    ctrl_idx: u32,
    opcode: u8,
    lba: u32,
    sectors: u32,
    callback: AsyncCompletionFn,
    ctx: usize,
    out_packed_cid: *u16,
) bool {
    if (ctrl_idx >= num_controllers) return false;
    const c = &controllers[ctrl_idx];
    if (!c.initialized or !@atomicLoad(bool, &c.async_mode, .acquire)) return false;
    if (sectors == 0 or sectors > MAX_SECTORS_PER_CMD) return false;
    if (opcode != IO_READ and opcode != IO_WRITE) return false;

    // allocCid is lockless (step 2). One-shot here — no queue-full retry
    // because submitAsyncCallback callers (io_uring) handle EAGAIN.
    const cid = allocCid(c) orelse return false;
    const slot_idx: u16 = cidSlot(cid);
    const xfer_bytes: u32 = sectors * c.block_size;

    // Wake mode = callback (per-slot, owned by us via the CAS in allocCid).
    c.waiters[slot_idx].wake = .{ .cb = .{ .callback = callback, .ctx = ctx } };

    // Narrow critical section: submitSqeLocked — see ioCommandAsync.
    const prp = buildPrp(c, slot_idx, xfer_bytes);
    submitSqeLocked(c, slot_idx, cid, opcode, prp.prp1, prp.prp2, lba, 0, sectors - 1);

    out_packed_cid.* = cid;
    return true;
}

/// Physical base of the per-CID bounce buffer. Caller converts to a
/// kernel VA via `paging.physToVirt` to copy data in/out. Only valid
/// between a successful `submitAsyncCallback` and the matching
/// `releaseAsyncCid` call.
pub fn bounceBufPhys(ctrl_idx: u32, packed_cid: u16) ?usize {
    if (ctrl_idx >= num_controllers) return null;
    const slot_idx: u16 = cidSlot(packed_cid);
    if (slot_idx >= Q_DEPTH) return null;
    return controllers[ctrl_idx].bounce_bufs[slot_idx];
}

/// Release the CID after the caller is done with the bounce buffer
/// (typically: after a READ has been copied to user). MUST be called
/// exactly once per successful `submitAsyncCallback`.
pub fn releaseAsyncCid(ctrl_idx: u32, packed_cid: u16) void {
    if (ctrl_idx >= num_controllers) return;
    const slot_idx: u16 = cidSlot(packed_cid);
    if (slot_idx >= Q_DEPTH) return;
    @atomicStore(bool, &controllers[ctrl_idx].waiters[slot_idx].active, false, .release);
}

// ============================================================
// QD>1 pipelined read (the fix for the QD=1 serialization)
// ============================================================
//
// The synchronous block API used to submit one chunk and block until it
// completed before submitting the next (`ioCommandAsync` per chunk). A
// multi-chunk read (e.g. a 942 KB ELF load = 32 chunks) therefore paid 32
// sequential completion waits with the 16-slot ring idle — ~95% of the load
// time was spent blocked. `readSectorsPipelined` keeps up to PIPELINE_DEPTH
// chunks in flight at once so those waits OVERLAP.
//
// Why the `.pid` waiter path (not submitAsyncCallback's `.cb`): the IRQ
// reaper records completion in the persistent `waiters[]` array and wakes
// the owner pid — it never writes through a caller-supplied pointer. So the
// per-wave bookkeeping (cids/offsets) can live on the owner's stack with no
// risk of an IRQ callback corrupting it after the owner is killed; the only
// loose end on kill is the still-active CID slots, freed by
// `reclaimWaitersForPid` from process teardown.

/// Max chunks in flight per wave. <= Q_DEPTH and leaves headroom so a
/// pipelined FS read can't monopolize the ring and starve swap / other tasks.
const PIPELINE_DEPTH: u32 = 8;

/// Submit ONE read command without waiting, in `.pid` wake mode: the IRQ
/// reaper sets this slot's completed/success in the persistent `waiters[]`
/// and wakes the current pid. The submit half of `ioCommandAsync` minus the
/// per-command block + bounce copy — the building block `readSectorsPipelined`
/// fires repeatedly to fill the queue. READS ONLY (the device fills the bounce
/// buffer; the caller copies bounce->dest after the wave completes). Returns
/// false on not-ready / bad args / queue-full (caller throttles). Mirrors the
/// submitAsyncCallback critical section — keep the two in sync.
fn submitReadNoWait(ctrl_idx: u32, lba: u32, sectors: u32, out_cid: *u16) bool {
    if (ctrl_idx >= num_controllers) return false;
    const c = &controllers[ctrl_idx];
    if (!c.initialized or !@atomicLoad(bool, &c.async_mode, .acquire)) return false;
    if (sectors == 0 or sectors > MAX_SECTORS_PER_CMD) return false;

    const smp = @import("../../cpu/smp.zig");
    const cid = allocCid(c) orelse return false;
    const slot_idx: u16 = cidSlot(cid);
    const xfer_bytes: u32 = sectors * c.block_size;

    const cur_pid: tasks.Pid = if (smp.currentPid()) |p| @intCast(p) else tasks.NO_PID;
    c.waiters[slot_idx].wake = .{ .pid = cur_pid };

    // Narrow critical section: submitSqeLocked — see ioCommandAsync.
    const prp = buildPrp(c, slot_idx, xfer_bytes);
    c.waiters[slot_idx].submit_tsc = @import("../../debug/perf.zig").rdtsc();
    submitSqeLocked(c, slot_idx, cid, IO_READ, prp.prp1, prp.prp2, lba, 0, sectors - 1);

    out_cid.* = cid;
    return true;
}

/// Read `count` sectors at `lba` into kernel-VA `dest`, pipelining up to
/// PIPELINE_DEPTH chunks at a time so their completion waits overlap instead
/// of stacking. `dest` is a kernel VA (FS cache / swap frame), so the copy is
/// a plain kernel memcpy — no CR3 swap / user-access dance (cf. io_uring's
/// handleCompletion). Returns false on any chunk error or wave timeout.
fn readSectorsPipelined(c: *Controller, ctrl_idx: u32, lba: u32, count: u32, dest: usize) bool {
    const proc = @import("../../proc/process.zig");
    const perf = @import("../../debug/perf.zig");
    const TIMEOUT_CYC: u64 = 30_000_000_000; // ~30 s at 1 GHz guest-run — matches ioCommandAsync
    const t_call = perf.rdtsc();

    var cids: [PIPELINE_DEPTH]u16 = undefined;
    var offs: [PIPELINE_DEPTH]usize = undefined;
    var lens: [PIPELINE_DEPTH]u32 = undefined;
    var done: u32 = 0;
    var wait_total: u64 = 0;

    while (done < count) {
        // ---- submit a wave of up to PIPELINE_DEPTH chunks ----
        var wave: u32 = 0;
        while (wave < PIPELINE_DEPTH and done < count) {
            const sec = @min(count - done, MAX_SECTORS_PER_CMD);
            var cid: u16 = 0;
            if (!submitReadNoWait(ctrl_idx, lba + done, sec, &cid)) break; // queue full / not ready
            cids[wave] = cid;
            offs[wave] = @as(usize, done) * c.block_size;
            lens[wave] = sec * c.block_size;
            done += sec;
            wave += 1;
        }
        if (wave == 0) {
            // Every slot busy with other tasks' I/O — yield so the reaper can
            // drain, then retry (same shape as ioCommandAsync's queue-full loop).
            @import("../../proc/sched_asm.zig").softYield();
            continue;
        }

        // ---- wait for the whole wave (one park, woken per-completion) ----
        const t_wait = perf.rdtsc(); // wall, for wait_total
        var wait_ep = pause.Epoch.now(); // guest-run, for the timeout
        const rep_target: u32 = (ctrl_idx << 16) | cids[0]; // diagnostic label for blockOn/dump
        while (true) {
            var all_done = true;
            var i: u32 = 0;
            while (i < wave) : (i += 1) {
                if (!@atomicLoad(bool, &c.waiters[cidSlot(cids[i])].completed, .acquire)) {
                    all_done = false;
                    break;
                }
            }
            if (all_done) break;
            if (wait_ep.runElapsed() > TIMEOUT_CYC) {
                debug.klog("[nvme] pipelined read TIMEOUT ctrl#{d} lba={d} wave={d}\n", .{ ctrl_idx, lba, wave });
                var j: u32 = 0;
                while (j < wave) : (j += 1) @atomicStore(bool, &c.waiters[cidSlot(cids[j])].active, false, .release);
                return false;
            }
            proc.blockOn(.nvme_io, rep_target);
            _ = reapCq(c); // safety net for a lost MSI-X (mirrors ioCommandAsync)
        }
        const t_woke = perf.rdtsc();
        wait_total +%= t_woke -% t_wait;

        // ---- copy each chunk bounce -> dest, free the cid ----
        var i: u32 = 0;
        var wave_ok = true;
        while (i < wave) : (i += 1) {
            const slot = cidSlot(cids[i]);
            noteLatency(&c.waiters[slot], t_woke);
            if (c.waiters[slot].success) {
                const bphys = c.bounce_bufs[slot];
                const src_va = paging.physToVirt(bphys);
                invalidateDmaRange(src_va, lens[i]); // guest L1 may hold a stale pre-DMA line
                const d: [*]u8 = @ptrFromInt(dest + offs[i]);
                const s: [*]const u8 = @ptrFromInt(src_va);
                @memcpy(d[0..lens[i]], s[0..lens[i]]);
            } else {
                wave_ok = false;
                // BUG 2 diagnostic (2026-06-04): a chunk completed with an error
                // status (sc != 0). Pre-fix this was swallowed and the FS served
                // the stale bounce bytes as a "successful" read (redteam garbage
                // ELF). Log WHICH chunk and its status code so the root cause is
                // visible; the wave returns false and the FS surfaces it as EIO.
                debug.klog(
                    "[nvme] read chunk FAIL ctrl#{d} lba={d} cid=0x{X:0>4} (slot={d}) sc=0x{X} — propagating to FS as error\n",
                    .{ ctrl_idx, lba + @as(u32, @intCast(offs[i])) / c.block_size, cids[i], slot, c.waiters[slot].status_code },
                );
            }
            @atomicStore(bool, &c.waiters[slot].active, false, .release);
            io_call_count += 1;
        }
        if (!wave_ok) {
            io_wait_cycles +%= wait_total;
            io_total_cycles +%= perf.rdtsc() -% t_call;
            return false;
        }
    }

    io_wait_cycles +%= wait_total;
    if (wait_total > io_max_wait_cycles) io_max_wait_cycles = wait_total;
    io_total_cycles +%= perf.rdtsc() -% t_call;
    return true;
}

/// Free any I/O CID slots still owned by `pid` across all controllers. Called
/// from process teardown (lifecycle.tearDownTask): a task killed while parked
/// in `readSectorsPipelined`'s wave-wait holds up to PIPELINE_DEPTH CIDs
/// (`.wake = .pid(pid)`); without this they'd stay active=true forever and
/// slowly starve the queue. A slot whose command is still in the device is
/// only marked abandoned: its bounce buffer is the device's until the
/// completion, and reapCq frees it then. The `.cb` (io_uring) slots are
/// reclaimed by releaseAllForPid.
pub fn reclaimWaitersForPid(pid: tasks.Pid) void {
    var ci: usize = 0;
    while (ci < num_controllers) : (ci += 1) abandonWaitersOf(&controllers[ci], pid);
}

fn abandonWaitersOf(c: *Controller, pid: tasks.Pid) void {
    // Against reapCq: a slot either completed before this or is freed by it.
    const cqh = c.cq.acquireIrqSave();
    defer cqh.release();
    var s: usize = 0;
    while (s < Q_DEPTH) : (s += 1) {
        const w = &c.waiters[s];
        if (!@atomicLoad(bool, &w.active, .acquire)) continue;
        switch (w.wake) {
            .pid => |p| if (p == pid) {
                // sq_slot is set under the SQ lock with the doorbell: unset,
                // the command never reached the device.
                const in_device = w.sq_slot != 0xFFFF and !@atomicLoad(bool, &w.completed, .acquire);
                if (in_device) w.abandoned = true else @atomicStore(bool, &w.active, false, .release);
            },
            .cb => {},
        }
    }
}

/// Commands of killed tasks still in a device (see abandonWaitersOf).
pub fn abandonedInFlight() u32 {
    var n: u32 = 0;
    var ci: usize = 0;
    while (ci < num_controllers) : (ci += 1) {
        for (&controllers[ci].waiters) |*w| {
            if (@atomicLoad(bool, &w.active, .acquire) and @atomicLoad(bool, &w.abandoned, .acquire)) n += 1;
        }
    }
    return n;
}

/// Block size for `ctrl_idx`. Used by io_uring to compute the byte-len
/// CQE result from the SQE's sector count.
pub fn controllerBlockSize(ctrl_idx: u32) u32 {
    if (ctrl_idx >= num_controllers) return 0;
    return controllers[ctrl_idx].block_size;
}

/// Max sectors per single submit, exposed so io_uring can validate the
/// SQE's `len` field client-side without recompiling on Q_DEPTH changes.
pub fn maxSectorsPerCmd() u32 {
    return MAX_SECTORS_PER_CMD;
}

/// Number of initialized NVMe controllers (swap.zig checks this to see if its
/// dedicated device is present).
pub fn controllerCount() usize {
    return num_controllers;
}

/// Namespace capacity of `ctrl_idx` in 512-byte sectors, or 0 if that
/// controller was never initialized. Read from Identify Namespace at probe
/// time, so no bus traffic here. Used by the partition/mkfs path, which has
/// to lay out a table across a disk whose size it can't assume.
pub fn namespaceSectors(ctrl_idx: usize) u64 {
    if (ctrl_idx >= num_controllers) return 0;
    return controllers[ctrl_idx].ns_sectors;
}

/// The serial number `ctrl_idx` reports, padding trimmed; empty if that
/// controller was never initialized or would not say.
pub fn serialNumber(ctrl_idx: usize) []const u8 {
    if (ctrl_idx >= num_controllers) return "";
    return std.mem.trim(u8, &controllers[ctrl_idx].serial, " \x00");
}

/// Commit any in-flight writes to non-volatile storage on the primary
/// controller. Returns true on success. Callers concerned about
/// crash-consistency (file commits, shutdown) should call this after
/// the last write.
pub fn flushPrimary() bool {
    if (num_controllers < 1) return false;
    return flushController(&controllers[0]);
}

pub fn flushSecondary() bool {
    if (num_controllers < 2) return false;
    return flushController(&controllers[1]);
}

/// Convenience: flush every initialized controller. Use from shutdown
/// paths where you don't care about which controller.
pub fn flushAll() void {
    var i: usize = 0;
    while (i < num_controllers) : (i += 1) {
        _ = flushController(&controllers[i]);
    }
}

/// Switch every initialized controller into async I/O mode. After this
/// call, ioCommand routes through ioCommandAsync (submit-and-yield +
/// IRQ reaper). Caller MUST already be a scheduled task — early-boot
/// callers without a current_pid will dead-lock in blockOn. Suggested
/// call site: top of the first user-mode task entry (desktop.taskEntry)
/// after the scheduler is fully active.
pub fn enableAsync() void {
    if (!ASYNC_BUILD_ENABLED) return;
    var i: usize = 0;
    while (i < num_controllers) : (i += 1) {
        @atomicStore(bool, &controllers[i].async_mode, true, .release);
        // 2026-05-20 cleanup: the legacy single-page `bounce_buf` field
        // is gone. Sync path now uses `bounce_bufs[0]`, which stays
        // valid post-flip (async submitters won't pick slot 0 specifically;
        // they just race for the first free slot via allocCid, and after
        // the flip nobody calls sync anyway).
    }
    debug.klog("[nvme] async I/O enabled on {d} controller(s)\n", .{num_controllers});
}

/// Controller `ctrl_idx` takes async submissions (submitAsyncCallback):
/// initialized and past enableAsync.
pub fn asyncEnabled(ctrl_idx: u32) bool {
    if (ctrl_idx >= num_controllers) return false;
    const c = &controllers[ctrl_idx];
    return c.initialized and @atomicLoad(bool, &c.async_mode, .acquire);
}

pub fn writeSectorSecondary(lba: u32, src: [*]const u8) void {
    if (num_controllers < 2) return;
    _ = ioCommand(&controllers[1], IO_WRITE, lba, @intFromPtr(src), 1);
}

/// Multi-sector write twin of readSectorsSecondary — chunks at
/// MAX_SECTORS_PER_CMD. ext2's writeBlock/bitmap/superblock paths land
/// here: a 4 KiB block write is one 8-sector command instead of eight
/// single-sector round-trips (each a full SQE+doorbell+completion wait).
pub fn writeSectorsSecondary(lba: u32, count: u16, src: [*]const u8) bool {
    if (num_controllers < 2) return false;
    const c = &controllers[1];
    const total: u32 = if (count == 0) 256 else @as(u32, count);
    var done: u32 = 0;
    while (done < total) {
        const chunk: u32 = @min(total - done, MAX_SECTORS_PER_CMD);
        if (!ioCommand(c, IO_WRITE, lba + done, @intFromPtr(src) + done * c.block_size, chunk)) return false;
        done += chunk;
    }
    return true;
}

// =========================================================================
// Gap #7: TRIM (DSM Deallocate) — tell the SSD's flash translation layer
// the named LBA range is no longer in use. Big SSD-lifespan and write-
// performance win once the disk has been filled once. Single-range API
// today; block.zig batch-delete paths can extend to multi-range later.
// =========================================================================

fn trimController(c: *Controller, ctrl_idx: u32, lba: u64, num_blocks: u32) bool {
    if (num_blocks == 0) return true; // no-op trim is fine
    if (num_blocks > 0xFFFF_FFFF) return false; // single u32 length field
    const range = DsmRange{
        .context_attributes = endian.LE(u32).init(0),
        .length = endian.LE(u32).init(num_blocks),
        .starting_lba = endian.LE(u64).init(lba),
    };
    const payload = std.mem.asBytes(&range);
    // cdw10: number of ranges - 1. We send exactly one.
    // cdw11: DSM attributes — Deallocate (AD = bit 2).
    return submitDatalessAsync(c, ctrl_idx, IO_DSM, payload, 0, DSM_ATTR_AD, 0);
}

pub fn trimPrimary(lba: u64, num_blocks: u32) bool {
    if (num_controllers < 1) return false;
    return trimController(&controllers[0], 0, lba, num_blocks);
}

pub fn trimSecondary(lba: u64, num_blocks: u32) bool {
    if (num_controllers < 2) return false;
    return trimController(&controllers[1], 1, lba, num_blocks);
}

// =========================================================================
// Gap #8: Write Zeroes — device zero-fills the specified LBA range
// internally without any PCIe data transfer. ~100× cheaper than
// write(zeros) for sparse-file holes or shred-style zero passes.
// =========================================================================

fn writeZeroesControllerImpl(c: *Controller, ctrl_idx: u32, lba: u64, num_blocks: u32) bool {
    if (num_blocks == 0) return true;
    if (num_blocks > 0x10000) return false; // NVMe spec caps at u16+1 LBAs per cmd
    // cdw10/11: starting LBA. cdw12: num_lbas - 1 (low 16 bits) + DEAC/PRINFO/etc
    // (all left zero). Empty payload → prp1=0.
    const lba_lo: u32 = @truncate(lba);
    const lba_hi: u32 = @truncate(lba >> 32);
    const nlb_m1: u32 = num_blocks - 1;
    return submitDatalessAsync(c, ctrl_idx, IO_WRITE_ZEROES, &[_]u8{}, lba_lo, lba_hi, nlb_m1);
}

pub fn writeZeroesPrimary(lba: u64, num_blocks: u32) bool {
    if (num_controllers < 1) return false;
    return writeZeroesControllerImpl(&controllers[0], 0, lba, num_blocks);
}

pub fn writeZeroesSecondary(lba: u64, num_blocks: u32) bool {
    if (num_controllers < 2) return false;
    return writeZeroesControllerImpl(&controllers[1], 1, lba, num_blocks);
}

/// Zero a range, preferring the primary controller. Caller specifies
/// which device via a separate selector — same shape as the existing
/// `flushPrimary`/`flushSecondary` split.
pub fn writeZeroesAll(lba: u64, num_blocks: u32) void {
    _ = writeZeroesPrimary(lba, num_blocks);
    _ = writeZeroesSecondary(lba, num_blocks);
}
