//! Intel's gigabit Ethernet: the 8254x on PCI (QEMU's `e1000`), the 82574 on
//! PCIe (QEMU's `e1000e`), and the MACs inside the chipset, 82577 to I219,
//! which most boards with Intel's network have. All of them have the 8254x's
//! registers and take its legacy descriptors. What differs is the way to a
//! clean reset, a few bits that errata want set, and the interrupt (Gen).
//!
//! Run on QEMU's two. No model of the chipset ones exists: their part follows
//! Linux's e1000e and iPXE's intel.c, and leaves the PHY as the firmware set
//! it up, as iPXE does.
//!
//! References: "PCI/PCI-X Family of Gigabit Ethernet Controllers Software
//! Developer's Manual" (8254x_GBe_SDM.pdf), the 82574 datasheet.
//!
//! Frames come in by interrupt (MSI, or the INTx line ACPI's _PRT routes:
//! QEMU's 82540EM has no MSI), or are polled for when there is none. The
//! handler empties the ring into net.handleRxFrame, so a net.poll() from a
//! syscall normally finds nothing. No checksum offload, no VLAN, no TSO.

const pci = @import("../bus/pci.zig");
const Phys = @import("../../util/addr.zig").Phys;
const pmm = @import("../../mm/pmm.zig");
const paging = @import("../../mm/paging.zig");
const msix = @import("../../irq/msix.zig");
const debug = @import("../../debug/debug.zig");
const serial = @import("../../debug/serial.zig");
const net = @import("../../net/net.zig");
const iommu = @import("../iommu.zig");
const Deadline = @import("../../util/deadline.zig").Deadline;
const dma = @import("../../util/dma.zig");
const delay = @import("../../time/delay.zig");

const INTEL: u16 = 0x8086;

/// The generations, oldest first: `since` asks for one and all after it.
const Gen = enum(u8) {
    /// 8254x, on PCI.
    pci,
    /// 82574 and 82583, on PCIe.
    i82574,
    /// 82577 to 82579. From here on the MAC is in the chipset.
    pch,
    /// I217 and I218.
    lpt,
    /// I219 of Skylake and Kaby Lake, and one of Comet Lake's.
    spt,
    /// I219 of Cannon Lake to Comet Lake.
    cnp,
    /// I219 of Tiger Lake to Arrow Lake.
    tgp,
    /// I219 of Panther Lake.
    ptp,
};

fn genOf(device_id: u16) ?Gen {
    return switch (device_id) {
        // 82540EM, 82545EM (VMware's), 82541GI.
        0x100E, 0x100F, 0x1076 => .pci,
        0x10D3, 0x10F6, 0x150C => .i82574,
        0x10EA, 0x10EB, 0x10EF, 0x10F0, 0x1502, 0x1503 => .pch,
        0x153A, 0x153B, 0x1559, 0x155A, 0x15A0...0x15A3 => .lpt,
        0x0D53, 0x0D55, 0x156F, 0x1570, 0x15B7...0x15B9, 0x15D6...0x15D8, 0x15E3 => .spt,
        0x0D4C...0x0D4F, 0x15BB...0x15BE, 0x15DF...0x15E2 => .cnp,
        0x0DC5...0x0DC8, 0x15F4, 0x15F5, 0x15F9...0x15FC, 0x1A1C...0x1A1F, 0x550A...0x5511, 0x57A0, 0x57A1 => .tgp,
        0x57B3...0x57BA => .ptp,
        else => null,
    };
}

// --- Register offsets (subset; see SDM §13 for the full table) ---
const REG_CTRL: u32 = 0x00000;
const REG_STATUS: u32 = 0x00008;
const REG_EECD: u32 = 0x00010;
const REG_CTRL_EXT: u32 = 0x00018;
const REG_FEXTNVM4: u32 = 0x00024;
const REG_ICR: u32 = 0x000C0;
const REG_ICS: u32 = 0x000C8;
const REG_IMS: u32 = 0x000D0;
// Statistics, cleared by each read (SDM §13.7).
const REG_MPC: u32 = 0x04010; // missed: no room in the ring
const REG_GPRC: u32 = 0x04074; // good packets received
const REG_RNBC: u32 = 0x040A0; // receive found no free buffer
const REG_IMC: u32 = 0x000D8;
const REG_RCTL: u32 = 0x00100;
const REG_TCTL: u32 = 0x00400;
const REG_TIPG: u32 = 0x00410;
const REG_RDBAL: u32 = 0x02800;
const REG_RDBAH: u32 = 0x02804;
const REG_RDLEN: u32 = 0x02808;
const REG_RDH: u32 = 0x02810;
const REG_RDT: u32 = 0x02818;
const REG_TDBAL: u32 = 0x03800;
const REG_TDBAH: u32 = 0x03804;
const REG_TDLEN: u32 = 0x03808;
const REG_TDH: u32 = 0x03810;
const REG_TDT: u32 = 0x03818;
const REG_MTA: u32 = 0x05200; // 128 entries × 4 bytes
const REG_RAL0: u32 = 0x05400;
const REG_RAH0: u32 = 0x05404;
// PCIe cards only. The TX queue has its own control and arbitration registers;
// a second queue, which is not used, has the same ones TX_QUEUE further.
const REG_EXTCNF_CTRL: u32 = 0x00F00;
const REG_IOSFPC: u32 = 0x00F28;
const REG_KABGTXD: u32 = 0x03004;
const REG_TXDCTL: u32 = 0x03828;
const REG_TARC: u32 = 0x03840;
const TX_QUEUE: u32 = 0x100;
const REG_RFCTL: u32 = 0x05008;
const REG_GCR: u32 = 0x05B00;
const REG_GCR2: u32 = 0x05B64;
const REG_FEXTNVM11: u32 = 0x05BBC;
const REG_FFLT_DBG: u32 = 0x05F04;

// --- CTRL register bits ---
const CTRL_FD: u32 = 1 << 0;
const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_FRCSPD: u32 = 1 << 11;
const CTRL_FRCDPX: u32 = 1 << 12;
const CTRL_RST: u32 = 1 << 26;

// --- STATUS bits ---
const STATUS_FD: u32 = 1 << 0;
const STATUS_LU: u32 = 1 << 1;
const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;

const EECD_AUTO_RD: u32 = 1 << 9;
const RAH_AV: u32 = 1 << 31;
const EXTCNF_CTRL_SWFLAG: u32 = 1 << 5;
const FEXTNVM11_DISABLE_MULR_FIX: u32 = 1 << 13;

// --- Interrupt causes (ICR, IMS, IMC, ICS) ---
const ICR_LSC: u32 = 1 << 2;
const ICR_RXT0: u32 = 1 << 7;
const CAUSES: u32 = ICR_RXT0 | ICR_LSC;

// --- RCTL bits ---
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_BSIZE_2048: u32 = 0;
const RCTL_SECRC: u32 = 1 << 26;

// --- TCTL bits ---
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_MULR: u32 = 1 << 28;
/// Collision threshold 15 and distance 64, which a half duplex link needs.
const TCTL_COLLISIONS: u32 = 0x0F << 4 | 0x40 << 12;
const TCTL_COLLISIONS_MASK: u32 = 0xFF << 4 | 0x3FF << 12;

// --- TX descriptor command/status bits ---
const TXD_CMD_EOP: u8 = 1 << 0;
const TXD_CMD_IFCS: u8 = 1 << 1;
const TXD_CMD_RS: u8 = 1 << 3;
const TXD_STAT_DD: u8 = 1 << 0;

// --- RX descriptor status bits ---
const RXD_STAT_DD: u8 = 1 << 0;

// --- Ring sizing ---
//
// Each descriptor ring fits one 4 KB page; buffers are 2048 bytes apiece.
// 256 receive buffers ride out a burst a whole TCP window long.
const NUM_RX_DESC: u32 = 256;
const NUM_TX_DESC: u32 = 64;
const BUF_SIZE: u32 = 2048;
const RX_BUF_PAGES: u32 = (NUM_RX_DESC * BUF_SIZE) / 4096;
const TX_BUF_PAGES: u32 = (NUM_TX_DESC * BUF_SIZE) / 4096;
comptime {
    // RDLEN/TDLEN: whole 128-byte units, one page per ring (dmaMap below).
    const a = @import("std").debug.assert;
    a(NUM_RX_DESC * 16 % 128 == 0 and NUM_RX_DESC * 16 <= 4096);
    a(NUM_TX_DESC * 16 % 128 == 0 and NUM_TX_DESC * 16 <= 4096);
}

const RxDesc = extern struct {
    buffer_addr: u64 align(1),
    length: u16 align(1),
    checksum: u16 align(1),
    status: u8,
    errors: u8,
    special: u16 align(1),
};
comptime {
    // Intel 82540 datasheet — legacy RX descriptor is 16 bytes.
    const a = @import("std").debug.assert;
    a(@sizeOf(RxDesc) == 16);
    a(@offsetOf(RxDesc, "buffer_addr") == 0);
    a(@offsetOf(RxDesc, "length") == 8);
    a(@offsetOf(RxDesc, "status") == 12);
    a(@offsetOf(RxDesc, "errors") == 13);
}

const TxDesc = extern struct {
    buffer_addr: u64 align(1),
    length: u16 align(1),
    cso: u8,
    cmd: u8,
    sta: u8,
    css: u8,
    special: u16 align(1),
};
comptime {
    // Intel 82540 datasheet — legacy TX descriptor is 16 bytes.
    const a = @import("std").debug.assert;
    a(@sizeOf(TxDesc) == 16);
    a(@offsetOf(TxDesc, "buffer_addr") == 0);
    a(@offsetOf(TxDesc, "length") == 8);
    a(@offsetOf(TxDesc, "cmd") == 11);
    a(@offsetOf(TxDesc, "sta") == 12);
}

var card: pci.PciDevice = undefined;
var gen: Gen = .pci;
var bars: pci.SavedBars = .{};
var mmio_base: usize = 0;
pub var mac: [6]u8 = .{ 0, 0, 0, 0, 0, 0 };
var initialized: bool = false;
/// Between suspendForS3 and the resume, when `initialized` is off.
var asleep: bool = false;
pub var irq_count: u64 = 0;
/// True once an interrupt is bound to e1000IrqHandler. recv() becomes a
/// no-op in this mode — the IRQ handler exclusively owns the RX ring, so a
/// stray syscall-side poll won't race with it.
var irq_driven: bool = false;
/// The MSI capability and what was written there, when interrupts come that
/// way: a resume writes it again.
var msi_cap: ?msix.MsiCap = null;
var msi_vector: msix.Vector = undefined;
/// The INTx line, when interrupts come that way: its GSI and vector.
var intx_gsi: ?u32 = null;
var intx_vec: u8 = 0;
var intx_low: bool = true;
/// Interrupts on the INTx line that weren't the NIC's: in all, in a row.
pub var intx_foreign: u64 = 0;
var intx_foreign_run: u32 = 0;
const INTX_STORM: u32 = 100_000;

/// Frames the NIC has put in the ring past rx_tail, not yet taken.
fn framesWaiting() u32 {
    var n: u32 = 0;
    while (n + 1 < NUM_RX_DESC) : (n += 1) {
        if (rx_descs[(rx_tail + 1 + n) % NUM_RX_DESC].status & RXD_STAT_DD == 0) break;
    }
    return n;
}

/// The link: 0 while it is down, else how many times it has come up.
var link_now: u32 = 0; // (a)
var link_count: u32 = 0; // (a)

/// Take over what STATUS says about the link. From the interrupt a change
/// raises, and from netd's look (watchdog), whichever sees it first.
fn noteLink() void {
    const status = mmioRead(REG_STATUS);
    const was = @atomicLoad(u32, &link_now, .acquire);
    if ((status & STATUS_LU != 0) == (was != 0)) return;
    const now = if (was != 0) 0 else @atomicRmw(u32, &link_count, .Add, 1, .monotonic) + 1;
    if (@cmpxchgStrong(u32, &link_now, was, now, .acq_rel, .monotonic) != null) return;
    if (now == 0) {
        debug.klog("[e1000] link down\n", .{});
        return;
    }
    const speed: u32 = switch (@as(u2, @truncate(status >> 6))) {
        0 => 10,
        1 => 100,
        else => 1000,
    };
    debug.klog("[e1000] link up: {d} Mb/s, {s} duplex\n", .{ speed, if (status & STATUS_FD != 0) "full" else "half" });
}

/// See nic.link.
pub fn link() u32 {
    return @atomicLoad(u32, &link_now, .acquire);
}

var watch_irqs: u64 = 0;
var watch_waiting: bool = false;
/// Times watchdog found frames waiting with no interrupt since its last look.
pub var missed_irqs: u64 = 0;

/// From netd alone, every NETD_BUSY_MS: frames waiting at two looks in a row
/// with no interrupt between them means one went missing. Raising RXT0 by
/// hand (ICS) brings the handler in interrupt context, where the ring is
/// its alone.
pub fn watchdog() void {
    {
        // Not beside a resume, which resets the card under this lock: some
        // hang when a register is read meanwhile.
        const flags = tx_lock.acquireIrqSave();
        defer tx_lock.releaseIrqRestore(flags);
        if (!initialized) return;
        noteLink();
    }
    if (!irq_driven) return;
    const irqs = @atomicLoad(u64, &irq_count, .monotonic);
    const waiting = framesWaiting() != 0;
    const stuck = waiting and watch_waiting and irqs == watch_irqs;
    watch_irqs = irqs;
    watch_waiting = waiting;
    if (!stuck) {
        watch_kicked = false;
        return;
    }
    missed_irqs += 1;
    if (missed_irqs <= 8 or missed_irqs % 1000 == 0) {
        serial.print("[e1000] frames waiting and no interrupt since the last look (#{d}): {s}\n", .{
            missed_irqs, if (watch_kicked) "taken here" else "RXT0 raised by hand",
        });
        dumpState();
    }
    if (!watch_kicked) {
        watch_kicked = true;
        mmioWrite(REG_ICS, ICR_RXT0);
        return;
    }
    // The kick raised nothing either: take the frames here, as the handler
    // would. Only on the CPU the interrupt goes to (IOAPIC and MSI both
    // target APIC ID 0), with interrupts off so the handler can't run
    // meanwhile — and off before the check, or the task could move.
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
        :
        : .{ .memory = true });
    defer if (flags & 0x200 != 0) asm volatile ("sti" ::: .{ .memory = true });
    if (@import("../../cpu/smp.zig").myCpu().lapic_id != 0) return;
    polled_assists += 1;
    e1000IrqHandler();
}

var watch_kicked: bool = false;
/// Times watchdog took the frames itself after a kick raised no interrupt.
pub var polled_assists: u64 = 0;

/// One line on the receive side, for stall dumps. The statistics registers
/// count since the previous dump.
pub fn dumpState() void {
    if (!initialized) return;
    serial.print("[e1000] irqs {d} (not ours {d}, missed {d}, taken by watchdog {d}), {s}; rx tail {d}, RDH {d} RDT {d}, {d} frames waiting; since last: {d} packets, {d} missed, {d} without a buffer\n", .{
        irq_count,                  intx_foreign,           missed_irqs,
        polled_assists,             if (irq_driven) "irq" else "polled", rx_tail,
        mmioRead(REG_RDH),          mmioRead(REG_RDT),      framesWaiting(),
        mmioRead(REG_GPRC),         mmioRead(REG_MPC),      mmioRead(REG_RNBC),
    });
    // PCI command bit 10 masks INTx at the device; status bit 3 is the line
    // the device would drive.
    const command = pci.configRead16(card.bus, card.dev, card.func, 0x04);
    const status = pci.configRead16(card.bus, card.dev, card.func, 0x06);
    serial.print("[e1000] IMS 0x{X}, STATUS 0x{X}; PCI command 0x{X} (INTx {s}), status 0x{X} (INTx {s})\n", .{
        mmioRead(REG_IMS),
        mmioRead(REG_STATUS),
        command,
        if (command & 0x400 != 0) "disabled" else "enabled",
        status,
        if (status & 0x8 != 0) "asserted" else "quiet",
    });
    if (intx_gsi) |g| @import("../../irq/apic.zig").dumpGsi(g);
}

/// Bind an interrupt to the handler: MSI, else the INTx line; the 8254x the
/// other way round, where Linux never uses MSI. Not MSI-X, which only the
/// 82574 has: there a cause goes nowhere until IVAR routes it to a vector, and
/// it has other bits than with MSI, which is the same on all.
fn armInterrupt() bool {
    if (gen == .pci and armIntx()) return true;
    if (msix.findMsiCap(card)) |cap| {
        if (msix.allocVector(e1000IrqHandler)) |v| {
            msix.enableMsi(card, cap, v.addr, v.data);
            msi_cap = cap;
            msi_vector = v;
            debug.klog("[e1000] MSI armed: IDT vec=0x{x} 64bit={}\n", .{ v.irq_vector, cap.is_64bit });
            return true;
        }
    }
    if (gen != .pci and armIntx()) return true;
    debug.klog("[e1000] no MSI and no INTx route: polled\n", .{});
    return false;
}

/// The legacy INTx pin, routed per ACPI _PRT, for a NIC without MSI.
fn armIntx() bool {
    const pin: u8 = @truncate(pci.configRead16(card.bus, card.dev, card.func, 0x3C) >> 8);
    if (pin == 0 or pin > 4 or card.bus != 0) return false; // _PRT covers bus 0
    const intx = @import("../../acpi/aml.zig").intxForPciPin(card.dev, pin - 1) orelse return false;
    const dynirq = @import("../../cpu/idt/dynirq.zig");
    const vec = dynirq.allocDynVector() orelse return false;
    dynirq.registerIrq(vec, &e1000IrqHandler);
    intx_vec = vec;
    intx_gsi = intx.gsi;
    intx_low = intx.low;
    if (!enableIntx()) {
        intx_gsi = null;
        return false;
    }
    debug.klog("[e1000] INTx armed: INT{c} -> GSI{d}, IDT vec=0x{x}\n", .{ 'A' + pin - 1, intx.gsi, vec });
    return true;
}

fn enableIntx() bool {
    if (!@import("../../irq/apic.zig").routePciIntx(intx_gsi.?, intx_vec, intx_low)) return false;
    // bindDevice set Interrupt Disable.
    const cmd = pci.configRead16(card.bus, card.dev, card.func, 0x04);
    pci.configWrite16(card.bus, card.dev, card.func, 0x04, cmd & ~@as(u16, 0x0400));
    return true;
}

/// ICR is read-to-clear, so the read both acks all pending causes and tells
/// us which ones fired. Then we drain the RX ring inline:
///   - peek next descriptor; bail when DD=0 (no more packets pending)
///   - hand the frame to net.handleRxFrame (TCP/IP/ARP processing,
///     including any send() responses such as ARP reply or TCP ACK)
///   - clear the descriptor and bump RDT to give it back to hardware
///
/// We're called with IRQs disabled (IDT interrupt gate). nic send()/recv()
/// from syscall context use rx_lock/tx_lock IrqSave, so they can't have
/// the lock held when this fires on the same CPU. Cross-CPU contention
/// is a brief spin (≤ a TX descriptor copy).
fn e1000IrqHandler() callconv(.c) void {
    irq_count +%= 1;
    // Another device on a shared line before the rings exist.
    if (!initialized) {
        _ = mmioRead(REG_ICR);
        return;
    }
    var icr = mmioRead(REG_ICR);
    if (intx_gsi) |gsi| {
        // A shared line and none of the causes IMS lets through (ICR also
        // latches TXDW): someone else's interrupt. A long run of those is a
        // device we don't drive holding the line up; polling beats a storm.
        if (icr & CAUSES == 0) {
            intx_foreign +%= 1;
            intx_foreign_run += 1;
            if (intx_foreign_run >= INTX_STORM) {
                mmioWrite(REG_IMC, CAUSES);
                const cmd = pci.configRead16(card.bus, card.dev, card.func, 0x04);
                pci.configWrite16(card.bus, card.dev, card.func, 0x04, cmd | 0x0400);
                @import("../../irq/apic.zig").maskPciIntx(gsi, intx_vec);
                intx_gsi = null;
                irq_driven = false;
                debug.klog("[e1000] INTx GSI{d}: {d} foreign interrupts in a row, masked; polled mode\n", .{ gsi, INTX_STORM });
            }
            return;
        }
        intx_foreign_run = 0;
    }

    // At most RX_BATCH frames per run: each costs a wake, and every other
    // one an ACK out, all with interrupts off. Frames that arrive meanwhile
    // raise RXT0 again; reading ICR until it stays clear takes them in this
    // run, so the line is down at EOI.
    var budget: u32 = RX_BATCH;
    while (true) {
        if (icr & ICR_LSC != 0) noteLink();
        net.rxBatchBegin();
        while (budget > 0) : (budget -= 1) {
            const next = (rx_tail + 1) % NUM_RX_DESC;
            if ((rx_descs[next].status & RXD_STAT_DD) == 0) break;
            net.handleRxFrame(rxFrame(next));
            rx_descs[next].status = 0;
            rx_descs[next].length = 0;
            rx_tail = next;
        }
        mmioWrite(REG_RDT, rx_tail);
        // The ACKs held back go out before the look at ICR below: the
        // frames they bring in are this run's to take, not the EOI's.
        net.rxBatchEnd();
        if (budget == 0) {
            // The rest in a run of its own, after the EOI.
            if (framesWaiting() != 0) mmioWrite(REG_ICS, ICR_RXT0);
            return;
        }
        icr = mmioRead(REG_ICR);
        if (icr & CAUSES == 0) return;
    }
}

/// Most frames one handler run takes.
const RX_BATCH: u32 = 64;

var rx_descs: [*]volatile RxDesc = undefined;
var rx_tail: u32 = 0;

/// The frame in descriptor `i`, in its buffer.
fn rxFrame(i: u32) []volatile u8 {
    const buf: [*]volatile u8 = @ptrFromInt(paging.physToVirt(memory.rx_bufs + i * BUF_SIZE));
    return buf[0..@min(rx_descs[i].length, BUF_SIZE)];
}

var tx_descs: [*]volatile TxDesc = undefined;
var tx_next: u32 = 0;

// --- DMA-ring allocation helpers ---
// Small file-scope fns, deliberately NOT inlined into init(): identical
// Dma(T) calls pass here and trip the LLVM Invalid-type emission bug
// when placed inside init()'s huge body (probed step by step,
// 2026-08-25 — see reference-llvm-anon-struct-bitcode-bug). They return
// raw u64 phys so init's body stays generic-free; the typed pairing
// (device vs cpu view, zeroing) lives in Dma(T) itself.

/// Ring of RX descriptors: allocates, zeroes, publishes the CPU view to
/// `rx_descs`, returns the device-side base.
fn allocRxRing() ?u64 {
    const ring = dma.Dma(RxDesc).alloc(NUM_RX_DESC) orelse return null;
    rx_descs = ring.cpu();
    return ring.device().raw();
}

/// Ring of TX descriptors — counterpart of allocRxRing.
fn allocTxRing() ?u64 {
    const ring = dma.Dma(TxDesc).alloc(NUM_TX_DESC) orelse return null;
    tx_descs = ring.cpu();
    return ring.device().raw();
}

/// One packet-buffer arena of `pages` pages, zeroed, device-side base.
fn allocPacketArena(pages: u32) ?u64 {
    const bufs = dma.Dma(u8).alloc(pages * 4096) orelse return null;
    return bufs.device().raw();
}

/// Where the rings and the packet buffers are, for the card. The same from
/// init on, whatever happens to the card.
const Memory = struct { rx_ring: u64 = 0, rx_bufs: u64 = 0, tx_ring: u64 = 0, tx_bufs: u64 = 0 };
var memory: Memory = .{};

/// All of it, mapped for the card's DMA, or none.
fn allocMemory() bool {
    memory = .{
        .rx_ring = allocRxRing() orelse 0,
        .rx_bufs = allocPacketArena(RX_BUF_PAGES) orelse 0,
        .tx_ring = allocTxRing() orelse 0,
        .tx_bufs = allocPacketArena(TX_BUF_PAGES) orelse 0,
    };
    const parts = [_]u64{ memory.rx_ring, memory.rx_bufs, memory.tx_ring, memory.tx_bufs };
    const pages = [_]u32{ 1, RX_BUF_PAGES, 1, TX_BUF_PAGES };
    const all = for (parts) |p| {
        if (p == 0) break false;
    } else true;
    for (parts, pages) |p, n| {
        if (all) {
            _ = iommu.dmaMap(card.bus, card.dev, card.func, p, n * 4096, .{});
        } else if (p != 0) pmm.freeContiguous(Phys.of(p), n);
    }
    return all;
}

// Track the descriptor that recv() handed out so rxRelease() can mark
// it consumed without recv() needing to return that index too.
var pending_rx_idx: u32 = 0;
var pending_rx_active: bool = false;

// Separate tx/rx locks — TX serializes the "find free desc + bump tx_next +
// write TDT" sequence; RX serializes the "scan rx_descs + stash pending_rx_*"
// sequence. Without these, two CPUs sending concurrently grab the same tx_next
// slot and clobber each other's descriptor (same bug class as ata.readSectors
// missing the lock — produced corrupted DMA buffers).
const SpinLock = @import("../../proc/spinlock.zig").SpinLock;
var tx_lock: SpinLock = .{};
var rx_lock: SpinLock = .{};

fn mmioRead(off: u32) u32 {
    const ptr: *volatile u32 = @ptrFromInt(mmio_base + off);
    return ptr.*;
}

fn mmioWrite(off: u32, val: u32) void {
    const ptr: *volatile u32 = @ptrFromInt(mmio_base + off);
    ptr.* = val;
}

/// Bits of a register: `clear` go, `set` come.
fn mmioChange(off: u32, clear: u32, set: u32) void {
    mmioWrite(off, (mmioRead(off) & ~clear) | set);
}

fn since(first: Gen) bool {
    return @intFromEnum(gen) >= @intFromEnum(first);
}

pub fn init() bool {
    card = for (pci.allDevices()) |d| {
        if (d.vendor_id != INTEL) continue;
        gen = genOf(d.device_id) orelse continue;
        break d;
    } else return false;
    debug.klog("[e1000] found at {x}:{x}.{x} id=0x{x} ({s})\n", .{ card.bus, card.dev, card.func, card.device_id, @tagName(gen) });

    if (card.bars[0] == 0) {
        debug.klog("[e1000] BAR0 unassigned\n", .{});
        return false;
    }
    // The physmap address, which needs no mapping of its own.
    mmio_base = paging.physToVirt(@intCast(card.bars[0]));

    var bind = pci.bindDevice(card);
    defer bind.deinit();
    bars = pci.SavedBars.of(card);

    // IOMMU Phase 3: flip onto own SL page table NOW, before any DMA
    // can happen. Everything the card will see must be dmaMap'd explicitly
    // (allocMemory) — anything else faults. No-op when the IOMMU isn't
    // running, safe to call unconditionally.
    _ = iommu.enableIsolation(card.bus, card.dev, card.func);

    // The address registers hold the card's own address, from its EEPROM,
    // after a reset too. Should they not, the firmware may have put it there.
    const before = readMac();
    if (!reset()) return false;
    mac = readMac() orelse before orelse {
        debug.klog("[e1000] the card has no MAC address\n", .{});
        return false;
    };
    debug.klog("[e1000] MAC {x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}\n", .{ mac[0], mac[1], mac[2], mac[3], mac[4], mac[5] });

    if (!allocMemory()) {
        debug.klog("[e1000] no memory for the rings\n", .{});
        return false;
    }
    irq_driven = armInterrupt();
    start();
    bind.commit();
    return true;
}

/// The machine is about to sleep: nothing is sent from here to the resume.
/// The other CPUs run again before the card's turn comes.
pub fn suspendForS3() void {
    const flags = tx_lock.acquireIrqSave();
    defer tx_lock.releaseIrqRestore(flags);
    if (!initialized) return;
    asleep = true;
    @atomicStore(bool, &initialized, false, .release);
}

/// S3 took the card's power: set it up again, in the memory it has. Runs on
/// the BSP with interrupts off.
pub fn resumeFromS3() bool {
    const flags = tx_lock.acquireIrqSave();
    defer tx_lock.releaseIrqRestore(flags);
    if (!asleep) return true;
    asleep = false;
    bars.restore(card);
    var bind = pci.bindDevice(card);
    defer bind.deinit();
    @atomicStore(u32, &link_now, 0, .release);
    if (!reset()) return false;
    if (msi_cap) |cap| {
        msix.enableMsi(card, cap, msi_vector.addr, msi_vector.data);
    } else if (intx_gsi != null and !enableIntx()) {
        intx_gsi = null;
        irq_driven = false;
    }
    start();
    bind.commit();
    return true;
}

/// Bring the card to its power-on state, with every interrupt masked.
fn reset() bool {
    mmioWrite(REG_IMC, 0xFFFF_FFFF);
    if (since(.i82574)) {
        // Quiet first: reset in the middle of a transfer, the card can leave
        // the PCIe link waiting for the rest.
        mmioWrite(REG_RCTL, 0);
        mmioWrite(REG_TCTL, TCTL_PSP);
        mmioChange(REG_CTRL, 0, CTRL_GIO_MASTER_DISABLE);
        var d_idle = Deadline.ms(80, "e1000 bus master idle");
        while (mmioRead(REG_STATUS) & STATUS_GIO_MASTER_ENABLE != 0 and d_idle.live()) {}
        delay.ms(10);
    }
    if (since(.spt)) {
        // An I219 with descriptors left in its ring hangs at the reset for
        // good. Linux sends them off first; ours is empty, and the firmware's
        // is not ours to send from.
        mmioChange(REG_FEXTNVM11, 0, FEXTNVM11_DISABLE_MULR_FIX);
        if (pci.configRead16(card.bus, card.dev, card.func, 0xE4) & 0x100 != 0)
            debug.klog("[e1000] the firmware left the send ring in use: if there is no network, power the machine off and on\n", .{});
    }
    if (since(.i82574)) takePhy();

    mmioChange(REG_CTRL, 0, CTRL_RST);
    // The chipset ones hang if a register is read meanwhile.
    delay.ms(if (gen == .pci) 1 else 20);
    var d_rst = Deadline.ms(10, "e1000 ctrl reset");
    while (mmioRead(REG_CTRL) & CTRL_RST != 0 and d_rst.live()) {}
    if (mmioRead(REG_CTRL) & CTRL_RST != 0) {
        debug.klog("[e1000] reset timeout\n", .{});
        return false;
    }
    if (gen == .i82574) {
        // Its registers, the MAC address too, are filled from the EEPROM.
        var d_read = Deadline.ms(20, "e1000 eeprom read");
        while (mmioRead(REG_EECD) & EECD_AUTO_RD == 0 and d_read.live()) {}
    }
    if (since(.i82574)) mmioChange(REG_EXTCNF_CTRL, EXTCNF_CTRL_SWFLAG, 0);

    mmioWrite(REG_IMC, 0xFFFF_FFFF);
    _ = mmioRead(REG_ICR);
    return true;
}

/// The management firmware in the chip works the PHY too, in turns: the reset
/// has to fall into the driver's. One that does not let go is not waited for
/// longer: Linux resets all the same.
fn takePhy() void {
    var d_free = Deadline.ms(100, "e1000 phy in use");
    while (mmioRead(REG_EXTCNF_CTRL) & EXTCNF_CTRL_SWFLAG != 0 and d_free.live()) {}
    mmioChange(REG_EXTCNF_CTRL, 0, EXTCNF_CTRL_SWFLAG);
    var d_ours = Deadline.ms(200, "e1000 phy ours");
    while (mmioRead(REG_EXTCNF_CTRL) & EXTCNF_CTRL_SWFLAG == 0 and d_ours.live()) {}
    if (mmioRead(REG_EXTCNF_CTRL) & EXTCNF_CTRL_SWFLAG == 0) debug.klog("[e1000] the firmware keeps the PHY; resetting all the same\n", .{});
}

/// What each generation wants set that its reset does not set, from Linux
/// (82571.c, ich8lan.c, e1000_configure_tx in netdev.c): the part that is a
/// register of the MAC, once. Not here is what it does to the PHY when a link
/// comes up; of that the I218's K1 workaround at 1 Gb/s matters most.
fn applyErrata() void {
    if (gen == .pci) return;
    // Named "must be 1"; and both queues alike, used or not.
    mmioChange(REG_TXDCTL, 0, 1 << 22);
    mmioChange(REG_TXDCTL + TX_QUEUE, 0, 1 << 22);
    if (gen == .i82574) {
        mmioChange(REG_TARC, 0xF << 27, 1 << 26);
        mmioChange(REG_CTRL, 1 << 29, 0);
        mmioChange(REG_CTRL_EXT, 1 << 23, 1 << 22);
        mmioChange(REG_GCR, 0, 1 << 22);
        // PCIe completions get lost while the link saves power, and with
        // them the frames being sent.
        mmioChange(REG_GCR2, 0, 1);
        _ = pci.disableAspm(card);
        if (pci.upstreamPort(card)) |port| _ = pci.disableAspm(port);
        return;
    }
    mmioChange(REG_KABGTXD, 0, 0x0005_0000);
    // No relaxed ordering; and on the newest no power gating on its own.
    mmioChange(REG_CTRL_EXT, if (since(.ptp)) 1 << 3 else 0, 1 << 22 | 1 << 17);
    mmioChange(REG_TARC, 0, 1 << 23 | 1 << 24 | 1 << 26 | 1 << 27);
    const mulr = mmioRead(REG_TCTL) & TCTL_MULR != 0;
    mmioChange(REG_TARC + TX_QUEUE, 1 << 28, 1 << 24 | 1 << 26 | 1 << 30 | if (mulr) @as(u32, 0) else 1 << 28);
    // The NFS filter damages descriptors.
    mmioChange(REG_RFCTL, 0, 1 << 6 | 1 << 7);
    // Packets get lost with a shorter beacon between MAC and PHY: 8 us.
    if (since(.lpt)) mmioChange(REG_FEXTNVM4, 0, 0x7);
    if (gen == .spt) {
        // Damaged data; and with three requests under way, not two, a hang.
        mmioChange(REG_IOSFPC, 0, 1 << 16);
        mmioChange(REG_TARC, 0x3 << 28, 0x2 << 28);
    }
    // Packets get lost when the clock stops.
    if (since(.tgp)) mmioChange(REG_FFLT_DBG, 0, 1 << 12);
}

/// The address in the card's first filter, null when that is not one.
fn readMac() ?[6]u8 {
    const lo = mmioRead(REG_RAL0);
    const hi = mmioRead(REG_RAH0);
    const a = [6]u8{ @truncate(lo), @truncate(lo >> 8), @truncate(lo >> 16), @truncate(lo >> 24), @truncate(hi), @truncate(hi >> 8) };
    // Nothing there, or a group address (all ones: no card answers).
    if ((lo == 0 and hi & 0xFFFF == 0) or a[0] & 1 != 0) return null;
    return a;
}

/// From a card fresh out of `reset` to one that sends and receives: empty
/// rings, the filters, the link; the interrupt last.
fn start() void {
    applyErrata();

    mmioWrite(REG_RAL0, @as(u32, mac[0]) | @as(u32, mac[1]) << 8 | @as(u32, mac[2]) << 16 | @as(u32, mac[3]) << 24);
    mmioWrite(REG_RAH0, @as(u32, mac[4]) | @as(u32, mac[5]) << 8 | RAH_AV);
    // The multicast hash: empty. Broadcasts have a bit of their own in RCTL.
    const mta_len: u32 = if (since(.pch)) 32 else 128;
    var i: u32 = 0;
    while (i < mta_len) : (i += 1) mmioWrite(REG_MTA + i * 4, 0);

    // === Receive ===
    i = 0;
    while (i < NUM_RX_DESC) : (i += 1) {
        rx_descs[i] = .{ .buffer_addr = memory.rx_bufs + i * BUF_SIZE, .length = 0, .checksum = 0, .status = 0, .errors = 0, .special = 0 };
    }
    pending_rx_active = false;
    mmioWrite(REG_RDBAL, @truncate(memory.rx_ring));
    mmioWrite(REG_RDBAH, @truncate(memory.rx_ring >> 32));
    mmioWrite(REG_RDLEN, NUM_RX_DESC * @sizeOf(RxDesc));
    mmioWrite(REG_RDH, 0);
    // Tail = NUM_RX_DESC - 1 means "all descriptors are HW-owned and ready
    // to receive into". RDH starts at 0 and chases RDT as packets arrive.
    mmioWrite(REG_RDT, NUM_RX_DESC - 1);
    rx_tail = NUM_RX_DESC - 1;
    mmioWrite(REG_RCTL, RCTL_EN | RCTL_BAM | RCTL_BSIZE_2048 | RCTL_SECRC);

    // === Transmit ===
    i = 0;
    while (i < NUM_TX_DESC) : (i += 1) {
        // Pre-mark every descriptor "done" so the first send() loop through
        // the ring sees a free slot without having to spin.
        tx_descs[i] = .{ .buffer_addr = memory.tx_bufs + i * BUF_SIZE, .length = 0, .cso = 0, .cmd = 0, .sta = TXD_STAT_DD, .css = 0, .special = 0 };
    }
    tx_next = 0;
    mmioWrite(REG_TDBAL, @truncate(memory.tx_ring));
    mmioWrite(REG_TDBAH, @truncate(memory.tx_ring >> 32));
    mmioWrite(REG_TDLEN, NUM_TX_DESC * @sizeOf(TxDesc));
    mmioWrite(REG_TDH, 0);
    mmioWrite(REG_TDT, 0);
    // The gaps between frames, as the SDM recommends for full duplex: IPGT
    // 10, IPGR1 8, IPGR2 12. The PCIe cards come out of a reset with theirs.
    if (gen == .pci) mmioWrite(REG_TIPG, 10 | (8 << 10) | (12 << 20));
    mmioChange(REG_TCTL, TCTL_COLLISIONS_MASK, TCTL_EN | TCTL_PSP | TCTL_COLLISIONS);

    // === The link ===
    // Speed and duplex are the PHY's to agree on with the other end. It
    // takes seconds on a real cable: noteLink reports it.
    if (gen == .pci) {
        mmioWrite(REG_CTRL, CTRL_SLU | CTRL_ASDE | CTRL_FD);
    } else {
        mmioChange(REG_CTRL, CTRL_FRCSPD | CTRL_FRCDPX, CTRL_SLU);
    }
    noteLink();

    @atomicStore(bool, &initialized, true, .release);
    if (irq_driven) mmioWrite(REG_IMS, CAUSES);
}

pub fn isReady() bool {
    return initialized;
}

pub fn getMac() [6]u8 {
    return mac;
}

pub fn name() []const u8 {
    return if (gen == .pci) "e1000" else "e1000e";
}

/// Transmit a single Ethernet frame. The driver holds a per-descriptor
/// 2 KB buffer so the caller can free `data` immediately on return.
/// Spins briefly waiting for a descriptor to be free; gives up after a
/// generous bound rather than blocking the kernel forever (TX stalls
/// usually mean the ring is genuinely backed up — caller's problem).
pub fn send(data: []const u8) bool {
    if (data.len == 0 or data.len > BUF_SIZE) return false;

    // IrqSave: the IRQ handler may also call into send (ARP reply, TCP ACK).
    // Without disabling IF here, the same-CPU IRQ would deadlock on tx_lock.
    const flags = tx_lock.acquireIrqSave();
    defer tx_lock.releaseIrqRestore(flags);
    if (!initialized) return false;
    // Without a link nothing leaves the ring, and it fills up.
    if (link() == 0) return false;
    const idx = tx_next;
    // Wall budget, not iterations — and a SMALL one: this wait runs with
    // IRQs off (tx_lock IrqSave above), so the budget IS the cli-hold
    // bound, and the poll target is a WB-cached DMA descriptor (~4-6
    // cycles/read, no VM exit anywhere) — the old 1M iterations were
    // ~2 ms of wall time on every host. 2 ms keeps that and stays under
    // the 5 ms cli-hold warning threshold; 100 ms here would stall the
    // LAPIC timer and scheduler on this CPU for 20x the classifier
    // limit whenever the NIC wedges (review 2026-08-25).
    var d = Deadline.us(2000, "e1000 tx slot dd");
    while ((tx_descs[idx].sta & TXD_STAT_DD) == 0 and d.live()) {}
    if ((tx_descs[idx].sta & TXD_STAT_DD) == 0) {
        debug.klog("[e1000] tx ring stuck at idx={d}\n", .{idx});
        return false;
    }

    const buf: [*]volatile u8 = @ptrFromInt(paging.physToVirt(memory.tx_bufs + idx * BUF_SIZE));
    @memcpy(buf[0..data.len], data);

    tx_descs[idx].length = @intCast(data.len);
    tx_descs[idx].cmd = TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS;
    // Clearing DD tells the hardware "this descriptor is mine again";
    // it sets DD again once the packet is on the wire.
    tx_descs[idx].sta = 0;

    tx_next = (idx + 1) % NUM_TX_DESC;
    mmioWrite(REG_TDT, tx_next);
    return true;
}

/// Return one received frame, or null if nothing pending. Caller must
/// invoke rxRelease() after consuming the slice — that hands the
/// descriptor back to hardware. The returned slice is only valid until
/// rxRelease() is called.
pub fn recv() ?[]volatile u8 {
    if (!initialized) return null;
    // IRQ-driven mode: the interrupt handler exclusively owns the RX ring.
    // net.poll() still calls into here from syscall context, but should
    // see "nothing pending" — returning null lets the loop exit cleanly.
    if (irq_driven) return null;
    const flags = rx_lock.acquireIrqSave();
    defer rx_lock.releaseIrqRestore(flags);
    const next = (rx_tail + 1) % NUM_RX_DESC;
    if ((rx_descs[next].status & RXD_STAT_DD) == 0) return null;

    pending_rx_idx = next;
    pending_rx_active = true;
    return rxFrame(next);
}

/// Hand the descriptor returned by recv() back to hardware. No-op if
/// recv() returned null since.
pub fn rxRelease() void {
    if (irq_driven) return;
    const flags = rx_lock.acquireIrqSave();
    defer rx_lock.releaseIrqRestore(flags);
    if (!pending_rx_active) return;
    rx_descs[pending_rx_idx].status = 0;
    rx_descs[pending_rx_idx].length = 0;
    rx_tail = pending_rx_idx;
    mmioWrite(REG_RDT, rx_tail);
    pending_rx_active = false;
}
