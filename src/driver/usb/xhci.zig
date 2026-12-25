const pci = @import("../bus/pci.zig");
const paging = @import("../../mm/paging.zig");
const pmm = @import("../../mm/pmm.zig");
const Phys = @import("../../util/addr.zig").Phys;
const debug = @import("../../debug/debug.zig");
const process = @import("../../proc/process.zig");
const keyboard = @import("../input/keyboard.zig");
const mouse = @import("../input/mouse.zig");
const msix = @import("../../irq/msix.zig");
const Deadline = @import("../../util/deadline.zig").Deadline;
const iommu = @import("../iommu.zig");
const hid_report = @import("hid_report.zig");

// PCI BDF captured at init for per-device-attach iommu.dmaMap calls.
var pci_bus: u8 = 0;
var pci_dev: u8 = 0;
var pci_func: u8 = 0;

/// The six BAR registers (config 0x10..0x27), snapshotted at init. S3
/// (suspend-to-RAM) powers the controller down and zeroes its BAR addresses +
/// clears the command register; the firmware doesn't re-program device BARs on
/// resume. resumeFromS3 writes these back before re-enabling the device — same
/// fix as virtio_gpu. Without it every MMIO read returns 0 and the controller
/// looks dead.
var saved_bars: [6]u32 = .{ 0, 0, 0, 0, 0, 0 };
var saved_pci_valid: bool = false;

// --- xHCI TRB Types ---
const TRB_NORMAL = 1;
const TRB_SETUP = 2;
const TRB_DATA = 3;
const TRB_STATUS = 4;
const TRB_LINK = 6;
const TRB_ENABLE_SLOT = 9;
const TRB_DISABLE_SLOT = 10;
const TRB_ADDRESS_DEVICE = 11;
const TRB_CONFIGURE_EP = 12;
const TRB_EVALUATE_CTX = 13;
const TRB_RESET_EP = 14;
const TRB_STOP_EP = 15;
const TRB_NOOP = 23;
const TRB_SET_TR_DEQUEUE = 16; // Was WRONG (10 = Disable Slot!)
const TRB_EVENT_TRANSFER = 32;
const TRB_EVENT_CMD_COMPLETE = 33;
const TRB_EVENT_PORT_CHANGE = 34;

// --- xHCI USB Speed ---
const SPEED_FULL = 1;
const SPEED_LOW = 2;
const SPEED_HIGH = 3;
const SPEED_SUPER = 4;

// --- TRB structure (16 bytes) ---
const TRB = extern struct {
    param_lo: u32,
    param_hi: u32,
    status: u32,
    control: u32,
};

// --- Ring buffer ---
const RING_SIZE: u32 = 256; // Transfer ring size (1 page = 4096 bytes, no fragmentation)
const EVT_RING_SIZE: u32 = 1024; // Event ring size (4 pages)

const Ring = struct {
    trbs: [*]volatile TRB,
    phys: usize,
    enqueue: u32,
    cycle: bool,
    link_pending: bool = false, // Deferred Link TRB cycle update
};

// --- USB descriptor types ---
const DESC_DEVICE = 1;
const DESC_CONFIGURATION = 2;
const DESC_INTERFACE = 4;
const DESC_ENDPOINT = 5;
const DESC_HID = 0x21;
const DESC_HID_REPORT = 0x22;

// USB HID class
const USB_CLASS_HID = 3;
const HID_SUBCLASS_BOOT = 1;
const HID_PROTOCOL_KEYBOARD = 1;
const HID_PROTOCOL_MOUSE = 2;

// USB Mass Storage class
const USB_CLASS_MSC = 8;
const MSC_SUBCLASS_SCSI = 6;
const MSC_PROTOCOL_BOT = 0x50; // Bulk-Only Transport
const MSC_PROTOCOL_UAS = 0x62; // USB Attached SCSI

// UAS descriptors + pipe roles (UAS spec §4). Each UAS bulk endpoint is
// followed by a Pipe Usage Descriptor binding it to one of four logical
// pipes; on SuperSpeed a SuperSpeed Endpoint Companion descriptor carries
// bMaxStreams (the number of streams = 2^bMaxStreams).
const DESC_PIPE_USAGE = 0x24; // class-specific endpoint descriptor
const DESC_SS_EP_COMPANION = 0x30; // SuperSpeed endpoint companion
const UAS_PIPE_COMMAND = 1; // bulk OUT — Command IUs
const UAS_PIPE_STATUS = 2; // bulk IN  — Status/Sense IUs (streamed)
const UAS_PIPE_DATA_IN = 3; // bulk IN  — read data (streamed)
const UAS_PIPE_DATA_OUT = 4; // bulk OUT — write data (streamed)

// xHCI Streams (Slice U2). The serialized first cut uses a single stream
// (id 1). MaxPStreams=1 in the endpoint context gives a 2^(1+1)=4-entry
// Primary Stream Array; LSA=1 makes it linear (stream id directly indexes
// the array). Each used entry is a Stream Context of type Primary Ring.
const UAS_STREAM_ID: u16 = 1;
const EP_MAXPSTREAMS_1: u32 = 1; // -> 4-entry primary stream array
const SCT_PRIMARY_RING: u32 = 1; // Stream Context Type = primary transfer ring

// UAS Information Unit IDs (UAS spec §4.1) — sent/received on the pipes.
const UAS_IU_COMMAND = 0x01; // host -> device, command pipe
const UAS_IU_SENSE = 0x03; // device -> host, status pipe (final status)
const UAS_IU_RESPONSE = 0x04; // device -> host, status pipe (task-mgmt resp)
const UAS_IU_READ_READY = 0x06; // device -> host, status pipe (ready to send)
const UAS_IU_WRITE_READY = 0x07; // device -> host, status pipe (ready to recv)

// Buffer offsets within the UAS data_phys page (U3). Command IU and the
// Sense IU are kept apart from the data staging area so a single page backs
// all three for a one-sector transfer.
const UAS_CMD_IU_OFF: usize = 0; // Command IU (32 B)
const UAS_DATA_OFF: usize = 512; // data staging (<= 512 B / sector)
const UAS_STATUS_IU_OFF: usize = 3072; // Sense/Ready IU (64 B)

/// What run-uefi-ext2-iommu-uas.sh writes at LBA 0 of the image it creates.
/// The boot-time write test runs on a disk that starts with it and no other.
const UAS_TEST_SIGNATURE = "ZIGOS-UAS-DISK-SECTOR0\n";

// USB request types
const REQ_GET_DESCRIPTOR = 6;
const REQ_SET_CONFIGURATION = 9;
const REQ_SET_PROTOCOL = 0x0B;
const REQ_SET_IDLE = 0x0A;

// Context size (32 bytes when CSZ=0)
const CTX_SIZE: u32 = 32;
const MAX_DEVICES: u8 = 8;

// Per-device state. A USB device with several HID interfaces has an entry for
// each: they share the slot and differ in ep_dci.
const NUM_INTR_TRBS: u32 = 127; // Half of usable ring (255/2)

const DeviceSlot = struct {
    slot_id: u8 = 0,
    port: u8 = 0,
    speed: u8 = 0,
    active: bool = false,
    is_keyboard: bool = false,
    is_mouse: bool = false, // any pointer
    is_msc: bool = false, // Mass Storage Class
    dev_ctx_phys: usize = 0,
    tr_ring: ?Ring = null, // Interrupt IN ring (HID) or Bulk IN ring (MSC)
    ep_dci: u8 = 0, // IN endpoint DCI
    data_phys: usize = 0, // Per-device data buffer page
    // HID-specific
    pointer: ?hid_report.Pointer = null, // report layout; null = boot protocol
    report_len: u16 = 8, // what each queued transfer has room for
    prev_keys: [6]u8 = [_]u8{0} ** 6, // keys down in the last keyboard report
    halted: bool = false, // the endpoint stopped on an error; see recoverHid
    errors: u8 = 0, // in a row
    // MSC-specific
    bulk_out_ring: ?Ring = null,
    bulk_out_dci: u8 = 0,
    msc_tag: u32 = 1, // CBW tag counter
    msc_block_size: u32 = 512,
    msc_block_count: u32 = 0,
    msc_max_packet: u16 = 512,
};

var devices: [MAX_DEVICES]DeviceSlot = [_]DeviceSlot{.{}} ** MAX_DEVICES;

// Single detected UAS device. UAS keeps its own state (4 logical pipes +
// stream count) separate from the BOT DeviceSlot path: a UAS device is NOT
// added to devices[] (it isn't HID and its bulk endpoints are streamed, so
// pollHID / mscScsiCommand must not touch it). Filled by enumerateDevice
// (Slice U1 = detection); the stream endpoints + transport land in U2/U3.
const UasInfo = struct {
    present: bool = false,
    slot_id: u8 = 0,
    port: u8 = 0,
    speed: u8 = 0,
    dev_ctx_phys: usize = 0,
    alt: u8 = 0, // UAS alternate interface setting
    cmd_ep: u8 = 0, // bulk OUT — command pipe (no streams)
    cmd_mp: u16 = 0,
    status_ep: u8 = 0, // bulk IN — status pipe (streamed)
    status_mp: u16 = 0,
    in_ep: u8 = 0, // bulk IN — data-in pipe (streamed)
    in_mp: u16 = 0,
    out_ep: u8 = 0, // bulk OUT — data-out pipe (streamed)
    out_mp: u16 = 0,
    max_streams: u8 = 0, // 2^bMaxStreams from the SS companion (0 = no streams)
    // U2: endpoint configuration (filled by setupUasStreams).
    configured: bool = false,
    cmd_dci: u8 = 0,
    status_dci: u8 = 0,
    in_dci: u8 = 0,
    out_dci: u8 = 0,
    cmd_ring: ?Ring = null, // command pipe — no streams
    status_ring: ?Ring = null, // status pipe — stream 1
    in_ring: ?Ring = null, // data-in pipe — stream 1
    out_ring: ?Ring = null, // data-out pipe — stream 1
    status_sca: usize = 0, // status Primary Stream Array (phys)
    in_sca: usize = 0, // data-in Primary Stream Array (phys)
    out_sca: usize = 0, // data-out Primary Stream Array (phys)
    data_phys: usize = 0, // IU + data DMA staging buffer
    // U3: SCSI geometry from READ CAPACITY.
    block_size: u32 = 512,
    block_count: u32 = 0,
};
var uas_dev: UasInfo = .{};
// Serializes the UAS transport (Command IU + data + Status IU share one
// data_phys staging page + the stream rings + the global event ring).
var uas_lock: SpinLock = .{};

// Per-device lock for the MSC bulk-transport path. mscScsiCommand shares
// dev.data_phys (CBW, CSW and data staging) + the device's bulk in/out rings,
// AND the global event ring with pollHID — two CPUs reading from a USB MSC
// disk via syscall would race on all three. pollHID itself is BSP-only so
// the IRQ producer side is safe; this lock just serializes consumers.
const SpinLock = @import("../../proc/spinlock.zig").SpinLock;
var msc_locks: [MAX_DEVICES]SpinLock = [_]SpinLock{.{}} ** MAX_DEVICES;
var device_count: u8 = 0;

// Separate ring storage — avoids Zig optional pointer semantics issues
var hid_rings: [MAX_DEVICES]Ring = undefined;
var hid_ring_active: [MAX_DEVICES]bool = [_]bool{false} ** MAX_DEVICES;

// Event ring dequeue tracking
pub var evt_dequeue: u32 = 0;
var evt_cycle: bool = true;

// Scratchpad for control transfers (one page)
var scratch_phys: usize = 0;

// --- Controller state ---
var mmio_base: usize = 0;
var op_base: usize = 0;
var rt_base: usize = 0;
var db_base: usize = 0;
var max_ports: u8 = 0;
var max_slots: u8 = 0;

var cmd_ring: Ring = undefined;
var evt_ring: Ring = undefined;
var dcbaa_phys: usize = 0;
var erst_phys: usize = 0;

var initialized: bool = false;
var enumeration_done: bool = false; // Set after all ports enumerated

// MSI-X / IRQ-driven completion state. When `use_msix` is true,
// `waitForEvent` blocks on `sti; hlt` instead of a busy-poll — woken by
// either the xHCI MSI-X handler or the LAPIC tick. Same shape as
// virtio_gpu's MSI-X plumbing.
var use_msix: bool = false;
/// Gate the sti+hlt path. Flips true after MSI-X is armed AND we're
/// post-Phase-5 sti. xhci.init() is called from Phase 6 so by the time
/// MSI-X arms successfully, both conditions hold and we set this immediately.
pub var msix_safe_to_use: bool = false;
pub var xhci_irq_count: u64 = 0;

/// True while a sendCommand/mscScsiCommand is mid-flight waiting for its
/// event. pollHID checks this at entry and bails — otherwise the timer-
/// driven HID drain would steal CMD_COMPLETE / MSC TRANSFER events from
/// waitForEvent and leave the caller spinning until timeout. Set BEFORE
/// the doorbell that triggers the awaited event so the timer-IRQ window
/// between doorbell and waitForEvent doesn't expose a race.
var event_drain_locked: bool = false;

/// MSI-X handler. Bumps the counter (commands are drained by waitForEvent's
/// next loop after `hlt` returns), then drains the event ring INLINE — right
/// here in IRQ context (Inc 2c).
///
/// Inc 2b deferred the drain to ksoftirqd (raise .hid → schedule → drain),
/// a pattern adopted from NVMe where inline reaping measured 18 ms under
/// load and earned the hop. HID never did: a drain is a handful of 16-byte
/// TRBs routed to the input queue — microseconds — and the scheduling hop
/// it bought was pure input-latency tax. Under host-pause storms the tax
/// compounds: ksoftirqd must win the BSP through cli'd sched_lock spin
/// windows, so each input event risks stacking 10-40 ms scheduler waits the
/// old inline-in-IRQ0 path never had (user-felt as sluggish dragging/typing,
/// 2026-06-10). Inline-in-IRQ is also the PROVEN configuration — pollHID ran
/// in IRQ0's IF=0 context its whole life before Inc 2b, wakes included
/// (reapCq established the same precedent on the NVMe side).
///
/// This MSI-X is BSP-directed (msix.allocVector dest=0, never retargeted),
/// so pollHID's assertBSP holds. If a command/MSC wait owns the ring,
/// pollHID self-bails via event_drain_locked exactly as before (the event
/// then surfaces via waitForEvent's own drain or the 10 Hz backstop — the
/// same worst case the softirq path had). dynirq_preempt_pending is still
/// set so the DynIrqStub epilogue dispatches whatever pollHID's wakes made
/// runnable (desktop) without waiting for the next tick. The .hid softirq
/// machinery stays for the two non-IRQ callers: the 10 Hz lost-IRQ backstop
/// and pollHID's own budget-overflow re-raise.
fn xhciIrqHandler() callconv(.c) void {
    const t0 = @import("../../debug/perf.zig").rdtsc();
    defer @import("../../debug/ftrace.zig").markSince(.input, t0);
    xhci_irq_count +%= 1;
    // Close the typematic gate BEFORE draining: events are in the ring but
    // key_state is stale until pollHID processes them. With the inline
    // drain this window is microseconds, but the gate still matters for
    // the event_drain_locked bail and the budget-overflow path, where the
    // drain genuinely defers. pollHID reopens the gate once the ring is
    // provably drained.
    @atomicStore(bool, &keyboard.ext_events_pending, true, .release);
    pollHID();
    @import("../../cpu/smp.zig").myCpu().dynirq_preempt_pending = true;
}

// --- MMIO register helpers ---
inline fn readReg(addr: usize) u32 {
    return @as(*volatile u32, @ptrFromInt(addr)).*;
}

inline fn writeReg(addr: usize, val: u32) void {
    @as(*volatile u32, @ptrFromInt(addr)).* = val;
}

inline fn readReg64(addr: usize) u64 {
    const lo = readReg(addr);
    const hi = readReg(addr + 4);
    return @as(u64, hi) << 32 | @as(u64, lo);
}

inline fn writeReg64(addr: usize, val: u64) void {
    writeReg(addr, @truncate(val));
    writeReg(addr + 4, @truncate(val >> 32));
}

// --- Operational register offsets ---
const USBCMD = 0x00;
const USBSTS = 0x04;
const PAGESIZE = 0x08;
const DNCTRL = 0x14;
const CRCR = 0x18;
const DCBAAP = 0x30;
const CONFIG = 0x38;
const PORTSC_BASE = 0x400;

// USBCMD bits
const CMD_RS = 1 << 0; // Run/Stop
const CMD_HCRST = 1 << 1; // Host Controller Reset
const CMD_INTE = 1 << 2; // Interrupter Enable

// USBSTS bits
const STS_HCH = 1 << 0; // HCHalted
const STS_CNR = 1 << 11; // Controller Not Ready
const STS_EINT = 1 << 3; // Event Interrupt

// PORTSC bits
const PORTSC_CCS = 1 << 0; // Current Connect Status
const PORTSC_PED = 1 << 1; // Port Enabled
const PORTSC_PR = 1 << 4; // Port Reset
const PORTSC_PLS_MASK: u32 = 0xF << 5; // Port Link State
const PORTSC_PP = 1 << 9; // Port Power
const PORTSC_SPEED_MASK: u32 = 0xF << 10; // Port Speed
const PORTSC_CSC = 1 << 17; // Connect Status Change
const PORTSC_PRC = 1 << 21; // Port Reset Change

fn portscAddr(port: u8) usize {
    return op_base + PORTSC_BASE + @as(usize, port) * 0x10;
}

/// HCCPARAMS1.AC64: the controller's pointers are 64 bits wide. Without it
/// every frame it is told about has to sit below 4 GiB.
var addr64: bool = false;

/// Frames the controller will be given the address of.
fn dmaFrames(count: u32) ?pmm.Phys {
    return pmm.allocForDevice(count, addr64);
}

// --- Ring buffer management ---

fn initRing() ?Ring {
    // Allocate one page for command/event rings
    const phys = (dmaFrames(1) orelse return null).raw();
    const ptr: [*]u8 = @ptrFromInt(paging.physToVirt(phys));
    @memset(ptr[0..4096], 0);

    return .{
        .trbs = @ptrFromInt(paging.physToVirt(phys)),
        .phys = phys,
        .enqueue = 0,
        .cycle = true,
    };
}

fn initTransferRing() ?Ring {
    // 1 page = 256 TRBs (255 usable + Link TRB) — guaranteed contiguous physical memory
    const phys = (dmaFrames(1) orelse return null).raw();
    const trbs: [*]volatile TRB = @ptrFromInt(paging.physToVirt(phys));
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(phys)))[0..4096], 0);

    // Link TRB at last position: TC is bit 1 (NOT bit 5 which is IOC!)
    trbs[RING_SIZE - 1] = TRB{
        .param_lo = @truncate(phys),
        .param_hi = @truncate(phys >> 32),
        .status = 0,
        .control = (TRB_LINK << 10) | (1 << 1) | 1, // Type=Link, TC=1(bit1), Cycle=1
    };

    return .{
        .trbs = trbs,
        .phys = phys,
        .enqueue = 0,
        .cycle = true,
    };
}

fn ringEnqueue(ring: *Ring, trb: TRB) void {
    if (ring.enqueue >= RING_SIZE - 1) return; // At Link TRB position

    // Write TRB data fields first, then control (with cycle) after sfence
    ring.trbs[ring.enqueue].param_lo = trb.param_lo;
    ring.trbs[ring.enqueue].param_hi = trb.param_hi;
    ring.trbs[ring.enqueue].status = trb.status;
    asm volatile ("sfence" ::: .{ .memory = true });
    ring.trbs[ring.enqueue].control = (trb.control & ~@as(u32, 1)) |
        (if (ring.cycle) @as(u32, 1) else @as(u32, 0));

    ring.enqueue += 1;

    // When we reach the Link TRB position, update it and wrap
    if (ring.enqueue >= RING_SIZE - 1) {
        // Write Link TRB with current cycle, TC=bit1. The address goes in
        // here too: initRing and the S3 resume leave the command ring zeroed,
        // and a Link TRB with no address sends the controller to physical 0.
        ring.trbs[RING_SIZE - 1].param_lo = @truncate(ring.phys);
        ring.trbs[RING_SIZE - 1].param_hi = @truncate(ring.phys >> 32);
        ring.trbs[RING_SIZE - 1].status = 0;
        asm volatile ("sfence" ::: .{ .memory = true });
        ring.trbs[RING_SIZE - 1].control = (TRB_LINK << 10) | (1 << 1) | // TC=bit1
            (if (ring.cycle) @as(u32, 1) else @as(u32, 0));
        ring.enqueue = 0;
        ring.cycle = !ring.cycle;
    }
}

fn ringDoorbell(slot: u8, target: u8) void {
    // Memory barrier: ensure all TRB/ring writes are visible before doorbell
    asm volatile ("mfence" ::: .{ .memory = true });
    const db_addr = db_base + @as(usize, slot) * 4;
    writeReg(db_addr, @as(u32, target));
}

/// Doorbell for a stream-enabled endpoint. The DB Target (bits 7:0) is the
/// DCI; the Stream ID rides in bits 31:16. (ringDoorbell rings stream 0,
/// which is correct for non-streamed endpoints.)
fn ringDoorbellStream(slot: u8, dci: u8, stream_id: u16) void {
    asm volatile ("mfence" ::: .{ .memory = true });
    const db_addr = db_base + @as(usize, slot) * 4;
    writeReg(db_addr, @as(u32, dci) | (@as(u32, stream_id) << 16));
}

// --- Controller initialization ---

pub fn init() bool {
    debug.klog("[xhci] Scanning for xHCI controller...\n", .{});

    // Find xHCI device: class=0x0C (Serial Bus), subclass=0x03 (USB), prog_if=0x30 (xHCI)
    const dev = pci.findByClass(0x0C, 0x03, 0x30) orelse {
        debug.klog("[xhci] No xHCI controller found\n", .{});
        return false;
    };

    debug.klog("[xhci] Found at bus={d} dev={d} func={d} vendor=0x{x} device=0x{x}\n", .{
        dev.bus, dev.dev, dev.func, dev.vendor_id, dev.device_id,
    });
    debug.klog("[xhci] BAR0=0x{x} IRQ={d}\n", .{ dev.bars[0], dev.irq_line });

    // Get BAR size
    const bar_size = pci.getBarSize(dev, 0);
    debug.klog("[xhci] BAR0 size={d} bytes\n", .{bar_size});

    if (dev.bars[0] == 0) {
        debug.klog("[xhci] BAR0 is zero, cannot map\n", .{});
        return false;
    }

    // Bus master + MEM/IO + INTx-disable (xHCI uses MSI-X for event ring).
    var bind = pci.bindDevice(dev);
    defer bind.deinit();
    pci_bus = dev.bus;
    pci_dev = dev.dev;
    pci_func = dev.func;

    // IOMMU Phase 3: flip onto own SL page table before any DMA setup.
    // The xHCI controller starts DMA on USBCMD.RS below — everything it
    // touches between here and that point must be dmaMap'd. Plus every
    // per-device structure allocated during enumeration.
    _ = iommu.enableIsolation(dev.bus, dev.dev, dev.func);

    // Map MMIO region. mmio_base stores the physmap-translated VA so
    // `mmio_base + off` is directly dereferenceable; hardware never sees
    // this value, only CPU register reads/writes.
    const map_size = if (bar_size > 0) bar_size else 0x10000; // Default 64KB
    paging.mapMMIO(dev.bars[0], map_size);
    mmio_base = paging.physToVirt(@intCast(dev.bars[0]));

    // Read capability registers
    const caplength: u8 = @truncate(readReg(mmio_base));
    const hciversion: u16 = @truncate(readReg(mmio_base) >> 16);
    const hcsparams1 = readReg(mmio_base + 0x04);
    const hccparams1 = readReg(mmio_base + 0x10);
    const dboff = readReg(mmio_base + 0x14);
    const rtsoff = readReg(mmio_base + 0x18);

    max_slots = @truncate(hcsparams1);
    max_ports = @truncate(hcsparams1 >> 24);
    const max_intrs: u16 = @truncate(hcsparams1 >> 8);

    op_base = mmio_base + caplength;
    rt_base = mmio_base + rtsoff;
    db_base = mmio_base + dboff;

    const ac64 = (hccparams1 & 1) != 0;
    addr64 = ac64;
    const csz = (hccparams1 & (1 << 2)) != 0;

    debug.klog("[xhci] Version {d}.{d}, MaxPorts={d}, MaxSlots={d}, MaxIntrs={d}\n", .{
        hciversion >> 8, hciversion & 0xFF, max_ports, max_slots, max_intrs,
    });
    debug.klog("[xhci] AC64={d} CSZ={d} OpBase=0x{x}\n", .{ @as(u8, if (ac64) 1 else 0), @as(u8, if (csz) 1 else 0), op_base });

    // --- BIOS handoff (USBLEGSUP) ---
    //
    // Real-HW BIOSes commonly own the xHCI controller for PS/2 emulation
    // (BIOS reads USB-keyboard scancodes and mirrors them through 0x60/0x64).
    // Without this handoff, BIOS keeps owning the controller, every USB
    // transfer fires an SMI (5-50ms latency hit each), and on some chipsets
    // the BIOS reclaims the controller out from under us minutes later.
    //
    // Walk the extended-capability linked list. xECP is hccparams1[31:16]
    // expressed in 32-bit dwords from MMIO base. Cap ID 1 = USBLEGSUP.
    // QEMU has no such cap (BIOS doesn't pre-own); on QEMU this loop is
    // a no-op or terminates immediately.
    const xecp_off_dwords: u32 = (hccparams1 >> 16) & 0xFFFF;
    if (xecp_off_dwords != 0) {
        var cap_addr = mmio_base + @as(usize, xecp_off_dwords) * 4;
        var hops: u32 = 0;
        while (hops < 64) : (hops += 1) {
            const cap = readReg(cap_addr);
            const cap_id: u8 = @truncate(cap & 0xFF);
            const next_off: u8 = @truncate((cap >> 8) & 0xFF);
            if (cap_id == 1) {
                // USBLEGSUP at +0:  bit 16 = BIOS Owned, bit 24 = OS Owned
                // USBLEGCTLSTS at +4: SMI enables (low 16) + status (high 16, RW1C)
                if (cap & (1 << 16) != 0) {
                    debug.klog("[xhci] BIOS owns controller — requesting handoff\n", .{});
                    writeReg(cap_addr, cap | (1 << 24));
                    var d_ho = Deadline.ms(1000, "xhci bios handoff");
                    while (d_ho.live()) {
                        if (readReg(cap_addr) & (1 << 16) == 0) break;
                    }
                    if (readReg(cap_addr) & (1 << 16) != 0) {
                        // BIOS refused to release. Force-clear per xHCI
                        // spec section 4.22.1: write OS-Owned, leave
                        // BIOS-Owned 0. Some buggy BIOSes wedge here.
                        debug.klog("[xhci] BIOS handoff TIMEOUT — forcing\n", .{});
                        writeReg(cap_addr, 1 << 24);
                    } else {
                        debug.klog("[xhci] BIOS handoff OK\n", .{});
                    }
                }
                // Disable SMI generation + ack any pending SMI status.
                // Low 16 bits → write 0 (clear enables); high 16 bits → write 1
                // to clear (RW1C). 0xE0000000 hits the three RW1C status
                // bits the spec defines (HSE, OS_OWNERSHIP_CHANGE, PCICOMMAND).
                writeReg(cap_addr + 4, 0xE0000000);
            }
            if (next_off == 0) break;
            cap_addr += @as(usize, next_off) * 4;
        }
    }

    // --- Reset controller ---
    // Stop first
    var cmd = readReg(op_base + USBCMD);
    cmd &= ~@as(u32, CMD_RS);
    writeReg(op_base + USBCMD, cmd);

    // Wait for halted (spec: HCH within 16 ms of RS clearing)
    var d_halt = Deadline.ms(50, "xhci halt");
    while (d_halt.live()) {
        if (readReg(op_base + USBSTS) & STS_HCH != 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_HCH == 0) {
        debug.klog("[xhci] Timeout waiting for halt\n", .{});
        return false;
    }

    // Reset (HCRST). Real HW chipsets sometimes need a second attempt —
    // Intel xhci specifically can ignore the first HCRST if the controller
    // was mid-state when stopped. Retry once if the first try doesn't
    // self-clear within ~100ms.
    var reset_attempts: u32 = 0;
    while (reset_attempts < 2) : (reset_attempts += 1) {
        writeReg(op_base + USBCMD, CMD_HCRST);
        var d_rst = Deadline.ms(200, "xhci hcrst clear");
        while (d_rst.live()) {
            if (readReg(op_base + USBCMD) & CMD_HCRST == 0) break;
        }
        if (readReg(op_base + USBCMD) & CMD_HCRST == 0) break;
        debug.klog("[xhci] HCRST attempt {d} didn't clear, retrying\n", .{reset_attempts + 1});
    }
    if (reset_attempts >= 2) {
        debug.klog("[xhci] Timeout waiting for reset (after retry)\n", .{});
        return false;
    }

    // Wait for CNR to clear
    var d_cnr = Deadline.ms(500, "xhci cnr clear");
    while (d_cnr.live()) {
        if (readReg(op_base + USBSTS) & STS_CNR == 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_CNR != 0) {
        debug.klog("[xhci] Timeout waiting for CNR clear\n", .{});
        return false;
    }
    debug.klog("[xhci] Controller reset OK\n", .{});

    // --- Set max slots ---
    writeReg(op_base + CONFIG, max_slots);

    // --- Allocate DCBAA ---
    // (max_slots + 1) * 8 bytes, must be 64-byte aligned. One page is fine.
    const dcbaa_page = (dmaFrames(1) orelse {
        debug.klog("[xhci] Failed to allocate DCBAA\n", .{});
        return false;
    }).raw();
    dcbaa_phys = dcbaa_page;
    const dcbaa_ptr: [*]u8 = @ptrFromInt(paging.physToVirt(dcbaa_page));
    @memset(dcbaa_ptr[0..4096], 0);
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, dcbaa_phys, 4096, .{});
    writeReg64(op_base + DCBAAP, dcbaa_phys);
    debug.klog("[xhci] DCBAA at 0x{x}\n", .{dcbaa_phys});

    // --- Allocate Command Ring ---
    cmd_ring = initRing() orelse {
        debug.klog("[xhci] Failed to allocate command ring\n", .{});
        return false;
    };
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, cmd_ring.phys, 4096, .{});
    // Write CRCR: physical address | cycle bit
    writeReg64(op_base + CRCR, cmd_ring.phys | 1);
    debug.klog("[xhci] Command ring at 0x{x}\n", .{cmd_ring.phys});

    // --- Allocate Event Ring (4 contiguous pages = 1024 TRBs) ---
    const evt_phys = (dmaFrames(4) orelse return false).raw();
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(evt_phys)))[0..4096 * 4], 0);
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, evt_phys, 4096 * 4, .{});
    evt_ring = .{
        .trbs = @ptrFromInt(paging.physToVirt(evt_phys)),
        .phys = evt_phys,
        .enqueue = 0,
        .cycle = true,
    };
    debug.klog("[xhci] Event ring at 0x{x} (4 pages)\n", .{evt_phys});

    // --- Set up Event Ring Segment Table ---
    // ERST: one entry = {base_addr_lo, base_addr_hi, ring_size, reserved}
    const erst_page = (dmaFrames(1) orelse {
        debug.klog("[xhci] Failed to allocate ERST\n", .{});
        return false;
    }).raw();
    erst_phys = erst_page;
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, erst_phys, 4096, .{});
    const erst: [*]volatile u32 = @ptrFromInt(paging.physToVirt(erst_page));
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(erst_page)))[0..4096], 0);
    erst[0] = @truncate(evt_ring.phys); // Base address low
    erst[1] = @truncate(evt_ring.phys >> 32); // Base address high
    erst[2] = EVT_RING_SIZE; // Ring segment size (1024 entries)
    erst[3] = 0; // Reserved

    // Interrupter 0 registers (runtime base + 0x20 + interrupter*32)
    const ir0_base = rt_base + 0x20;
    // Set ERSTSZ (Event Ring Segment Table Size)
    writeReg(ir0_base + 0x08, 1); // One segment
    // Set ERDP (Event Ring Dequeue Pointer)
    writeReg64(ir0_base + 0x18, evt_ring.phys);
    // Set ERSTBA (Event Ring Segment Table Base Address)
    writeReg64(ir0_base + 0x10, erst_phys);

    // Arm MSI-X (table entry 0 → interrupter 0) BEFORE IMAN.IE and
    // USBCMD.INTE, the order Linux uses. QEMU's xHCI marks a vector in use
    // only when those registers are written with MSI-X already enabled;
    // armed afterwards, every interrupt is silently dropped. A failed arm
    // leaves us on the busy-poll path. init() runs after the global sti, so
    // the sti+hlt waits are safe from here on.
    if (msix.armOne(dev, 0, xhciIrqHandler)) |armed| {
        use_msix = true;
        msix_safe_to_use = true;
        debug.klog("[xhci] MSI-X armed: IDT vec=0x{x}\n", .{armed.vector.irq_vector});
    } else {
        debug.klog("[xhci] MSI-X unavailable — busy-poll fallback\n", .{});
    }

    // Enable interrupter
    var iman = readReg(ir0_base + 0x00);
    iman |= 0x02; // IE (Interrupt Enable)
    writeReg(ir0_base + 0x00, iman);
    // Interrupt moderation: IMODI = 4000 × 250 ns = 1 ms. An isolated event
    // still interrupts immediately (the moderation counter expired long
    // ago) — only bursts coalesce. Without this every HID transfer event
    // fired its own MSI-X → raise(.hid) → wake(ksoftirqd) → two schedule
    // passes; a mouse drag is hundreds of events/s, so that chain ran
    // hundreds of times/s. 1 ms caps it at ≤1000 IRQs/s and pollHID
    // batch-drains whatever accumulated.
    writeReg(ir0_base + 0x04, 4000);

    // --- Start controller ---
    cmd = readReg(op_base + USBCMD);
    cmd |= CMD_RS | CMD_INTE;
    writeReg(op_base + USBCMD, cmd);

    // Verify running
    var d_run = Deadline.ms(50, "xhci start");
    while (d_run.live()) {
        if (readReg(op_base + USBSTS) & STS_HCH == 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_HCH != 0) {
        debug.klog("[xhci] Controller failed to start\n", .{});
        return false;
    }

    initialized = true;
    debug.klog("[xhci] Controller running!\n", .{});

    // Scan ports and enumerate connected devices
    scanAndEnumerate();
    enumeration_done = true;
    debug.klog("[xhci] Enumeration complete, {d} HID devices\n", .{device_count});

    // Snapshot the BARs for the S3 resume restore (see saved_bars). Programmed
    // by firmware before init ran and stable after enumeration.
    {
        var bi: u8 = 0;
        while (bi < 6) : (bi += 1) {
            const off: u8 = 0x10 + bi * 4;
            saved_bars[bi] = pci.configRead(pci_bus, pci_dev, pci_func, off);
        }
        saved_pci_valid = true;
    }

    bind.commit();
    return true;
}

/// Re-initialize the xHCI controller after an S3 (suspend-to-RAM) resume.
///
/// Like the virtio-gpu, the xHCI controller is a PCI device S3 powered down:
/// BARs zeroed, command register cleared, the controller reset (USBCMD / CRCR /
/// DCBAAP / ERST all lost) and the two USB HID devices (keyboard + tablet)
/// de-addressed — so keyboard *and* mouse input die. Guest RAM survived, so the
/// DCBAA, command ring, event ring and ERST frames are still allocated: we
/// restore the BARs, re-program the controller onto those surviving structures,
/// and re-enumerate the devices.
///
/// HID input is drained by pollHID() from the IRQ0 *timer tick* (not the xHCI
/// MSI-X IRQ), and the LAPIC timer is already re-armed by the time we run, so
/// input revives without re-arming the controller's now-stale MSI-X — we leave
/// use_msix=false. That also forces the enumeration's command-completion waits
/// onto the busy-poll path, which is exactly what's needed here under IF=0 (no
/// hlt, no scheduler dependency) — the same reasoning as the GPU's force-polled
/// re-init.
///
/// Called once from the S3 resume path (acpi/s3.zig) on the BSP with IF=0.
/// Best-effort: returns false (input stays dead but the system runs) on any
/// failed step rather than panicking.
///
/// Known limitation: the previous per-device contexts + transfer rings are
/// orphaned (a few frames leaked per resume) since re-enumeration allocates
/// fresh ones; S3 is rare so this is bounded. Freeing them is a later refinement.
pub fn resumeFromS3() bool {
    if (!initialized) return false; // never initialised — nothing to resume
    if (mmio_base == 0 or op_base == 0) return false;

    debug.klog("[xhci] S3 resume: re-initializing controller\n", .{});

    const dev = pci.findByClass(0x0C, 0x03, 0x30) orelse {
        debug.klog("[xhci] S3 resume: controller not found\n", .{});
        return false;
    };

    // Restore the BARs S3 zeroed (disable decode, write all six low-then-high),
    // then bindDevice re-enables Memory + Bus Master and wakes D3->D0.
    if (saved_pci_valid) {
        const cmd_before = pci.configRead16(pci_bus, pci_dev, pci_func, 0x04);
        pci.configWrite16(pci_bus, pci_dev, pci_func, 0x04, cmd_before & ~@as(u16, 0x0003));
        var bi: u8 = 0;
        while (bi < 6) : (bi += 1) {
            const off: u8 = 0x10 + bi * 4;
            pci.configWrite(pci_bus, pci_dev, pci_func, off, saved_bars[bi]);
        }
        debug.klog("[xhci] S3 resume: PCI BARs restored (cmd was 0x{X})\n", .{cmd_before});
    }
    var bind = pci.bindDevice(dev);
    defer bind.deinit();

    // MSI-X is stale post-S3; rely on the IRQ0-tick pollHID drain and force the
    // busy-poll command-wait path (we run with IF=0 here, so no hlt).
    use_msix = false;

    // --- Stop + reset the controller (same sequence as init) ---
    var cmd = readReg(op_base + USBCMD);
    cmd &= ~@as(u32, CMD_RS);
    writeReg(op_base + USBCMD, cmd);
    var d_halt = Deadline.ms(50, "xhci s3 halt");
    while (d_halt.live()) {
        if (readReg(op_base + USBSTS) & STS_HCH != 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_HCH == 0) {
        debug.klog("[xhci] S3 resume: halt timeout\n", .{});
        return false;
    }
    writeReg(op_base + USBCMD, CMD_HCRST);
    var d_rst = Deadline.ms(200, "xhci s3 hcrst clear");
    while (d_rst.live()) {
        if (readReg(op_base + USBCMD) & CMD_HCRST == 0) break;
    }
    var d_cnr = Deadline.ms(500, "xhci s3 cnr clear");
    while (d_cnr.live()) {
        if (readReg(op_base + USBSTS) & STS_CNR == 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_CNR != 0) {
        debug.klog("[xhci] S3 resume: CNR timeout\n", .{});
        return false;
    }

    // --- Re-program the controller onto the SURVIVING structures ---
    writeReg(op_base + CONFIG, max_slots);

    // DCBAA: re-zero (every slot is invalid after reset) and re-point.
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(dcbaa_phys)))[0..4096], 0);
    writeReg64(op_base + DCBAAP, dcbaa_phys);

    // Command ring: re-zero, reset enqueue/cycle, re-point CRCR.
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(cmd_ring.phys)))[0..4096], 0);
    cmd_ring.enqueue = 0;
    cmd_ring.cycle = true;
    cmd_ring.link_pending = false;
    writeReg64(op_base + CRCR, cmd_ring.phys | 1);

    // Event ring (4 pages) + ERST: re-zero, reset, re-point.
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(evt_ring.phys)))[0 .. 4096 * 4], 0);
    evt_ring.enqueue = 0;
    evt_ring.cycle = true;
    evt_dequeue = 0;
    evt_cycle = true;
    const erst: [*]volatile u32 = @ptrFromInt(paging.physToVirt(erst_phys));
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(erst_phys)))[0..4096], 0);
    erst[0] = @truncate(evt_ring.phys);
    erst[1] = @truncate(evt_ring.phys >> 32);
    erst[2] = EVT_RING_SIZE;
    erst[3] = 0;
    const ir0_base = rt_base + 0x20;
    writeReg(ir0_base + 0x08, 1); // ERSTSZ = one segment
    writeReg64(ir0_base + 0x18, evt_ring.phys); // ERDP
    writeReg64(ir0_base + 0x10, erst_phys); // ERSTBA
    var iman = readReg(ir0_base + 0x00);
    iman |= 0x02; // IE
    writeReg(ir0_base + 0x00, iman);
    writeReg(ir0_base + 0x04, 4000); // IMODI = 1 ms moderation (see init)

    // --- Start the controller ---
    cmd = readReg(op_base + USBCMD);
    cmd |= CMD_RS | CMD_INTE;
    writeReg(op_base + USBCMD, cmd);
    var d_run = Deadline.ms(50, "xhci s3 start");
    while (d_run.live()) {
        if (readReg(op_base + USBSTS) & STS_HCH == 0) break;
    }
    if (readReg(op_base + USBSTS) & STS_HCH != 0) {
        debug.klog("[xhci] S3 resume: controller failed to start\n", .{});
        return false;
    }

    // --- Reset device tracking so re-enumeration starts clean. The controller
    // forgot every slot; the old per-device contexts/rings are orphaned. ---
    {
        var i: usize = 0;
        while (i < MAX_DEVICES) : (i += 1) {
            devices[i] = .{};
            hid_ring_active[i] = false;
        }
    }
    device_count = 0;
    enumeration_done = false;
    if (scratch_phys != 0) {
        pmm.freeFrame(Phys.of(scratch_phys));
        scratch_phys = 0;
    }

    // --- Re-enumerate the connected ports (re-addresses keyboard + tablet and
    // re-arms their HID interrupt rings). ---
    scanAndEnumerate();
    enumeration_done = true;
    debug.klog("[xhci] S3 resume: re-enumerated {d} HID device(s)\n", .{device_count});

    bind.commit();
    return true;
}

fn scanAndEnumerate() void {
    // Allocate scratch buffer for control transfers
    scratch_phys = (dmaFrames(1) orelse {
        debug.klog("[xhci] Failed to allocate scratch buffer\n", .{});
        return;
    }).raw();
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(scratch_phys)))[0..4096], 0);
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, scratch_phys, 4096, .{});

    evt_dequeue = 0;
    evt_cycle = true;

    debug.klog("[xhci] Scanning {d} ports...\n", .{max_ports});
    var port: u8 = 0;
    while (port < max_ports) : (port += 1) {
        const portsc = readReg(portscAddr(port));
        if (portsc & PORTSC_CCS == 0) continue; // Not connected

        // Reset port. Only the reset tells a USB2 port the device's speed.
        if (!resetPort(port)) continue;
        const speed = @as(u8, @truncate((readReg(portscAddr(port)) & PORTSC_SPEED_MASK) >> 10));
        debug.klog("[xhci] Port {d}: connected, speed={d}\n", .{ port + 1, speed });

        // Enumerate device
        enumerateDevice(port, speed);
    }
}

fn resetPort(port: u8) bool {
    const addr = portscAddr(port);
    // Write PR (Port Reset) bit, preserve PP, clear status change bits
    var portsc = readReg(addr);
    portsc &= ~@as(u32, PORTSC_PED); // Don't accidentally disable
    portsc |= PORTSC_PR; // Set reset
    // Clear change bits by writing 1
    portsc |= PORTSC_CSC | PORTSC_PRC;
    writeReg(addr, portsc);

    // Wait for reset complete (PRC bit set). USB2 port reset holds 50 ms
    // by spec; 200 ms covers slow hubs.
    var d_prc = Deadline.ms(200, "xhci port reset (prc)");
    var prc_seen = false;
    while (d_prc.live()) {
        const sc = readReg(addr);
        if (sc & PORTSC_PRC != 0) {
            // Clear PRC
            writeReg(addr, (sc & 0x0E01C3E0) | PORTSC_PRC);
            prc_seen = true;
            break;
        }
    }
    if (!prc_seen) {
        debug.klog("[xhci] Port {d} reset timeout\n", .{port + 1});
        return false;
    }

    // Check port is enabled
    const sc = readReg(addr);
    if (sc & PORTSC_PED == 0) {
        debug.klog("[xhci] Port {d} not enabled after reset\n", .{port + 1});
        return false;
    }

    debug.klog("[xhci] Port {d} reset OK, enabled\n", .{port + 1});
    settle(10); // USB 2.0 7.1.7.5: the device may ignore us this long
    return true;
}

/// A pause the USB specification grants the device.
fn settle(ms: u32) void {
    var d = Deadline.ms(ms, "usb settle");
    while (d.live()) asm volatile ("pause");
}

// --- Command ring helpers ---

fn sendCommand(trb: TRB) ?TRB {
    // Lock the event-ring drain BEFORE the doorbell. The timer-driven
    // pollHID would otherwise be free to consume our CMD_COMPLETE event
    // in the window between doorbell and waitForEvent, leaving the
    // caller spinning to timeout. See `event_drain_locked` comment.
    event_drain_locked = true;
    defer event_drain_locked = false;
    ringEnqueue(&cmd_ring, trb);
    // Ring doorbell 0 (host controller) target 0
    ringDoorbell(0, 0);
    return waitForEvent(TRB_EVENT_CMD_COMPLETE, 500000);
}

/// A command about one endpoint. True when the controller did it.
fn endpointCommand(kind: u32, slot_id: u8, dci: u8, param: u64) bool {
    const evt = sendCommand(TRB{
        .param_lo = @truncate(param),
        .param_hi = @truncate(param >> 32),
        .status = 0,
        .control = (kind << 10) | (@as(u32, slot_id) << 24) | (@as(u32, dci) << 16),
    }) orelse return false;
    return evt.status >> 24 == 1;
}

/// Take a halted endpoint back to work at the ring's next free TRB. Reset
/// Endpoint is what leaves Halted; Set TR Dequeue is refused before it.
fn restartEndpoint(slot_id: u8, dci: u8, ring: *const Ring) bool {
    if (!endpointCommand(TRB_RESET_EP, slot_id, dci, 0)) return false;
    const dequeue = ring.phys + @as(usize, ring.enqueue) * 16;
    return endpointCommand(TRB_SET_TR_DEQUEUE, slot_id, dci, dequeue | @intFromBool(ring.cycle));
}

fn waitForEvent(event_type: u8, max_polls: u32) ?TRB {
    // Two paths:
    //   * MSI-X armed (post-init): `sti; hlt` until either our handler
    //     fires or the LAPIC tick wakes us. Cheap — CPU is HLT-idle so
    //     it can serve other IRQs (timer, network, kbd) instead of
    //     burning ~0.5 ms of `pause` per USB transfer. 200 ticks ≈ 2 s
    //     timeout on the default 10 ms LAPIC period — comfortable for
    //     real-HW MSC reads which can take tens of ms.
    //   * Polled (init phase if MSI-X arm failed): legacy `pause` spin
    //     with the caller-supplied poll cap.
    if (use_msix and msix_safe_to_use) {
        // cli-around-check + atomic sti;hlt — without the cli, an MSI-X
        // arriving between the cycle-bit check and the sti;hlt is consumed
        // by the dummy xhciIrqHandler and we sleep until the next 10ms
        // LAPIC tick, inflating per-USB-op latency by 10×. Same pattern
        // as nvme.waitCompletion.
        var hlt_count: u32 = 0;
        while (hlt_count < 200) {
            asm volatile ("cli" ::: .{ .memory = true });
            const evt_trb = evt_ring.trbs[evt_dequeue];
            const cycle_bit = (evt_trb.control & 1) != 0;
            if (cycle_bit == evt_cycle) {
                asm volatile ("sti" ::: .{ .memory = true });
                const trb_type = @as(u8, @truncate((evt_trb.control >> 10) & 0x3F));
                evt_dequeue += 1;
                if (evt_dequeue >= EVT_RING_SIZE) {
                    evt_dequeue = 0;
                    evt_cycle = !evt_cycle;
                }
                const erdp_phys = evt_ring.phys + evt_dequeue * 16;
                const ir0_base = rt_base + 0x20;
                writeReg64(ir0_base + 0x18, @as(u64, erdp_phys) | (1 << 3));
                // HID events interleaved with the awaited one: process,
                // don't drop (and don't mis-return them as OUR transfer).
                if (trb_type == TRB_EVENT_TRANSFER and routeHidEventDuringWait(evt_trb)) continue;
                if (trb_type == event_type) return evt_trb;
                continue; // different event type, look at the next slot
            }
            // No event yet; sleep with cli still active. sti+hlt is atomic,
            // pending IRQ from before cli wakes us after hlt commits.
            asm volatile ("sti; hlt" ::: .{ .memory = true });
            hlt_count += 1;
        }
        return null;
    }

    var polls: u32 = 0;
    while (polls < max_polls) : (polls += 1) {
        const evt_trb = evt_ring.trbs[evt_dequeue];
        const cycle_bit = (evt_trb.control & 1) != 0;
        if (cycle_bit != evt_cycle) {
            asm volatile ("pause");
            continue;
        }
        const trb_type = @as(u8, @truncate((evt_trb.control >> 10) & 0x3F));
        evt_dequeue += 1;
        if (evt_dequeue >= EVT_RING_SIZE) {
            evt_dequeue = 0;
            evt_cycle = !evt_cycle;
        }
        const erdp_phys = evt_ring.phys + evt_dequeue * 16;
        const ir0_base = rt_base + 0x20;
        writeReg64(ir0_base + 0x18, @as(u64, erdp_phys) | (1 << 3));
        // Same HID routing as the MSI-X path above.
        if (trb_type == TRB_EVENT_TRANSFER and routeHidEventDuringWait(evt_trb)) continue;
        if (trb_type == event_type) return evt_trb;
    }
    return null;
}

// --- USB Enumeration ---

fn enumerateDevice(port: u8, speed: u8) void {
    if (device_count >= MAX_DEVICES) return;

    // Step 1: Enable Slot
    const enable_slot_trb = TRB{
        .param_lo = 0,
        .param_hi = 0,
        .status = 0,
        .control = (TRB_ENABLE_SLOT << 10),
    };
    const evt = sendCommand(enable_slot_trb) orelse {
        debug.klog("[xhci] Enable Slot failed (no event)\n", .{});
        return;
    };

    const cc = @as(u8, @truncate(evt.status >> 24)); // Completion code
    if (cc != 1) { // 1 = Success
        debug.klog("[xhci] Enable Slot failed, cc={d}\n", .{cc});
        return;
    }
    const slot_id = @as(u8, @truncate(evt.control >> 24));
    debug.klog("[xhci] Slot {d} enabled for port {d}\n", .{ slot_id, port + 1 });

    // Step 2: Allocate Input Context + Device Context
    const input_ctx_phys = (dmaFrames(1) orelse return).raw();
    const dev_ctx_phys = (dmaFrames(1) orelse return).raw();
    const tr_phys = (dmaFrames(1) orelse return).raw();
    // Map per-device DMA targets before the controller touches them.
    // input_ctx is read by ADDRESS_DEVICE / CONFIGURE_ENDPOINT; dev_ctx
    // and tr (transfer ring) are read/written on every URB.
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, input_ctx_phys, 4096, .{});
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, dev_ctx_phys, 4096, .{});
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, tr_phys, 4096, .{});

    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(input_ctx_phys)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(dev_ctx_phys)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(tr_phys)))[0..4096], 0);

    // Set DCBAA entry for this slot
    const dcbaa: [*]volatile u32 = @ptrFromInt(paging.physToVirt(dcbaa_phys));
    dcbaa[slot_id * 2] = @truncate(dev_ctx_phys); // Low 32 bits
    dcbaa[slot_id * 2 + 1] = @truncate(dev_ctx_phys >> 32); // High 32 bits

    // Fill Input Context
    const input_ctx: [*]volatile u32 = @ptrFromInt(paging.physToVirt(input_ctx_phys));

    // Input Control Context (first 32 bytes): Add flags for Slot (bit 0) and EP0 (bit 1)
    input_ctx[1] = 0x03; // Add Context flags: A0 (Slot) + A1 (EP0)

    // Slot Context (offset 32 bytes = 8 dwords)
    const slot_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE)));
    // Dword 0: Route String (0) | Speed | Context Entries (1 = just EP0)
    const speed_val: u32 = @as(u32, speed) << 20;
    slot_ctx[0] = speed_val | (1 << 27); // Context Entries = 1
    // Dword 1: Root Hub Port Number
    slot_ctx[1] = (@as(u32, port) + 1) << 16; // Root Hub Port Number (1-based)

    // EP0 Context (offset 64 bytes = 16 dwords)
    const ep0_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE * 2)));
    // Dword 1: EP Type (4=Control Bi), MaxPacketSize, CErr=3
    const max_packet: u32 = switch (speed) {
        SPEED_LOW => 8,
        SPEED_FULL => 64,
        SPEED_HIGH => 64,
        SPEED_SUPER => 512,
        else => 64,
    };
    ep0_ctx[1] = (4 << 3) | (3 << 1) | (max_packet << 16); // EP Type=Control, CErr=3
    // Dword 2-3: TR Dequeue Pointer (physical address of transfer ring | DCS=1)
    ep0_ctx[2] = @truncate(tr_phys | 1); // DCS = 1
    ep0_ctx[3] = @truncate(tr_phys >> 32);
    // Dword 4: Average TRB Length
    ep0_ctx[4] = 8; // Control transfers average 8 bytes

    // Step 3: Address Device command
    const addr_dev_trb = TRB{
        .param_lo = @truncate(input_ctx_phys),
        .param_hi = @truncate(input_ctx_phys >> 32),
        .status = 0,
        .control = (TRB_ADDRESS_DEVICE << 10) | (@as(u32, slot_id) << 24),
    };

    // Create EP0 transfer ring
    var ep0_ring = Ring{
        .trbs = @ptrFromInt(paging.physToVirt(tr_phys)),
        .phys = tr_phys,
        .enqueue = 0,
        .cycle = true,
    };

    const addr_evt = sendCommand(addr_dev_trb) orelse {
        debug.klog("[xhci] Address Device failed (no event)\n", .{});
        return;
    };
    const addr_cc = @as(u8, @truncate(addr_evt.status >> 24));
    if (addr_cc != 1) {
        debug.klog("[xhci] Address Device failed, cc={d}\n", .{addr_cc});
        return;
    }
    debug.klog("[xhci] Device addressed on slot {d}\n", .{slot_id});
    settle(2); // USB 2.0 9.2.6.3: SetAddress recovery

    // A full-speed device may split EP0 traffic into 8, 16, 32 or 64 bytes,
    // and says which in the eighth byte of its descriptor. Taken for 64, one
    // of 8 ends every longer answer after the first packet.
    if (speed == SPEED_FULL) {
        var head: [8]u8 = [_]u8{0} ** 8;
        if (controlTransfer(&ep0_ring, slot_id, 0x80, REQ_GET_DESCRIPTOR, (DESC_DEVICE << 8), 0, &head, 8) and
            (head[7] == 8 or head[7] == 16 or head[7] == 32))
        {
            input_ctx[1] = 1 << 1; // A1: EP0 alone
            ep0_ctx[1] = (4 << 3) | (3 << 1) | (@as(u32, head[7]) << 16);
            const eval = sendCommand(TRB{
                .param_lo = @truncate(input_ctx_phys),
                .param_hi = @truncate(input_ctx_phys >> 32),
                .status = 0,
                .control = (TRB_EVALUATE_CTX << 10) | (@as(u32, slot_id) << 24),
            });
            if (eval == null or eval.?.status >> 24 != 1)
                debug.klog("[xhci] Evaluate Context (EP0 packet size {d}) failed\n", .{head[7]});
        }
    }

    // Step 4: GET_DESCRIPTOR (Device Descriptor)
    var desc_buf: [18]u8 = [_]u8{0} ** 18;
    if (!controlTransfer(&ep0_ring, slot_id, 0x80, REQ_GET_DESCRIPTOR, (DESC_DEVICE << 8), 0, &desc_buf, 18)) {
        debug.klog("[xhci] GET_DESCRIPTOR (device) failed\n", .{});
        return;
    }

    const dev_class = desc_buf[4];
    const num_configs = desc_buf[17];
    debug.klog("[xhci] Device: class={d} configs={d}\n", .{ dev_class, num_configs });

    // Step 5: GET_DESCRIPTOR (Configuration Descriptor)
    var config_buf: [256]u8 = [_]u8{0} ** 256;
    if (!controlTransfer(&ep0_ring, slot_id, 0x80, REQ_GET_DESCRIPTOR, (DESC_CONFIGURATION << 8), 0, &config_buf, 256)) {
        debug.klog("[xhci] GET_DESCRIPTOR (config) failed\n", .{});
        return;
    }

    const config_val = config_buf[5];
    const total_len = @as(u16, config_buf[3]) << 8 | @as(u16, config_buf[2]);
    debug.klog("[xhci] Config: value={d} total_len={d}\n", .{ config_val, total_len });

    // Step 6: SET_CONFIGURATION
    if (!controlTransfer(&ep0_ring, slot_id, 0x00, REQ_SET_CONFIGURATION, config_val, 0, null, 0)) {
        debug.klog("[xhci] SET_CONFIGURATION failed\n", .{});
        return;
    }
    debug.klog("[xhci] Configuration {d} set\n", .{config_val});

    // Step 7: Parse config descriptor for HID interfaces
    var hid_funcs: [MAX_HID_FUNCS]HidFunc = undefined;
    var num_hid: usize = 0;
    var cur_hid: ?*HidFunc = null; // the HID interface we are inside, if any
    var is_msc = false;
    var bulk_in_addr: u8 = 0;
    var bulk_in_max_packet: u16 = 0;
    var bulk_out_addr: u8 = 0;
    var bulk_out_max_packet: u16 = 0;

    // UAS (USB Attached SCSI) detection state. A UAS interface advertises
    // protocol 0x62; its four bulk endpoints are each bound to a logical
    // pipe by a following Pipe Usage Descriptor, and (on SuperSpeed) carry a
    // companion descriptor with the stream count.
    var is_uas = false;
    var cur_iface_uas = false; // are we inside the UAS interface right now?
    var uas_alt: u8 = 0;
    var uas_cmd_ep: u8 = 0;
    var uas_cmd_mp: u16 = 0;
    var uas_status_ep: u8 = 0;
    var uas_status_mp: u16 = 0;
    var uas_in_ep: u8 = 0;
    var uas_in_mp: u16 = 0;
    var uas_out_ep: u8 = 0;
    var uas_out_mp: u16 = 0;
    var uas_max_streams: u8 = 0;
    // The most recent endpoint seen inside the UAS interface, so the Pipe
    // Usage Descriptor that follows can bind it to a role.
    var last_ep_addr: u8 = 0;
    var last_ep_mp: u16 = 0;

    var offset: u16 = 0;
    const parse_len = @min(total_len, 256);
    while (offset + 2 <= parse_len) {
        const dlen = config_buf[offset];
        const dtype = config_buf[offset + 1];
        if (dlen == 0) break;

        if (dtype == DESC_INTERFACE and offset + 9 <= parse_len) {
            const ialt = config_buf[offset + 3];
            const iclass = config_buf[offset + 5];
            const isubclass = config_buf[offset + 6];
            const iprotocol = config_buf[offset + 7];
            // A new interface descriptor ends any prior interface's UAS scope.
            cur_iface_uas = false;
            cur_hid = null;
            if (iclass == USB_CLASS_HID) {
                if (ialt == 0 and num_hid < MAX_HID_FUNCS) {
                    const boot = isubclass == HID_SUBCLASS_BOOT;
                    hid_funcs[num_hid] = .{
                        .iface = config_buf[offset + 2],
                        .kind = if (boot and iprotocol == HID_PROTOCOL_KEYBOARD)
                            .keyboard
                        else if (boot and iprotocol == HID_PROTOCOL_MOUSE)
                            .mouse
                        else
                            .other,
                    };
                    cur_hid = &hid_funcs[num_hid];
                    num_hid += 1;
                }
            } else if (iclass == USB_CLASS_MSC and isubclass == MSC_SUBCLASS_SCSI) {
                if (iprotocol == MSC_PROTOCOL_BOT) {
                    is_msc = true;
                    debug.klog("[xhci] Found USB Mass Storage (SCSI BOT)\n", .{});
                } else if (iprotocol == MSC_PROTOCOL_UAS) {
                    is_uas = true;
                    cur_iface_uas = true;
                    uas_alt = ialt;
                    debug.klog("[xhci] Found USB Attached SCSI (UAS), alt={d}\n", .{ialt});
                }
            }
        }

        if (dtype == DESC_HID and offset + 9 <= parse_len) {
            if (cur_hid) |f| {
                if (config_buf[offset + 6] == DESC_HID_REPORT)
                    f.report_desc_len = @as(u16, config_buf[offset + 8]) << 8 | config_buf[offset + 7];
            }
        }

        if (dtype == DESC_ENDPOINT and offset + 7 <= parse_len) {
            const ep_addr = config_buf[offset + 2];
            const ep_attr = config_buf[offset + 3];
            const ep_max = @as(u16, config_buf[offset + 5]) << 8 | @as(u16, config_buf[offset + 4]);
            const ep_type = ep_attr & 0x03;
            const ep_dir_in = (ep_addr & 0x80) != 0;

            if (cur_iface_uas) {
                // Inside the UAS interface: stash this endpoint so the Pipe
                // Usage Descriptor that follows binds it to a role. Don't
                // touch bulk_in/out — those drive the (separate) BOT path so
                // a UAS-only device never accidentally lights up is_msc.
                last_ep_addr = ep_addr;
                last_ep_mp = ep_max;
            } else if (ep_type == 0x03 and ep_dir_in) { // Interrupt IN
                if (cur_hid) |f| if (f.ep_addr == 0) {
                    f.ep_addr = ep_addr;
                    f.max_packet = ep_max & 0x7FF; // above: extra packets per microframe
                    f.interval = config_buf[offset + 6];
                };
            } else if (ep_type == 0x02) { // Bulk
                if (ep_dir_in) {
                    bulk_in_addr = ep_addr;
                    bulk_in_max_packet = ep_max;
                    debug.klog("[xhci] Bulk IN EP: addr=0x{x} maxpkt={d}\n", .{ ep_addr, ep_max });
                } else {
                    bulk_out_addr = ep_addr;
                    bulk_out_max_packet = ep_max;
                    debug.klog("[xhci] Bulk OUT EP: addr=0x{x} maxpkt={d}\n", .{ ep_addr, ep_max });
                }
            }
        }

        // UAS Pipe Usage Descriptor (follows each UAS endpoint): bPipeID at
        // +2 binds the most-recent endpoint to a logical pipe.
        if (cur_iface_uas and dtype == DESC_PIPE_USAGE and offset + 3 <= parse_len) {
            switch (config_buf[offset + 2]) {
                UAS_PIPE_COMMAND => {
                    uas_cmd_ep = last_ep_addr;
                    uas_cmd_mp = last_ep_mp;
                },
                UAS_PIPE_STATUS => {
                    uas_status_ep = last_ep_addr;
                    uas_status_mp = last_ep_mp;
                },
                UAS_PIPE_DATA_IN => {
                    uas_in_ep = last_ep_addr;
                    uas_in_mp = last_ep_mp;
                },
                UAS_PIPE_DATA_OUT => {
                    uas_out_ep = last_ep_addr;
                    uas_out_mp = last_ep_mp;
                },
                else => {},
            }
        }

        // SuperSpeed Endpoint Companion (follows each SS endpoint): bMaxStreams
        // in the low 5 bits of bmAttributes (+3) → stream count = 2^bMaxStreams.
        if (cur_iface_uas and dtype == DESC_SS_EP_COMPANION and offset + 4 <= parse_len) {
            const bmax = config_buf[offset + 3] & 0x1F;
            if (bmax > uas_max_streams) uas_max_streams = bmax;
        }

        offset += dlen;
    }

    if (num_hid == 0 and !is_msc and !is_uas) {
        debug.klog("[xhci] Unknown device class, skipping\n", .{});
        return;
    }

    // UAS detected (Slice U1 = detection only). Record the pipe map + stream
    // count for the stream setup + IU transport that land in U2/U3. The
    // device is NOT added to devices[] and its endpoints are NOT yet
    // configured, so it stays inert for now. We fall through rather than
    // return: a hybrid device that also exposes a BOT alt-setting still gets
    // its BOT endpoints configured below as a working fallback.
    if (is_uas) {
        uas_dev = .{
            .present = true,
            .slot_id = slot_id,
            .port = port,
            .speed = speed,
            .dev_ctx_phys = dev_ctx_phys,
            .alt = uas_alt,
            .cmd_ep = uas_cmd_ep,
            .cmd_mp = uas_cmd_mp,
            .status_ep = uas_status_ep,
            .status_mp = uas_status_mp,
            .in_ep = uas_in_ep,
            .in_mp = uas_in_mp,
            .out_ep = uas_out_ep,
            .out_mp = uas_out_mp,
            .max_streams = uas_max_streams,
        };
        const nstreams: u32 = if (uas_max_streams == 0)
            0
        else
            (@as(u32, 1) << @as(u5, @truncate(uas_max_streams)));
        debug.klog("[xhci] UAS pipes: cmd=0x{x} status=0x{x} data-in=0x{x} data-out=0x{x}\n", .{ uas_cmd_ep, uas_status_ep, uas_in_ep, uas_out_ep });
        debug.klog("[xhci] UAS streams: bMaxStreams={d} ({d} streams), speed={d}{s}, slot={d}\n", .{ uas_max_streams, nstreams, speed, if (speed == SPEED_SUPER) " SuperSpeed" else "", slot_id });

        // Slice U2: select the UAS alternate setting if it isn't the default
        // (QEMU presents UAS on alt 0, already active after SET_CONFIGURATION;
        // many real drives put UAS on alt 1 with BOT on alt 0), then configure
        // the four endpoints with the streamed-pipe machinery.
        if (uas_alt != 0) {
            // SET_INTERFACE(altSetting=uas_alt, interface=0): standard request,
            // host->device, recipient interface (bmRequestType 0x01, bRequest 11).
            _ = controlTransfer(&ep0_ring, slot_id, 0x01, 11, uas_alt, 0, null, 0);
        }
        if (uas_max_streams == 0) {
            debug.klog("[uas] no streams advertised (device not at SuperSpeed) — UAS transport requires streams; skipping endpoint setup\n", .{});
        } else if (!setupUasStreams(slot_id, input_ctx_phys, speed_val)) {
            debug.klog("[uas] stream endpoint setup failed\n", .{});
        } else {
            uasProbe(); // INQUIRY + READ CAPACITY + verification READ(10) of LBA0
        }
    }

    // Step 9: HID interfaces
    const hid_dci = setupHid(hid_funcs[0..num_hid], &ep0_ring, slot_id, port, speed, input_ctx_phys, dev_ctx_phys);

    // Step 10: Configure MSC bulk endpoints
    if (is_msc and bulk_in_addr != 0 and bulk_out_addr != 0) {
        const in_num = bulk_in_addr & 0x0F;
        const in_dci = in_num * 2 + 1; // IN
        const out_num = bulk_out_addr & 0x0F;
        const out_dci = out_num * 2; // OUT
        const max_dci = @max(in_dci, out_dci, hid_dci);

        // Allocate bulk transfer rings (16 pages each, linear)
        const bulk_in_ring = initTransferRing() orelse return;
        const bulk_out_ring_r = initTransferRing() orelse return;
        _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, bulk_in_ring.phys, 4096, .{});
        _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, bulk_out_ring_r.phys, 4096, .{});

        // Configure Endpoint Input Context for both bulk endpoints
        @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(input_ctx_phys)))[0..4096], 0);
        const add_flags: u32 = (1 << 0) | (@as(u32, 1) << @as(u5, @truncate(in_dci))) | (@as(u32, 1) << @as(u5, @truncate(out_dci)));
        input_ctx[1] = add_flags;

        // Slot context
        slot_ctx[0] = speed_val | (@as(u32, max_dci) << 27);

        // Bulk IN endpoint context
        const ep_in_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE * (@as(u32, in_dci) + 1))));
        ep_in_ctx[0] = 0; // No interval for bulk
        ep_in_ctx[1] = (6 << 3) | (3 << 1) | (@as(u32, bulk_in_max_packet) << 16); // EP Type=6 (Bulk IN), CErr=3
        ep_in_ctx[2] = @truncate(bulk_in_ring.phys | 1); // TR Dequeue | DCS
        ep_in_ctx[3] = @truncate(bulk_in_ring.phys >> 32);
        ep_in_ctx[4] = bulk_in_max_packet; // Average TRB Length

        // Bulk OUT endpoint context
        const ep_out_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE * (@as(u32, out_dci) + 1))));
        ep_out_ctx[0] = 0;
        ep_out_ctx[1] = (2 << 3) | (3 << 1) | (@as(u32, bulk_out_max_packet) << 16); // EP Type=2 (Bulk OUT), CErr=3
        ep_out_ctx[2] = @truncate(bulk_out_ring_r.phys | 1);
        ep_out_ctx[3] = @truncate(bulk_out_ring_r.phys >> 32);
        ep_out_ctx[4] = bulk_out_max_packet;

        // Send Configure Endpoint command
        const cfg_trb = TRB{
            .param_lo = @truncate(input_ctx_phys),
            .param_hi = @truncate(input_ctx_phys >> 32),
            .status = 0,
            .control = (TRB_CONFIGURE_EP << 10) | (@as(u32, slot_id) << 24),
        };
        const cfg_evt = sendCommand(cfg_trb) orelse {
            debug.klog("[xhci] MSC Configure Endpoint failed (no event)\n", .{});
            return;
        };
        const cfg_cc = @as(u8, @truncate(cfg_evt.status >> 24));
        if (cfg_cc != 1) {
            debug.klog("[xhci] MSC Configure Endpoint failed, cc={d}\n", .{cfg_cc});
            return;
        }
        debug.klog("[xhci] MSC endpoints configured: IN DCI={d} OUT DCI={d}\n", .{ in_dci, out_dci });

        // Staging buffer for MSC: CBW + CSW in one frame, data in the next
        const msc_data_phys = (dmaFrames(2) orelse return).raw();
        @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(msc_data_phys)))[0 .. 2 * 4096], 0);
        _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, msc_data_phys, 2 * 4096, .{});

        const di = device_count;
        devices[di] = .{
            .slot_id = slot_id,
            .port = port,
            .speed = speed,
            .active = true,
            .is_msc = true,
            .dev_ctx_phys = dev_ctx_phys,
            .tr_ring = bulk_in_ring,
            .ep_dci = in_dci,
            .data_phys = msc_data_phys,
            .bulk_out_ring = bulk_out_ring_r,
            .bulk_out_dci = out_dci,
            .msc_max_packet = bulk_in_max_packet,
        };
        device_count += 1;

        // Probe disk: INQUIRY + READ CAPACITY
        mscProbe(di);
    }
}

// --- HID interfaces ---

const MAX_HID_FUNCS = 4;

/// One HID interface of a configuration descriptor.
const HidFunc = struct {
    iface: u8,
    kind: enum { keyboard, mouse, other },
    report_desc_len: u16 = 0,
    ep_addr: u8 = 0, // its interrupt IN endpoint
    max_packet: u16 = 0,
    interval: u8 = 0,
};

/// Bring up the HID interfaces of an addressed and configured device. Each
/// one the driver can read becomes an entry of devices[] with a ring and
/// report buffers of its own; the others are left alone. Returns the highest
/// endpoint DCI configured, 0 for none.
fn setupHid(funcs: []const HidFunc, ep0: *Ring, slot_id: u8, port: u8, speed: u8, input_ctx_phys: usize, dev_ctx_phys: usize) u8 {
    const first = device_count;
    var add_flags: u32 = 1; // A0: the slot context
    var max_dci: u8 = 0;
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(input_ctx_phys)))[0..4096], 0);

    for (funcs) |f| {
        if (f.ep_addr == 0 or f.max_packet == 0) continue;
        if (device_count >= MAX_DEVICES) {
            debug.klog("[xhci] no room for HID interface {d}\n", .{f.iface});
            break;
        }
        var pointer: ?hid_report.Pointer = null;
        if (f.kind == .other) {
            pointer = readPointerLayout(ep0, slot_id, &f) orelse {
                debug.klog("[xhci] HID interface {d}: not a pointer, left alone\n", .{f.iface});
                continue;
            };
        } else {
            _ = controlTransfer(ep0, slot_id, 0x21, REQ_SET_PROTOCOL, 0, f.iface, null, 0);
            // Reports on change only. A mouse may refuse this.
            _ = controlTransfer(ep0, slot_id, 0x21, REQ_SET_IDLE, 0, f.iface, null, 0);
        }

        const ring = initTransferRing() orelse break;
        const data_phys = (dmaFrames(1) orelse break).raw();
        @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(data_phys)))[0..4096], 0);
        _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, ring.phys, 4096, .{});
        _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, data_phys, 4096, .{});

        const dci: u8 = (f.ep_addr & 0x0F) * 2 + 1; // IN
        add_flags |= @as(u32, 1) << @intCast(dci);
        max_dci = @max(max_dci, dci);
        const ep_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE * (@as(u32, dci) + 1))));
        ep_ctx[0] = intervalExponent(speed, f.interval) << 16;
        ep_ctx[1] = (7 << 3) | (3 << 1) | (@as(u32, f.max_packet) << 16); // Interrupt IN, CErr=3
        ep_ctx[2] = @truncate(ring.phys | 1); // TR Dequeue Pointer | DCS
        ep_ctx[3] = @truncate(ring.phys >> 32);
        ep_ctx[4] = @as(u32, f.max_packet) << 16 | f.max_packet; // per interval, average TRB

        hid_rings[device_count] = ring;
        hid_ring_active[device_count] = true;
        devices[device_count] = .{
            .slot_id = slot_id,
            .port = port,
            .speed = speed,
            .is_keyboard = f.kind == .keyboard,
            .is_mouse = f.kind != .keyboard,
            .pointer = pointer,
            .report_len = @max(8, f.max_packet),
            .dev_ctx_phys = dev_ctx_phys,
            .ep_dci = dci,
            .data_phys = data_phys,
        };
        device_count += 1;
    }
    if (device_count == first) return 0;

    // All endpoints in one command: a second one would have to repeat the first.
    const input_ctx: [*]volatile u32 = @ptrFromInt(paging.physToVirt(input_ctx_phys));
    const slot_ctx: [*]volatile u32 = @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE));
    input_ctx[1] = add_flags;
    slot_ctx[0] = (@as(u32, speed) << 20) | (@as(u32, max_dci) << 27); // Context Entries
    const evt = sendCommand(TRB{
        .param_lo = @truncate(input_ctx_phys),
        .param_hi = @truncate(input_ctx_phys >> 32),
        .status = 0,
        .control = (TRB_CONFIGURE_EP << 10) | (@as(u32, slot_id) << 24),
    });
    if (evt == null or evt.?.status >> 24 != 1) {
        debug.klog("[xhci] Configure Endpoint failed, cc={d}\n", .{if (evt) |e| e.status >> 24 else 0});
        for (first..device_count) |i| hid_ring_active[i] = false;
        device_count = first;
        return 0;
    }
    for (first..device_count) |i| {
        devices[i].active = true;
        queueInterruptTransfers(@intCast(i));
        debug.klog("[xhci] HID device ready: {s}, DCI={d}\n", .{
            if (devices[i].is_keyboard) "Keyboard" else if (devices[i].pointer == null) "Mouse" else if (devices[i].pointer.?.absolute) "Tablet" else "Mouse (own report layout)",
            devices[i].ep_dci,
        });
    }
    return max_dci;
}

/// Where a HID interface without the boot protocol keeps its X and Y; null
/// when it is no pointer.
fn readPointerLayout(ep0: *Ring, slot_id: u8, f: *const HidFunc) ?hid_report.Pointer {
    const len: u16 = @min(f.report_desc_len, 4096);
    if (len == 0) return null;
    // Read in place: a report descriptor is too long for a kernel stack buffer.
    const buf: [*]u8 = @ptrFromInt(paging.physToVirt(scratch_phys));
    @memset(buf[0..4096], 0);
    if (!controlTransfer(ep0, slot_id, 0x81, REQ_GET_DESCRIPTOR, DESC_HID_REPORT << 8, f.iface, null, len)) return null;
    return hid_report.findPointer(buf[0..len]);
}

// --- USB Mass Storage (SCSI BOT) ---

const CBW_SIGNATURE: u32 = 0x43425355; // "USBC"
const CSW_SIGNATURE: u32 = 0x53425355; // "USBS"
const CBW_SIZE: u32 = 31;
const CSW_SIZE: u32 = 13;

// Offsets in the two-frame staging buffer (DeviceSlot.data_phys).
const MSC_CSW_OFF: usize = 1024;
const MSC_DATA_OFF: usize = 4096;
/// One command moves at most this much: the data frame.
const MSC_DATA_MAX: u32 = 4096;

/// Number of blocks on a disk that answered READ CAPACITY(10), or null for
/// one the driver cannot serve: sectors that do not fit the staging buffer,
/// or a last LBA of FFFFFFFF, which means "past 2 TiB, ask with READ
/// CAPACITY(16)". A disk cut short to fit would be worse than none — whoever
/// writes a GPT to it puts the backup header in the middle of the data.
fn servedBlocks(tag: []const u8, last_lba: u32, block_size: u32, max_block_size: u32) ?u32 {
    if (block_size < 512 or block_size > max_block_size or block_size & (block_size - 1) != 0) {
        debug.klog("[{s}] disk ignored: {d}-byte sectors are not supported\n", .{ tag, block_size });
        return null;
    }
    if (last_lba == 0xFFFF_FFFF) {
        debug.klog("[{s}] disk ignored: too large for 32-bit block addresses\n", .{tag});
        return null;
    }
    return last_lba + 1;
}

fn mscProbe(dev_idx: u8) void {
    // SCSI INQUIRY
    var inquiry_buf: [36]u8 = [_]u8{0} ** 36;
    if (mscScsiCommand(dev_idx, &[_]u8{ 0x12, 0, 0, 0, 36, 0 }, 6, &inquiry_buf, 36, true)) {
        // Parse vendor/product from inquiry
        debug.klog("[xhci] MSC INQUIRY OK\n", .{});
    } else {
        debug.klog("[xhci] MSC INQUIRY failed\n", .{});
    }

    // SCSI TEST UNIT READY
    _ = mscScsiCommand(dev_idx, &[_]u8{ 0x00, 0, 0, 0, 0, 0 }, 6, null, 0, false);

    // SCSI READ CAPACITY(10)
    var cap_buf: [8]u8 = [_]u8{0} ** 8;
    if (mscScsiCommand(dev_idx, &[_]u8{ 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 10, &cap_buf, 8, true)) {
        const last_lba = @as(u32, cap_buf[0]) << 24 | @as(u32, cap_buf[1]) << 16 | @as(u32, cap_buf[2]) << 8 | @as(u32, cap_buf[3]);
        const block_size = @as(u32, cap_buf[4]) << 24 | @as(u32, cap_buf[5]) << 16 | @as(u32, cap_buf[6]) << 8 | @as(u32, cap_buf[7]);
        const blocks = servedBlocks("xhci", last_lba, block_size, MSC_DATA_MAX) orelse return;
        devices[dev_idx].msc_block_count = blocks;
        devices[dev_idx].msc_block_size = block_size;
        debug.klog("[xhci] MSC disk: {d} blocks x {d} bytes = {d} MB\n", .{ blocks, block_size, (@as(u64, blocks) * block_size) / (1024 * 1024) });
    } else {
        debug.klog("[xhci] MSC READ CAPACITY failed\n", .{});
    }
}

/// Send a SCSI command via Bulk-Only Transport (CBW/Data/CSW).
fn mscScsiCommand(dev_idx: u8, cdb: []const u8, cdb_len: u8, data: ?[*]u8, data_len: u32, data_in: bool) bool {
    if (data_len > MSC_DATA_MAX) return false;
    msc_locks[dev_idx].acquire();
    defer msc_locks[dev_idx].release();
    // Block pollHID from draining MSC TRANSFER events before our
    // waitForEvent calls see them — set BEFORE the first doorbell.
    event_drain_locked = true;
    defer event_drain_locked = false;
    const dev = &devices[dev_idx];
    const data_phys = dev.data_phys;

    // Build CBW at data_phys offset 0
    const cbw: [*]volatile u8 = @ptrFromInt(paging.physToVirt(data_phys));
    @memset(cbw[0..CBW_SIZE], 0);

    // CBW Signature (little-endian)
    cbw[0] = @truncate(CBW_SIGNATURE);
    cbw[1] = @truncate(CBW_SIGNATURE >> 8);
    cbw[2] = @truncate(CBW_SIGNATURE >> 16);
    cbw[3] = @truncate(CBW_SIGNATURE >> 24);

    // Tag
    const tag = dev.msc_tag;
    dev.msc_tag +%= 1;
    cbw[4] = @truncate(tag);
    cbw[5] = @truncate(tag >> 8);
    cbw[6] = @truncate(tag >> 16);
    cbw[7] = @truncate(tag >> 24);

    // Data Transfer Length
    cbw[8] = @truncate(data_len);
    cbw[9] = @truncate(data_len >> 8);
    cbw[10] = @truncate(data_len >> 16);
    cbw[11] = @truncate(data_len >> 24);

    // Flags (bit 7: 0=OUT, 1=IN)
    cbw[12] = if (data_in) 0x80 else 0x00;

    // LUN = 0
    cbw[13] = 0;

    // CDB Length
    cbw[14] = cdb_len;

    // Copy CDB
    const cdb_n = @min(cdb.len, 16);
    @memcpy(cbw[15..][0..cdb_n], cdb[0..cdb_n]);

    // Send CBW via Bulk OUT
    const out_ring = &(dev.bulk_out_ring orelse return false);
    const cbw_trb = TRB{
        .param_lo = @truncate(data_phys), // CBW at offset 0
        .param_hi = @truncate(data_phys >> 32),
        .status = CBW_SIZE,
        .control = (TRB_NORMAL << 10) | (1 << 5), // IOC
    };
    ringEnqueue(out_ring, cbw_trb);
    ringDoorbell(dev.slot_id, dev.bulk_out_dci);

    // Wait for CBW transfer completion
    if (waitForEvent(TRB_EVENT_TRANSFER, 500000) == null) {
        debug.klog("[xhci] MSC CBW send timeout\n", .{});
        return false;
    }

    // Data phase (if any)
    if (data_len > 0) {
        const data_buf_phys = data_phys + MSC_DATA_OFF;
        if (data_in) {
            // Bulk IN
            const in_ring = &(dev.tr_ring orelse return false);
            const data_trb = TRB{
                .param_lo = @truncate(data_buf_phys),
                .param_hi = @truncate(data_buf_phys >> 32),
                .status = data_len,
                .control = (TRB_NORMAL << 10) | (1 << 5),
            };
            ringEnqueue(in_ring, data_trb);
            ringDoorbell(dev.slot_id, dev.ep_dci);
        } else {
            // Bulk OUT — copy data to buffer first
            if (data) |src| {
                const dst: [*]u8 = @ptrFromInt(paging.physToVirt(data_buf_phys));
                @memcpy(dst[0..data_len], src[0..data_len]);
            }
            const data_trb = TRB{
                .param_lo = @truncate(data_buf_phys),
                .param_hi = @truncate(data_buf_phys >> 32),
                .status = data_len,
                .control = (TRB_NORMAL << 10) | (1 << 5),
            };
            ringEnqueue(out_ring, data_trb);
            ringDoorbell(dev.slot_id, dev.bulk_out_dci);
        }

        // Wait for data transfer completion
        if (waitForEvent(TRB_EVENT_TRANSFER, 500000) == null) {
            debug.klog("[xhci] MSC data transfer timeout\n", .{});
            return false;
        }

        // Copy IN data out
        if (data_in and data != null) {
            const src: [*]const u8 = @ptrFromInt(paging.physToVirt(data_buf_phys));
            const dst = data.?;
            @memcpy(dst[0..data_len], src[0..data_len]);
        }
    }

    // CSW phase — read via Bulk IN
    const csw_phys = data_phys + MSC_CSW_OFF;
    const in_ring = &(dev.tr_ring orelse return false);
    const csw_trb = TRB{
        .param_lo = @truncate(csw_phys),
        .param_hi = @truncate(csw_phys >> 32),
        .status = CSW_SIZE,
        .control = (TRB_NORMAL << 10) | (1 << 5),
    };
    ringEnqueue(in_ring, csw_trb);
    ringDoorbell(dev.slot_id, dev.ep_dci);

    if (waitForEvent(TRB_EVENT_TRANSFER, 500000) == null) {
        debug.klog("[xhci] MSC CSW timeout\n", .{});
        return false;
    }

    // Verify CSW
    const csw: [*]const volatile u8 = @ptrFromInt(paging.physToVirt(csw_phys));
    const csw_sig = @as(u32, csw[0]) | @as(u32, csw[1]) << 8 | @as(u32, csw[2]) << 16 | @as(u32, csw[3]) << 24;
    const csw_status = csw[12];
    if (csw_sig != CSW_SIGNATURE or csw_status != 0) {
        debug.klog("[xhci] MSC CSW error: sig=0x{x} status={d}\n", .{ csw_sig, csw_status });
        return false;
    }

    return true;
}

// --- UAS stream endpoint configuration (Slice U2) --------------------------

/// Write a Stream Context at array index 1 (stream id 1) of a Primary Stream
/// Array, pointing at `ring_phys`. Layout (xHCI §6.2.4.1): DW0 bits 31:4 =
/// dequeue ptr lo, bits 3:1 = SCT, bit 0 = DCS; DW1 = dequeue ptr hi; DW2/3
/// reserved. SCT=1 (primary ring), DCS=1 (initTransferRing starts cycle=1).
fn fillStreamCtx(sca_phys: usize, ring_phys: usize) void {
    const sca: [*]volatile u32 = @ptrFromInt(paging.physToVirt(sca_phys));
    // Entry index 1 begins at dword 4 (each Stream Context is 16 B = 4 dwords).
    sca[4] = @truncate((ring_phys & 0xFFFFFFF0) | (@as(usize, SCT_PRIMARY_RING) << 1) | 1);
    sca[5] = @truncate(ring_phys >> 32);
    sca[6] = 0;
    sca[7] = 0;
}

/// Fill a bulk endpoint context. `ep_type` is 2 (Bulk OUT) or 6 (Bulk IN).
/// `deq` is the TR Dequeue Pointer field — a `ring_phys | DCS` for a plain
/// endpoint, or a Stream Context Array phys (16-byte aligned, no DCS) for a
/// streamed one. `dw0_extra` carries MaxPStreams/LSA for streamed endpoints
/// (0 for a plain endpoint).
fn writeBulkEpCtx(input_ctx_phys: usize, dci: u8, ep_type: u32, max_packet: u16, deq: usize, dw0_extra: u32) void {
    const ep_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE * (@as(u32, dci) + 1))));
    ep_ctx[0] = dw0_extra;
    ep_ctx[1] = (ep_type << 3) | (3 << 1) | (@as(u32, max_packet) << 16); // CErr=3
    ep_ctx[2] = @truncate(deq);
    ep_ctx[3] = @truncate(deq >> 32);
    ep_ctx[4] = max_packet; // average TRB length (approximation)
}

/// Configure the four UAS bulk endpoints on the controller (Slice U2). The
/// command pipe is a plain bulk endpoint (single ring); the status,
/// data-in, and data-out pipes are stream-enabled — each gets a Primary
/// Stream Context Array (MaxPStreams=1, LSA=1) whose entry [1] points at
/// that pipe's transfer ring. This is the xHCI Streams machinery UAS needs.
/// Returns true on a successful CONFIGURE_ENDPOINT. Fills uas_dev.
fn setupUasStreams(slot_id: u8, input_ctx_phys: usize, speed_val: u32) bool {
    const d = &uas_dev;

    // DCI = ep_num*2 + (1 for an IN endpoint, 0 for OUT).
    const cmd_dci: u8 = (d.cmd_ep & 0x0F) * 2 + @as(u8, if (d.cmd_ep & 0x80 != 0) 1 else 0);
    const status_dci: u8 = (d.status_ep & 0x0F) * 2 + @as(u8, if (d.status_ep & 0x80 != 0) 1 else 0);
    const in_dci: u8 = (d.in_ep & 0x0F) * 2 + @as(u8, if (d.in_ep & 0x80 != 0) 1 else 0);
    const out_dci: u8 = (d.out_ep & 0x0F) * 2 + @as(u8, if (d.out_ep & 0x80 != 0) 1 else 0);
    const max_dci = @max(@max(cmd_dci, status_dci), @max(in_dci, out_dci));

    // Four transfer rings (one page each, with a trailing Link TRB).
    const cmd_r = initTransferRing() orelse return false;
    const status_ring = initTransferRing() orelse return false;
    const in_ring = initTransferRing() orelse return false;
    const out_ring = initTransferRing() orelse return false;
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, cmd_r.phys, 4096, .{});
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, status_ring.phys, 4096, .{});
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, in_ring.phys, 4096, .{});
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, out_ring.phys, 4096, .{});

    // One page holds the three Primary Stream Context Arrays (the command
    // pipe has no streams). Each array is 4 entries x 16 B = 64 B; spaced
    // 256 B apart for clarity (all are 16-byte aligned within the page).
    const sca_page = (dmaFrames(1) orelse return false).raw();
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(sca_page)))[0..4096], 0);
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, sca_page, 4096, .{});
    const status_sca = sca_page + 0;
    const in_sca = sca_page + 256;
    const out_sca = sca_page + 512;
    fillStreamCtx(status_sca, status_ring.phys);
    fillStreamCtx(in_sca, in_ring.phys);
    fillStreamCtx(out_sca, out_ring.phys);

    // Input context: add Slot + the four endpoints (mirrors the MSC path —
    // only slot_ctx[0] is set after the memset; the device context supplies
    // the rest, e.g. the root-hub port).
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(input_ctx_phys)))[0..4096], 0);
    const input_ctx: [*]volatile u32 = @ptrFromInt(paging.physToVirt(input_ctx_phys));
    input_ctx[1] = (1 << 0) |
        (@as(u32, 1) << @as(u5, @truncate(cmd_dci))) |
        (@as(u32, 1) << @as(u5, @truncate(status_dci))) |
        (@as(u32, 1) << @as(u5, @truncate(in_dci))) |
        (@as(u32, 1) << @as(u5, @truncate(out_dci)));
    const slot_ctx = @as([*]volatile u32, @ptrFromInt(paging.physToVirt(input_ctx_phys + CTX_SIZE)));
    slot_ctx[0] = speed_val | (@as(u32, max_dci) << 27);

    // Command pipe — plain bulk OUT, single ring (DCS in the dequeue ptr).
    writeBulkEpCtx(input_ctx_phys, cmd_dci, 2, d.cmd_mp, cmd_r.phys | 1, 0);
    // Streamed pipes — MaxPStreams=1, LSA=1, dequeue ptr = stream array base.
    const stream_dw0: u32 = (EP_MAXPSTREAMS_1 << 10) | (1 << 15);
    writeBulkEpCtx(input_ctx_phys, status_dci, 6, d.status_mp, status_sca, stream_dw0);
    writeBulkEpCtx(input_ctx_phys, in_dci, 6, d.in_mp, in_sca, stream_dw0);
    writeBulkEpCtx(input_ctx_phys, out_dci, 2, d.out_mp, out_sca, stream_dw0);

    const cfg_trb = TRB{
        .param_lo = @truncate(input_ctx_phys),
        .param_hi = @truncate(input_ctx_phys >> 32),
        .status = 0,
        .control = (TRB_CONFIGURE_EP << 10) | (@as(u32, slot_id) << 24),
    };
    const evt = sendCommand(cfg_trb) orelse {
        debug.klog("[uas] CONFIGURE_ENDPOINT failed (no event)\n", .{});
        return false;
    };
    const cc = @as(u8, @truncate(evt.status >> 24));
    if (cc != 1) {
        debug.klog("[uas] CONFIGURE_ENDPOINT failed, cc={d}\n", .{cc});
        return false;
    }

    // IU + data DMA staging buffer (enlarged in U3 for multi-sector reads).
    const data_phys = (dmaFrames(1) orelse return false).raw();
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(data_phys)))[0..4096], 0);
    _ = iommu.dmaMap(pci_bus, pci_dev, pci_func, data_phys, 4096, .{});

    d.configured = true;
    d.cmd_dci = cmd_dci;
    d.status_dci = status_dci;
    d.in_dci = in_dci;
    d.out_dci = out_dci;
    d.cmd_ring = cmd_r;
    d.status_ring = status_ring;
    d.in_ring = in_ring;
    d.out_ring = out_ring;
    d.status_sca = status_sca;
    d.in_sca = in_sca;
    d.out_sca = out_sca;
    d.data_phys = data_phys;

    debug.klog("[uas] endpoints configured (streams): cmd dci={d} | status dci={d} | data-in dci={d} | data-out dci={d}, cc=1\n", .{ cmd_dci, status_dci, in_dci, out_dci });
    debug.klog("[uas] stream arrays: status@0x{x} in@0x{x} out@0x{x}, using stream id {d}\n", .{ status_sca, in_sca, out_sca, UAS_STREAM_ID });
    return true;
}

// --- UAS transport: Command IU -> data stream -> Status IU (Slice U3) ------

/// Queue an IN transfer on the status stream (id 1) to receive one IU.
fn queueStatusRecv(d: *UasInfo, status_buf: usize) void {
    if (d.status_ring) |*r| {
        ringEnqueue(r, .{
            .param_lo = @truncate(status_buf),
            .param_hi = @truncate(status_buf >> 32),
            .status = 64,
            .control = (TRB_NORMAL << 10) | (1 << 5), // IOC
        });
    }
    ringDoorbellStream(d.slot_id, d.status_dci, UAS_STREAM_ID);
}

/// Run one SCSI command over UAS using stream id 1 (serialized). The flow:
/// send a Command IU on the command pipe, pre-queue the data transfer on its
/// stream, then receive IUs on the status stream until a Sense IU arrives —
/// handling Read/Write Ready IUs and demuxing data-vs-status completions by
/// the transfer event's Endpoint ID. Returns true on GOOD SCSI status.
fn uasScsiCommand(cdb: []const u8, cdb_len: u8, data: ?[*]u8, data_len: u32, data_in: bool) bool {
    const d = &uas_dev;
    if (!d.configured) return false;
    uas_lock.acquire();
    defer uas_lock.release();
    // Keep pollHID from draining our transfer events between doorbell + wait.
    event_drain_locked = true;
    defer event_drain_locked = false;

    const base = d.data_phys;

    // --- Command IU on the command pipe (no stream) ---
    const iu: [*]volatile u8 = @ptrFromInt(paging.physToVirt(base + UAS_CMD_IU_OFF));
    @memset(iu[0..32], 0);
    iu[0] = UAS_IU_COMMAND;
    iu[2] = @truncate(UAS_STREAM_ID >> 8); // Tag (big-endian) == stream id
    iu[3] = @truncate(UAS_STREAM_ID);
    // iu[4] task attribute = Simple(0); iu[6] additional CDB length = 0;
    // iu[8..16] LUN = 0.
    const cn = @min(cdb_len, 16);
    @memcpy(iu[16..][0..cn], cdb[0..cn]);

    if (d.cmd_ring) |*r| {
        ringEnqueue(r, .{
            .param_lo = @truncate(base + UAS_CMD_IU_OFF),
            .param_hi = @truncate((base + UAS_CMD_IU_OFF) >> 32),
            .status = 32,
            .control = (TRB_NORMAL << 10) | (1 << 5),
        });
    } else return false;
    ringDoorbell(d.slot_id, d.cmd_dci);
    if (waitForEvent(TRB_EVENT_TRANSFER, 500000) == null) {
        debug.klog("[uas] command IU send timeout\n", .{});
        return false;
    }

    // --- Pre-queue the data transfer on its stream (if any) ---
    const data_buf = base + UAS_DATA_OFF;
    if (data_len > 0) {
        if (!data_in) {
            if (data) |src| {
                const dst: [*]u8 = @ptrFromInt(paging.physToVirt(data_buf));
                @memcpy(dst[0..data_len], src[0..data_len]);
            }
        }
        const dtrb = TRB{
            .param_lo = @truncate(data_buf),
            .param_hi = @truncate(data_buf >> 32),
            .status = data_len,
            .control = (TRB_NORMAL << 10) | (1 << 5),
        };
        if (data_in) {
            if (d.in_ring) |*r| ringEnqueue(r, dtrb);
            ringDoorbellStream(d.slot_id, d.in_dci, UAS_STREAM_ID);
        } else {
            if (d.out_ring) |*r| ringEnqueue(r, dtrb);
            ringDoorbellStream(d.slot_id, d.out_dci, UAS_STREAM_ID);
        }
    }

    // --- Status loop: receive IUs until the Sense IU, demuxing by endpoint ---
    const status_buf = base + UAS_STATUS_IU_OFF;
    var data_done = (data_len == 0);
    var scsi_status: u8 = 0xFF;
    queueStatusRecv(d, status_buf);
    var guard: u8 = 0;
    while (guard < 8) : (guard += 1) {
        const evt = waitForEvent(TRB_EVENT_TRANSFER, 500000) orelse {
            debug.klog("[uas] transfer timeout (guard={d})\n", .{guard});
            return false;
        };
        const ep = @as(u8, @truncate((evt.control >> 16) & 0x1F)); // Endpoint ID
        if (ep == d.in_dci or ep == d.out_dci) {
            data_done = true;
        } else if (ep == d.status_dci) {
            const sbuf: [*]const volatile u8 = @ptrFromInt(paging.physToVirt(status_buf));
            const iu_id = sbuf[0];
            if (iu_id == UAS_IU_SENSE) {
                scsi_status = sbuf[6];
                break;
            } else if (iu_id == UAS_IU_READ_READY or iu_id == UAS_IU_WRITE_READY) {
                // Device signalled ready; the data transfer is already queued.
                // Re-arm the status receive to catch the final Sense IU.
                queueStatusRecv(d, status_buf);
            } else {
                debug.klog("[uas] unexpected IU id=0x{x}\n", .{iu_id});
                return false;
            }
        }
    }
    if (scsi_status == 0xFF) {
        debug.klog("[uas] no Sense IU received\n", .{});
        return false;
    }
    // If the Sense IU beat the data completion, drain the trailing data event.
    if (!data_done) _ = waitForEvent(TRB_EVENT_TRANSFER, 200000);

    if (data_in and data != null and data_len > 0) {
        const src: [*]const u8 = @ptrFromInt(paging.physToVirt(data_buf));
        @memcpy(data.?[0..data_len], src[0..data_len]);
    }
    if (scsi_status != 0) {
        debug.klog("[uas] SCSI status=0x{x}\n", .{scsi_status});
        return false;
    }
    return true;
}

/// Read one block at `lba` into `buf` (512-byte sectors). READ(10).
fn uasReadOneSector(lba: u32, buf: *[512]u8) bool {
    const cdb = [_]u8{
        0x28, 0, // READ(10), flags
        @truncate(lba >> 24), @truncate(lba >> 16), @truncate(lba >> 8), @truncate(lba),
        0, 0, 1, 0, // group, transfer length = 1 block, control
    };
    return uasScsiCommand(&cdb, 10, buf, 512, true);
}

/// Probe the UAS disk after the endpoints are configured: INQUIRY, TEST UNIT
/// READY, READ CAPACITY (records geometry), then a verification READ(10) of
/// LBA 0 whose signature is logged. Runs during boot enumeration.
fn uasProbe() void {
    var inq: [36]u8 = [_]u8{0} ** 36;
    if (uasScsiCommand(&[_]u8{ 0x12, 0, 0, 0, 36, 0 }, 6, &inq, 36, true))
        debug.klog("[uas] INQUIRY ok: vendor='{s}'\n", .{inq[8..16]})
    else
        debug.klog("[uas] INQUIRY failed\n", .{});

    _ = uasScsiCommand(&[_]u8{ 0x00, 0, 0, 0, 0, 0 }, 6, null, 0, false); // TEST UNIT READY

    var cap: [8]u8 = [_]u8{0} ** 8;
    if (uasScsiCommand(&[_]u8{ 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 10, &cap, 8, true)) {
        const last_lba = @as(u32, cap[0]) << 24 | @as(u32, cap[1]) << 16 | @as(u32, cap[2]) << 8 | cap[3];
        const bs = @as(u32, cap[4]) << 24 | @as(u32, cap[5]) << 16 | @as(u32, cap[6]) << 8 | cap[7];
        // uasReadOneSector / uasWriteOneSector move exactly 512 bytes.
        uas_dev.block_count = servedBlocks("uas", last_lba, bs, 512) orelse return;
        uas_dev.block_size = bs;
        debug.klog("[uas] READ CAPACITY: {d} blocks x {d} bytes ({d} MiB)\n", .{ uas_dev.block_count, bs, (@as(u64, uas_dev.block_count) * bs) / (1024 * 1024) });
    } else debug.klog("[uas] READ CAPACITY failed\n", .{});

    // Verification read: LBA 0 carries a known signature in the test image.
    var sec: [512]u8 = [_]u8{0} ** 512;
    var is_test_image = false;
    if (uasReadOneSector(0, &sec)) {
        is_test_image = for (UAS_TEST_SIGNATURE, sec[0..UAS_TEST_SIGNATURE.len]) |want, got| {
            if (want != got) break false;
        } else true;
        var txt: [24]u8 = undefined;
        for (0..24) |i| {
            const c = sec[i];
            txt[i] = if (c >= 0x20 and c < 0x7F) c else '.';
        }
        debug.klog("[uas] READ(10) LBA0 ok -> \"{s}\"\n", .{txt[0..24]});
    } else debug.klog("[uas] READ(10) LBA0 failed\n", .{});

    // Write round-trip self-test: write a known pattern to the LAST block
    // (leaves the LBA0 signature intact for the read verify above), read it
    // back, and confirm it matches — exercises the OUT data stream + the
    // WRITE_READY IU path end-to-end. Only on the scratch image: on anybody
    // else's disk the last block is the backup GPT header.
    if (is_test_image and uas_dev.block_count > 1) {
        const scratch_lba: u32 = uas_dev.block_count - 1;
        var wbuf: [512]u8 = undefined;
        for (0..512) |i| wbuf[i] = @truncate(0x55 ^ (i *% 7));
        var rbuf: [512]u8 = [_]u8{0} ** 512;
        const wok = uasWriteSectors(scratch_lba, 1, &wbuf);
        const rok = uasReadSectors(scratch_lba, 1, &rbuf);
        var match = wok and rok;
        if (match) {
            for (0..512) |i| {
                if (wbuf[i] != rbuf[i]) {
                    match = false;
                    break;
                }
            }
        }
        if (match)
            debug.klog("[uas] WRITE(10)+readback round-trip OK (LBA {d}) — write path live\n", .{scratch_lba})
        else
            debug.klog("[uas] WRITE(10) round-trip FAILED (w={any} r={any})\n", .{ wok, rok });
    }

    debug.klog("[uas] active USB block device: UAS via /dev/usb0 + usb_* syscalls (supersedes BOT)\n", .{});
}

/// Read `count` 512-byte sectors from `lba` into `buf` (one block per
/// command — serialized, like the MSC path). For U4 / the block layer.
pub fn uasReadSectors(lba: u32, count: u16, buf: [*]u8) bool {
    if (!uas_dev.configured) return false;
    var i: u16 = 0;
    while (i < count) : (i += 1) {
        var sec: [512]u8 = undefined;
        if (!uasReadOneSector(lba + i, &sec)) return false;
        @memcpy(buf[@as(usize, i) * 512 ..][0..512], sec[0..512]);
    }
    return true;
}

/// Write one 512-byte block at `lba` from `buf`. WRITE(10). uasScsiCommand
/// copies the OUT data into its DMA staging area and only reads through the
/// pointer, so const-casting the caller's buffer is safe.
fn uasWriteOneSector(lba: u32, buf: [*]const u8) bool {
    const cdb = [_]u8{
        0x2A, 0, // WRITE(10), flags
        @truncate(lba >> 24), @truncate(lba >> 16), @truncate(lba >> 8), @truncate(lba),
        0, 0, 1, 0, // group, transfer length = 1 block, control
    };
    return uasScsiCommand(&cdb, 10, @constCast(buf), 512, false);
}

/// Write `count` 512-byte sectors from `buf` to `lba` (one block per
/// command — serialized, mirrors uasReadSectors). For U4 / the block layer.
pub fn uasWriteSectors(lba: u32, count: u16, buf: [*]const u8) bool {
    if (!uas_dev.configured) return false;
    var i: u16 = 0;
    while (i < count) : (i += 1) {
        if (!uasWriteOneSector(lba + i, buf + @as(usize, i) * 512)) return false;
    }
    return true;
}

pub fn uasBlockCount() u32 {
    return uas_dev.block_count;
}

pub fn uasBlockSize() u32 {
    return uas_dev.block_size;
}

/// True if a UAS device was detected during enumeration.
pub fn uasPresent() bool {
    return uas_dev.present;
}

/// Report the detected UAS device (Slice U1 = detection). Pub so the `uas`
/// CLI command and later slices can query it. Logs the pipe map + stream
/// count; klog tees to the VGA console so this prints from the shell.
pub fn uasReport() void {
    if (!uas_dev.present) {
        debug.klog("[uas] no UAS device detected on the USB bus\n", .{});
        return;
    }
    const d = uas_dev;
    const nstreams: u32 = if (d.max_streams == 0)
        0
    else
        (@as(u32, 1) << @as(u5, @truncate(d.max_streams)));
    debug.klog("[uas] device: slot {d}, port {d}, speed {d}{s}, UAS alt-setting {d}\n", .{
        d.slot_id, d.port + 1, d.speed,
        if (d.speed == SPEED_SUPER) " (SuperSpeed)" else "",
        d.alt,
    });
    debug.klog("[uas]   pipes: cmd ep0x{x} | status ep0x{x} | data-in ep0x{x} | data-out ep0x{x}\n", .{
        d.cmd_ep, d.status_ep, d.in_ep, d.out_ep,
    });
    debug.klog("[uas]   streams: bMaxStreams={d} -> {d} stream(s){s}\n", .{
        d.max_streams, nstreams,
        if (nstreams == 0) "  (no streams — device not at SuperSpeed)" else "",
    });
    if (d.configured) {
        debug.klog("[uas]   endpoints: cmd dci={d} | status dci={d} | data-in dci={d} | data-out dci={d} (stream id {d})\n", .{
            d.cmd_dci, d.status_dci, d.in_dci, d.out_dci, UAS_STREAM_ID,
        });
        if (d.block_count != 0) {
            debug.klog("[uas]   disk: {d} blocks x {d} bytes = {d} MiB (READ(10) over streams)\n", .{
                d.block_count, d.block_size, (@as(u64, d.block_count) * d.block_size) / (1024 * 1024),
            });
        } else {
            debug.klog("[uas]   disk: not probed\n", .{});
        }
    } else {
        debug.klog("[uas]   transport: endpoints not configured\n", .{});
    }
}

// ===================================================================
// Unified USB block device. UAS (xHCI Streams) supersedes BOT when both
// are present, so devfs (/dev/usb0) and the usb_* syscalls transparently
// use the faster transport. UAS-only and BOT-only setups both still work.
// ===================================================================

pub const UsbBlockKind = enum { none, bot, uas };

/// A UAS disk is usable as a block device once its endpoints are configured
/// and READ CAPACITY has filled in the geometry.
fn uasUsable() bool {
    return uas_dev.configured and uas_dev.block_count != 0;
}

/// Which USB block transport backs /dev/usb0 right now. UAS wins ties.
pub fn usbBlockKind() UsbBlockKind {
    if (uasUsable()) return .uas;
    if (hasMscDevice()) return .bot;
    return .none;
}

pub fn usbBlockKindName() []const u8 {
    return switch (usbBlockKind()) {
        .uas => "UAS",
        .bot => "BOT",
        .none => "none",
    };
}

pub fn usbBlockPresent() bool {
    return usbBlockKind() != .none;
}

pub fn usbBlockSize() u32 {
    return switch (usbBlockKind()) {
        .uas => uas_dev.block_size,
        .bot => getMscBlockSize(),
        .none => 0,
    };
}

pub fn usbBlockCount() u32 {
    return switch (usbBlockKind()) {
        .uas => uas_dev.block_count,
        .bot => getMscBlockCount(),
        .none => 0,
    };
}

pub fn usbReadSectors(lba: u32, count: u16, buf: [*]u8) bool {
    return switch (usbBlockKind()) {
        .uas => uasReadSectors(lba, count, buf),
        .bot => mscReadSectors(lba, count, buf),
        .none => false,
    };
}

pub fn usbWriteSectors(lba: u32, count: u16, buf: [*]const u8) bool {
    return switch (usbBlockKind()) {
        .uas => uasWriteSectors(lba, count, buf),
        .bot => mscWriteSectors(lba, count, buf),
        .none => false,
    };
}

/// The first BOT disk whose capacity mscProbe accepted.
fn mscDisk() ?u8 {
    for (0..device_count) |i| {
        if (devices[i].active and devices[i].is_msc and devices[i].msc_block_count != 0) return @intCast(i);
    }
    return null;
}

/// Read `count` sectors starting at `lba` into `buf`, one READ(10) per
/// sector. Slow but correct; the staging buffer has room for up to
/// MSC_DATA_MAX bytes per command.
pub fn mscReadSectors(lba: u32, count: u16, buf: [*]u8) bool {
    const di = mscDisk() orelse return false;
    const block_size = devices[di].msc_block_size;

    var i: u16 = 0;
    while (i < count) : (i += 1) {
        const cur_lba = lba + i;
        var cdb: [10]u8 = [_]u8{0} ** 10;
        cdb[0] = 0x28; // READ(10)
        cdb[2] = @truncate(cur_lba >> 24);
        cdb[3] = @truncate(cur_lba >> 16);
        cdb[4] = @truncate(cur_lba >> 8);
        cdb[5] = @truncate(cur_lba);
        cdb[7] = 0;
        cdb[8] = 1; // single sector per call
        const off = @as(u32, i) * block_size;
        const dst: [*]u8 = buf + off;
        if (!mscScsiCommand(di, &cdb, 10, dst, block_size, true)) return false;
    }
    return true;
}

pub fn hasMscDevice() bool {
    return mscDisk() != null;
}

/// Write `count` blocks starting at `lba` from `buf`. Mirror of
/// mscReadSectors using SCSI WRITE(10) (opcode 0x2A) instead of READ(10).
/// Returns true on success.
pub fn mscWriteSectors(lba: u32, count: u16, buf: [*]const u8) bool {
    const di = mscDisk() orelse return false;
    const block_size = devices[di].msc_block_size;
    const total_bytes = @as(u32, count) * block_size;

    var cdb: [10]u8 = [_]u8{0} ** 10;
    cdb[0] = 0x2A; // WRITE(10)
    cdb[2] = @truncate(lba >> 24);
    cdb[3] = @truncate(lba >> 16);
    cdb[4] = @truncate(lba >> 8);
    cdb[5] = @truncate(lba);
    cdb[7] = @truncate(count >> 8);
    cdb[8] = @truncate(count);

    // mscScsiCommand currently only reads through dev.data_phys. WRITE flow
    // needs a writable buffer-of-bytes, so we cast away const — the kernel
    // copies bytes out of it before issuing the bulk-out, never modifying it.
    const mut: [*]u8 = @constCast(buf);
    return mscScsiCommand(di, &cdb, 10, mut, total_bytes, false);
}

pub fn getMscBlockSize() u32 {
    return devices[mscDisk() orelse return 0].msc_block_size;
}

pub fn getMscBlockCount() u32 {
    return devices[mscDisk() orelse return 0].msc_block_count;
}

/// bInterval as the endpoint context wants it: a power of two of 125 us. High
/// and super speed give the exponent plus one, low and full speed give
/// milliseconds. Those are rounded down: a device is never asked less often
/// than it said.
fn intervalExponent(speed: u8, interval: u8) u32 {
    if (speed == SPEED_HIGH or speed == SPEED_SUPER) return @min(interval -| 1, 15);
    const microframes = @as(u32, @max(interval, 1)) * 8;
    return 31 - @clz(microframes);
}

/// Fill an empty ring with transfers, each with a report buffer of its own.
fn queueInterruptTransfers(dev_idx: u8) void {
    const dev = &devices[dev_idx];
    if (dev.data_phys == 0 or !hid_ring_active[dev_idx]) return;
    var stride: u32 = 16;
    while (stride < dev.report_len) stride *= 2;
    for (0..@min(NUM_INTR_TRBS, 4096 / stride)) |i| {
        queueReport(dev_idx, dev.data_phys + i * stride);
    }
    ringDoorbell(dev.slot_id, dev.ep_dci);
}

/// One transfer for one report. The room is never less than the endpoint's
/// packet: a longer one is a Babble Error and halts the endpoint.
fn queueReport(dev_idx: u8, buf_phys: u64) void {
    ringEnqueue(&hid_rings[dev_idx], TRB{
        .param_lo = @truncate(buf_phys),
        .param_hi = @truncate(buf_phys >> 32),
        .status = devices[dev_idx].report_len,
        .control = (TRB_NORMAL << 10) | (1 << 5), // IOC
    });
}

// --- Control Transfer ---

fn controlTransfer(ring: *Ring, slot_id: u8, bmRequestType: u8, bRequest: u8, wValue: u16, wIndex: u16, data: ?[*]u8, wLength: u16) bool {
    // Setup TRB
    const setup_param: u32 = @as(u32, bmRequestType) |
        (@as(u32, bRequest) << 8) |
        (@as(u32, wValue) << 16);
    const setup_param_hi: u32 = @as(u32, wIndex) | (@as(u32, wLength) << 16);

    const trt: u32 = if (wLength > 0)
        (if (bmRequestType & 0x80 != 0) @as(u32, 3) else @as(u32, 2)) // 3=IN, 2=OUT
    else
        0; // No data stage

    const setup_trb = TRB{
        .param_lo = setup_param,
        .param_hi = setup_param_hi,
        .status = 8, // TRB transfer length = 8 for setup
        .control = (TRB_SETUP << 10) | (1 << 6) | (trt << 16), // IDT | TRT
    };
    ringEnqueue(ring, setup_trb);

    // Data TRB (if needed)
    if (wLength > 0) {
        // Use scratch buffer for data
        const data_dir: u32 = if (bmRequestType & 0x80 != 0) 1 else 0; // 1=IN
        const data_trb = TRB{
            .param_lo = @truncate(scratch_phys),
            .param_hi = @truncate(scratch_phys >> 32),
            .status = wLength,
            .control = (TRB_DATA << 10) | (data_dir << 16),
        };
        ringEnqueue(ring, data_trb);
    }

    // Status TRB
    const status_dir: u32 = if (wLength > 0 and bmRequestType & 0x80 != 0) 0 else 1; // Opposite of data
    const status_trb = TRB{
        .param_lo = 0,
        .param_hi = 0,
        .status = 0,
        .control = (TRB_STATUS << 10) | (status_dir << 16) | (1 << 5), // IOC
    };
    ringEnqueue(ring, status_trb);

    // Ring doorbell for EP0 (DCI=1)
    ringDoorbell(slot_id, 1);

    // Wait for transfer event
    const evt = waitForEvent(TRB_EVENT_TRANSFER, 500000) orelse return false;
    const cc = @as(u8, @truncate(evt.status >> 24));
    if (cc != 1 and cc != 13) { // 1=Success, 13=Short Packet (ok for descriptors)
        debug.klog("[xhci] Control transfer failed, cc={d}\n", .{cc});
        // A device refuses a request by stalling, which halts EP0: every
        // later request would go unanswered.
        _ = restartEndpoint(slot_id, 1, ring);
        return false;
    }

    // Copy data out if IN transfer
    if (wLength > 0 and data != null and bmRequestType & 0x80 != 0) {
        const src: [*]const u8 = @ptrFromInt(paging.physToVirt(scratch_phys));
        const dst = data.?;
        @memcpy(dst[0..wLength], src[0..wLength]);
    }

    return true;
}

// --- HID Polling (called from desktop main loop) ---

// Diagnostic counters (readable from outside, no serial I/O in IRQ)
pub var poll_count: u32 = 0;
pub var event_count: u32 = 0;
pub var requeue_count: u32 = 0;
pub var wrap_count: u32 = 0;

/// The entry of devices[] a transfer event is about. The slot alone does not
/// say: the interfaces of one device share it.
fn hidDeviceOf(evt_trb: TRB) ?u8 {
    const slot_id = @as(u8, @truncate(evt_trb.control >> 24));
    const dci = @as(u8, @truncate(evt_trb.control >> 16)) & 0x1F;
    for (devices[0..device_count], 0..) |*dev, i| {
        if (dev.active and dev.slot_id == slot_id and dev.ep_dci == dci and (dev.is_keyboard or dev.is_mouse)) return @intCast(i);
    }
    return null;
}

/// Process one TRB_EVENT_TRANSFER from the event ring: route the completed
/// report to its HID consumer and re-queue the transfer TRB (on errors too,
/// or the in-flight pool starves; an error that halts the endpoint leaves the
/// ring to recoverHid). Shared by pollHID (batched doorbells via db_mask) and
/// waitForEvent (immediate doorbell). Returns the device index needing a
/// doorbell, or null.
fn handleHidTransferEvent(evt_trb: TRB) ?u8 {
    const dev_i = hidDeviceOf(evt_trb) orelse return null;
    const dev = &devices[dev_i];
    const cc = @as(u8, @truncate(evt_trb.status >> 24));

    switch (cc) {
        CC_BABBLE, CC_TRANSACTION, CC_STALL, CC_SPLIT => {
            debug.klog("[xhci] HID endpoint halted: slot {d} DCI {d} cc={d}\n", .{ dev.slot_id, dev.ep_dci, cc });
            // The report that would have let go of a key may be the lost one.
            if (dev.is_keyboard) processKeyboardReport(dev, &([_]u8{0} ** 8));
            dev.halted = true;
            dev.errors +|= 1;
            hid_needs_reset = true;
            @import("../../ui/desktop/wake.zig").requestWake();
            return null;
        },
        else => {},
    }

    const trb_phys: u64 = @as(u64, evt_trb.param_hi) << 32 | evt_trb.param_lo;
    if (trb_phys == 0) return null;
    // The event names the transfer TRB we issued, by its physical address
    // in the transfer ring; its parameter is the report buffer's. Both are
    // 64 bits wide: the ring and the buffer can sit above 4 GiB.
    const completed_words: [*]volatile u32 = @ptrFromInt(paging.physToVirt(trb_phys));
    const data_addr: u64 = @as(u64, completed_words[1]) << 32 | completed_words[0];
    if (data_addr == 0) return null;

    // Only process data on success/short packet
    if (cc == 1 or cc == 13) {
        dev.errors = 0;
        const data: [*]volatile const u8 = @ptrFromInt(paging.physToVirt(data_addr));
        const left: u32 = evt_trb.status & 0xFFFFFF; // room the report did not fill
        const report = data[0 .. dev.report_len - @min(left, dev.report_len)];
        if (dev.is_keyboard) {
            if (report.len >= 8) processKeyboardReport(dev, data);
        } else if (dev.pointer) |*layout| {
            processPointerReport(layout, report);
        } else if (report.len >= 3) {
            processMouseReport(data);
        }
    }

    if (!hid_ring_active[dev_i]) return null;
    queueReport(dev_i, data_addr);
    requeue_count +%= 1;
    return dev_i;
}

/// While a command/MSC wait drains the event ring, transfer events from
/// HID slots interleave with the awaited event. waitForEvent used to
/// silently DISCARD them: key releases were eaten (stuck/spamming keys —
/// live on usb-mouse configs where the idle watchdog issues commands mid-
/// typing), one in-flight TRB leaked per drop, and a TRANSFER wait for MSC
/// could even return a KEYBOARD completion as its own. Route HID-slot
/// events through the normal path instead; true = consumed, keep waiting.
fn routeHidEventDuringWait(evt_trb: TRB) bool {
    if (hidDeviceOf(evt_trb) == null) return false;
    if (handleHidTransferEvent(evt_trb)) |dev_i| {
        ringDoorbell(devices[dev_i].slot_id, devices[dev_i].ep_dci);
    }
    return true;
}

/// Whether irq0's 10 Hz backstop has anything for pollHID: the typematic
/// gate still closed (it only reopens from a drain), or an event the MSI-X
/// path missed at the dequeue slot. RAM reads only; called on the BSP with
/// IF=0, so no drain is mid-way through the cursors.
pub fn hidSweepWanted() bool {
    if (!enumeration_done or device_count == 0) return false;
    if (@atomicLoad(bool, &keyboard.ext_events_pending, .acquire)) return true;
    return ((evt_ring.trbs[evt_dequeue].control & 1) != 0) == evt_cycle;
}

pub fn pollHID() void {
    @import("../../cpu/smp.zig").assertBSP("xhci.pollHID");
    // Self-serialize via IRQ-disable (Inc 2c). The drain mutates non-atomic
    // ring cursors (evt_dequeue/evt_cycle); with the MSI-X handler now
    // draining INLINE, an xHCI IRQ landing mid-way through a TASK-context
    // drain (ksoftirqd: 10 Hz backstop or budget-overflow re-raise) would
    // NEST a second drain over the same cursors — double-processed input
    // events at best, a desynced cycle bit at worst. cli for the drain's
    // duration (≤128 tiny TRBs, microseconds — exactly the old IRQ0-inline
    // posture) makes every drain atomic on the BSP regardless of caller.
    // No-op cost when already in IRQ context (IF=0 → restore is a no-op).
    var irq_flags: u64 = 0;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (irq_flags),
    );
    defer if (irq_flags & 0x200 != 0) asm volatile ("sti");
    // iretq-frame tripwire (task #230). pollHID runs every IRQ0 tick on
    // BSP and consumes user-mode pointers from completed transfer TRBs;
    // it's a prime candidate for wild writes during paint clicks. Check
    // at entry AND exit so we can distinguish "corrupted before pollHID"
    // from "corrupted by pollHID".
    @import("../../debug/iretq_canary.zig").check(@src());
    defer @import("../../debug/iretq_canary.zig").check(@src());
    if (!enumeration_done or device_count == 0) return;
    // sendCommand / mscScsiCommand are mid-flight on some CPU and have
    // claimed the event ring — deferring HID drain by one tick (10 ms)
    // is invisible to the user, while letting pollHID drain here would
    // race the awaited event out from under them. (HID events that land
    // during the op are processed inline by routeHidEventDuringWait, so
    // input isn't lost — but the typematic gate is deliberately NOT
    // reopened here: between lock-set and the wait loop's next ring walk
    // a release can sit queued, and reopening would re-admit the stale-
    // key spam window. Gate liveness instead rides irq0.zig's 10 Hz .hid
    // backstop, which must keep firing while the gate is closed — see the
    // ⚠ there and hidSweepWanted.)
    if (event_drain_locked) return;
    poll_count +%= 1;

    // Snapshot for the typematic-gate reopen below: only a drain that saw
    // no NEW interrupt land mid-flight may declare key_state current.
    // (BSP-only access — MSI-X is BSP-directed and assertBSP holds above.)
    const irq_seq_at_entry = xhci_irq_count;

    // Process all pending events from the event ring
    var processed: u32 = 0;
    var db_mask: u8 = 0; // devices needing a doorbell after the loop
    var ring_emptied = false; // exited on cycle mismatch vs the 128 budget
    while (processed < 128) : (processed += 1) {
        const evt_trb = evt_ring.trbs[evt_dequeue];
        const cycle_bit = (evt_trb.control & 1) != 0;
        if (cycle_bit != evt_cycle) {
            ring_emptied = true;
            break;
        }

        const trb_type = @as(u8, @truncate((evt_trb.control >> 10) & 0x3F));

        evt_dequeue += 1;
        if (evt_dequeue >= EVT_RING_SIZE) {
            evt_dequeue = 0;
            evt_cycle = !evt_cycle;
            wrap_count +%= 1;
        }

        event_count +%= 1;
        if (trb_type != TRB_EVENT_TRANSFER) continue;
        if (handleHidTransferEvent(evt_trb)) |dev_i| {
            db_mask |= @as(u8, 1) << @intCast(dev_i);
        }
    }

    // Ring each dirty device's doorbell ONCE for all its re-queued TRBs.
    // The doorbell is an idempotent "check your ring" kick and each MMIO
    // write is a VM exit — the old per-event ringing cost a 128-event
    // burst 128 exits. The single sfence orders every TRB control-bit
    // write above before any kick. No refill beyond the re-queues: the
    // ring self-sustains, 1 event in = 1 TRB re-queued.
    if (db_mask != 0) {
        asm volatile ("sfence" ::: .{ .memory = true });
        for (0..device_count) |i| {
            if (db_mask & (@as(u8, 1) << @intCast(i)) != 0) {
                ringDoorbell(devices[i].slot_id, devices[i].ep_dci);
            }
        }
    }

    // Update ERDP once after processing all events
    if (processed > 0) {
        const erdp_phys = evt_ring.phys + @as(usize, evt_dequeue) * 16;
        const ir0_base = rt_base + 0x20;
        writeReg64(ir0_base + 0x18, erdp_phys | (1 << 3));
    }

    // Budget exhausted with events still queued (storm pile-up). Re-raise
    // so ksoftirqd finishes the drain promptly instead of leaving the tail
    // to the 10 Hz backstop — a key-release stuck in that tail for 100 ms
    // is typematic spam fuel. Task-context raise: safe (we ARE ksoftirqd's
    // .hid action; the pending bit just re-runs us before it sleeps).
    if (!ring_emptied) {
        _ = @import("../../irq/softirq.zig").raise(.hid);
    }

    // Reopen the typematic gate only if the ring is actually EMPTY (a
    // budget exit may leave a release queued past our exit point) and no
    // new IRQ landed mid-drain — either way the pending re-raise / the new
    // IRQ's raise(.hid) re-runs us to clear it then.
    if (ring_emptied and xhci_irq_count == irq_seq_at_entry) {
        @atomicStore(bool, &keyboard.ext_events_pending, false, .release);
    }
}

const CC_BABBLE = 3;
const CC_TRANSACTION = 4;
const CC_STALL = 6;
const CC_SPLIT = 36;

/// Errors in a row after which a device is given up.
const MAX_HID_ERRORS = 8;

/// Set in IRQ context when an interrupt endpoint halts, consumed by the
/// desktop's main loop.
pub var hid_needs_reset: bool = false;

/// Restart the interrupt endpoints an error has halted. MUST be called from
/// the main loop (not IRQ), needs interrupts enabled.
///
/// Silence is not an error: a mouse at rest answers NAK and no event comes.
pub fn recoverHid() void {
    hid_needs_reset = false; // first, so that a halt from here on is seen
    for (devices[0..device_count], 0..) |*dev, i| {
        if (!dev.active or !dev.halted) continue;
        dev.halted = false;
        const unplugged = readReg(portscAddr(dev.port)) & PORTSC_CCS == 0;
        if (unplugged or dev.errors > MAX_HID_ERRORS) {
            debug.klog("[xhci] slot {d} DCI {d}: {s}\n", .{ dev.slot_id, dev.ep_dci, if (unplugged) "unplugged" else "keeps failing, given up" });
            dev.active = false;
            continue;
        }
        const ring = &hid_rings[i];
        @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ring.phys)))[0 .. RING_SIZE * 16], 0);
        ring.enqueue = 0;
        ring.cycle = true;
        const ok = restartEndpoint(dev.slot_id, dev.ep_dci, ring);
        debug.klog("[xhci] slot {d} DCI {d}: endpoint restart {s}\n", .{ dev.slot_id, dev.ep_dci, if (ok) "OK" else "FAILED" });
        if (ok) queueInterruptTransfers(@intCast(i)) else dev.active = false;
    }
}

// --- HID Report Processing ---

// Boot keyboard report: [modifier, reserved, key1, key2, key3, key4, key5, key6]
var prev_modifiers: u8 = 0;

fn processKeyboardReport(dev: *DeviceSlot, data: [*]volatile const u8) void {
    const prev_keys = &dev.prev_keys;
    const modifiers = data[0];
    // Ctrl, Alt or the GUI key going down or up. One the host never
    // released shows here: letters then come as control codes.
    if ((modifiers ^ prev_modifiers) & 0xDD != 0) {
        debug.klog("[kbd] modifiers 0x{X:0>2} -> 0x{X:0>2}\n", .{ prev_modifiers, modifiers });
    }
    prev_modifiers = modifiers;
    // Check modifier changes
    keyboard.shift_held = (modifiers & 0x22) != 0; // Left or Right Shift
    keyboard.ctrl_held = (modifiers & 0x11) != 0; // Left or Right Ctrl
    keyboard.alt_held = (modifiers & 0x44) != 0; // Left or Right Alt
    keyboard.mods.shift = keyboard.shift_held;
    keyboard.mods.ctrl = keyboard.ctrl_held;
    keyboard.mods.alt = keyboard.alt_held;

    // Set key_state for modifier keys so keyHeld() works for Ctrl/Shift/Alt
    keyboard.key_state[0x1D] = keyboard.ctrl_held; // Ctrl
    keyboard.key_state[0x2A] = (modifiers & 0x02) != 0; // LShift
    keyboard.key_state[0x36] = (modifiers & 0x20) != 0; // RShift
    keyboard.key_state[0x38] = keyboard.alt_held; // Alt

    // Process key presses (data[2..8])
    var ki: u8 = 0;
    while (ki < 6) : (ki += 1) {
        const key = data[2 + ki];
        if (key == 0) continue;

        // Check if this key was already pressed
        var was_pressed = false;
        for (prev_keys) |pk| {
            if (pk == key) { was_pressed = true; break; }
        }

        if (!was_pressed) {
            var ch = hidUsageToAscii(key, keyboard.shift_held);
            if (ch != 0) {
                // Apply Ctrl modifier: Ctrl+A..Z → 0x01..0x1A
                if (keyboard.ctrl_held) {
                    if (ch >= 'a' and ch <= 'z') {
                        ch = ch - 'a' + 1;
                    } else if (ch >= 'A' and ch <= 'Z') {
                        ch = ch - 'A' + 1;
                    }
                }
                keyboard.push(ch);
                // Typematic repeat: track by PS/2 scancode (not HID usage)
                // because keyboard.pollRepeat indexes `key_state[]` and that
                // table is keyed by PS/2 scancode below. Passing the HID
                // value (e.g. 0x04 for 'a') collides with whatever PS/2
                // scancode happens to share that number (0x04 = '3' on
                // PS/2 set 1) and pollRepeat ends up watching the wrong
                // key — fast typing then leaves auto-repeat firing on a
                // key the user already released. Convert to PS/2 here.
                const repeat_sc = hidUsageToScancode(key);
                if (repeat_sc != 0) {
                    keyboard.beginRepeatTracking(repeat_sc, ch, @import("../../proc/process.zig").tick_count);
                }
            }
        }
    }

    // Update key_state from current HID report for keyHeld() polling
    // First: clear all previously held keys
    for (prev_keys) |pk| {
        if (pk != 0) {
            const sc = hidUsageToScancode(pk);
            if (sc != 0) keyboard.key_state[sc] = false;
        }
    }
    // Then: set currently held keys
    for (0..6) |i| {
        const key = data[2 + i];
        if (key != 0) {
            const sc = hidUsageToScancode(key);
            if (sc != 0) keyboard.key_state[sc] = true;
        }
    }

    // Save current keys
    @memcpy(prev_keys[0..6], data[2..8]);
}

// Boot mouse report: [buttons, dx, dy]
fn processMouseReport(data: [*]volatile const u8) void {
    movePointer(data[0], @as(i8, @bitCast(data[1])), @as(i8, @bitCast(data[2])), 0);
}

fn processPointerReport(layout: *const hid_report.Pointer, report: []const volatile u8) void {
    const s = layout.decode(report) orelse return;
    if (layout.absolute) {
        placePointer(s.buttons, scaled(s.x, layout.x, mouse.screen_w), scaled(s.y, layout.y, mouse.screen_h), s.wheel);
    } else {
        movePointer(s.buttons, s.x, s.y, s.wheel);
    }
}

/// An absolute coordinate as a pixel of a screen `size` wide.
fn scaled(v: i32, field: hid_report.Field, size: i32) i32 {
    const range = @as(i64, field.max) - field.min + 1;
    if (range <= 0) return 0;
    const px = @divFloor((@as(i64, v) - field.min) * size, range);
    return @intCast(@max(0, @min(px, size - 1)));
}

fn movePointer(buttons: u8, dx: i32, dy: i32, wheel_delta: i32) void {
    const prev_buttons = mouse.buttons;
    mouse.setButtons(buttons & 0x07);
    const buttons_changed = mouse.buttons != prev_buttons;

    if (dx != 0 or dy != 0) {
        // Apply speed
        var adx = dx;
        var ady = dy;
        if (mouse.speed == 0) {
            adx = @divTrunc(adx, 2);
            ady = @divTrunc(ady, 2);
        } else if (mouse.speed == 2) {
            adx *|= 2;
            ady *|= 2;
        }

        mouse.raw_dx +%= adx;
        mouse.raw_dy +%= ady;
        mouse.x +|= adx;
        mouse.y +|= ady;
        if (mouse.x < 0) mouse.x = 0;
        if (mouse.y < 0) mouse.y = 0;
        if (mouse.x >= mouse.screen_w) mouse.x = mouse.screen_w - 1;
        if (mouse.y >= mouse.screen_h) mouse.y = mouse.screen_h - 1;
        mouse.moved = true;
    } else if (buttons_changed or wheel_delta != 0) {
        // Click without motion — still needs to wake the event-driven
        // compositor so the click reaches the focused window.
        mouse.moved = true;
    }
    if (wheel_delta != 0) mouse.wheel +%= wheel_delta;
}

fn placePointer(buttons: u8, x: i32, y: i32, wheel_delta: i32) void {
    const prev_buttons = mouse.buttons;
    const prev_x = mouse.x;
    const prev_y = mouse.y;

    mouse.setButtons(buttons & 0x07);
    mouse.x = x;
    mouse.y = y;
    if (wheel_delta != 0) mouse.wheel +%= wheel_delta;
    // Only flag `moved` when state actually changed. QEMU's usb-tablet
    // emits a HID report at ~125 Hz regardless of motion; with the
    // event-driven compositor's wake floor removed, an unconditional
    // moved=true would resume the desktop on every tick (10 ms) and
    // negate the whole event-driven idle win.
    if (mouse.x != prev_x or mouse.y != prev_y or mouse.buttons != prev_buttons or wheel_delta != 0) {
        mouse.moved = true;
    }
}

// HID Usage ID to ASCII (simplified boot keyboard mapping)
fn hidUsageToAscii(usage: u8, shift: bool) u8 {
    return switch (usage) {
        0x04...0x1D => if (shift) usage - 0x04 + 'A' else usage - 0x04 + 'a', // a-z
        0x1E...0x26 => if (shift) "!@#$%^&*("[usage - 0x1E] else usage - 0x1E + '1', // 1-9
        0x27 => if (shift) ')' else '0', // 0
        0x28 => '\n', // Enter
        0x29 => 0x1B, // Escape
        0x2A => 0x08, // Backspace
        0x2B => '\t', // Tab
        0x2C => ' ', // Space
        0x2D => if (shift) '_' else '-',
        0x2E => if (shift) '+' else '=',
        0x2F => if (shift) '{' else '[',
        0x30 => if (shift) '}' else ']',
        0x31 => if (shift) '|' else '\\',
        0x33 => if (shift) ':' else ';',
        0x34 => if (shift) '"' else '\'',
        0x35 => if (shift) '~' else '`',
        0x36 => if (shift) '<' else ',',
        0x37 => if (shift) '>' else '.',
        0x38 => if (shift) '?' else '/',
        0x3A...0x45 => keyboard.KEY_F1 + (usage - 0x3A), // F1-F12
        0x4F => keyboard.KEY_RIGHT,
        0x50 => keyboard.KEY_LEFT,
        0x51 => keyboard.KEY_DOWN,
        0x52 => keyboard.KEY_UP,
        else => 0,
    };
}

/// Map USB HID usage code to PS/2 scancode (for key_state tracking)
fn hidUsageToScancode(usage: u8) u8 {
    return switch (usage) {
        0x04 => 0x1E, // A
        0x05 => 0x30, // B
        0x06 => 0x2E, // C
        0x07 => 0x20, // D
        0x08 => 0x12, // E
        0x09 => 0x21, // F
        0x0A => 0x22, // G
        0x0B => 0x23, // H
        0x0C => 0x17, // I
        0x0D => 0x24, // J
        0x0E => 0x25, // K
        0x0F => 0x26, // L
        0x10 => 0x32, // M
        0x11 => 0x31, // N
        0x12 => 0x18, // O
        0x13 => 0x19, // P
        0x14 => 0x10, // Q
        0x15 => 0x13, // R
        0x16 => 0x1F, // S
        0x17 => 0x14, // T
        0x18 => 0x16, // U
        0x19 => 0x2F, // V
        0x1A => 0x11, // W
        0x1B => 0x2D, // X
        0x1C => 0x15, // Y
        0x1D => 0x2C, // Z
        0x1E => 0x02, // 1
        0x1F => 0x03, // 2
        0x20 => 0x04, // 3
        0x21 => 0x05, // 4
        0x22 => 0x06, // 5
        0x23 => 0x07, // 6
        0x24 => 0x08, // 7
        0x25 => 0x09, // 8
        0x26 => 0x0A, // 9
        0x27 => 0x0B, // 0
        0x28 => 0x1C, // Enter
        0x29 => 0x01, // Escape
        0x2A => 0x0E, // Backspace
        0x2B => 0x0F, // Tab
        0x2C => 0x39, // Space
        0x3A => 0x3B, // F1
        0x3B => 0x3C, // F2
        0x3C => 0x3D, // F3
        0x3D => 0x3E, // F4
        0x3E => 0x3F, // F5
        0x3F => 0x40, // F6
        0x40 => 0x41, // F7
        0x41 => 0x42, // F8
        0x42 => 0x43, // F9
        0x43 => 0x44, // F10
        0x44 => 0x57, // F11
        0x45 => 0x58, // F12
        0x4F => 0x4D, // Right arrow
        0x50 => 0x4B, // Left arrow
        0x51 => 0x50, // Down arrow
        0x52 => 0x48, // Up arrow
        else => 0,
    };
}

// --- Public API ---

pub fn isInitialized() bool {
    return initialized;
}

pub fn getMaxPorts() u8 {
    return max_ports;
}

pub fn getMaxSlots() u8 {
    return max_slots;
}

pub fn getDeviceCount() u8 {
    return device_count;
}

pub fn getMmioBase() usize {
    return mmio_base;
}

pub fn hasUsbMouse() bool {
    for (0..device_count) |i| {
        if (devices[i].active and devices[i].is_mouse) return true;
    }
    return false;
}

pub fn hasUsbKeyboard() bool {
    for (0..device_count) |i| {
        if (devices[i].active and devices[i].is_keyboard) return true;
    }
    return false;
}
