// AC97 Audio Driver — Intel ICH-compatible codec via PCI
//
// 16-bit stereo at the mixer's 22050 Hz (variable rate audio). The controller
// plays a ring of buffers from a descriptor list up to the last valid one and
// halts there; a new one behind it, and it goes on. Polled, no interrupt.

const mixer = @import("mixer.zig");
const io = @import("../../io.zig");
const pci = @import("../bus/pci.zig");
const pmm = @import("../../mm/pmm.zig");
const paging = @import("../../mm/paging.zig");
const debug = @import("../../debug/debug.zig");
const delay = @import("../../time/delay.zig");
const iommu = @import("../iommu.zig");

// NAM (Native Audio Mixer) register offsets — BAR0
const NAM_RESET: u16 = 0x00;
const NAM_MASTER_VOL: u16 = 0x02;
const NAM_PCM_VOL: u16 = 0x18;
const NAM_EXT_AUDIO_CTRL: u16 = 0x2A;
const NAM_SAMPLE_RATE: u16 = 0x2C;

// NABM (Native Audio Bus Master) register offsets — BAR1
const PO_BDBAR: u16 = 0x10; // Buffer Descriptor Base Address (u32)
const PO_CIV: u16 = 0x14; // Current Index Value (u8)
const PO_LVI: u16 = 0x15; // Last Valid Index (u8)
const PO_SR: u16 = 0x16; // Status (u16)
const PO_PICB: u16 = 0x18; // Samples left in the current buffer (u16)
const PO_CR: u16 = 0x1B; // Control (u8)
const GLOB_CNT: u16 = 0x2C; // Global Control (u32)
const GLOB_STA: u16 = 0x30; // Global Status (u32)

const SR_HALTED: u16 = 1; // DCH: past the last valid buffer, or never started

const BDL_ENTRIES: u8 = 32;
const BUF_BYTES: u32 = mixer.CHUNK * @sizeOf(mixer.Frame);
const BUF_PAGES: u32 = @as(u32, BDL_ENTRIES) * BUF_BYTES / 4096;

// Buffer Descriptor entry (8 bytes each)
const BufferDesc = extern struct {
    addr: u32, // physical address of PCM data
    length: u16, // number of 16-bit samples: two in a stereo frame
    flags: u16, // bit 14 = silence after it when nothing follows, bit 15 = IOC
};

var nam_base: u16 = 0;
var nabm_base: u16 = 0;
var bdl_phys: usize = 0;
var buf_phys: usize = 0;
var bars: pci.SavedBars = .{};
// Under the mixer's lock. Buffers go round: the next one to fill, and the
// frames in each.
var next: u8 = 0;
var frames_in: [BDL_ENTRIES]u32 = @splat(0);
var started: bool = false;

pub fn init() bool {
    // Find AC97 device: multimedia audio controller
    const dev = pci.findByClass(0x04, 0x01, 0x00) orelse {
        debug.klog("[ac97] No device found\n", .{});
        return false;
    };

    debug.klog("[ac97] Found at bus={d} dev={d} irq={d}\n", .{ dev.bus, dev.dev, dev.irq_line });

    // I/O + MEM + bus master, INTx kept (AC97 has no MSI cap).
    var bind = pci.bindDeviceLegacyIrq(dev);
    defer bind.deinit();

    // IOMMU Phase 3: switch to own SL page table before any DMA. BDL and
    // audio buffers are mapped after their allocation below; the device
    // reads them once we write PO_BDBAR and the PCM channel kicks off.
    _ = iommu.enableIsolation(dev.bus, dev.dev, dev.func);

    bars = pci.SavedBars.of(dev);
    // I/O BARs already had the type bit stripped during enumeration.
    nam_base = @truncate(dev.bars[0]);
    nabm_base = @truncate(dev.bars[1]);

    debug.klog("[ac97] NAM=0x{X:0>4} NABM=0x{X:0>4}\n", .{ nam_base, nabm_base });

    // The BDL and the buffers it lists: AC97 has 32-bit address registers.
    const bdl = pmm.allocFrameBelow4G() orelse return false;
    const buf = pmm.allocContiguousBelow4G(BUF_PAGES) orelse {
        pmm.freeFrame(bdl);
        return false;
    };
    bdl_phys = bdl.raw();
    buf_phys = buf.raw();
    @memset(bdl.toVirt().ptr([*]u8)[0..4096], 0);
    @memset(buf.toVirt().ptr([*]u8)[0 .. BUF_PAGES * 4096], 0);
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, bdl_phys, 4096, .{});
    _ = iommu.dmaMap(dev.bus, dev.dev, dev.func, buf_phys, BUF_PAGES * 4096, .{});

    program();
    debug.klog("[ac97] Initialized (sample rate: {d} Hz)\n", .{mixer.RATE});
    bind.commit();
    return true;
}

/// After S3: the device is as it was at power-on, our memory is not.
pub fn resumeFromS3() bool {
    const dev = pci.findByClass(0x04, 0x01, 0x00) orelse return false;
    bars.restore(dev);
    var bind = pci.bindDeviceLegacyIrq(dev);
    defer bind.deinit();
    program();
    bind.commit();
    return true;
}

/// Reset the codec and the output channel and set them up.
fn program() void {
    // Cold reset via Global Control
    io.outl(nabm_base + GLOB_CNT, 0x02); // cold reset
    delay.ms(10);
    io.outl(nabm_base + GLOB_CNT, 0x00); // clear reset
    delay.ms(10);

    // Wait for codec ready
    for (0..100) |_| {
        const sta = io.inl(nabm_base + GLOB_STA);
        if (sta & 0x100 != 0) break; // primary codec ready
        delay.ms(1);
    }

    // Reset codec via NAM
    io.outb16(nam_base + NAM_RESET, 0);
    delay.ms(5);

    // Set volumes (0 = max for master, lower values for PCM)
    io.outb16(nam_base + NAM_MASTER_VOL, 0x0000);
    io.outb16(nam_base + NAM_PCM_VOL, 0x0808);

    // Enable Variable Rate Audio
    var ext = io.inw(nam_base + NAM_EXT_AUDIO_CTRL);
    ext |= 1;
    io.outb16(nam_base + NAM_EXT_AUDIO_CTRL, ext);
    delay.ms(2);

    // Set sample rate
    io.outb16(nam_base + NAM_SAMPLE_RATE, mixer.RATE);

    // Reset PCM out channel
    io.outb(nabm_base + PO_CR, 0x02); // reset
    delay.ms(1);
    io.outb(nabm_base + PO_CR, 0x00); // clear reset

    // Set BDL base address
    io.outl(nabm_base + PO_BDBAR, @truncate(bdl_phys));
    next = 0;
    started = false;
}

pub const device = mixer.Device{ .queued = queued, .submit = submit };

/// Buffers from the one that plays to the last one filled.
fn inFlight() u8 {
    if (!started or io.inw(nabm_base + PO_SR) & SR_HALTED != 0) return 0;
    const current = io.inb(nabm_base + PO_CIV) % BDL_ENTRIES;
    return (next + BDL_ENTRIES - current) % BDL_ENTRIES;
}

fn queued() u32 {
    const n = inFlight();
    if (n == 0) return 0;
    var sum: u32 = io.inw(nabm_base + PO_PICB) / 2;
    var i: u8 = 1;
    while (i < n) : (i += 1) sum += frames_in[(next + BDL_ENTRIES - i) % BDL_ENTRIES];
    return sum;
}

fn submit(frames: []const mixer.Frame) u32 {
    // One stays empty: all of them in flight would look like none.
    if (frames.len == 0 or inFlight() >= BDL_ENTRIES - 1) return 0;
    const n: u32 = @intCast(@min(frames.len, mixer.CHUNK));
    const phys = buf_phys + @as(usize, next) * BUF_BYTES;
    const buf: [*]mixer.Frame = @ptrFromInt(paging.physToVirt(phys));
    @memcpy(buf[0..n], frames[0..n]);
    const bdl: [*]volatile BufferDesc = @ptrFromInt(paging.physToVirt(bdl_phys));
    bdl[next] = .{ .addr = @intCast(phys), .length = @intCast(n * 2), .flags = 0x4000 };
    asm volatile ("" ::: .{ .memory = true });
    frames_in[next] = n;
    // A halted controller goes on by itself when the last valid index moves.
    io.outb(nabm_base + PO_LVI, next);
    next = (next + 1) % BDL_ENTRIES;
    if (!started) {
        io.outb(nabm_base + PO_CR, 0x01); // run
        started = true;
    }
    return n;
}
