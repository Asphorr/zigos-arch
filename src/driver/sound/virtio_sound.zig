// virtio-sound (virtio v1.2 §5.14) — output-only driver.
//
// Probes a virtio-sound PCI device, enumerates its PCM streams, picks the
// first OUTPUT stream and configures it for the mixer's format, 22050 Hz S16
// stereo. The mixer hands over frames in pieces of up to mixer.CHUNK; each goes
// to the TX virtqueue in a buffer of its own, which the device gives back once
// it has played it.
//
// What's intentionally not implemented:
//   - Capture (RX queue is created but never used).
//   - Jack remap, channel maps beyond defaults.
//   - Format negotiation: we hardcode S16 stereo @ 22050 Hz.
//   - Multi-stream output (we lock onto the first output stream).
//   - MSI-X (we poll-only — no IRQ handler is registered).

const mixer = @import("mixer.zig");
const pci = @import("../bus/pci.zig");
const pmm = @import("../../mm/pmm.zig");
const Phys = @import("../../util/addr.zig").Phys;
const paging = @import("../../mm/paging.zig");
const debug = @import("../../debug/debug.zig");
const spinlock = @import("../../proc/spinlock.zig");
const iommu = @import("../iommu.zig");
const Deadline = @import("../../util/deadline.zig").Deadline;

// --- Constants ---

const VIRTIO_VENDOR: u16 = 0x1AF4;
// Modern virtio devices use PCI device ID = 0x1040 + virtio_device_id.
// virtio-sound is virtio device id 25 (per spec §5).
const VIRTIO_SOUND_DEVICE_ID: u16 = 0x1040 + 25;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_FAILED: u8 = 128;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

// Common config layout (modern virtio).
const CC_DEVICE_FEATURE_SELECT: u32 = 0x00;
const CC_DEVICE_FEATURE: u32 = 0x04;
const CC_DRIVER_FEATURE_SELECT: u32 = 0x08;
const CC_DRIVER_FEATURE: u32 = 0x0C;
const CC_MSIX_CONFIG: u32 = 0x10;
const CC_NUM_QUEUES: u32 = 0x12;
const CC_DEVICE_STATUS: u32 = 0x14;
const CC_CONFIG_GENERATION: u32 = 0x15;
const CC_QUEUE_SELECT: u32 = 0x16;
const CC_QUEUE_SIZE: u32 = 0x18;
const CC_QUEUE_MSIX_VECTOR: u32 = 0x1A;
const CC_QUEUE_ENABLE: u32 = 0x1C;
const CC_QUEUE_NOTIFY_OFF: u32 = 0x1E;
const CC_QUEUE_DESC_LO: u32 = 0x20;
const CC_QUEUE_DESC_HI: u32 = 0x24;
const CC_QUEUE_AVAIL_LO: u32 = 0x28;
const CC_QUEUE_AVAIL_HI: u32 = 0x2C;
const CC_QUEUE_USED_LO: u32 = 0x30;
const CC_QUEUE_USED_HI: u32 = 0x34;

// Virtqueue ordering (per virtio-sound spec §5.14.2).
const VQ_CONTROL: u16 = 0;
const VQ_EVENT: u16 = 1;
const VQ_TX: u16 = 2;
const VQ_RX: u16 = 3;

// Control plane request codes.
const VIRTIO_SND_R_JACK_INFO: u32 = 0x0001;
const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;
const VIRTIO_SND_R_CHMAP_INFO: u32 = 0x0200;

const VIRTIO_SND_S_OK: u32 = 0x8000;
const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;
const VIRTIO_SND_S_IO_ERR: u32 = 0x8003;

const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
const VIRTIO_SND_PCM_RATE_22050: u8 = 4;
const VIRTIO_SND_PCM_RATE_44100: u8 = 6;

// PCM stream direction (in the virtio_snd_pcm_info struct).
const VIRTIO_SND_D_OUTPUT: u8 = 0;
const VIRTIO_SND_D_INPUT: u8 = 1;

// --- Wire-protocol structures ---

const SndHdr = extern struct {
    code: u32 align(1),
};

const SndPcmHdr = extern struct {
    hdr: SndHdr,
    stream_id: u32 align(1),
};

const SndQueryInfo = extern struct {
    hdr: SndHdr,
    start_id: u32 align(1),
    count: u32 align(1),
    size: u32 align(1),
};

const SndPcmInfo = extern struct {
    hdr: extern struct {
        hda_fn_nid: u32 align(1),
    },
    features: u32 align(1),
    formats: u64 align(1),
    rates: u64 align(1),
    direction: u8,
    channels_min: u8,
    channels_max: u8,
    padding: [5]u8,
};

const SndPcmSetParams = extern struct {
    hdr: SndPcmHdr,
    buffer_bytes: u32 align(1),
    period_bytes: u32 align(1),
    features: u32 align(1),
    channels: u8,
    format: u8,
    rate: u8,
    padding: u8 = 0,
};

const SndPcmStatus = extern struct {
    status: u32 align(1),
    latency_bytes: u32 align(1),
};

/// First descriptor of every TX submission. The device reads stream_id to
/// route the bytes to the right PCM stream — same struct shape applies to
/// RX (capture) but we don't use that direction.
const SndPcmXfer = extern struct {
    stream_id: u32 align(1),
};

const SndConfig = extern struct {
    jacks: u32 align(1),
    streams: u32 align(1),
    chmaps: u32 align(1),
};

// --- Virtqueue (shared with virtio_gpu via driver/bus/virtio.zig) ---

const virtio = @import("../bus/virtio.zig");
const VirtqDesc = virtio.VirtqDesc;
const Virtqueue = virtio.Queue;

const MAX_QUEUE_SIZE: u16 = 64;
const NUM_TX_BUFS: u16 = 16;

/// One TX buffer: a frame of memory with all that one submission needs.
const TxBuf = extern struct {
    xfer: SndPcmXfer,
    _pad: [12]u8,
    frames: [mixer.CHUNK]mixer.Frame,
    status: SndPcmStatus,

    comptime {
        if (@sizeOf(TxBuf) > 4096) @compileError("a TX buffer has one frame of memory");
    }
};
const PERIOD_BYTES: u32 = mixer.CHUNK * @sizeOf(mixer.Frame);

// --- Driver state ---

var common_base: usize = 0;
var notify_base: usize = 0;
var notify_off_multiplier: u32 = 0;
var device_base: usize = 0;

var ctrl_vq: Virtqueue = .{};
var event_vq: Virtqueue = .{};
var tx_vq: Virtqueue = .{};

// Single-buffer scratch for control-queue cmd/resp (we serialize via ctrl_lock).
var ctrl_cmd_phys: usize = 0;
var ctrl_resp_phys: usize = 0;

// TX buffers. The frames each holds while the device has it, 0 when it is
// free; the head descriptor of a submission names its buffer. All of it under
// the mixer's lock.
var tx_phys: [NUM_TX_BUFS]usize = .{0} ** NUM_TX_BUFS;
var tx_frames: [NUM_TX_BUFS]u32 = .{0} ** NUM_TX_BUFS;
var tx_buf_of_desc: [MAX_QUEUE_SIZE]u8 = .{0xFF} ** MAX_QUEUE_SIZE;

var bars: pci.SavedBars = .{};
var output_stream_id: u32 = 0xFFFFFFFF;

var ctrl_lock: spinlock.SpinLock = .{};

// --- MMIO helpers ---

fn ccWrite8(off: u32, v: u8) void {
    const p: *volatile u8 = @ptrFromInt(common_base + off);
    p.* = v;
}
fn ccRead8(off: u32) u8 {
    const p: *volatile u8 = @ptrFromInt(common_base + off);
    return p.*;
}
fn ccWrite16(off: u32, v: u16) void {
    const p: *volatile u16 = @ptrFromInt(common_base + off);
    p.* = v;
}
fn ccRead16(off: u32) u16 {
    const p: *volatile u16 = @ptrFromInt(common_base + off);
    return p.*;
}
fn ccWrite32(off: u32, v: u32) void {
    const p: *volatile u32 = @ptrFromInt(common_base + off);
    p.* = v;
}
fn ccRead32(off: u32) u32 {
    const p: *volatile u32 = @ptrFromInt(common_base + off);
    return p.*;
}

fn devRead32(off: u32) u32 {
    const p: *volatile u32 = @ptrFromInt(device_base + off);
    return p.*;
}

// --- PCI capability parsing ---
// `pci.findVirtioCap` and `pci.mapBar` are used directly; no per-driver
// shim needed once we keep the `pci.PciDevice` from the bus cache.

const CapInfo = pci.VirtioCap;

// --- Virtqueue setup ---
// Backing logic now lives in virtio.Queue.init; this is a thin wrapper
// that supplies the driver's MAX_QUEUE_SIZE clamp.

fn setupQueue(qi: u16, vq: *Virtqueue) bool {
    return vq.init(common_base, qi, MAX_QUEUE_SIZE);
}

fn notifyQueue(qi: u16, vq: *const Virtqueue) void {
    const addr = notify_base + @as(usize, vq.notify_off) * notify_off_multiplier;
    @as(*volatile u16, @ptrFromInt(addr)).* = qi;
}

// --- Control-queue round-trip ---
//
// Builds a 2-descriptor chain (cmd buffer in to device, resp buffer back to
// driver) for one control message, kicks the queue, busy-waits for the host
// to bump used_idx, then copies the response back. Synchronous and serialized
// via ctrl_lock. Mirrors virtio_gpu's sendCmd almost line-for-line.

fn ctrlSend(cmd_buf: []const u8, resp_buf: []u8) bool {
    ctrl_lock.acquire();
    defer ctrl_lock.release();
    if (ctrl_vq.num_free < 2) return false;
    if (cmd_buf.len > 256 or resp_buf.len > 256) return false;

    const cmd_dst: [*]volatile u8 = @ptrFromInt(paging.physToVirt(ctrl_cmd_phys));
    for (0..cmd_buf.len) |i| cmd_dst[i] = cmd_buf[i];
    const resp_dst: [*]volatile u8 = @ptrFromInt(paging.physToVirt(ctrl_resp_phys));
    for (0..resp_buf.len) |i| resp_dst[i] = 0;

    const d0_idx = ctrl_vq.free_head;
    const d0 = ctrl_vq.descPtr(d0_idx);
    const d1_idx: u16 = @intCast(d0.next);
    const d1 = ctrl_vq.descPtr(d1_idx);
    ctrl_vq.free_head = @intCast(d1.next);
    ctrl_vq.num_free -= 2;

    d0.addr = ctrl_cmd_phys;
    d0.len = @intCast(cmd_buf.len);
    d0.flags = VRING_DESC_F_NEXT;
    d0.next = d1_idx;

    d1.addr = ctrl_resp_phys;
    d1.len = @intCast(resp_buf.len);
    d1.flags = VRING_DESC_F_WRITE;
    d1.next = 0;

    const ai = ctrl_vq.availIdx().*;
    ctrl_vq.availRing(ai % ctrl_vq.queue_size).* = d0_idx;
    asm volatile ("" ::: .{ .memory = true });
    ctrl_vq.availIdx().* = ai +% 1;
    notifyQueue(VQ_CONTROL, &ctrl_vq);

    var d = Deadline.ms(1000, "virtio-snd ctrl vq");
    while (ctrl_vq.last_used_idx == ctrl_vq.usedIdx().* and d.live()) {
        asm volatile ("pause");
    }
    const got = ctrl_vq.last_used_idx != ctrl_vq.usedIdx().*;
    if (got) ctrl_vq.last_used_idx +%= 1;
    d1.next = ctrl_vq.free_head;
    d0.next = d1_idx;
    ctrl_vq.free_head = d0_idx;
    ctrl_vq.num_free += 2;

    if (!got) return false;
    for (0..resp_buf.len) |i| resp_buf[i] = resp_dst[i];
    return true;
}

fn pcmCmd(code: u32, stream_id: u32) bool {
    const cmd: SndPcmHdr = .{ .hdr = .{ .code = code }, .stream_id = stream_id };
    const cmd_bytes: [*]const u8 = @ptrCast(&cmd);
    var resp: SndHdr = .{ .code = 0 };
    const resp_bytes: [*]u8 = @ptrCast(&resp);
    if (!ctrlSend(cmd_bytes[0..@sizeOf(SndPcmHdr)], resp_bytes[0..@sizeOf(SndHdr)])) return false;
    if (resp.code != VIRTIO_SND_S_OK) {
        debug.klog("[virtio-snd] PCM cmd 0x{X} failed: status=0x{X}\n", .{ code, resp.code });
        return false;
    }
    return true;
}

// --- Playback ---

/// Take back the buffers the device is done with.
fn reclaimTx() void {
    while (tx_vq.last_used_idx != tx_vq.usedIdx().*) {
        const id = tx_vq.usedRingId(tx_vq.last_used_idx % tx_vq.queue_size).*;
        tx_vq.last_used_idx +%= 1;
        if (id >= tx_vq.queue_size) continue; // the device's word, not ours
        const head: u16 = @intCast(id);
        const buf = tx_buf_of_desc[head];
        if (buf >= NUM_TX_BUFS) continue;
        tx_buf_of_desc[head] = 0xFF;
        tx_frames[buf] = 0;
        // The chain is as submit() linked it: three descriptors.
        const last = tx_vq.descPtr(@intCast(tx_vq.descPtr(@intCast(tx_vq.descPtr(head).next)).next));
        last.next = tx_vq.free_head;
        tx_vq.free_head = head;
        tx_vq.num_free += 3;
    }
}

pub const device = mixer.Device{ .queued = queued, .submit = submit };

fn queued() u32 {
    reclaimTx();
    var n: u32 = 0;
    for (tx_frames) |f| n += f;
    return n;
}

fn submit(frames: []const mixer.Frame) u32 {
    const i = for (tx_frames, 0..) |f, i| {
        if (f == 0) break i;
    } else return 0;
    if (frames.len == 0 or tx_vq.num_free < 3) return 0;
    const n: u32 = @intCast(@min(frames.len, mixer.CHUNK));

    const phys = tx_phys[i];
    const buf: *TxBuf = @ptrFromInt(paging.physToVirt(phys));
    buf.xfer.stream_id = output_stream_id;
    @memcpy(buf.frames[0..n], frames[0..n]);
    buf.status = .{ .status = 0, .latency_bytes = 0 };

    const d0_idx = tx_vq.free_head;
    const d0 = tx_vq.descPtr(d0_idx);
    const d1_idx: u16 = @intCast(d0.next);
    const d1 = tx_vq.descPtr(d1_idx);
    const d2_idx: u16 = @intCast(d1.next);
    const d2 = tx_vq.descPtr(d2_idx);
    tx_vq.free_head = @intCast(d2.next);
    tx_vq.num_free -= 3;

    d0.* = .{ .addr = phys + @offsetOf(TxBuf, "xfer"), .len = @sizeOf(SndPcmXfer), .flags = VRING_DESC_F_NEXT, .next = d1_idx };
    d1.* = .{ .addr = phys + @offsetOf(TxBuf, "frames"), .len = n * @sizeOf(mixer.Frame), .flags = VRING_DESC_F_NEXT, .next = d2_idx };
    d2.* = .{ .addr = phys + @offsetOf(TxBuf, "status"), .len = @sizeOf(SndPcmStatus), .flags = VRING_DESC_F_WRITE, .next = 0 };
    tx_buf_of_desc[d0_idx] = @intCast(i);
    tx_frames[i] = n;

    const ai = tx_vq.availIdx().*;
    tx_vq.availRing(ai % tx_vq.queue_size).* = d0_idx;
    asm volatile ("" ::: .{ .memory = true });
    tx_vq.availIdx().* = ai +% 1;
    notifyQueue(VQ_TX, &tx_vq);
    return n;
}

// --- Initialization ---

const SoundConfigPick = struct { stream_id: u32, ok: bool };

fn pickOutputStream(num_streams: u32) SoundConfigPick {
    if (num_streams == 0) return .{ .stream_id = 0, .ok = false };

    var query: SndQueryInfo = .{
        .hdr = .{ .code = VIRTIO_SND_R_PCM_INFO },
        .start_id = 0,
        .count = num_streams,
        .size = @sizeOf(SndPcmInfo),
    };
    const cmd_bytes: [*]const u8 = @ptrCast(&query);

    // Header + per-stream info packed by the device. Keep the response buffer
    // small and bail if the device claims more streams than we can hold.
    const max_streams: u32 = 8;
    if (num_streams > max_streams) return .{ .stream_id = 0, .ok = false };
    var resp: [@sizeOf(SndHdr) + @sizeOf(SndPcmInfo) * 8]u8 = undefined;
    const resp_len = @sizeOf(SndHdr) + @sizeOf(SndPcmInfo) * num_streams;
    if (!ctrlSend(cmd_bytes[0..@sizeOf(SndQueryInfo)], resp[0..resp_len])) return .{ .stream_id = 0, .ok = false };
    const hdr: *const SndHdr = @ptrCast(@alignCast(&resp[0]));
    if (hdr.code != VIRTIO_SND_S_OK) return .{ .stream_id = 0, .ok = false };

    for (0..num_streams) |i| {
        const off = @sizeOf(SndHdr) + i * @sizeOf(SndPcmInfo);
        const info: *const SndPcmInfo = @ptrCast(@alignCast(&resp[off]));
        if (info.direction == VIRTIO_SND_D_OUTPUT) {
            return .{ .stream_id = @intCast(i), .ok = true };
        }
    }
    return .{ .stream_id = 0, .ok = false };
}

pub fn init() bool {
    debug.klog("[virtio-snd] Scanning for device...\n", .{});

    const dev_found = pci.findByVendorDevice(VIRTIO_VENDOR, VIRTIO_SOUND_DEVICE_ID) orelse {
        debug.klog("[virtio-snd] No device found\n", .{});
        return false;
    };
    debug.klog("[virtio-snd] Found device at {d}:{d}\n", .{ dev_found.bus, dev_found.dev });

    // Bus-master + MEM/IO + INTx-disable (uses MSI-X via virtio common cap).
    var bind = pci.bindDevice(dev_found);
    defer bind.deinit();

    // IOMMU Phase 3: own SL page table; map virtqueues + scratch
    // buffers + TX pool entries as they're allocated below.
    _ = iommu.enableIsolation(dev_found.bus, dev_found.dev, dev_found.func);

    const common_cap = pci.findVirtioCap(dev_found, VIRTIO_PCI_CAP_COMMON_CFG) orelse {
        debug.klog("[virtio-snd] No common config cap\n", .{});
        return false;
    };
    const notify_cap = pci.findVirtioCap(dev_found, VIRTIO_PCI_CAP_NOTIFY_CFG) orelse {
        debug.klog("[virtio-snd] No notify cap\n", .{});
        return false;
    };
    const device_cap = pci.findVirtioCap(dev_found, VIRTIO_PCI_CAP_DEVICE_CFG) orelse {
        debug.klog("[virtio-snd] No device-config cap\n", .{});
        return false;
    };

    const common_bar = pci.mapBar(dev_found, common_cap.bar, 0x4000) orelse return false;
    const notify_bar = pci.mapBar(dev_found, notify_cap.bar, 0x4000) orelse return false;
    const device_bar = pci.mapBar(dev_found, device_cap.bar, 0x4000) orelse return false;

    common_base = common_bar + common_cap.offset;
    notify_base = notify_bar + notify_cap.offset;
    notify_off_multiplier = notify_cap.notify_off_mult;
    device_base = device_bar + device_cap.offset;

    bars = pci.SavedBars.of(dev_found);
    const num_streams = handshake() orelse return false;
    if (!setupQueue(VQ_CONTROL, &ctrl_vq)) return false;
    if (!setupQueue(VQ_EVENT, &event_vq)) return false; // nothing is ever posted to it
    if (!setupQueue(VQ_TX, &tx_vq)) return false;

    // Map both virtqueue rings (desc/avail share one frame; used has its own).
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, ctrl_vq.desc_phys, 4096, .{});
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, ctrl_vq.used_phys, 4096, .{});
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, tx_vq.desc_phys, 4096, .{});
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, tx_vq.used_phys, 4096, .{});

    // Allocate scratch buffers used by the control round-trip.
    ctrl_cmd_phys = (pmm.allocFrame() orelse return false).raw();
    ctrl_resp_phys = (pmm.allocFrame() orelse return false).raw();
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, ctrl_cmd_phys, 4096, .{});
    _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, ctrl_resp_phys, 4096, .{});
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ctrl_cmd_phys)))[0..4096], 0);
    @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(ctrl_resp_phys)))[0..4096], 0);

    for (&tx_phys) |*phys| {
        phys.* = (pmm.allocFrame() orelse return false).raw();
        _ = iommu.dmaMap(dev_found.bus, dev_found.dev, dev_found.func, phys.*, 4096, .{});
        @memset(@as([*]u8, @ptrFromInt(paging.physToVirt(phys.*)))[0..4096], 0);
    }

    if (!startStream(num_streams)) {
        for ([_]usize{ ctrl_cmd_phys, ctrl_resp_phys } ++ tx_phys) |phys| pmm.freeFrame(Phys.of(phys));
        return false;
    }
    bind.commit();
    return true;
}

/// After S3: the device is as it was at power-on, our memory is not. What was
/// queued is gone.
pub fn resumeFromS3() bool {
    const dev = pci.findByVendorDevice(VIRTIO_VENDOR, VIRTIO_SOUND_DEVICE_ID) orelse return false;
    bars.restore(dev);
    var bind = pci.bindDevice(dev);
    defer bind.deinit();
    const num_streams = handshake() orelse return false;
    if (!ctrl_vq.reprogram(common_base, VQ_CONTROL)) return false;
    if (!event_vq.reprogram(common_base, VQ_EVENT)) return false;
    if (!tx_vq.reprogram(common_base, VQ_TX)) return false;
    tx_frames = @splat(0);
    tx_buf_of_desc = @splat(0xFF);
    if (!startStream(num_streams)) return false;
    bind.commit();
    return true;
}

/// Reset the device and agree on features; how many PCM streams it has.
fn handshake() ?u32 {
    // Reset → ACK → DRIVER (per virtio §3.1.1)
    ccWrite8(CC_DEVICE_STATUS, 0);
    var d = Deadline.ms(100, "virtio-snd reset drain");
    while (ccRead8(CC_DEVICE_STATUS) != 0 and d.live()) {
        asm volatile ("pause");
    }
    ccWrite8(CC_DEVICE_STATUS, STATUS_ACKNOWLEDGE);
    ccWrite8(CC_DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    // Read device features (low 32 bits) — virtio-sound has no feature bits in v1.2,
    // so we negotiate zero. Still need to set FEATURES_OK to advance the handshake.
    ccWrite32(CC_DEVICE_FEATURE_SELECT, 0);
    _ = ccRead32(CC_DEVICE_FEATURE);
    ccWrite32(CC_DRIVER_FEATURE_SELECT, 0);
    ccWrite32(CC_DRIVER_FEATURE, 0);
    ccWrite32(CC_DRIVER_FEATURE_SELECT, 1);
    ccWrite32(CC_DRIVER_FEATURE, 0);

    ccWrite8(CC_DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
    if ((ccRead8(CC_DEVICE_STATUS) & STATUS_FEATURES_OK) == 0) {
        debug.klog("[virtio-snd] FEATURES_OK rejected\n", .{});
        return null;
    }

    // Read device config (jacks, streams, chmaps).
    const num_jacks = devRead32(0);
    const num_streams = devRead32(4);
    const num_chmaps = devRead32(8);
    debug.klog("[virtio-snd] jacks={d} streams={d} chmaps={d}\n", .{ num_jacks, num_streams, num_chmaps });
    if (num_streams == 0) {
        debug.klog("[virtio-snd] No PCM streams advertised\n", .{});
        return null;
    }
    return num_streams;
}

/// With the queues in place: let the device run and start its output stream.
fn startStream(num_streams: u32) bool {
    ccWrite8(CC_DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);

    // Find an output stream and set it up: SET_PARAMS → PREPARE → START.
    const pick = pickOutputStream(num_streams);
    if (!pick.ok) {
        debug.klog("[virtio-snd] No output stream\n", .{});
        return false;
    }
    output_stream_id = pick.stream_id;
    debug.klog("[virtio-snd] Using output stream {d}\n", .{output_stream_id});

    var sp: SndPcmSetParams = .{
        .hdr = .{ .hdr = .{ .code = VIRTIO_SND_R_PCM_SET_PARAMS }, .stream_id = output_stream_id },
        .buffer_bytes = PERIOD_BYTES * NUM_TX_BUFS,
        .period_bytes = PERIOD_BYTES,
        .features = 0,
        .channels = 2,
        .format = VIRTIO_SND_PCM_FMT_S16,
        .rate = VIRTIO_SND_PCM_RATE_22050,
    };
    {
        const cmd_bytes: [*]const u8 = @ptrCast(&sp);
        var resp: SndHdr = .{ .code = 0 };
        const resp_bytes: [*]u8 = @ptrCast(&resp);
        if (!ctrlSend(cmd_bytes[0..@sizeOf(SndPcmSetParams)], resp_bytes[0..@sizeOf(SndHdr)])) return false;
        if (resp.code != VIRTIO_SND_S_OK) {
            debug.klog("[virtio-snd] SET_PARAMS failed: 0x{X}\n", .{resp.code});
            return false;
        }
    }
    if (!pcmCmd(VIRTIO_SND_R_PCM_PREPARE, output_stream_id)) return false;
    if (!pcmCmd(VIRTIO_SND_R_PCM_START, output_stream_id)) return false;

    debug.klog("[virtio-snd] Ready (22050 Hz S16 stereo)\n", .{});
    return true;
}
