// nic — single dispatch point for the TCP/IP stack to talk to whatever
// network card the kernel found. Probe order:
//   1. virtio-net  — preferred when present (QEMU's default, fastest path)
//   2. I225 / I226 — modern Intel 2.5 GbE on most 2020+ motherboards
//   3. e1000       — Intel's gigabit cards, 8254x to I219
// First driver whose init() returns true wins. Backends added here just
// need init/isReady/send/recv/rxRelease/getMac.

const virtio_net = @import("nic/virtio_net.zig");
const igc = @import("nic/i225.zig");
const e1000 = @import("nic/e1000.zig");
const debug = @import("../debug/debug.zig");

const Backend = enum { none, virtio, igc, e1000 };
var backend: Backend = .none;

pub fn init() bool {
    if (virtio_net.init()) {
        backend = .virtio;
        debug.klog("[nic] using virtio-net\n", .{});
        return true;
    }
    if (igc.init()) {
        backend = .igc;
        debug.klog("[nic] using Intel I225/I226\n", .{});
        return true;
    }
    if (e1000.init()) {
        backend = .e1000;
        debug.klog("[nic] using {s}\n", .{e1000.name()});
        return true;
    }
    debug.klog("[nic] no NIC found — networking disabled\n", .{});
    return false;
}

pub fn isReady() bool {
    return switch (backend) {
        .none => false,
        .virtio => virtio_net.isReady(),
        .igc => igc.isReady(),
        .e1000 => e1000.isReady(),
    };
}

/// Human-readable driver name. Stable across the backend's lifetime —
/// once `init()` picks a driver we never swap. Used by /proc/netinfo and
/// any userspace tool that wants to print which NIC is in use.
pub fn name() []const u8 {
    return switch (backend) {
        .none => "(none)",
        .virtio => "virtio-net",
        .igc => "Intel I225/I226",
        .e1000 => e1000.name(),
    };
}

pub fn getMac() [6]u8 {
    return switch (backend) {
        .none => [_]u8{ 0, 0, 0, 0, 0, 0 },
        .virtio => virtio_net.getMac(),
        .igc => igc.getMac(),
        .e1000 => e1000.getMac(),
    };
}

pub fn send(data: []const u8) bool {
    return switch (backend) {
        .none => false,
        .virtio => virtio_net.send(data),
        .igc => igc.send(data),
        .e1000 => e1000.send(data),
    };
}

pub fn recv() ?[]volatile u8 {
    return switch (backend) {
        .none => null,
        .virtio => virtio_net.recv(),
        .igc => igc.recv(),
        .e1000 => e1000.recv(),
    };
}

/// 0 while the card has no link, else which link this is: another number later
/// means that the machine was asleep in between, or the cable out. Only e1000
/// sees the cable; I225 is 1 for good.
pub fn link() u32 {
    return switch (backend) {
        .none => 0,
        .virtio => virtio_net.link(),
        .e1000 => e1000.link(),
        .igc => 1,
    };
}

/// Before S3; resumeFromS3 follows, whether the machine slept or not.
pub fn suspendForS3() void {
    switch (backend) {
        .virtio => virtio_net.suspendForS3(),
        .e1000 => e1000.suspendForS3(),
        .none, .igc => {},
    }
}

/// S3 took the card's power. True when it is back, or there is nothing to
/// bring back.
pub fn resumeFromS3() bool {
    return switch (backend) {
        .none => true,
        .virtio => virtio_net.resumeFromS3(),
        .e1000 => e1000.resumeFromS3(),
        .igc => false,
    };
}

/// Called from netd every pass: a driver that takes frames by interrupt
/// checks none went missing.
pub fn watchdog() void {
    if (backend == .e1000) e1000.watchdog();
}

/// The receive side's state, for stall dumps.
pub fn dumpState() void {
    if (backend == .e1000) e1000.dumpState();
}

pub fn rxRelease() void {
    switch (backend) {
        .none => {},
        .virtio => virtio_net.rxRelease(),
        .igc => igc.rxRelease(),
        .e1000 => e1000.rxRelease(),
    }
}
