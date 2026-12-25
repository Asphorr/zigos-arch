//! Random short pauses at the places where two CPUs can get in each other's
//! way: `race=N` in the command line, one pause in N passages (64 is a good
//! start). Off, a place costs a load and a branch.
//!
//! A race needs one CPU to stop for a moment between two steps that belong
//! together. On an idle host that takes days to happen by itself; a host that
//! takes the CPU away does it at random. With this the test modes look for
//! such places on purpose:
//!
//!     CMDLINE="race=64" bash tools/mode_battery.sh full
//!
//! The pauses are at every spinlock acquire (between what was read before the
//! lock and the lock) and at the `point()` calls in code that does without
//! one: wake-ups, page table entries changed by compare-and-swap, the claim of
//! a task by a CPU. They have no part in what the code there means: a bug seen
//! with them is a bug without them.

const std = @import("std");
const cmdline = @import("../boot/cmdline.zig");
const kdbg = @import("kdbg.zig");
const perf = @import("perf.zig");
const serial = @import("serial.zig");

/// One pause in this many passages; 0 is none at all.
var one_in: u32 = 0;

pub fn init() void {
    const n = cmdline.valueU32("race") orelse return;
    one_in = n;
    if (n != 0) serial.print("[race] a pause in one of {d} passages\n", .{n});
}

pub inline fn point() void {
    if (@atomicLoad(u32, &one_in, .monotonic) != 0) pause();
}

noinline fn pause() void {
    // The panic report runs alone and wants no more surprises.
    if (kdbg.nmi_halt_after_snapshot) return;
    const start = perf.rdtsc();
    const dice = start *% 0x9E37_79B9_7F4A_7C15;
    if (@as(u32, @truncate(dice >> 40)) % one_in != 0) return;
    // 2^8 to 2^17 cycles, each length as likely as the next: what a race
    // needs may be a few instructions of the other CPU or a whole interrupt.
    // One in 64 is 2^20, a quarter of a millisecond.
    const kind = dice >> 32 & 0xFF;
    const exp: u6 = if (kind < 4) 20 else @intCast(8 + kind % 10);
    const cycles = @as(u64, 1) << exp;
    while (perf.rdtsc() -% start < cycles) std.atomic.spinLoopHint();
}
