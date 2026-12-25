//! proc/spinlock.zig for the harness: a lock real threads can fight over.

const std = @import("std");

pub const SpinLock = struct {
    taken: std.atomic.Value(bool) = .init(false),

    pub fn acquire(self: *SpinLock) void {
        while (self.taken.swap(true, .acquire)) std.atomic.spinLoopHint();
    }
    pub fn release(self: *SpinLock) void {
        self.taken.store(false, .release);
    }
    pub fn acquireIrqSave(self: *SpinLock) u64 {
        self.acquire();
        return 0;
    }
    pub fn releaseIrqRestore(self: *SpinLock, _: u64) void {
        self.release();
    }
};
