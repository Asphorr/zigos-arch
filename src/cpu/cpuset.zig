//! A set of CPUs, by cpus[] index. One machine word: its width follows
//! smp.MAX_CPUS, and a value past MAX_CPUS cannot be added.

const std = @import("std");
const smp = @import("smp.zig");

comptime {
    // An atomic set has to stay one word wide.
    if (smp.MAX_CPUS > 64) @compileError("CpuSet holds at most 64 CPUs; more needs an array of words");
}

pub const Word = std.meta.Int(.unsigned, @max(8, std.math.ceilPowerOfTwoAssert(u16, smp.MAX_CPUS)));
const Shift = std.math.Log2Int(Word);

fn bit(cpu: u8) Word {
    std.debug.assert(cpu < smp.MAX_CPUS);
    return @as(Word, 1) << @as(Shift, @intCast(cpu));
}

pub const CpuSet = struct {
    bits: Word = 0,

    pub const empty: CpuSet = .{};

    pub fn of(cpu: u8) CpuSet {
        return .{ .bits = bit(cpu) };
    }

    pub fn has(self: CpuSet, cpu: u8) bool {
        return cpu < smp.MAX_CPUS and self.bits & bit(cpu) != 0;
    }

    pub fn add(self: *CpuSet, cpu: u8) void {
        self.bits |= bit(cpu);
    }

    pub fn remove(self: *CpuSet, cpu: u8) void {
        if (cpu < smp.MAX_CPUS) self.bits &= ~bit(cpu);
    }

    pub fn without(self: CpuSet, other: CpuSet) CpuSet {
        return .{ .bits = self.bits & ~other.bits };
    }

    pub fn isEmpty(self: CpuSet) bool {
        return self.bits == 0;
    }

    pub fn count(self: CpuSet) u32 {
        return @popCount(self.bits);
    }

    /// Members in ascending order.
    pub fn iterator(self: CpuSet) Iterator {
        return .{ .left = self.bits };
    }

    pub const Iterator = struct {
        left: Word,

        pub fn next(self: *Iterator) ?u8 {
            if (self.left == 0) return null;
            const cpu: u8 = @intCast(@ctz(self.left));
            self.left &= self.left - 1;
            return cpu;
        }
    };
};

/// A CpuSet several CPUs change at once.
pub const AtomicCpuSet = struct {
    bits: std.atomic.Value(Word) = std.atomic.Value(Word).init(0),

    pub fn load(self: *const AtomicCpuSet, comptime order: std.builtin.AtomicOrder) CpuSet {
        return .{ .bits = self.bits.load(order) };
    }

    pub fn store(self: *AtomicCpuSet, set: CpuSet, comptime order: std.builtin.AtomicOrder) void {
        self.bits.store(set.bits, order);
    }

    pub fn add(self: *AtomicCpuSet, cpu: u8, comptime order: std.builtin.AtomicOrder) void {
        _ = self.bits.fetchOr(bit(cpu), order);
    }

    pub fn remove(self: *AtomicCpuSet, cpu: u8, comptime order: std.builtin.AtomicOrder) void {
        _ = self.bits.fetchAnd(~bit(cpu), order);
    }

    /// Removes `cpu`; true if this call is what removed it.
    pub fn takeOne(self: *AtomicCpuSet, cpu: u8, comptime order: std.builtin.AtomicOrder) bool {
        return self.bits.fetchAnd(~bit(cpu), order) & bit(cpu) != 0;
    }

    /// Empties the set and returns what was in it.
    pub fn take(self: *AtomicCpuSet, comptime order: std.builtin.AtomicOrder) CpuSet {
        return .{ .bits = self.bits.swap(0, order) };
    }
};

/// CPUs that are up now. A CPU can leave right after; who waits on one
/// checks again (see xcall).
pub fn online() CpuSet {
    var set: CpuSet = .{};
    for (0..smp.MAX_CPUS) |i| {
        if (@atomicLoad(bool, &smp.cpus[i].alive, .acquire)) set.add(@intCast(i));
    }
    return set;
}
