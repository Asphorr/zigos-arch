//! When tasks want to be woken: three queues by time (Clock), each a binary
//! heap of slots, so that the timer finds who is due without looking at the
//! rest.
//!
//! The deadline itself is in the PCB (wake_tick, hires_wake_tsc, alarm_tick):
//! it changes there, by whoever may change it, and nobody has to tell the
//! queue that a deadline was dropped or put off. An entry only promises that
//! `slot` has nothing to do before `key`. So:
//!
//!   - who sets a deadline stores it in the PCB first, then calls `arm`,
//!     which adds the slot or brings its entry forward, never back;
//!   - the timer takes a due entry out (`popDue`) and only then reads the
//!     PCB: a deadline that is due is acted on, a later one is armed again.
//!
//! An `arm` that comes after the pop makes a new entry; one that came before
//! it had its store seen by the timer's read, since both went through the
//! queue's lock. Nothing is lost, and an entry left over from a deadline that
//! is gone costs one look.

const std = @import("std");
const tasks = @import("tasks.zig");
const SpinLock = @import("spinlock.zig").SpinLock;

const Pid = tasks.Pid;

pub const Clock = enum(u2) {
    /// PCB.wake_tick, in 10 ms ticks.
    wake,
    /// PCB.alarm_tick, the same.
    alarm,
    /// PCB.hires_wake_tsc, in TSC cycles.
    hires,
};
const CLOCKS = @typeInfo(Clock).@"enum".fields.len;

/// Nothing pending.
pub const NEVER: u64 = std.math.maxInt(u64);
const NOT_IN: u16 = 0xFFFF;

/// A slot's share of the queues: `heap[c][i]` is place i of clock c's heap,
/// and `pos` / `key` are about the slot itself.
pub const Node = struct {
    key: [CLOCKS]u64 = @splat(NEVER),
    pos: [CLOCKS]u16 = @splat(NOT_IN),
    heap: [CLOCKS]Pid = @splat(tasks.NO_PID),
};
const nodes = tasks.Field(.deadlines);

pub fn initSlot(slot: usize) void {
    nodes.at(slot).* = .{};
}

const Queue = struct {
    lock: SpinLock = .{},
    n: usize = 0,
    /// (a) The smallest key, NEVER when empty.
    first: std.atomic.Value(u64) = .init(NEVER),
};
var queues: [CLOCKS]Queue = @splat(.{});

/// The earliest entry of `clock`: no deadline is sooner. No lock.
pub inline fn earliest(clock: Clock) u64 {
    return queues[@intFromEnum(clock)].first.load(.acquire);
}

inline fn at(c: usize, i: usize) *Pid {
    return &nodes.at(i).heap[c];
}

inline fn place(c: usize, i: usize, slot: Pid) void {
    at(c, i).* = slot;
    nodes.at(slot).pos[c] = @intCast(i);
}

fn up(c: usize, from: usize, slot: Pid) void {
    var i = from;
    while (i > 0) {
        const parent = (i - 1) / 2;
        const p = at(c, parent).*;
        if (nodes.at(p).key[c] <= nodes.at(slot).key[c]) break;
        place(c, i, p);
        i = parent;
    }
    place(c, i, slot);
}

fn down(c: usize, n: usize, from: usize, slot: Pid) void {
    var i = from;
    while (true) {
        var child = 2 * i + 1;
        if (child >= n) break;
        if (child + 1 < n and nodes.at(at(c, child + 1).*).key[c] < nodes.at(at(c, child).*).key[c]) child += 1;
        const ch = at(c, child).*;
        if (nodes.at(slot).key[c] <= nodes.at(ch).key[c]) break;
        place(c, i, ch);
        i = child;
    }
    place(c, i, slot);
}

fn publishFirst(q: *Queue, c: usize) void {
    q.first.store(if (q.n == 0) NEVER else nodes.at(at(c, 0).*).key[c], .release);
}

/// `slot` wants to be looked at once `clock` reaches `key`. The deadline is
/// in its PCB already.
pub fn arm(clock: Clock, slot: usize, key: u64) void {
    const c: usize = @intFromEnum(clock);
    const q = &queues[c];
    const f = q.lock.acquireIrqSave();
    defer q.lock.releaseIrqRestore(f);
    const nd = nodes.at(slot);
    if (nd.pos[c] == NOT_IN) {
        nd.key[c] = key;
        q.n += 1;
        up(c, q.n - 1, @intCast(slot));
    } else if (key < nd.key[c]) {
        nd.key[c] = key;
        up(c, nd.pos[c], @intCast(slot));
    } else return;
    publishFirst(q, c);
}

/// Take out a slot whose entry is due at `now`, null when there is none.
pub fn popDue(clock: Clock, now: u64) ?Pid {
    const c: usize = @intFromEnum(clock);
    const q = &queues[c];
    if (q.first.load(.acquire) > now) return null;
    const f = q.lock.acquireIrqSave();
    defer q.lock.releaseIrqRestore(f);
    if (q.n == 0) return null;
    const slot = at(c, 0).*;
    if (nodes.at(slot).key[c] > now) return null;
    q.n -= 1;
    const last = at(c, q.n).*;
    at(c, q.n).* = tasks.NO_PID;
    if (last != slot) down(c, q.n, 0, last);
    nodes.at(slot).pos[c] = NOT_IN;
    nodes.at(slot).key[c] = NEVER;
    publishFirst(q, c);
    return slot;
}

/// The earliest entry and whose it is (diagnostics; no lock, so it may be
/// gone).
pub fn first(clock: Clock) ?struct { slot: Pid, key: u64 } {
    const c: usize = @intFromEnum(clock);
    const slot = @atomicLoad(Pid, at(c, 0), .monotonic);
    const key = earliest(clock);
    return if (slot == tasks.NO_PID or key == NEVER) null else .{ .slot = slot, .key = key };
}

/// How many entries `clock` has, stale ones included (diagnostics).
pub fn pending(clock: Clock) usize {
    return @atomicLoad(usize, &queues[@intFromEnum(clock)].n, .monotonic);
}
