//! Per-CPU runqueue — the dispatch source.
//!
//! Each CpuLocal owns one Rq. An Rq holds three priority queues
//! (interactive / normal / background) and one of tasks stopped by job
//! control, which are .ready and not to be run. A PCB is on AT MOST ONE rq's
//! queue at a time, exactly when its state == .ready.
//!
//! A queue is a tree ordered by vruntime, those with the same in the order
//! they came: `sched.pickNext` takes the first it may run, so a pick, an
//! enter and a leave cost the logarithm of the queue, not its length. The
//! key is the vruntime a task had when it was queued; whoever changes the
//! vruntime of a queued task takes it out first (migrate).
//!
//! Locking: rq.lock is per-Rq (per-CPU). Cross-CPU state writes (wake
//! or kill targeting a pid whose assigned_cpu != my cpu) acquire the
//! target's lock; same-CPU writes also acquire it for uniformity.
//! Migration takes both rq locks in cpu-index order (sched.migrate).

const std = @import("std");
const tasks = @import("tasks.zig");
const SpinLock = @import("spinlock.zig").SpinLock;

const Pid = tasks.Pid;

const Key = struct {
    vruntime: u64,
    /// Which came first (PriQueue.arrivals).
    turn: u64,
};

fn order(a: Key, b: Key) std.math.Order {
    const by_time = std.math.order(a.vruntime, b.vruntime);
    return if (by_time != .eq) by_time else std.math.order(a.turn, b.turn);
}

const Tree = std.Treap(Key, order);

/// A slot's place in a queue. (p:the queue's rq.lock)
pub const Node = struct {
    tree: Tree.Node = undefined,
    /// (a) The queue it is in.
    queue: ?*PriQueue = null,
};
const nodes = tasks.Field(.rq_nodes);

pub fn initSlot(slot: usize) void {
    nodes.at(slot).* = .{};
}

fn slotOf(n: *Tree.Node) Pid {
    return nodes.slotOf(@fieldParentPtr("tree", n));
}

pub const PriQueue = struct {
    tree: Tree = .{},
    count: u16 = 0,
    arrivals: u64 = 0,

    pub fn enter(self: *PriQueue, pid: Pid, vruntime: u64) void {
        self.arrivals += 1;
        var at = self.tree.getEntryFor(.{ .vruntime = vruntime, .turn = self.arrivals });
        at.set(&nodes.at(pid).tree);
        self.count += 1;
        @atomicStore(?*PriQueue, &nodes.at(pid).queue, self, .release);
    }

    /// False when `pid` is not in this queue.
    pub fn remove(self: *PriQueue, pid: Pid) bool {
        if (!self.contains(pid)) return false;
        var at = self.tree.getEntryForExisting(&nodes.at(pid).tree);
        at.set(null);
        self.count -= 1;
        @atomicStore(?*PriQueue, &nodes.at(pid).queue, null, .release);
        return true;
    }

    pub fn contains(self: *const PriQueue, pid: Pid) bool {
        return @atomicLoad(?*PriQueue, &nodes.at(pid).queue, .acquire) == self;
    }

    /// From the smallest vruntime up, and from the largest down.
    pub fn first(self: *const PriQueue) ?Pid {
        return if (self.tree.getMin()) |n| slotOf(n) else null;
    }
    pub fn after(_: *const PriQueue, pid: Pid) ?Pid {
        return if (nodes.at(pid).tree.next()) |n| slotOf(n) else null;
    }
    pub fn last(self: *const PriQueue) ?Pid {
        return if (self.tree.getMax()) |n| slotOf(n) else null;
    }
    pub fn before(_: *const PriQueue, pid: Pid) ?Pid {
        return if (nodes.at(pid).tree.prev()) |n| slotOf(n) else null;
    }
};

/// Per-CPU runqueue. Three priority queues, the stopped + the cross-CPU lock + a
/// runnable counter for the cheap-audit fast path.
///
/// `min_vruntime` is per-priority-band — bands are isolated fairness
/// universes (a freshly-woken background task gets bumped to background's
/// min, not interactive's). Index by `@intFromEnum(Priority)` (0 =
/// background, 1 = normal, 2 = interactive). The scheduler bumps each
/// band's min monotonically as tasks accumulate vruntime; the sleeper-
/// bonus and migration-translation paths read it.
///
/// 64-byte aligned in CpuLocal so it shares no cache line with neighbors
/// — cross-CPU `lock.acquire` invalidates this rq's line but shouldn't
/// drag in pmm_cache_count or path_l1.
pub const Rq = struct {
    interactive: PriQueue = .{},
    normal: PriQueue = .{},
    background: PriQueue = .{},
    /// Ready but for a job-control stop (PCB.job_stopped): out of the pickers'
    /// way, however many there are. sched.unstop puts them back.
    stopped: PriQueue = .{},
    /// In the three priority queues.
    nr_runnable: u16 = 0,
    /// Per-band min vruntime — indexed by @intFromEnum(Priority).
    /// Used by setState's sleeper bonus + migrate's vruntime translation.
    /// Bumped monotonically by process.advanceMinVruntime; never decreases.
    min_vruntime: [3]u64 = .{ 0, 0, 0 },
    lock: SpinLock = .{},

    /// The queue of this Rq that `pid` is in. The one it was put in: its
    /// priority may have changed since.
    pub fn queueOf(self: *Rq, pid: Pid) ?*PriQueue {
        const q = @atomicLoad(?*PriQueue, &nodes.at(pid).queue, .acquire) orelse return null;
        return if (q == &self.interactive or q == &self.normal or q == &self.background or q == &self.stopped) q else null;
    }

    pub fn contains(self: *const Rq, pid: Pid) bool {
        return self.interactive.contains(pid) or
            self.normal.contains(pid) or
            self.background.contains(pid) or
            self.stopped.contains(pid);
    }

    /// Sum of all three priority counts. Cross-checked against
    /// `nr_runnable` in the audit; mismatch means a bookkeeping bug.
    pub fn totalCount(self: *const Rq) u16 {
        return self.interactive.count + self.normal.count + self.background.count;
    }
};
