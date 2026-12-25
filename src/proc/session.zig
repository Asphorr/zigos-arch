//! Process groups and sessions.
//!
//! A process (the lead task of a thread group) is in one process group, and
//! the group in one session. Each is named by the number (pid_nr.zig) of
//! the process that started it, and goes on by that name after the process
//! is gone. The ids are the lead's: a thread's own copies are what its group
//! had when it was made, and nothing reads them.
//!
//! The members of either are found through lists by its id.

const std = @import("std");
const process = @import("process.zig");
const tasks = @import("tasks.zig");
const task_lists = @import("task_lists.zig");
const signals = @import("signals.zig");
const SpinLock = @import("spinlock.zig").SpinLock;

const PCB = process.PCB;

pub const Error = error{NotPermitted};

const BUCKETS = 256;
var by_pgid: [BUCKETS]task_lists.List(.pgrp) = @splat(.{});
var by_sid: [BUCKETS]task_lists.List(.session) = @splat(.{});

/// The new process in slot `lead` can be found by the pgid and sid it has.
pub fn enlist(lead: usize) void {
    const p = &process.procs[lead];
    by_pgid[p.pgid % BUCKETS].join(lead);
    by_sid[p.sid % BUCKETS].join(lead);
}

/// An id and the place in the list by it change together: a shell and its
/// child both put the child in its job's group, and whoever comes second has
/// it there, not on its way.
var moving: SpinLock = .{};

/// Process `lead` changes its group, its session or both. A list it stays in
/// is left alone: whoever looks there meanwhile finds it.
fn move(lead: usize, pgid: u32, sid: u32) void {
    const p = &process.procs[lead];
    const f = moving.acquireIrqSave();
    defer moving.releaseIrqRestore(f);
    if (p.pgid != pgid) {
        p.pgid = pgid;
        by_pgid[pgid % BUCKETS].join(lead);
    }
    if (p.sid != sid) {
        p.sid = sid;
        by_sid[sid % BUCKETS].join(lead);
    }
}

/// True for a slot that holds a process: a lead task, a zombie included
/// (it is in its group until reaped).
pub fn isProcess(slot: usize) bool {
    const p = &process.procs[slot];
    return p.state != .unused and p.state != .loading and p.tgid == slot;
}

/// The processes in group `pgid`, by slot.
pub fn groupMembers(pgid: u32) Members(.pgrp) {
    return .{ .id = pgid, .walk = by_pgid[pgid % BUCKETS].members() };
}

/// The processes in group `pgid`, to send each `signo`: those too that one of
/// them forks before its turn has come. Who has the signal and forks in its
/// handler could go on for ever; not so with SIGKILL, and none may be left
/// then.
pub fn groupToSignal(pgid: u32, signo: u32) Members(.pgrp) {
    var it = groupMembers(pgid);
    it.unfinished = true;
    it.rounds = if (signo == signals.SIGKILL) std.math.maxInt(u32) else 64;
    return it;
}

/// The processes of session `sid`, by slot.
pub fn members(sid: u32) Members(.session) {
    return .{ .id = sid, .walk = by_sid[sid % BUCKETS].members() };
}

pub fn Members(comptime kind: task_lists.Kind) type {
    return struct {
        id: u32,
        walk: task_lists.List(kind).Walk,
        /// How often to go on with those who joined meanwhile.
        rounds: u32 = 0,
        /// Give those still being made too: a signal waits for them to run.
        unfinished: bool = false,

        pub fn next(self: *@This()) ?tasks.Pid {
            while (true) {
                const i = self.walk.next() orelse {
                    if (self.rounds == 0 or !self.walk.goOn()) return null;
                    self.rounds -= 1;
                    continue;
                };
                // The id last: a slot taken again since has another.
                const there = isProcess(i) or (self.unfinished and process.procs[i].state == .loading);
                if (there and self.has(i)) return i;
            }
        }

        /// The task in `slot` goes by the id.
        pub fn has(self: *const @This(), slot: usize) bool {
            const p = &process.procs[slot];
            return (if (kind == .pgrp) p.pgid else p.sid) == self.id;
        }
    };
}

/// The process that has been in group or session `id` longest.
pub fn first(comptime kind: task_lists.Kind, id: u32) ?tasks.Pid {
    var it = if (kind == .pgrp) groupMembers(id) else members(id);
    return it.next();
}

/// True if a process is in a group or a session named `nr`.
pub fn isNamed(nr: u32) bool {
    var g = by_pgid[nr % BUCKETS].members();
    while (g.next()) |i| if (process.procs[i].pgid == nr) return true;
    var s = by_sid[nr % BUCKETS].members();
    while (s.next()) |i| if (process.procs[i].sid == nr) return true;
    return false;
}

/// True if a process other than `except` is in group `pgid` — of session
/// `sid`, when one is given.
pub fn groupHasMember(pgid: u32, sid: ?u32, except: ?*const PCB) bool {
    var it = groupMembers(pgid);
    while (it.next()) |i| {
        const p = &process.procs[i];
        if (p == except) continue;
        if (sid == null or p.sid == sid.?) return true;
    }
    return false;
}

/// Process `child`, new, is in the group and session process `parent` is in.
pub fn inherit(child: usize, parent: *const PCB) void {
    move(child, parent.pgid, parent.sid);
}

/// setsid: process `lead` starts a session and a group of its own, both of
/// its number, which is returned. Not while another process is in a group
/// of that number: the group would be carried into the new session.
pub fn startSession(lead: *PCB) Error!u32 {
    const nr = lead.pid_nr;
    if (groupHasMember(nr, null, lead)) return error.NotPermitted;
    move(lead.tgid, nr, nr);
    return nr;
}

/// setpgid: process `target` moves to group `pgid` of its session, which
/// must be `caller`'s. Its own number starts a group; any other must be a
/// group the session has.
pub fn setGroup(caller: *const PCB, target: *PCB, pgid: u32) Error!void {
    if (target.sid != caller.sid) return error.NotPermitted;
    if (pgid != target.pid_nr and !groupHasMember(pgid, target.sid, null)) return error.NotPermitted;
    move(target.tgid, pgid, target.sid);
}
