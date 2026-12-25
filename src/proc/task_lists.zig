//! Lists of tasks: the threads of a process, the children of one, those who
//! wait for something. Whoever has to find them follows a list and does not
//! look through every task there is.
//!
//! A list is an index, not the truth. What a task belongs to or waits for is
//! in its PCB, under the rules the PCB has; a list only says where to look.
//! So the user of a list checks each task it gives as it would check any
//! slot, and a list may name a task a moment too long, never too short: who
//! joins does so before the fact counts, who leaves does so after.
//!
//! The links are by slot, one set per kind of list (Kind): a task is in at
//! most one list of a kind. New ones go to the end. A walk (`members`) holds
//! the list's lock for one step at a time, so its body may do anything,
//! sleep included; it gives every task that is in the list from its start to
//! its end once, whatever joins and leaves meanwhile. Those who join after
//! its first step it does not give: a waker would chase the tasks it wakes
//! round and round, if they find nothing and wait again. Who wants them too
//! says so when it is through (`goOn`).
//!
//! As a waiting room: a task joins, looks at its condition once more and
//! sleeps; a waker changes the condition and then walks. Both go through the
//! list's lock in between. If the waker's walk came first, the task's look
//! comes after the change and sees it; else the walk finds the task.

const std = @import("std");
const tasks = @import("tasks.zig");
const SpinLock = @import("spinlock.zig").SpinLock;

const Pid = tasks.Pid;
const NO_PID = tasks.NO_PID;

pub const Kind = enum(u8) {
    /// Asleep in a wait that is found by what it waits for (sched.parked).
    parked,
    /// In a waiting room with lists of its own: a pipe's ends, wait4, poll.
    waiting,
    /// Threads of a process.
    group,
    /// Children of a process.
    siblings,
    /// Processes of the process groups in one hash bucket (session.zig), by
    /// their leads.
    pgrp,
    /// The same for sessions.
    session,
    /// Killed, but inside a call that has to end first (lifecycle.zig).
    killed,
};
const KINDS = @typeInfo(Kind).@"enum".fields.len;

const Link = struct {
    /// (a) The list the task is in, null for none. Changes under that list's
    /// lock.
    list: ?*Head = null,
    /// (p:list.lock) When it joined: numbers go up along a list.
    seq: u64 = 0,
    next: Pid = NO_PID,
    prev: Pid = NO_PID,
};
/// A slot's links, one a kind.
pub const Links = [KINDS]Link;
const links = tasks.Field(.links);

/// The threads of the process whose lead is in the slot, the lead too.
pub const groups = tasks.Field(.group_heads);
/// The processes whose parent is the one in the slot, by their leads.
pub const children = tasks.Field(.child_heads);

pub fn initSlot(slot: usize) void {
    links.at(slot).* = @splat(.{});
    groups.at(slot).* = .{};
    children.at(slot).* = .{};
}

/// The list itself, whatever its kind; used through List.
pub const Head = struct {
    lock: SpinLock = .{},
    first: Pid = NO_PID,
    last: Pid = NO_PID,
    joined: u64 = 0,

    /// Nobody in it. No lock: for a look before a walk that may be skipped
    /// when the caller has ordered its write before this by a locked
    /// instruction.
    pub fn isEmpty(self: *const Head) bool {
        return @atomicLoad(Pid, &self.first, .acquire) == NO_PID;
    }

    fn unlink(self: *Head, comptime kind: Kind, slot: Pid) void {
        const k = @intFromEnum(kind);
        const l = &links.at(slot)[k];
        if (l.prev != NO_PID) links.at(l.prev)[k].next = l.next else @atomicStore(Pid, &self.first, l.next, .release);
        if (l.next != NO_PID) links.at(l.next)[k].prev = l.prev else self.last = l.prev;
        l.next = NO_PID;
        l.prev = NO_PID;
        @atomicStore(?*Head, &l.list, null, .release);
    }
};

/// Take `slot` out of the list of this kind it is in, if any. Any context.
pub fn leave(comptime kind: Kind, slot: usize) void {
    const l = &links.at(slot)[@intFromEnum(kind)];
    while (@atomicLoad(?*Head, &l.list, .acquire)) |h| {
        const f = h.lock.acquireIrqSave();
        defer h.lock.releaseIrqRestore(f);
        // Taken out meanwhile, or in another list already.
        if (@atomicLoad(?*Head, &l.list, .monotonic) != h) continue;
        h.unlink(kind, @intCast(slot));
        return;
    }
}

/// `slot` is in a list of this kind (diagnostics).
pub fn isIn(comptime kind: Kind, slot: usize) bool {
    return @atomicLoad(?*Head, &links.at(slot)[@intFromEnum(kind)].list, .monotonic) != null;
}

/// `slot` is in no list any more: its task is gone.
pub fn leaveAll(slot: usize) void {
    inline for (@typeInfo(Kind).@"enum".fields) |k| leave(@field(Kind, k.name), slot);
}

pub fn List(comptime kind: Kind) type {
    return struct {
        head: Head = .{},

        const Self = @This();
        const k = @intFromEnum(kind);

        /// `slot` joins at the end; from another list of this kind if it was
        /// in one.
        pub fn join(self: *Self, slot: usize) void {
            while (!self.tryJoin(@intCast(slot))) leave(kind, slot);
        }

        /// False while it is in another list.
        fn tryJoin(self: *Self, slot: Pid) bool {
            const h = &self.head;
            const l = &links.at(slot)[k];
            const f = h.lock.acquireIrqSave();
            defer h.lock.releaseIrqRestore(f);
            // From one place of this list to the end in one step: nobody finds
            // it missing.
            if (@atomicLoad(?*Head, &l.list, .monotonic) == h) h.unlink(kind, slot);
            if (@cmpxchgStrong(?*Head, &l.list, null, h, .acq_rel, .monotonic) != null) return false;
            h.joined += 1;
            l.seq = h.joined;
            l.next = NO_PID;
            l.prev = h.last;
            if (h.last != NO_PID) links.at(h.last)[k].next = slot else @atomicStore(Pid, &h.first, slot, .release);
            h.last = slot;
            return true;
        }

        pub fn isEmpty(self: *const Self) bool {
            return self.head.isEmpty();
        }

        pub fn members(self: *Self) Walk {
            return .{ .head = &self.head };
        }

        pub const Walk = struct {
            head: *Head,
            /// Where it stands, and which joining of that task's it was.
            at: Pid = NO_PID,
            seq: u64 = 0,
            /// The one before, to go on from when `at` has left.
            behind: Pid = NO_PID,
            behind_seq: u64 = 0,
            /// Everybody up to here has had their turn, and nobody past
            /// `end` gets one.
            done: u64 = 0,
            end: ?u64 = null,

            pub fn next(self: *Walk) ?Pid {
                return self.nextWhere({}, everyone);
            }

            fn everyone(_: void, _: Pid) bool {
                return true;
            }

            /// The next task `match` says yes to. It is asked with the
            /// list's lock held: it looks and returns.
            pub fn nextWhere(self: *Walk, ctx: anytype, comptime match: fn (@TypeOf(ctx), Pid) bool) ?Pid {
                while (true) {
                    const f = self.head.lock.acquireIrqSave();
                    defer self.head.lock.releaseIrqRestore(f);
                    const end = self.end orelse self.head.joined;
                    self.end = end;
                    var s = if (self.isIn(self.at, self.seq))
                        links.at(self.at)[k].next
                    else if (self.isIn(self.behind, self.behind_seq))
                        links.at(self.behind)[k].next
                    else
                        self.head.first;
                    // So many at a time: interrupts are off.
                    for (0..64) |_| {
                        if (s == NO_PID or links.at(s)[k].seq > end) return null;
                        self.behind = self.at;
                        self.behind_seq = self.seq;
                        self.at = s;
                        self.seq = links.at(s)[k].seq;
                        if (self.seq > self.done) {
                            self.done = self.seq;
                            if (match(ctx, s)) return s;
                        }
                        s = links.at(s)[k].next;
                    }
                }
            }

            /// After `next` has given null: true if somebody joined since the
            /// walk began. They get their turn too, in the calls of `next`
            /// that follow.
            pub fn goOn(self: *Walk) bool {
                const f = self.head.lock.acquireIrqSave();
                defer self.head.lock.releaseIrqRestore(f);
                const end = self.end orelse return false;
                self.end = self.head.joined;
                return self.head.joined != end;
            }

            /// next, and the task leaves the list in the same step.
            pub fn takeNext(self: *Walk) ?Pid {
                const f = self.head.lock.acquireIrqSave();
                defer self.head.lock.releaseIrqRestore(f);
                const end = self.end orelse self.head.joined;
                self.end = end;
                // Whoever was before it has been taken too, or came back.
                const s = self.head.first;
                if (s == NO_PID or links.at(s)[k].seq > end) return null;
                self.head.unlink(kind, s);
                return s;
            }

            /// The task `next` gave last leaves the list, unless it has left,
            /// or left and joined again, on its own.
            pub fn takeOut(self: *Walk) void {
                const f = self.head.lock.acquireIrqSave();
                defer self.head.lock.releaseIrqRestore(f);
                if (self.isIn(self.at, self.seq)) self.head.unlink(kind, self.at);
            }

            /// `slot` is in the list by the joining numbered `seq`.
            fn isIn(self: *const Walk, slot: Pid, seq: u64) bool {
                if (slot == NO_PID) return false;
                const l = &links.at(slot)[k];
                return @atomicLoad(?*Head, &l.list, .monotonic) == self.head and l.seq == seq;
            }
        };
    };
}
