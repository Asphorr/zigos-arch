const std = @import("std");
const tasks = @import("src/proc/tasks.zig");
const lists = @import("src/proc/task_lists.zig");
const deadlines = @import("src/proc/deadlines.zig");
const runqueue = @import("src/proc/runqueue.zig");

const Pid = tasks.Pid;
const N = tasks.MAX_PROCS;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

fn reset() void {
    for (0..N) |i| {
        lists.initSlot(i);
        deadlines.initSlot(i);
        runqueue.initSlot(i);
    }
}

// --- Lists ------------------------------------------------------------------

const Waiting = lists.List(.waiting);

fn expectMembers(l: *Waiting, want: []const Pid) !void {
    var it = l.members();
    for (want) |w| try expectEqual(@as(?Pid, w), it.next());
    try expectEqual(@as(?Pid, null), it.next());
    try expectEqual(want.len == 0, l.isEmpty());
}

test "a list keeps the order of joining" {
    reset();
    var l: Waiting = .{};
    try expectMembers(&l, &.{});
    for ([_]usize{ 5, 1, 9, 3 }) |i| l.join(i);
    try expectMembers(&l, &.{ 5, 1, 9, 3 });
    lists.leave(.waiting, 1);
    try expectMembers(&l, &.{ 5, 9, 3 });
    lists.leave(.waiting, 5);
    lists.leave(.waiting, 3);
    lists.leave(.waiting, 3);
    try expectMembers(&l, &.{9});
    // Joining again is going to the end.
    l.join(2);
    l.join(9);
    try expectMembers(&l, &.{ 2, 9 });
}

test "one list of a kind, but one of each kind" {
    reset();
    var a: Waiting = .{};
    var b: Waiting = .{};
    a.join(7);
    lists.groups.at(3).join(7);
    b.join(7);
    try expectMembers(&a, &.{});
    try expectMembers(&b, &.{7});
    var it = lists.groups.at(3).members();
    try expectEqual(@as(?Pid, 7), it.next());
    lists.leaveAll(7);
    try expect(b.isEmpty() and lists.groups.at(3).isEmpty());
}

test "a walk goes on whatever leaves" {
    reset();
    var l: Waiting = .{};
    for (0..10) |i| l.join(i);
    var it = l.members();
    try expectEqual(@as(?Pid, 0), it.next());
    try expectEqual(@as(?Pid, 1), it.next());
    // The one it stands on, the next, and one passed.
    lists.leave(.waiting, 1);
    lists.leave(.waiting, 2);
    lists.leave(.waiting, 0);
    try expectEqual(@as(?Pid, 3), it.next());
    // The one it stands on goes to the end, and a new one comes: the walk
    // began before either.
    l.join(3);
    l.join(20);
    for (4..10) |i| try expectEqual(@as(?Pid, @intCast(i)), it.next());
    try expectEqual(@as(?Pid, null), it.next());
    try expectMembers(&l, &.{ 4, 5, 6, 7, 8, 9, 3, 20 });
}

test "a walk ends though everyone it gives comes back" {
    reset();
    var l: Waiting = .{};
    for (0..100) |i| l.join(i);
    var it = l.members();
    var n: usize = 0;
    while (it.next()) |s| : (n += 1) {
        it.takeOut();
        l.join(s);
    }
    try expectEqual(@as(usize, 100), n);
}

test "a walk goes on with those who came meanwhile, if asked to" {
    reset();
    var l: Waiting = .{};
    for (1..4) |i| l.join(i);
    var it = l.members();
    try expectEqual(@as(?Pid, 1), it.next());
    l.join(9);
    try expectEqual(@as(?Pid, 2), it.next());
    try expectEqual(@as(?Pid, 3), it.next());
    try expectEqual(@as(?Pid, null), it.next());
    // The last one given may leave, and an earlier one come back.
    lists.leave(.waiting, 3);
    l.join(1);
    try expect(it.goOn());
    try expectEqual(@as(?Pid, 9), it.next());
    try expectEqual(@as(?Pid, 1), it.next());
    try expectEqual(@as(?Pid, null), it.next());
    try expect(!it.goOn());
    try expectEqual(@as(?Pid, null), it.next());
}

test "takeOut takes who was given, not who came back" {
    reset();
    var l: Waiting = .{};
    for (0..4) |i| l.join(i);
    var it = l.members();
    _ = it.next();
    it.takeOut();
    try expectMembers(&l, &.{ 1, 2, 3 });
    _ = it.next();
    l.join(1);
    it.takeOut();
    try expectMembers(&l, &.{ 2, 3, 1 });
}

test "takeNext empties the list, once" {
    reset();
    var l: Waiting = .{};
    for (0..5) |i| l.join(i);
    var it = l.members();
    for (0..5) |i| {
        try expectEqual(@as(?Pid, @intCast(i)), it.takeNext());
        // They come back, and one more with them: not this walk's.
        l.join(i);
        l.join(9);
    }
    try expectEqual(@as(?Pid, null), it.takeNext());
    try expectMembers(&l, &.{ 0, 1, 2, 3, 4, 9 });
}

fn isMultiple(of: Pid, slot: Pid) bool {
    return slot % of == 0;
}

test "nextWhere passes any number" {
    reset();
    var l: Waiting = .{};
    for (0..N) |i| l.join(i);
    var it = l.members();
    var want: usize = 0;
    while (it.nextWhere(@as(Pid, 200), isMultiple)) |s| : (want += 200) try expectEqual(want, s);
    try expect(want >= N);
}

// Half of the slots stay in the list throughout: every walk gives each of them
// once. The rest come and go, between two lists.
const Fight = struct {
    var here: Waiting = .{};
    var there: Waiting = .{};
    var stop: std.atomic.Value(bool) = .init(false);
    var wrong: std.atomic.Value(u32) = .init(0);
    var walks: std.atomic.Value(u32) = .init(0);

    fn mover(seed: u64) void {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        while (!stop.load(.monotonic)) {
            const slot = r.uintLessThan(usize, N / 2) * 2 + 1;
            switch (r.uintLessThan(u8, 3)) {
                0 => here.join(slot),
                1 => there.join(slot),
                else => lists.leave(.waiting, slot),
            }
        }
    }

    fn walker(take: bool) void {
        while (!stop.load(.monotonic)) {
            var seen: [N]u8 = @splat(0);
            var it = here.members();
            while (it.next()) |s| {
                seen[s] +|= 1;
                if (take and s % 2 == 1) it.takeOut();
            }
            for (0..N / 2) |i| if (seen[2 * i] != 1) {
                _ = wrong.fetchAdd(1, .monotonic);
            };
            _ = walks.fetchAdd(1, .monotonic);
        }
    }
};

test "lists with everybody at them" {
    reset();
    Fight.here = .{};
    Fight.there = .{};
    for (0..N / 2) |i| Fight.here.join(2 * i);
    var t: [6]std.Thread = undefined;
    for (t[0..4], 0..) |*x, i| x.* = try std.Thread.spawn(.{}, Fight.mover, .{i + 1});
    t[4] = try std.Thread.spawn(.{}, Fight.walker, .{false});
    t[5] = try std.Thread.spawn(.{}, Fight.walker, .{true});
    std.Thread.sleep(2 * std.time.ns_per_s);
    Fight.stop.store(true, .monotonic);
    for (t) |x| x.join();
    try expectEqual(@as(u32, 0), Fight.wrong.load(.monotonic));
    try expect(Fight.walks.load(.monotonic) > 10);
    // Each slot is in the list its link names, once, and in no other.
    var n: [N]u8 = @splat(0);
    for ([_]*Waiting{ &Fight.here, &Fight.there }) |l| {
        var it = l.members();
        while (it.next()) |s| n[s] += 1;
    }
    for (0..N) |i| {
        try expectEqual(@as(u8, @intFromBool(lists.isIn(.waiting, i))), n[i]);
        if (i % 2 == 0) try expectEqual(@as(u8, 1), n[i]);
        lists.leaveAll(i);
    }
    try expect(Fight.here.isEmpty() and Fight.there.isEmpty());
}

// --- Deadlines ----------------------------------------------------------------

test "deadlines against a table of them" {
    reset();
    var model: [N]u64 = @splat(deadlines.NEVER);
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    var now: u64 = 0;
    for (0..200_000) |_| {
        if (r.uintLessThan(u8, 10) != 0) {
            const slot = r.uintLessThan(usize, N);
            const key = now + r.uintLessThan(u64, 1000);
            deadlines.arm(.wake, slot, key);
            // Forward, never back.
            model[slot] = @min(model[slot], key);
        } else {
            now += r.uintLessThan(u64, 60);
            var last: u64 = 0;
            while (deadlines.popDue(.wake, now)) |slot| {
                // Whoever is due, the earliest first, each once.
                try expect(model[slot] <= now and model[slot] >= last);
                last = model[slot];
                model[slot] = deadlines.NEVER;
            }
        }
        var least: u64 = deadlines.NEVER;
        var n: usize = 0;
        if (r.uintLessThan(u8, 16) == 0) {
            for (model) |m| {
                least = @min(least, m);
                n += @intFromBool(m != deadlines.NEVER);
            }
            try expectEqual(least, deadlines.earliest(.wake));
            try expectEqual(n, deadlines.pending(.wake));
            if (deadlines.first(.wake)) |f| try expectEqual(least, model[f.slot]) else try expectEqual(@as(usize, 0), n);
        }
    }
    // The clocks are apart.
    try expectEqual(@as(?Pid, null), deadlines.popDue(.hires, deadlines.NEVER - 1));
}

// --- The run queue ---------------------------------------------------------------

test "the run queue against a sorted array" {
    reset();
    const Entry = struct {
        pid: Pid,
        vruntime: u64,
        fn before(_: void, a: @This(), b: @This()) bool {
            return a.vruntime < b.vruntime;
        }
    };
    var rq: runqueue.Rq = .{};
    const q = &rq.normal;
    var model: std.ArrayList(Entry) = .empty;
    defer model.deinit(std.testing.allocator);
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    for (0..60_000) |step| {
        const pid = r.uintLessThan(Pid, N);
        const at: ?usize = for (model.items, 0..) |e, i| {
            if (e.pid == pid) break i;
        } else null;
        try expectEqual(at != null, q.contains(pid));
        try expectEqual(if (at != null) @as(?*runqueue.PriQueue, q) else null, rq.queueOf(pid));
        if (at) |i| {
            try expect(q.remove(pid));
            _ = model.orderedRemove(i);
            try expect(!q.remove(pid));
        } else {
            // Few values, so that many are the same: those keep their order.
            const v = r.uintLessThan(u64, 40);
            q.enter(pid, v);
            try model.append(std.testing.allocator, .{ .pid = pid, .vruntime = v });
            std.sort.insertion(Entry, model.items, {}, Entry.before);
        }
        try expectEqual(model.items.len, q.count);
        if (step % 50 != 0) continue;
        var up = q.first();
        for (model.items) |e| {
            try expectEqual(@as(?Pid, e.pid), up);
            up = q.after(e.pid);
        }
        try expectEqual(@as(?Pid, null), up);
        var down = q.last();
        var i = model.items.len;
        while (i > 0) {
            i -= 1;
            try expectEqual(@as(?Pid, model.items[i].pid), down);
            down = q.before(model.items[i].pid);
        }
        try expectEqual(@as(?Pid, null), down);
    }
}
