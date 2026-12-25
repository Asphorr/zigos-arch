//! proc/tasks.zig for the harness: every part is an array of this program's.

pub const Pid = u16;
pub const NO_PID: Pid = 0xFFFF;
pub const MAX_PROCS: usize = 512;

pub const Part = enum { links, group_heads, child_heads, deadlines, rq_nodes };

fn PartType(comptime p: Part) type {
    const lists = @import("task_lists.zig");
    return switch (p) {
        .links => lists.Links,
        .group_heads => lists.List(.group),
        .child_heads => lists.List(.siblings),
        .deadlines => @import("deadlines.zig").Node,
        .rq_nodes => @import("runqueue.zig").Node,
    };
}

pub fn Field(comptime p: Part) type {
    return struct {
        const part = p;
        var array: [MAX_PROCS]PartType(p) = undefined;

        pub fn at(slot: usize) *PartType(p) {
            return &array[slot];
        }
        pub fn slotOf(x: *const PartType(p)) Pid {
            return @intCast((@intFromPtr(x) - @intFromPtr(&array)) / @sizeOf(PartType(p)));
        }
    };
}

pub fn count() usize {
    return MAX_PROCS;
}
