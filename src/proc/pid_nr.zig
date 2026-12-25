//! Pid numbers.
//!
//! Inside the kernel a task is its slot (tasks.zig), and a slot gets a new
//! occupant as soon as the last one is reaped. What programs know a task by
//! must not come back that fast: a pid a program still holds would name some
//! other process, and a process group or a session — named by the pid of
//! its first leader — goes on after that leader is gone. So every task gets
//! a number, one after another up to LIMIT and then from RESTART again,
//! those in use passed over. Programs, native and Linux, see only numbers.
//!
//! The tasks are kept in a tree by number: for the slot of a number, and for
//! listing them in order (/proc).

const std = @import("std");
const process = @import("process.zig");
const tasks = @import("tasks.zig");
const session = @import("session.zig");
const SpinLock = @import("spinlock.zig").SpinLock;

const Pid = tasks.Pid;

/// Numbers stay under Linux's PID_MAX_LIMIT.
pub const LIMIT: u32 = 1 << 22;
/// Where they start again: the low ones are the kernel's own tasks' and the
/// first programs', as on Linux.
const RESTART: u32 = 300;

fn order(a: u32, b: u32) std.math.Order {
    return std.math.order(a, b);
}
const Tree = std.Treap(u32, order);

/// A slot's place in the tree. (p:lock)
pub const Node = struct {
    tree: Tree.Node = undefined,
    listed: bool = false,
};
const nodes = tasks.Field(.pid_nodes);

pub fn initSlot(slot: usize) void {
    nodes.at(slot).* = .{};
}

/// Guards the tree and the counter. Interrupts off: a signal by number may
/// be sent from a handler.
var lock: SpinLock = .{};
var by_number: Tree = .{};
/// (p:lock) The number given next, if nobody has it.
var next_nr: u32 = 0;
/// (p:lock) Numbers have started again: some may be in use.
var wrapped: bool = false;
/// (a, p:lock to change)
var last: u32 = 0;
var total: u64 = 0;

fn slotOfNode(n: *Tree.Node) Pid {
    return nodes.slotOf(@fieldParentPtr("tree", n));
}

/// Number the new occupant of `slot`: called once, by whoever claimed it.
/// A number some group or session still goes by is passed over.
pub fn assign(slot: usize) void {
    while (true) {
        var nr: u32 = undefined;
        var again: bool = undefined;
        {
            const f = lock.acquireIrqSave();
            defer lock.releaseIrqRestore(f);
            nr = next_nr;
            again = wrapped;
            next_nr += 1;
            if (next_nr >= LIMIT) {
                next_nr = RESTART;
                wrapped = true;
            }
        }
        if (again and session.isNamed(nr)) continue;
        const f = lock.acquireIrqSave();
        defer lock.releaseIrqRestore(f);
        var at = by_number.getEntryFor(nr);
        if (at.node != null) continue;
        process.procs[slot].pid_nr = nr;
        at.set(&nodes.at(slot).tree);
        nodes.at(slot).listed = true;
        @atomicStore(u32, &last, nr, .monotonic);
        @atomicStore(u64, &total, total + 1, .monotonic);
        return;
    }
}

/// The task in `slot` is gone, and its number names nobody.
pub fn retire(slot: usize) void {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    if (!nodes.at(slot).listed) return;
    var at = by_number.getEntryForExisting(&nodes.at(slot).tree);
    at.set(null);
    nodes.at(slot).listed = false;
}

/// How many numbers were given since boot, and the last one.
pub fn given() u64 {
    return @atomicLoad(u64, &total, .monotonic);
}
pub fn lastGiven() u32 {
    return @atomicLoad(u32, &last, .monotonic);
}

/// The number of the task in `slot`.
pub fn of(slot: usize) u32 {
    return process.procs[slot].pid_nr;
}

/// The number of `p`'s parent; 0 for one the kernel made, whose parent_pid
/// is slot 0, whoever is there.
pub fn ofParent(p: *const process.PCB) u32 {
    return if (p.parent_pid == 0) 0 else of(p.parent_pid);
}

/// A task still being put together has no number anyone was told.
fn isThere(slot: Pid) bool {
    const s = process.procs[slot].state;
    return s != .unused and s != .loading;
}

/// The slot of the task numbered `nr`, if there is one now.
pub fn slotOf(nr: u64) ?Pid {
    if (nr >= LIMIT) return null;
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    const at = by_number.getEntryFor(@intCast(nr));
    const slot = slotOfNode(at.node orelse return null);
    return if (isThere(slot)) slot else null;
}

pub const Listed = struct { slot: Pid, nr: u32 };

/// The task with the smallest number from `nr` up, and that number: for a
/// listing that goes on where it stopped, whatever has come and gone.
pub fn from(nr: u64) ?Listed {
    if (nr >= LIMIT) return null;
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    var best: ?*Tree.Node = null;
    var at = by_number.root;
    while (at) |n| {
        if (n.key >= nr) {
            best = n;
            at = n.children[0];
        } else at = n.children[1];
    }
    while (best) |n| : (best = n.next()) {
        const slot = slotOfNode(n);
        if (isThere(slot)) return .{ .slot = slot, .nr = n.key };
    }
    return null;
}
