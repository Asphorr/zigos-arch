// Tasks parked in sysWaitEvent, and the desktop's side of waking them.
//
// A waiter enters, looks at its queue once more, then parks. The desktop
// queues an event, then calls notify(). Both sides have a full barrier
// between their write and their read, so either notify() sees the waiter's
// mark (PCB.awaits_event) or the waiter's last look sees the event.

const process = @import("../../proc/process.zig");
const tasks = @import("../../proc/tasks.zig");

pub fn enter(pid: usize) void {
    _ = @atomicRmw(bool, &process.procs[pid].awaits_event, .Xchg, true, .seq_cst);
}

pub fn leave(pid: usize) void {
    @atomicStore(bool, &process.procs[pid].awaits_event, false, .release);
}

/// Wake `pid` if it is in sysWaitEvent. Called after events were queued
/// for a window of its that it can read now.
pub fn notify(pid: tasks.Pid) void {
    if (pid >= tasks.count()) return;
    asm volatile ("mfence" ::: .{ .memory = true });
    if (@atomicLoad(bool, &process.procs[pid].awaits_event, .acquire)) process.wake(pid);
}
