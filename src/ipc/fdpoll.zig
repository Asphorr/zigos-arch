//! Per-fd readiness predicate + waiter registry. Underpins io_uring's
//! OP_POLL opcode — the multiplexing primitive that lets one task wait on
//! many fds at once (POSIX poll/select shape, just expressed over the ring).
//!
//! Two halves:
//!   1. `pollMask(pid, fd)` — synchronous readiness check. Returns the
//!      bitwise OR of POLL{IN,OUT,ERR,HUP} bits that are TRUE NOW for the
//!      given fd. Dispatches by FsType — pipes consult ring fill, console
//!      consults the focused-window event queue, file-backed kinds are
//!      always ready (synchronous reads).
//!   2. Waiter registry + `wakePollers(kind, id)` — when an fd transitions
//!      to "more ready" (pipe.write, console keystroke, etc.), the relevant
//!      subsystem calls wakePollers. fdpoll walks the registry, re-checks
//!      pollMask for each waiter, and completes any whose requested events
//!      are now satisfied by calling back into iouring.
//!
//! Why a centralized registry: pipes/console/etc don't need per-fd-type
//! waiter lists — the registry is single source of truth, freed in one
//! place on process teardown, and matched by (kind, id) so cross-process
//! pollers (parent + child sharing a pipe) all wake.
//!
//! Why callback registration vs direct iouring import: avoids the
//! iouring↔fdpoll module cycle. iouring registers `completion_callback`
//! at boot; fdpoll fires it on a satisfied waiter without knowing what
//! iouring is.

const std = @import("std");
const process = @import("../proc/process.zig");
const pipe = @import("../proc/pipe.zig");
const SpinLock = @import("../proc/spinlock.zig").SpinLock;
const task_lists = @import("../proc/task_lists.zig");
const debug = @import("../debug/debug.zig");
const file = @import("../fs/file.zig");
const tty = @import("../tty/tty.zig");
const signals = @import("../proc/signals.zig");
const sched = @import("../proc/sched.zig");
const smp = @import("../cpu/smp.zig");
const tasks = @import("../proc/tasks.zig");

// POSIX poll bit values (match Linux). Apps observe these as CQE.res on
// a satisfied OP_POLL — they should be ABI-stable across libc updates.
pub const POLLIN: u16 = 0x0001;
pub const POLLPRI: u16 = 0x0002;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;
pub const POLLNVAL: u16 = 0x0020;
pub const POLLRDNORM: u16 = 0x0040;
pub const POLLWRNORM: u16 = 0x0100;
/// The peer shut its sending side (a stream socket).
pub const POLLRDHUP: u16 = 0x2000;

/// Identifier of the underlying fd object, resolved from (pid, fd) at
/// register-time. The wake side keys by this — never by (pid, fd) —
/// because a pipe shared across fork() lives in multiple fd tables but
/// is one Pipe slot. Cross-pid wake fan-out is automatic.
///
/// `id` semantics by kind:
///   .pipe    — `pipe_id` (0..MAX_PIPES)
///   .console — focused-window slot index when registered (matches
///              what desktop.popEvent uses); 0xFFFF if no focus yet
///   files    — unused; only the FsType matters since files are
///              instantly ready, no wake required
pub const FdHandle = struct {
    kind: process.FsType,
    id: u16,
};

const Waiter = struct {
    in_use: bool = false,
    inst_id: u8 = 0xFF, // io_uring instance index back-pointer
    slot_idx: u8 = 0xFF, // pending[] slot inside that instance
    pid: tasks.Pid = tasks.NO_PID,
    handle: FdHandle = .{ .kind = .console, .id = 0xFFFF },
    events: u16 = 0,
    /// Generation counter captured from the iouring PendingOp at register
    /// time. Fired back to iouring through the callback so the callback
    /// can detect recycled-slot wakes (the lifecycle race from 2026-05-24:
    /// wakePollers snapshots the waiter + drops the lock, worker drains
    /// the slot, allocPendingSlot reassigns it, then the deferred cb
    /// would have landed on the WRONG op). Compare-on-fire skips the
    /// wake if `p.gen != expected_gen`.
    expected_gen: u16 = 0,
};

// Sized for the worst realistic case (16 io_uring instances × ~4 polls
// each). Lookups are linear; if this grows past ~256 we'd want a hash.
const MAX_WAITERS: usize = 64;
var waiters: [MAX_WAITERS]Waiter = [_]Waiter{.{}} ** MAX_WAITERS;
var lock: SpinLock = .{};

/// iouring registers this at boot. fdpoll fires it on a satisfied
/// waiter. Receives the back-pointer + the events mask that's actually
/// ready (POSIX poll convention — handler decides what to do with it).
/// Signature must match iouring's poll-completion helper exactly.
pub var completion_callback: ?*const fn (inst_id: u8, slot_idx: u8, expected_gen: u16, ready_mask: u16) void = null;

/// Compute the current readiness mask for `pcb.fd_table[fd]`. Returns
/// the bitwise OR of POLLIN/POLLOUT/POLLHUP/POLLERR bits true RIGHT NOW.
/// Returns 0 for a closed/invalid fd (the caller can decide whether
/// that's POLLNVAL or just a non-match).
///
/// Pipe / console wiring goes in #890 / #892; for now stubs return 0
/// so the iouring side compiles and the smoke test (#894) can probe
/// the always-ready file kinds.
pub fn pollMask(pid: tasks.Pid, fd: u8) u16 {
    const h = resolveFd(pid, fd) orelse return 0;
    return pollMaskHandle(pid, h);
}

/// Same as `pollMask` but takes a pre-resolved `FdHandle`. Used by the
/// wake path which captured the handle at register-time (the fd may
/// have been closed in the meantime, but the underlying pipe/window
/// can still be polled until the LAST holder closes it).
pub fn pollMaskHandle(pid: tasks.Pid, h: FdHandle) u16 {
    return switch (h.kind) {
        .pipe => pollMaskPipe(h.id),
        .console => pollMaskConsole(pid, h.id),
        // File kinds (fat32, tarfs, ext2, devfs, procfs) read synchronously
        // — always ready. POLLOUT is meaningless for read-only mounts but
        // returning it is harmless (writes happen via separate paths).
        .fat32, .tarfs, .ext2, .devfs, .procfs, .lproc => POLLIN | POLLOUT,
        .tcp_sock => @import("../net/net.zig").tcpPollMask(@intCast(h.id)),
        .tcp_listener => @import("../net/net.zig").tcpListenerPollMask(@intCast(h.id)),
        // Objects answer through their file's own poll (File.ops), which a
        // handle can't reach.
        .socket, .epoll, .eventfd, .tty => 0,
    };
}

/// Resolve (pid, fd) into a stable `FdHandle`. Called at register-time
/// so the wake path doesn't need to re-walk the pcb after the fd may
/// have been closed.
pub fn resolveFd(pid: tasks.Pid, fd: u8) ?FdHandle {
    if (pid >= tasks.count()) return null;
    const f = file.get(&process.procs[pid], fd) orelse return null;
    defer file.put(f);
    return handleOf(f);
}

fn handleOf(f: *const file.File) FdHandle {
    return switch (f.kind) {
        .pipe => .{ .kind = .pipe, .id = f.pipe_id },
        .console => .{ .kind = .console, .id = 0xFFFF }, // focus may change; use 0xFFFF as a "current focus" sentinel
        .tcp_sock, .tcp_listener => .{ .kind = f.kind, .id = @intCast(f.inode) },
        else => .{ .kind = f.kind, .id = 0 },
    };
}

// --- Readiness by file -------------------------------------------------
//
// What File.ops.poll and File.ops.events answer for the kinds that keep no
// table of their own.

/// The readiness of `f` for `pcb`'s process. A terminal may hold keys its
/// pipe no longer does: the rest of an arrow key's sequence, a line typed
/// ahead.
pub fn maskOfFile(f: *file.File, pcb: *process.PCB) u16 {
    var mask = pollMaskHandle(pcb.tgid, handleOf(f));
    if (f.tty != tty.NONE and f.access == file.READ and tty.readable(f.tty)) mask |= POLLIN;
    return mask;
}

/// (a) Bumped by every wake for the pipe: what was written, read or closed.
var pipe_events: [pipe.MAX_PIPES]u32 = [_]u32{0} ** pipe.MAX_PIPES;
/// (a) Bumped by every console wake.
var console_events: u32 = 0;

/// Pipe `id`'s event count (a terminal end counts its two pipes').
pub fn pipeEvents(id: u8) u32 {
    return if (id < pipe.MAX_PIPES) @atomicLoad(u32, &pipe_events[id], .monotonic) else 0;
}

/// `f`'s event count; a constant for the kinds that are always ready.
pub fn eventsOfFile(f: *const file.File) u32 {
    return switch (f.kind) {
        .pipe => if (f.pipe_id < pipe.MAX_PIPES) @atomicLoad(u32, &pipe_events[f.pipe_id], .monotonic) else 0,
        .console => @atomicLoad(u32, &console_events, .monotonic),
        else => 0,
    };
}

fn countEvent(kind: process.FsType, id: u16) void {
    switch (kind) {
        .pipe => if (id < pipe.MAX_PIPES) {
            _ = @atomicRmw(u32, &pipe_events[id], .Add, 1, .monotonic);
        },
        .console => _ = @atomicRmw(u32, &console_events, .Add, 1, .monotonic),
        else => {},
    }
}

// --- Per-kind readiness (stubs filled in by #890 / #892) ---------------

fn pollMaskPipe(id: u16) u16 {
    if (id >= pipe.MAX_PIPES) return POLLERR;
    const p = &pipe.pipes[id];
    if (!p.in_use) return POLLERR;
    var mask: u16 = 0;
    // POLLIN: data available OR write side fully closed (next read returns
    // 0/EOF without blocking — Linux semantics).
    if (p.count > 0 or p.writers == 0) mask |= POLLIN;
    // POLLOUT: ring has space AND someone is still reading. Without a
    // reader, the write would EPIPE — we surface that as POLLERR below
    // and DON'T claim POLLOUT (a poll for "writable" shouldn't be lied to).
    if (p.count < pipe.PIPE_BUF_SIZE and p.readers > 0) mask |= POLLOUT;
    if (p.writers == 0) mask |= POLLHUP;
    if (p.readers == 0) mask |= POLLERR;
    return mask;
}

fn pollMaskConsole(pid: tasks.Pid, _: u16) u16 {
    // Imported lazily to avoid a top-of-file desktop↔fdpoll cycle at
    // declaration time. `consoleReadable` mirrors `popCharEvent`'s
    // gates (focus, visibility, terminal-mode, ownership) so a "ready"
    // verdict means the next sysRead/popCharEvent will succeed.
    const desktop = @import("../ui/desktop.zig");
    if (desktop.consoleReadable(pid)) return POLLIN;
    return 0;
}

// --- poll(2) sleepers --------------------------------------------------
//
// A task in a Linux poll, or in any wait for a file, says what it waits for:
// the keys its files' events come under (Interest). It is in a list from
// before it first checks its files until it returns, and an event wakes, by
// pid, the tasks interested in its key; each looks at its own files again. A
// wake that lands before the task parks is kept for it (wake_pending), so
// none is lost.
//
// Most wait for one thing, and are listed by its key. The rest are in one
// list, each with a 64-bit digest of its keys: an event passes those whose
// digest hasn't its bit, and wakes a few it needn't.

/// What an event is about: a file's object. One key is one object, or two
/// that share it by chance, whose waiters then wake for each other's events.
pub const Key = u32;

/// The key of an object known by its address.
pub fn keyOf(obj: *const anyopaque) Key {
    return mix(@intFromPtr(obj) >> 4);
}

/// The key of one known by kind and number: a pipe, a TCP slot, the console.
pub fn keyOfHandle(h: FdHandle) Key {
    // Below every kernel address.
    return mix(@as(u64, @intFromEnum(h.kind)) << 32 | @as(u64, if (h.kind == .console) 0 else h.id) + 1);
}

fn mix(x: u64) Key {
    return @truncate((x *% 0x9E3779B97F4A7C15) >> 32);
}

pub const Interest = struct {
    n: enum(u8) { nothing, one, many } = .nothing,
    /// The key, if there is one.
    key: Key = 0,
    /// The digest: a bit for each key.
    bits: u64 = 0,

    pub fn add(self: *Interest, key: Key) void {
        self.bits |= bitOf(key);
        switch (self.n) {
            .nothing => {
                self.n = .one;
                self.key = key;
            },
            .one => if (key != self.key) {
                self.n = .many;
            },
            .many => {},
        }
    }

    /// Any event at all may matter.
    pub fn addAll(self: *Interest) void {
        self.n = .many;
        self.bits = std.math.maxInt(u64);
    }

    fn bitOf(key: Key) u64 {
        return @as(u64, 1) << @truncate(key);
    }

    fn eql(a: Interest, b: Interest) bool {
        return a.n == b.n and a.key == b.key and a.bits == b.bits;
    }
};

/// What the files of `f`'s kind that keep no table of their own report
/// events under.
pub fn interestOfFile(f: *const file.File, in: *Interest) void {
    switch (f.kind) {
        .pipe, .console, .tcp_sock, .tcp_listener => in.add(keyOfHandle(handleOf(f))),
        // Always ready.
        .fat32, .tarfs, .ext2, .devfs, .procfs, .lproc => {},
        .socket, .epoll, .eventfd, .tty => in.addAll(),
    }
}

const List = task_lists.List(.waiting);
var by_key: [64]List = @splat(.{});
var by_digest: List = .{};
/// What each listed task waits for. Its own, and changed only while it is in
/// neither list.
const interests = tasks.Field(.poll_interest);

fn listFor(key: Key) *List {
    return &by_key[key >> 26];
}

/// The task waits for `in` from here on: its next look at the files counts.
pub fn sleeperEnter(pid: usize, in: Interest) void {
    task_lists.leave(.waiting, pid);
    interests.at(pid).* = in;
    (if (in.n == .one) listFor(in.key) else &by_digest).join(pid);
}

pub fn sleeperLeave(pid: usize) void {
    task_lists.leave(.waiting, pid);
}

/// What the task waits for, null when it is in no wait here (diagnostics).
pub fn sleeperInterest(pid: usize) ?Interest {
    return if (task_lists.isIn(.waiting, pid)) interests.at(pid).* else null;
}

fn waitsFor(key: Key, pid: tasks.Pid) bool {
    return interests.at(pid).key == key;
}

fn mayWaitFor(bit: u64, pid: tasks.Pid) bool {
    return interests.at(pid).bits & bit != 0;
}

/// Something changed on the object of `key`: the tasks that wait for it look
/// again. Any context, spinlocks held or not.
pub fn notify(key: Key) void {
    // The change before the look for sleepers, against a sleeper's joining
    // before its look at the files.
    asm volatile ("mfence" ::: .{ .memory = true });
    const list = listFor(key);
    if (!list.isEmpty()) {
        var one = list.members();
        while (one.nextWhere(key, waitsFor)) |pid| process.wake(pid);
    }
    if (!by_digest.isEmpty()) {
        var some = by_digest.members();
        while (some.nextWhere(Interest.bitOf(key), mayWaitFor)) |pid| process.wake(pid);
    }
}

pub const Waited = enum { ready, interrupted, timed_out };

/// Sleep until `ready(ctx)`, a signal the caller can be delivered, or tick
/// `deadline` (0: none). What makes `ready` true must end in a wakePollers or
/// notify under a key `interest(ctx)` names, and so must a change of the
/// keys, under one of the old. Both are asked without any lock and must not
/// sleep.
pub fn waitFor(
    ctx: anytype,
    comptime interest: fn (@TypeOf(ctx)) Interest,
    comptime ready: fn (@TypeOf(ctx)) bool,
    deadline: u64,
) Waited {
    const me = smp.currentPid() orelse return .interrupted;
    const pcb = &process.procs[me];
    defer {
        sleeperLeave(me);
        @atomicStore(u64, &pcb.wake_tick, 0, .release);
    }
    while (true) {
        // Listed before the look, so an event after it wakes us. The keys
        // once more after that: changed before we were in the list, their
        // notify passed us by.
        var in = interest(ctx);
        while (true) {
            sleeperEnter(me, in);
            const now = interest(ctx);
            if (now.eql(in)) break;
            in = now;
        }
        if (ready(ctx)) return .ready;
        if (deadline != 0 and process.tick_count >= deadline) return .timed_out;
        if (signals.interrupts(pcb)) return .interrupted;
        sched.blockOnDeadline(.poll, 0, deadline);
    }
}

// --- Registry --------------------------------------------------------

/// Reserve a waiter slot. Returns the waiter index (opaque to caller —
/// pass back to unregister). null = registry full; iouring should
/// surface this as ENOMEM on the CQE.
pub fn register(inst_id: u8, slot_idx: u8, pid: tasks.Pid, h: FdHandle, events: u16, gen: u16) ?u8 {
    // IrqSave on every acquisition of this lock: wakePollers runs in
    // NIC-IRQ context (net.rxPush off the virtio-net RX path). A plain
    // acquire here would let that IRQ land while THIS CPU holds the lock
    // and spin cli'd against its own interrupted holder forever — the
    // same deadlock class as nvme ioCommand 2026-05-20.
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    for (&waiters, 0..) |*w, i| {
        if (w.in_use) continue;
        w.* = .{
            .in_use = true,
            .inst_id = inst_id,
            .slot_idx = slot_idx,
            .pid = pid,
            .handle = h,
            .events = events,
            .expected_gen = gen,
        };
        return @intCast(i);
    }
    return null;
}

/// Release a previously-registered slot. Idempotent — calling twice is
/// a no-op rather than a panic, so the io_uring teardown paths can
/// blindly unregister all slots without tracking which ones are live.
pub fn unregister(idx: u8) void {
    if (idx >= MAX_WAITERS) return;
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    waiters[idx].in_use = false;
}

/// Drop every waiter belonging to `pid`. Called from process teardown
/// (tearDownTask) so a dying process can't leak entries.
pub fn releaseAllForPid(pid: tasks.Pid) void {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    for (&waiters) |*w| {
        if (w.in_use and w.pid == pid) w.in_use = false;
    }
}

/// Notify pollers that fd-object `(kind, id)` has potentially changed
/// readiness. Walks the registry, re-checks pollMaskHandle for each
/// matching waiter, and if the resulting mask intersects the requested
/// events fires the completion callback + drops the waiter.
///
/// Multiple wakes for the same fd between submit and completion are
/// fine — re-checking pollMaskHandle keeps the result coherent with
/// the post-wake state.
pub fn wakePollers(kind: process.FsType, id: u16) void {
    countEvent(kind, id);
    notify(keyOfHandle(.{ .kind = kind, .id = id }));
    const cb = completion_callback orelse return;
    // Snapshot which slots to complete under the lock, then call out
    // without holding it — completion may take long enough that we
    // don't want to block fresh register() calls behind it.
    var to_fire: [MAX_WAITERS]struct { inst_id: u8, slot_idx: u8, expected_gen: u16, mask: u16 } = undefined;
    var n: usize = 0;
    const f = lock.acquireIrqSave();
    for (&waiters, 0..) |*w, i| {
        if (!w.in_use) continue;
        if (w.handle.kind != kind) continue;
        // .console uses 0xFFFF "current focus" sentinel — wake any
        // console poller regardless of which window id woke us.
        if (kind != .console and w.handle.id != id) continue;
        const ready = pollMaskHandle(w.pid, w.handle);
        const matched = ready & w.events;
        if (matched == 0) continue;
        to_fire[n] = .{ .inst_id = w.inst_id, .slot_idx = w.slot_idx, .expected_gen = w.expected_gen, .mask = matched };
        n += 1;
        w.in_use = false;
        _ = i;
    }
    lock.releaseIrqRestore(f);
    for (to_fire[0..n]) |entry| cb(entry.inst_id, entry.slot_idx, entry.expected_gen, entry.mask);
}
