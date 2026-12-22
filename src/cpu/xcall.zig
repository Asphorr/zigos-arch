//! Running a function on other CPUs and waiting until it has run there.
//!
//! A sender publishes its request in its own outbox, sets its bit in each
//! target's inbox and sends VECTOR. A target runs what its inbox names from
//! the interrupt, or from a loop that spins with interrupts off and calls
//! `poll` -- SpinLock.acquire and the wait below: such a loop may be waiting
//! for a CPU that is waiting for it. A target answers by clearing its bit in
//! the request, so seeing a request twice (interrupt and poll) is harmless.
//!
//! One request per CPU at a time, sent and awaited with interrupts off, so
//! nothing on the sending CPU starts a second one meanwhile. Requests from
//! different CPUs are independent: no global lock.

const std = @import("std");
const smp = @import("smp.zig");
const apic = @import("../irq/apic.zig");
const debug = @import("../debug/debug.zig");
const perf = @import("../debug/perf.zig");
const spinlock = @import("../proc/spinlock.zig");
const cpuset = @import("cpuset.zig");
const CpuSet = cpuset.CpuSet;
const AtomicCpuSet = cpuset.AtomicCpuSet;

/// Between the dynamic MSI-X range (0x40..0x4F) and the syscall gate (0x80).
pub const VECTOR: u8 = 0x50;

/// A target that has not answered by then is named in the log and sent an
/// NMI, whose snapshot shows where it is. The wait goes on: a stale
/// translation is worse than a stall the watchdog can see.
const SILENT_AFTER_US: u64 = 100_000;
const SILENT_REPEAT_US: u64 = 1_000_000;
/// Cap on those log lines per boot.
const SILENT_LINES_MAX: u32 = 32;

pub const Request = struct {
    /// Runs on each target with interrupts off. Must not send a request.
    func: *const fn (*Request) void,
    /// Targets that have not run `func` yet.
    pending: AtomicCpuSet = .{},
};

const Mailbox = struct {
    /// Senders with a request for this CPU.
    inbox: AtomicCpuSet align(64) = .{},
    /// This CPU's request while it is out.
    outbox: std.atomic.Value(?*Request) = std.atomic.Value(?*Request).init(null),
};
var mailboxes: [smp.MAX_CPUS]Mailbox = [_]Mailbox{.{}} ** smp.MAX_CPUS;

pub const Stats = struct {
    requests: u64 = 0,
    targets: u64 = 0,
    /// Answered from the interrupt / from a spin loop's poll.
    by_ipi: u64 = 0,
    by_poll: u64 = 0,
    /// Targets that went offline before answering.
    gone: u64 = 0,
    /// Targets past SILENT_AFTER_US.
    silent: u64 = 0,
    wait_us: u64 = 0,
    wait_max_us: u64 = 0,
};
/// (a) all fields
pub var stats: Stats = .{};
var silent_lines: u32 = 0; // (a)

fn bump(field: *u64, n: u64) void {
    _ = @atomicRmw(u64, field, .Add, n, .monotonic);
}

/// Microseconds in `cyc` TSC cycles; a 3 GHz guess before calibration.
pub fn cyclesToUs(cyc: u64) u64 {
    const per_10ms = apic.tscPerQuantumSane();
    if (per_10ms == 0) return cyc / 3000;
    return cyc *| 10_000 / per_10ms;
}

/// Send `req` to `targets` (this CPU excluded). Interrupts off until
/// `finish`; the request stays valid until then.
pub fn start(req: *Request, targets: CpuSet, me: u8) void {
    std.debug.assert(!targets.has(me));
    std.debug.assert(mailboxes[me].outbox.load(.monotonic) == null);
    req.pending.store(targets, .monotonic);
    mailboxes[me].outbox.store(req, .release);
    // A locked RMW per target: the request is visible before the bit is.
    var it = targets.iterator();
    while (it.next()) |t| mailboxes[t].inbox.add(me, .seq_cst);
    apic.sendIpiMany(lapicMask(targets), VECTOR);
    bump(&stats.requests, 1);
    bump(&stats.targets, targets.count());
}

/// Wait until every target has run the request, running what others send
/// this CPU meanwhile. Returns the wait in microseconds.
pub fn finish(req: *Request, me: u8) u64 {
    const t0 = perf.rdtsc();
    var next_report_us: u64 = SILENT_AFTER_US;
    var named: CpuSet = .{};
    while (true) {
        const left = req.pending.load(.acquire);
        if (left.isEmpty()) break;
        _ = drain(me);
        // A target that went offline (parked for S3 with interrupts off)
        // answers nothing. Give it up only by taking this CPU's bit back
        // out of its inbox: if the bit is gone it took the request, is
        // running it, and will answer.
        var it = left.iterator();
        while (it.next()) |t| {
            if (!@atomicLoad(bool, &smp.cpus[t].alive, .acquire) and mailboxes[t].inbox.takeOne(me, .acq_rel)) {
                req.pending.remove(t, .acq_rel);
                bump(&stats.gone, 1);
            }
        }
        const waited = cyclesToUs(perf.rdtsc() -% t0);
        if (waited >= next_report_us) {
            reportSilent(req, me, waited, &named);
            next_report_us = waited + SILENT_REPEAT_US;
        }
        std.atomic.spinLoopHint();
    }
    mailboxes[me].outbox.store(null, .release);
    const us = cyclesToUs(perf.rdtsc() -% t0);
    bump(&stats.wait_us, us);
    _ = @atomicRmw(u64, &stats.wait_max_us, .Max, us, .monotonic);
    return us;
}

pub fn run(req: *Request, targets: CpuSet, me: u8) u64 {
    start(req, targets, me);
    return finish(req, me);
}

fn reportSilent(req: *Request, me: u8, waited_us: u64, named: *CpuSet) void {
    var it = req.pending.load(.acquire).iterator();
    while (it.next()) |t| {
        const first = !named.has(t);
        if (first) {
            named.add(t);
            bump(&stats.silent, 1);
        }
        if (@atomicRmw(u32, &silent_lines, .Add, 1, .monotonic) < SILENT_LINES_MAX) {
            debug.klog("[xcall] cpu{d} has not answered cpu{d} in {d} us (pid {d}){s}\n", .{
                t, me, waited_us, smp.peekCurrentPid(t) orelse 0xFFFF,
                if (first) ", NMI for a snapshot" else "",
            });
        }
        // The snapshot names the loop it is stuck in; once per request.
        if (first) apic.sendNMI(smp.cpus[t].lapic_id);
        // And the vector again, in case the first one was lost (a CPU
        // coming back from INIT).
        apic.sendIPI(smp.cpus[t].lapic_id, VECTOR);
    }
}

/// Run what the inbox holds. Interrupts off. True if anything ran.
fn drain(me: u8) bool {
    const senders = mailboxes[me].inbox.take(.acq_rel);
    if (senders.isEmpty()) return false;
    var ran = false;
    var it = senders.iterator();
    while (it.next()) |s| {
        // A bit taken here is one its sender can no longer take back: the
        // sender waits for this CPU's answer, so the request is alive.
        const req = mailboxes[s].outbox.load(.acquire) orelse continue;
        if (!req.pending.load(.acquire).has(me)) continue;
        req.func(req);
        req.pending.remove(me, .release);
        ran = true;
    }
    return ran;
}

/// For a loop that spins with interrupts off: answer what waits for this CPU.
/// `me` is this CPU, stable for the call (interrupts off or pinned).
pub inline fn poll(me: u8) void {
    if (me >= smp.MAX_CPUS) return;
    if (mailboxes[me].inbox.load(.monotonic).isEmpty()) return;
    pollSlow(me);
}

fn pollSlow(me: u8) void {
    const flags = saveAndDisable();
    defer restore(flags);
    if (drain(me)) bump(&stats.by_poll, 1);
}

/// A CPU coming up (boot or S3 resume) has no request out. Its inbox stays:
/// every bit there names a sender still waiting (a sender that gave up took
/// its bit back), answered once the CPU polls or takes the vector.
pub fn cpuOnline(me: u8) void {
    if (me >= smp.MAX_CPUS) return;
    mailboxes[me].outbox.store(null, .release);
}

/// The VECTOR interrupt. IF=0.
/// ctx: irq — reached from isr_xcall's asm (tools/ctx_lint.zig root).
pub export fn handleXcall() callconv(.c) void {
    // Can land in a syscall body with AC=1 (user access unlocked).
    @import("arch/protect.zig").disallowUserAccess();
    spinlock.hardirqEnter();
    defer spinlock.hardirqExit();
    const t = perf.rdtsc();
    defer @import("../syscall.zig").chargeInterrupt(t);
    const me = smp.myCpuId();
    if (me < smp.MAX_CPUS and drain(me)) bump(&stats.by_ipi, 1);
    apic.eoi();
}

fn lapicMask(set: CpuSet) u64 {
    var mask: u64 = 0;
    var it = set.iterator();
    while (it.next()) |c| {
        const id = smp.cpus[c].lapic_id;
        std.debug.assert(id < 64);
        mask |= @as(u64, 1) << @intCast(id);
    }
    return mask;
}

inline fn saveAndDisable() u64 {
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
        :
        : .{ .memory = true });
    return flags;
}

inline fn restore(flags: u64) void {
    if (flags & (1 << 9) != 0) asm volatile ("sti" ::: .{ .memory = true });
}
