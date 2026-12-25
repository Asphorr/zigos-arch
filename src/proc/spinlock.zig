// spinlock — SMP locking primitives: the ticket SpinLock, the sleep-aware
// Mutex, and the autopsy machinery around them (lock registry, cli-hold
// records, spin-target tracking) that lets a wedged boot name its own killer.
//
// ============================ STYLE ORIENTIR =================================
//
// This file is the reference for how ZigOS kernel code wants to be written.
// It was chosen because locking primitives stabilize early and change rarely,
// so the rules can live next to code that demonstrates every one of them
// without churning. When an older file and a rule below disagree, the rule
// wins for NEW code; old files converge when touched. New rules are ratified
// by adding them here — and by making this file obey them first.
//
//  1. IMPORTS AT THE TOP, GROUPED, HONEST. The import block below is the
//     file's true dependency list — a reader learns what this file can touch
//     without reading a thousand lines. No mid-function @import. Core deps
//     are grouped apart from diagnostics-only deps so the coupling that
//     matters stands out. (@import resolves at comptime and file-scope cycles
//     are legal in Zig, so hoisting costs nothing.)
//
//  2. COMMENTS STATE THE CURRENT INVARIANT AND WHY IT HOLDS — never what the
//     next line does, and never only a story. When history genuinely explains
//     the shape of the code, label it "History:" so the reader knows it
//     describes the past (see the cli-hold banner). A comment describing
//     behavior the code no longer has is a bug — the fossil-comment class the
//     2026-06-11 workaround audit dug out of virtio_gpu.zig.
//
//  3. EVERY ATOMIC CARRIES ITS PROTOCOL. State the pairing rule once ("every
//     cross-CPU reader of holder_cpu atomic-loads .acquire; the winning
//     acquirer stores .release" — see the field doc) and follow it at every
//     site. Never a bare .seq_cst "to be safe": if you can't say why an
//     ordering is needed, you don't yet understand the race you're in.
//
//  4. SENTINELS AND TUNABLES HAVE NAMES, AT THEIR DEFINITION, WITH UNITS IN
//     THE NAME (_MS, _TSC, _ROUNDS): NO_HOLDER_CPU, SPIN_WARN_ROUNDS,
//     CLI_HOLD_THRESHOLD_MS. A bare 0xFFFF in a comparison is a landmine for
//     the next grep.
//
//  5. RELATED BOUNDS ARE TIED TOGETHER BY comptime ASSERTS, not by hope.
//     MAX_HOLD_CPUS ↔ smp.MAX_CPUS and MAX_NAMED_LOCKS ↔ witness.MAX_CLASSES
//     below turn silent drift into compile errors.
//
//  6. DIAGNOSTICS ARE BOUNDED AND OFF THE HOT PATH. Rate-cap or one-shot
//     every print (acquire()'s `warned`); on hot paths RECORD-only into fixed
//     slots and let a slow drain print under a budget (the cli-hold seqlock
//     slots → smi.tick). An unbounded klog storm once NMI-wedged the whole
//     box (2026-06-20 serial flood) — a diagnostic that can kill the patient
//     is worse than the disease.
//
//  7. EVERY pub DECL DOCUMENTS ITS CONTRACT, NOT ITS IMPLEMENTATION: who
//     calls it, from what context (IRQ? cli'd? cross-CPU?), what may be
//     stale, and what the caller owes afterward (see releaseIrqRestore,
//     sampleHold, forceReleaseIfOwnedBy).
//
//  8. CONTEXT REQUIREMENTS ARE EXPLICIT AND, WHERE CHEAP, ASSERTED.
//     "Requires the lock" is assertHeld at the top of the function, not a
//     comment somebody will skip (Linux lockdep_assert_held analogue).
//
//  9. FIXED-SIZE, ALLOCATION-FREE BY DEFAULT; the overflow / registry-full
//     behavior is stated at the definition (registry full ⇒ the lock stays
//     functional, just unnamed in autopsies).
//
// 10. A PRIMITIVE'S DOC ANSWERS "WHEN DO I USE THIS INSTEAD OF THAT" at the
//     type itself — see the Mutex banner's SpinLock-vs-Mutex guide. If
//     choosing wrong deadlocks the kernel, the type definition is where the
//     guidance belongs, not a wiki.
//
// 11. FUNCTIONS STAY SMALL ENOUGH TO HOLD THEIR INVARIANTS IN ONE READ. When
//     a function grows phases, the phases get names (helpers or labeled
//     blocks). schedule()'s 672 lines is the cautionary tale, not the
//     license.
//
// 12. FAIL LOUDLY, WITH THE REASON IN THE LOG. No `catch {}`; no silent
//     `return null` on a failure path that took hours to reach — the TLS
//     hunt (2026-06-18) burned a day on exactly that. Every bail says why
//     (see Mutex.acquire's no-task CAS-failure breadcrumb).
// =============================================================================

const std = @import("std");

// Core — what the primitives themselves need to function.
const smp = @import("../cpu/smp.zig");
const apic = @import("../irq/apic.zig"); // tscPerQuantum; CPU identity is smp.myCpuId()
const process = @import("process.zig"); // Mutex block/wake integration
const tasks = @import("tasks.zig");
const xcall = @import("../cpu/xcall.zig"); // answered while spinning

// Diagnostics-only — autopsy, tracing, liveness. Nothing in this group
// affects lock SEMANTICS: a build that stubbed these out would still lock
// correctly, it just couldn't tell you anything when it wedges.
const witness = @import("../debug/witness.zig");
const serial = @import("../debug/serial.zig");
const debug = @import("../debug/debug.zig"); // kwarn only (mightSleep)
const symbols = @import("../debug/symbols.zig");
const kdbg = @import("../debug/kdbg.zig");
const perf = @import("../debug/perf.zig");
const race_delay = @import("../debug/race_delay.zig");
const smi = @import("../time/smi.zig");

/// SpinLock.holder_cpu value meaning "held by nobody".
pub const NO_HOLDER_CPU: u8 = 0xFF;
/// witness_class value meaning "never registered with the lock registry".
pub const UNREGISTERED_CLASS: u8 = 0xFF;

// --- Spin-loop tunables (rule 4: named, units in the name) -------------------
/// Cap on `pause` instructions per backoff burst — the ceiling of acquire()'s
/// ticket-distance-proportional backoff.
const BACKOFF_MAX_PAUSES: u32 = 32;
/// Spin rounds between vm_alive_pulse bumps from a contended waiter.
/// Power of two; used as a mask.
const ALIVE_PULSE_EVERY_ROUNDS: u64 = 4096;
/// Same-CPU-holder diagnosis threshold (~4M rounds, order 100 ms): that
/// situation can never resolve by waiting (see acquire()), so diagnose early
/// instead of sitting out the generic warn threshold.
const SAME_CPU_DIAG_ROUNDS: u64 = 1 << 22;
/// Generic long-spin warning threshold, ≈ seconds on KVM (longer on real HW
/// once backoff distance stretches each round). Long spin = almost always a
/// missing release or a cross-CPU deadlock.
const SPIN_WARN_ROUNDS: u64 = 200_000_000;

/// Ticket spinlock for SMP synchronization. FIFO by construction: waiters
/// take a ticket (@atomicRmw Add) and spin until now_serving reaches it, so
/// no waiter starves. Every field beyond the two counters is diagnostics
/// riding along so autopsies can name holders — none of it affects exclusion.
pub const SpinLock = struct {
    next_ticket: u32 = 0,
    now_serving: u32 = 0,
    /// WITNESS lock-order class, set by registerLock. UNREGISTERED_CLASS
    /// (the common case) → the lock-order hooks below are skipped entirely.
    witness_class: u8 = UNREGISTERED_CLASS,
    /// Holder diagnostics — populated after acquire wins, cleared on
    /// release. Read by the spin-warn diagnostic so a deadlock dump
    /// names not just the spinner but the CPU + RIP that's still
    /// sitting on the lock. NO_HOLDER_CPU = unheld. Protocol (rule 3):
    /// every cross-CPU reader (assertHeld, the same-CPU spin diag,
    /// dumpHeldLocksOlderThan, cpuHoldsAnyLock) atomic-loads holder_cpu
    /// .acquire; the winning acquirer stores it .release.
    holder_cpu: u8 = NO_HOLDER_CPU,
    holder_ra: u64 = 0,
    /// TSC at the moment `acquireIrqSave` returned. Read by
    /// `releaseIrqRestore` to compute the cli-held duration and record
    /// a cli-hold past CLI_HOLD_THRESHOLD_MS (see cliHoldCheck). 0 = not
    /// currently held by an IrqSave path (plain acquire/release pairs
    /// don't bracket and don't record).
    acquire_tsc: u64 = 0,
    /// vm_alive_pulse sampled at the same moment as acquire_tsc. Diffed at
    /// release to tell "the whole VM was frozen by the host during this
    /// window" (pulse unchanged) from "the VM kept executing" — the only
    /// signal that discriminates a host pause INSIDE a cli window from a
    /// genuine long hold, since the TSC keeps counting through both.
    acquire_pulse: u64 = 0,
    /// IRQ_USE_* evidence for the interrupt-safety check (noteIrqUse).
    /// Atomic OR from any CPU; bits are only ever set.
    irq_use: u8 = 0,

    /// Acquire the lock. Spins until this ticket is served.
    ///
    /// Backoff strategy: proportional-to-ticket-distance. A waiter that's
    /// `D` tickets behind issues `min(D, 32)` `pause` instructions before
    /// re-checking — far-behind waiters re-poll less aggressively, which
    /// cuts the cache-line ping the releaser would otherwise eat (every
    /// `now_serving` write invalidates every waiter's cached copy). The
    /// next-in-line waiter (D==1) still polls at ~max rate so handoff
    /// latency is unchanged from the unbacked-off case.
    ///
    /// After SPIN_WARN_ROUNDS poll iterations we log a one-shot warning
    /// naming both the caller (return address) and the current holder
    /// (cpu + ra) — enough for symbols.zig to resolve both ends.
    ///
    /// Involuntary-preemption pin: the whole acquire+hold window bumps
    /// this CPU's pin (`lock_cpu[cpu].pin`), dropped by release() — see the
    /// preempt_pin block comment for why every plain acquire needs it
    /// (the SpinLock-held-across-schedule deadlock class).
    pub fn acquire(self: *SpinLock) void {
        const ra = @returnAddress();
        race_delay.point();
        // Pin BEFORE taking the ticket so there is no instant at which we
        // own (or are committed to owning) the lock while still parkable.
        // The id-read + increment pair must be IRQ-atomic: an IRQ between
        // them could preempt-and-migrate us, landing the pin on the wrong
        // CPU's counter (stuck pin there, underflow here). Two instructions
        // under cli; acquireIrqSave callers arrive with IF already 0 and
        // pay nothing extra.
        const pin_flags = saveAndDisableIrq();
        const cpu = currentCpuId();
        if (cpu < MAX_HOLD_CPUS) lock_cpu[cpu].pin += 1;
        restoreIrq(pin_flags);
        if (comptime witness.enabled) noteIrqUse(self, cpu, pin_flags, ra);
        const ticket = @atomicRmw(u32, &self.next_ticket, .Add, 1, .seq_cst);
        var spins: u64 = 0;
        var warned = false;
        // Publish what we're about to wait on so a wedge autopsy can name this
        // lock even when it's unregistered / free again by the time we dump.
        if (cpu < MAX_HOLD_CPUS) @atomicStore(usize, &lock_cpu[cpu].spin_target, @intFromPtr(self), .monotonic);
        while (true) {
            const serving = @atomicLoad(u32, &self.now_serving, .acquire);
            if (serving == ticket) {
                // Atomic store: every diagnostic reader (assertHeld, the
                // same-CPU spin diag, dumpHeldLocksOlderThan, cpuHoldsAnyLock)
                // atomic-loads holder_cpu — keep writer and readers paired.
                @atomicStore(u8, &self.holder_cpu, cpu, .release);
                self.holder_ra = ra;
                if (comptime witness.enabled) {
                    if (self.witness_class != UNREGISTERED_CLASS) {
                        witness.spinAcquire(self.witness_class, cpu, smp.currentPid(), ra);
                    }
                }
                if (cpu < MAX_HOLD_CPUS) @atomicStore(usize, &lock_cpu[cpu].spin_target, 0, .monotonic);
                return;
            }
            // u32 wrapping subtract: handles next_ticket overflow correctly
            // since both values are mod 2^32 of the same monotonic counter.
            const distance: u32 = ticket -% serving;
            const cap: u32 = if (distance > BACKOFF_MAX_PAUSES) BACKOFF_MAX_PAUSES else distance;
            var i: u32 = 0;
            while (i < cap) : (i += 1) asm volatile ("pause");
            // The holder may be waiting for this CPU to answer a TLB flush,
            // which interrupts cannot deliver while it spins with IF=0.
            xcall.poll(cpu);
            spins +%= 1;
            // Spin-waiters are still EXECUTING even with IRQs masked
            // (acquireIrqSave spins cli'd) — pulse the VM-liveness witness
            // so a peer's long hold that we're queued on isn't mistaken
            // for a whole-VM host freeze (see cliHoldCheck's verdict).
            if (spins & (ALIVE_PULSE_EVERY_ROUNDS - 1) == 0) {
                noteAlivePulse();
                // Same-CPU holder while we spin can never resolve on its
                // own: the preempt pin means a holder is never parked
                // mid-hold, so a holder_cpu equal to OURS is either our own
                // caller (recursion) or this CPU's interrupted context (an
                // IRQ path acquiring what its interruptee holds) — both
                // spin forever. Diagnose at SAME_CPU_DIAG_ROUNDS instead of
                // waiting out the generic warn. (A task that slept holding
                // the lock and resumed on another CPU can clear this —
                // recoverable, hence diag, not panic.)
                if (!warned and spins >= SAME_CPU_DIAG_ROUNDS and
                    @atomicLoad(u8, &self.holder_cpu, .acquire) == cpu)
                {
                    warned = true;
                    printSpinDiag(self, ticket, serving, ra);
                }
            }
            if (!warned and spins > SPIN_WARN_ROUNDS) {
                warned = true;
                printSpinDiag(self, ticket, serving, ra);
            }
        }
    }

    /// Runtime check that THIS CPU holds the lock. Inline call at the
    /// entry of every `_locked` function (and any function documented
    /// as requiring the lock). Linux's `lockdep_assert_held` analogue —
    /// catches "caller forgot the lock" the first time the path runs,
    /// instead of waiting for a timing-dependent race. Compiled out in
    /// non-Debug/non-ReleaseSafe.
    pub inline fn assertHeld(self: *const SpinLock) void {
        if (std.debug.runtime_safety) {
            const cpu = currentCpuId();
            std.debug.assert(@atomicLoad(u8, &self.holder_cpu, .acquire) == cpu);
        }
    }

    /// Release the lock. Advances to the next ticket.
    pub fn release(self: *SpinLock) void {
        // holder_cpu is ours and stable — the preempt pin forbids migration
        // for the whole hold — so reuse it instead of re-reading the LAPIC
        // id (an uncached MMIO load) for witness + the unpin below.
        const cpu = self.holder_cpu;
        if (comptime witness.enabled) {
            if (self.witness_class != UNREGISTERED_CLASS) witness.spinRelease(self.witness_class, cpu);
        }
        @atomicStore(u8, &self.holder_cpu, NO_HOLDER_CPU, .release);
        // Clear the IrqSave bracket stamp here too: a lock acquired via
        // acquireIrqSave but released via plain release() would otherwise
        // keep a stale acquire_tsc, and the NEXT plain acquire/release
        // cycle would expose holder_cpu set + ancient tsc to
        // dumpHeldLocksOlderThan — a phantom multi-second [smi-cause].
        self.acquire_tsc = 0;
        // Leave holder_ra in place as a "last holder" hint — useful when a
        // deadlock fires immediately after a release/re-acquire cycle.
        _ = @atomicRmw(u32, &self.now_serving, .Add, 1, .release);
        // Unpin AFTER the lock is publicly free. An IRQ landing in between
        // sees pin>0 and defers (flag stays set) — never a parked holder.
        // The read-modify-write is safe without cli because any interrupting
        // handler nets ZERO on the pin (its own acquire/release pair), so an
        // in-flight decrement can't be lost to interleaving — and preemption
        // from here is impossible while the count is still raised.
        // A double-release reads cpu == NO_HOLDER_CPU (≥ MAX_HOLD_CPUS), so
        // the bounds guard skips the decrement instead of underflowing the
        // pin into a permanently-unpreemptible CPU.
        if (cpu < MAX_HOLD_CPUS and lock_cpu[cpu].pin != 0) lock_cpu[cpu].pin -= 1;
    }

    /// Acquire with interrupts disabled. Returns previous RFLAGS for restore.
    pub fn acquireIrqSave(self: *SpinLock) u64 {
        const flags = saveAndDisableIrq();
        self.acquire();
        self.acquire_pulse = @atomicLoad(u64, &vm_alive_pulse, .monotonic);
        self.acquire_tsc = perf.rdtsc();
        return flags;
    }

    /// Release and restore interrupt state. RECORDS a cli-hold (per-CPU
    /// slot, drained + printed by smi.tick under a rate budget) when we
    /// sat with cli for longer than CLI_HOLD_THRESHOLD_MS — ground truth
    /// the SMI classifier corroborates its IRQ0-gap sampling against. For
    /// ≥250ms windows the record carries a freeze-vs-hold verdict (see
    /// vm_alive_pulse). Record-only by design: inline printing here used
    /// to flood thousands of misattributed lines per host-pause storm.
    pub fn releaseIrqRestore(self: *SpinLock, flags: u64) void {
        const start_tsc = self.acquire_tsc;
        const start_pulse = self.acquire_pulse;
        const holder_ra = self.holder_ra;
        const cpu_id = self.holder_cpu;
        self.release(); // also clears acquire_tsc
        if (start_tsc != 0) cliHoldCheck(self, start_tsc, start_pulse, holder_ra, cpu_id);
        restoreIrq(flags);
    }
};

/// Warn threshold for cli-bracketed critical sections. 5 ms is the same
/// floor the SMI classifier uses; anything above that is provably too
/// long regardless of why.
const CLI_HOLD_THRESHOLD_MS: u64 = 5;

/// Minimum hold duration for the freeze-vs-hold verdict to run. 250 ms =
/// 2.5× the AP idle one-shot cap (10 quanta, rearmTimerForCurrent), so an
/// alive-but-idle AP is guaranteed ≥2 pulses inside the window. Below this
/// the witness has no resolution and the verdict stays .unverified.
const FREEZE_VERDICT_MIN_MS: u64 = 250;

// =============================================================================
// cli-hold recording — record-only at release; smi.tick prints.
//
// History: cliHoldCheck used to print [cli-hold] lines inline at release
// time. Under a Hyper-V host-pause storm that produced thousands of lines
// per boot — every vCPU freeze landing inside schedule()'s cli window read
// as an 8-525ms "lock hold" with stale stack frames, and the flood misled
// a whole perf session (2026-06-09). The guest TSC keeps counting through
// a host pause, so DURATION ALONE cannot distinguish a host-frozen window
// from a genuine long hold.
//
// What can: progress elsewhere in the VM. vm_alive_pulse is bumped by every
// handleIRQ0 entry on every CPU (hardware tick or soft yield) and by
// spin-waiters every 4096 backoff rounds. The holder itself can never
// advance it: cli is masked for its whole window and it isn't spinning.
// So across a ≥250ms hold window:
//   pulse advanced ≥2 → something in the VM executed → genuine hold (or a
//                       single-vCPU host steal — indistinguishable inside);
//   pulse unchanged   → NOTHING in the VM ran → whole-VM host freeze,
//                       provably not a kernel hold.
// 250ms = 2.5× the AP idle one-shot cap (10 quanta, rearmTimerForCurrent),
// so an alive-but-idle AP is guaranteed ≥2 pulses inside the window. Below
// 250ms the witness has no resolution → verdict stays .unverified. Same
// when cpu_count==1 (e.g. S3 AP-offline window): no peer, no witness.
// Caveat: a raw cli/sti poll loop (rare, audited) on the only other CPU
// would also silence pulses and could fake .vm_frozen — acceptable for a
// log-only verdict.
//
// Records land in a per-CPU seqlock slot (single writer: the releasing CPU,
// which still holds cli — not even an IRQ can start a nested write). The
// BSP's smi.tick drains all slots every tick and prints under a budget with
// a suppressed-counter, so an AP-side hold or a sub-gap BSP hold still
// surfaces while a storm collapses to a few honest lines + a count.
// =============================================================================

/// Whole-VM execution witness. See block comment above.
var vm_alive_pulse: u64 = 0;

/// Bump the VM-liveness witness. Called from handleIRQ0 (any CPU, any
/// entry kind) and from SpinLock.acquire's contended spin loop.
pub inline fn noteAlivePulse() void {
    _ = @atomicRmw(u64, &vm_alive_pulse, .Add, 1, .monotonic);
}

/// == smp.MAX_CPUS (LAPIC ids are bounded below it at MADT collection).
/// Local mirror so every per-CPU array in this file reads as this file's
/// own bound; the comptime check keeps the two from drifting (rule 5).
pub const MAX_HOLD_CPUS: usize = 32;

comptime {
    if (MAX_HOLD_CPUS != smp.MAX_CPUS) {
        @compileError("MAX_HOLD_CPUS must equal smp.MAX_CPUS — per-CPU slots below are indexed by LAPIC id");
    }
}

// =============================================================================
// Involuntary-preemption pin — the systematic fix for the SpinLock-held-
// across-schedule deadlock class.
//
// History: a device IRQ landing while a task holds a PLAIN-acquired SpinLock
// (IF=1) can set dynirq_preempt_pending; the DynIrqStub epilogue then ran
// schedule() unconditionally, parking the holder .ready WITH THE LOCK HELD.
// The next task on that CPU to touch the lock spins it dead. Reproduced
// 2026-05-20 at nvme.ioCommand (io_lock) and fixed THERE with acquireIrqSave
// — but every other plain acquire in task context (pmm, page_cache, as_lock,
// vmalloc, swap, …) stayed exposed. Note the timer never had this hole:
// handleIRQ0 deliberately refuses to preempt !from_user contexts.
//
// Fix (Linux preempt_count, scoped to what this kernel needs): each plain
// acquire bumps its CPU's pin before the ticket is taken; release drops it
// after now_serving advances. check_and_preempt_dynirq defers (leaves the
// pending flag SET) while the interrupted context's pin is non-zero — the
// pin drops within the critical section's own µs scale, and the still-set
// flag is consumed at the next boundary. Consequences, all deliberate:
//   * A holder can never be parked mid-hold ⇒ spin waits are bounded by
//     real critical-section lengths, and holder_cpu/witness per-CPU state
//     can never be invalidated by migration-while-holding.
//   * Spinners are pinned too (the pin covers the wait). Safe BECAUSE
//     holders are never parked: the wait is µs-bounded. The one way to
//     break that is sleeping while holding a spinlock — already a bug,
//     already WITNESS-checked, now also surfaced by the same-CPU early
//     spin diagnostic in acquire().
//   * User-mode interrupts always see pin==0 (ring 3 cannot hold kernel
//     locks), so wake-from-IRQ dispatch latency for user contexts — the
//     input path — is byte-identical.
//   * The pin is per-CPU, not per-task: every context switch happens at
//     pin==0 (schedule() releases sched_lock before switchTo; voluntary
//     yields holding a spinlock are the WITNESS bug above), so no
//     save/restore across switches is needed.
// =============================================================================
const CpuLockState = struct {
    /// The preempt pin above.
    pin: u32 align(64) = 0,
    /// "Currently spinning to acquire" target (lock address, 0 = none).
    /// Set while a CPU waits in acquire()'s spin loop, cleared the instant it
    /// wins. Read cross-CPU by the wedge autopsy (dumpSpinTargets) to name the
    /// exact lock a stuck CPU is on — the one thing the post-hoc [lock-dump]
    /// can't show: the hot lock is usually free again by dump time, and
    /// per-slot sched.Slot.lock / per-rq rq.lock aren't individually
    /// registered. Only this CPU writes its own; the autopsy reads cross-CPU
    /// with a relaxed load — a momentarily-stale value is fine for a diagnostic.
    spin_target: usize = 0,
    /// Interrupt-handler nesting depth (hardirqEnter/hardirqExit). Written
    /// by this CPU with IF=0; read by noteIrqUse on this CPU.
    hardirq: u32 = 0,
};

/// One cache line per CPU: every acquire and release writes these, and
/// packed per-CPU arrays put several CPUs' words in one line that then
/// bounces between them on each lock operation.
var lock_cpu: [MAX_HOLD_CPUS]CpuLockState = [_]CpuLockState{.{}} ** MAX_HOLD_CPUS;

/// Read `cpu`'s current spin target — the address of the lock its
/// SpinLock.acquire is waiting on, or 0 when it isn't spinning. `cpu` is a
/// LAPIC id (the slot index). Used by the NMI wedge profiler to attribute a
/// sample that landed in SpinLock.acquire to the specific contended lock:
/// spin_target is non-zero ONLY while inside acquire()'s spin loop, so a
/// non-zero read here means "this CPU is contending that lock RIGHT NOW",
/// whereas 0 across every sample means the wedge is not a SpinLock spin (it's
/// the claim-loop re-pick, an rq op, switchTo, or a raw cli/sti loop).
///
/// Indexing note: callers pass a LAPIC id (the profiler passes
/// prof_target_lapic), but `acquire()` WRITES spin_target indexed by
/// currentCpuId() (a logical cpu id). Those agree only because lapic_id ==
/// cpu_id system-wide on this board — the same aliasing the WITNESS-lite
/// per-CPU slots already assume. If a future board breaks that identity, lock
/// ATTRIBUTION would mislabel, but never fault: this read is bounds-checked and
/// returns a plain usize without dereferencing it.
pub fn spinTargetOf(cpu: usize) usize {
    if (cpu >= MAX_HOLD_CPUS) return 0;
    return @atomicLoad(usize, &lock_cpu[cpu].spin_target, .monotonic);
}

/// Linux might_sleep() analogue, scoped to what this kernel needs: call at
/// the entry of any function that MAY park the caller (the sched.blockOn*
/// family, Mutex.acquire). Catches "sleep while atomic" — parking with a
/// plain-acquired SpinLock held or a pinPreemption() window open — on the
/// FIRST run through the call site, instead of waiting for the
/// timing-dependent deadlock the WITNESS sleep-check only sees for
/// registered locks. The preempt pin counts every plain acquire, named or
/// not, so this covers the unregistered majority (per-pipe locks,
/// sched.Slot.lock, rq.lock).
///
/// Deliberately does NOT warn on IRQs-off: parking with IF=0 is legal
/// here (#PF-context swap-evict waits — the switch target's rflags
/// re-enable delivery), unlike in Linux.
///
/// One kwarn per call site — a hot buggy path can't storm the log (rule
/// 6). The latch is a small file-scope table keyed by a comptime hash of
/// the call site (NOT a per-instantiation local struct: function-local
/// anonymous types feed the LLVM Invalid-type emission bug, see
/// reference-llvm-anon-struct-bitcode-bug). Unlocked check-then-set — a
/// racing first hit can warn twice, which is harmless.
pub fn mightSleep(comptime src: std.builtin.SourceLocation) void {
    const key: u64 = comptime std.hash.Wyhash.hash(src.line, src.file);
    // One myCpu() for both checks — this sits on the uncontended
    // Mutex.acquire fast path; cpus[] is LAPIC-indexed so cpu_id is the
    // same number currentCpuId() would return, for free.
    //
    // cli microwindow around the CPU read AND the pin read: an unpinned
    // caller preempted between the two lands on another CPU and reads a
    // stranger's pin (and names that CPU's task) — a false positive that
    // burns this site's one-shot latch. (A true positive can't migrate:
    // the pin it is about to see is what pins it.)
    const irq_flags = saveAndDisableIrq();
    const cl = smp.myCpu();
    const task = cl.current_pid;
    const cpu = cl.cpu_id;
    const pin = if (cpu < MAX_HOLD_CPUS) lock_cpu[cpu].pin else 0;
    restoreIrq(irq_flags);
    if (task == null) return; // no task — nothing can park
    if (pin == 0) return;
    for (&might_sleep_warned) |w| {
        if (w == key) return; // this site already warned once
    }
    for (&might_sleep_warned) |*w| {
        if (w.* == 0) {
            w.* = key;
            // Print the SAME pin value the gate saw — a fresh read could
            // disagree (an interleaving IRQ's acquire/release).
            debug.kwarn(src, "mightSleep with preempt pin {d} (SpinLock held or pinned) — parking here can deadlock the CPU", .{pin});
            mightSleepPath(task.?);
            return;
        }
    }
    // Table full: stay SILENT rather than warn unlatched — the latch is
    // also the recursion guard (mightSleep → kwarn → … → Mutex.acquire
    // → mightSleep), and an unbounded re-entry here would be a stackless
    // triple fault with no message. Sized 16 for ~6 call sites; if it
    // ever fills, grow it.
}

/// Who reached a mightSleep warning: the task, and the words of its stack
/// that point into kernel code, nearest first (frame pointers are omitted).
noinline fn mightSleepPath(pid: usize) void {
    var fp = @frameAddress();
    var top = (fp & ~@as(usize, 0xFFF)) + 0x1000;
    // The task's own stack, when this runs on it, is mapped to its top.
    const kstack_top = process.procs[pid].kernel_stack_top;
    if (fp < kstack_top and kstack_top - fp <= @import("../config.zig").KSTACK_SIZE) top = kstack_top;
    debug.klog("[kwarn]   pid={d} '{s}'\n", .{ pid, std.mem.sliceTo(&process.procs[pid].name, 0) });
    var scanned: usize = 0;
    var shown: usize = 0;
    while (fp + 8 <= top and scanned < 1024 and shown < 12) : (fp += 8) {
        scanned += 1;
        const v = @as(*const u64, @ptrFromInt(fp)).*;
        if (!isKernelTextAddr(v)) continue;
        if (symbols.resolveKernel(v)) |r| {
            debug.klog("[kwarn]   path #{d}: {s}+0x{X}\n", .{ shown, r.name, r.offset });
        } else {
            debug.klog("[kwarn]   path #{d}: 0x{X}\n", .{ shown, v });
        }
        shown += 1;
    }
}

/// Warned-site latch table for mightSleep — slots hold the site hash,
/// 0 = free. Sized above the number of parking entry points; overflow
/// degrades to unlatched warns, never to silence.
var might_sleep_warned: [16]u64 = [_]u64{0} ** 16;

/// True when the calling CPU currently holds (or is acquiring) at least one
/// plain-acquired SpinLock and must not be involuntarily preempted. Called
/// by check_and_preempt_dynirq at IF=0; own-CPU counter, plain read.
pub fn preemptionPinned() bool {
    const cpu = currentCpuId();
    if (cpu >= MAX_HOLD_CPUS) return false;
    return lock_cpu[cpu].pin != 0;
}

/// Pin this CPU against involuntary dynirq preemption WITHOUT holding a
/// SpinLock — for code whose correctness depends on not migrating mid-flight
/// (tlb.doShootdown: its cached sender identity and ack accounting both break
/// if schedule() moves it to another CPU). Same per-CPU counter as the
/// SpinLock hold window, same cli microwindow so an IRQ can't land between
/// reading the CPU id and bumping that CPU's counter. IRQs stay serviced
/// while pinned; only the epilogue reschedule is deferred. Returns the pinned
/// CPU's LAPIC id: pass it unmodified to unpinPreemption (the pin makes
/// migration impossible, so the id stays this CPU's for the whole window),
/// and it doubles as a migration-stable "who am I" for the pinned region.
pub fn pinPreemption() u8 {
    const flags = saveAndDisableIrq();
    const cpu = currentCpuId();
    if (cpu < MAX_HOLD_CPUS) lock_cpu[cpu].pin += 1;
    restoreIrq(flags);
    return cpu;
}

/// Drop a pinPreemption pin. `cpu` MUST be the id pinPreemption returned.
/// Non-cli decrement is safe for the same reason release()'s is: IRQ handlers
/// net the counter to zero, and migration is impossible while the count is
/// raised. Bounds/zero guards mirror release() — a bogus id or double-unpin
/// must not underflow a counter into a permanently-unpreemptible CPU.
pub fn unpinPreemption(cpu: u8) void {
    if (cpu < MAX_HOLD_CPUS and lock_cpu[cpu].pin != 0) lock_cpu[cpu].pin -= 1;
}

// =============================================================================
// Interrupt-safety check — lockdep's hardirq-safe vs hardirq-unsafe, lite.
//
// A SpinLock taken inside an interrupt handler AND with interrupts enabled
// outside one deadlocks the CPU whose handler lands while that CPU holds it:
// the handler spins on its own interrupted holder. acquire() records which of
// the two uses each lock has seen and reports a lock the first time it has
// both, naming both sites. acquireIrqSave and acquires with IF=0 are neither
// use. Only exercised paths are seen — a silent run proves nothing about
// paths it never took.
// =============================================================================

const IRQ_USE_HARDIRQ: u8 = 1 << 0;
const IRQ_USE_IRQS_ON: u8 = 1 << 1;
const IRQ_USE_REPORTED: u8 = 1 << 2;

const IrqUseSite = struct { lock: usize = 0, ra: usize = 0, use: u8 = 0 };
/// First site of each use per lock, append-only. Full ⇒ a report lacks the
/// earlier site; detection itself is unaffected.
var irq_use_sites: [IRQ_USE_SITES]IrqUseSite = [_]IrqUseSite{.{}} ** IRQ_USE_SITES;
const IRQ_USE_SITES = 512;
var irq_use_count: u32 = 0;

/// Bracket an interrupt handler's body. Never across a schedule(): the
/// depth is per CPU, and the task switched in would inherit it.
pub fn hardirqEnter() void {
    const cpu = currentCpuId();
    if (cpu < MAX_HOLD_CPUS) lock_cpu[cpu].hardirq += 1;
}

pub fn hardirqExit() void {
    const cpu = currentCpuId();
    if (cpu < MAX_HOLD_CPUS and lock_cpu[cpu].hardirq != 0) lock_cpu[cpu].hardirq -= 1;
}

/// Drop handler frames an exit path abandoned: a task destroying itself
/// (a signal default action taken from IRQ0 never unwinds the handler),
/// and schedule(), which no handler bracket legitimately spans.
pub fn hardirqReset() void {
    const cpu = currentCpuId();
    if (cpu < MAX_HOLD_CPUS) lock_cpu[cpu].hardirq = 0;
}

fn noteIrqUse(self: *SpinLock, cpu: u8, flags: u64, ra: usize) void {
    if (cpu >= MAX_HOLD_CPUS) return;
    const use: u8 = if (lock_cpu[cpu].hardirq != 0)
        IRQ_USE_HARDIRQ
    else if (flags & 0x200 != 0)
        IRQ_USE_IRQS_ON
    else
        return;
    if (@atomicLoad(u8, &self.irq_use, .monotonic) & use != 0) return;
    const prev = @atomicRmw(u8, &self.irq_use, .Or, use, .monotonic);
    if (prev & use != 0) return;
    const slot = @atomicRmw(u32, &irq_use_count, .Add, 1, .monotonic);
    if (slot < IRQ_USE_SITES) irq_use_sites[slot] = .{ .lock = @intFromPtr(self), .ra = ra, .use = use };
    const other = (IRQ_USE_HARDIRQ | IRQ_USE_IRQS_ON) & ~use;
    if (prev & other == 0) return;
    if (@atomicRmw(u8, &self.irq_use, .Or, IRQ_USE_REPORTED, .monotonic) & IRQ_USE_REPORTED != 0) return;
    serial.print("[irq-unsafe] lock@0x{X}", .{@intFromPtr(self)});
    if (lockName(@intFromPtr(self))) |n| serial.print(" ({s})", .{n});
    serial.print(" is taken inside an interrupt handler and with interrupts on: a handler landing on the holder's CPU spins forever\n", .{});
    printIrqUseSite(use, ra);
    const n = @min(@atomicLoad(u32, &irq_use_count, .monotonic), IRQ_USE_SITES);
    for (irq_use_sites[0..n]) |s| {
        if (s.lock == @intFromPtr(self) and s.use == other) printIrqUseSite(s.use, s.ra);
    }
}

fn printIrqUseSite(use: u8, ra: usize) void {
    const what = if (use == IRQ_USE_HARDIRQ) "in interrupt" else "with IF=1  ";
    serial.print("  {s} at ", .{what});
    if (symbols.resolveKernel(ra)) |r| {
        serial.print("{s}+0x{X}\n", .{ r.name, r.offset });
    } else {
        serial.print("0x{X}\n", .{ra});
    }
}

pub const HoldVerdict = enum(u8) { unverified, vm_alive, vm_frozen };

/// One recorded cli-hold. Written by the owning CPU under the seqlock
/// protocol below; read by smi.tick via sampleHold.
pub const CliHoldRecord = struct {
    /// Seqlock: bumped to odd before the fields are written, back to even
    /// after. Even and != the reader's last-seen ⇒ a new stable record.
    /// Advances by 2 per record, so (seq_now − seq_seen)/2 − 1 = records
    /// overwritten before the reader drained them.
    seq: u32 = 0,
    end_tsc: u64 = 0,
    dur_tsc: u64 = 0,
    /// Acquire-site return address.
    ra: u64 = 0,
    lock_addr: u64 = 0,
    /// vm_alive_pulse advance across the window (meaningful only when the
    /// verdict logic ran: dur ≥ 250ms and >1 CPU online).
    pulse_delta: u64 = 0,
    verdict: HoldVerdict = .unverified,
    /// Release-time stack-scan return addresses (.text-filtered), captured
    /// raw and symbol-resolved only if printed. 0 = unused entry.
    path: [3]u64 = .{ 0, 0, 0 },
};

var clihold_slots: [MAX_HOLD_CPUS]CliHoldRecord = [_]CliHoldRecord{.{}} ** MAX_HOLD_CPUS;

/// Seqlock read of `cpu`'s slot into `out`. Returns the (even) seq on a
/// stable read — 0 means "never written" — or null on a torn read (writer
/// mid-update; caller retries next tick). All reader loads are .acquire and
/// all writer stores .release: an acquire load forbids later ops from
/// moving above it, so s1 → fields → s2 executes in program order, which is
/// exactly what a seqlock reader needs.
pub fn sampleHold(cpu: usize, out: *CliHoldRecord) ?u32 {
    if (cpu >= MAX_HOLD_CPUS) return null;
    const slot = &clihold_slots[cpu];
    const s1 = @atomicLoad(u32, &slot.seq, .acquire);
    if (s1 & 1 != 0) return null;
    out.end_tsc = @atomicLoad(u64, &slot.end_tsc, .acquire);
    out.dur_tsc = @atomicLoad(u64, &slot.dur_tsc, .acquire);
    out.ra = @atomicLoad(u64, &slot.ra, .acquire);
    out.lock_addr = @atomicLoad(u64, &slot.lock_addr, .acquire);
    out.pulse_delta = @atomicLoad(u64, &slot.pulse_delta, .acquire);
    out.verdict = @atomicLoad(HoldVerdict, &slot.verdict, .acquire);
    for (&out.path, 0..) |*p, i| p.* = @atomicLoad(u64, &slot.path[i], .acquire);
    const s2 = @atomicLoad(u32, &slot.seq, .acquire);
    if (s2 != s1) return null;
    out.seq = s1;
    return s1;
}

/// Linker-provided bounds of the kernel `.text` section (see linker.ld).
/// The P5 held-path stack-scan uses these to keep only words that point
/// INTO executable code. The kernel symbol table also carries data
/// symbols (what is in .bss, the `__bss_phys_*` aliases, …), so an
/// unfiltered `resolveKernel` on raw stack words happily labels random
/// pointers/locals with a data-symbol name — pure noise. A real return
/// address always lands in `.text`; that's the only filter we need.
extern var __text_start: u8;
extern var __text_end: u8;

inline fn isKernelTextAddr(v: u64) bool {
    return v >= @intFromPtr(&__text_start) and v < @intFromPtr(&__text_end);
}

fn cliHoldCheck(self: *SpinLock, start_tsc: u64, start_pulse: u64, ra: u64, cpu_id: u8) void {
    const per_q = apic.tscPerQuantum();
    if (per_q == 0) return; // pre-calibration; no useful conversion
    const delta = perf.rdtsc() -% start_tsc;
    // tsc_per_quantum covers 10 ms; threshold in TSC = per_q * (ms/10)
    const threshold_tsc = per_q * CLI_HOLD_THRESHOLD_MS / 10;
    if (delta < threshold_tsc) return;
    if (cpu_id >= MAX_HOLD_CPUS) return;

    // Freeze-vs-hold verdict — see the vm_alive_pulse block comment.
    var verdict: HoldVerdict = .unverified;
    var pulse_delta: u64 = 0;
    const verdict_min_tsc = per_q * FREEZE_VERDICT_MIN_MS / 10;
    if (delta >= verdict_min_tsc) {
        pulse_delta = @atomicLoad(u64, &vm_alive_pulse, .monotonic) -% start_pulse;
        if (smp.cpu_count > 1) {
            verdict = if (pulse_delta == 0) .vm_frozen else if (pulse_delta >= 2) .vm_alive else .unverified;
        }
    }

    // P5: mini stack-scan backtrace of the holder AT RELEASE. The acquire
    // `ra` is only WHERE the lock was taken; this captures the call path
    // the critical section was on when it finally let go. The RBP walk is
    // unreliable here (higher-half kernel + omit-frame-pointer), so we scan
    // THIS cpu's own (mapped) kstack for words that point into kernel
    // `.text` — the range pre-filter is what keeps the output trustworthy
    // (raw stack words alias data symbols otherwise). Raw addresses only;
    // symbol resolution is deferred to smi's print path. Skipped for
    // vm_frozen: those frames are host-storm noise we'll never print —
    // exactly the stale-frame misattribution this redesign exists to kill.
    var path = [3]u64{ 0, 0, 0 };
    if (verdict != .vm_frozen) {
        var fp = @frameAddress();
        const page_top = (fp & ~@as(usize, 0xFFF)) + 0x1000;
        var scanned: usize = 0;
        var shown: usize = 0;
        while (fp + 8 <= page_top and scanned < 96 and shown < 3) : (fp += 8) {
            scanned += 1;
            const v = @as(*const u64, @ptrFromInt(fp)).*;
            if (!isKernelTextAddr(v)) continue;
            path[shown] = v;
            shown += 1;
        }
    }

    // Publish into this CPU's seqlock slot. Single writer guaranteed: we
    // still hold cli, so not even an IRQ can start a second write here.
    const slot = &clihold_slots[cpu_id];
    const s = @atomicLoad(u32, &slot.seq, .monotonic);
    @atomicStore(u32, &slot.seq, s +% 1, .release); // odd: write in progress
    @atomicStore(u64, &slot.end_tsc, start_tsc +% delta, .release);
    @atomicStore(u64, &slot.dur_tsc, delta, .release);
    @atomicStore(u64, &slot.ra, ra, .release);
    @atomicStore(u64, &slot.lock_addr, @intFromPtr(self), .release);
    @atomicStore(u64, &slot.pulse_delta, pulse_delta, .release);
    @atomicStore(HoldVerdict, &slot.verdict, verdict, .release);
    for (path, 0..) |v, i| @atomicStore(u64, &slot.path[i], v, .release);
    @atomicStore(u32, &slot.seq, s +% 2, .release); // even: stable

    // No PM_TMR on this board → smi.tick never drains the slots. Rare
    // config (q35 always has one); print directly, hard-capped per boot
    // (rule 6: even the fallback path has a budget).
    if (!smi.isActive()) {
        const S = struct {
            const PRINT_CAP: u32 = 32;
            var printed: u32 = 0;
        };
        if (S.printed < S.PRINT_CAP) {
            S.printed += 1;
            const ms = delta * 10 / per_q;
            if (symbols.resolveKernel(ra)) |r| {
                serial.print("[cli-hold] cpu{d} lock@0x{X} {d} ms at {s}+0x{X} (no-smi fallback)\n", .{ cpu_id, @intFromPtr(self), ms, r.name, r.offset });
            } else {
                serial.print("[cli-hold] cpu{d} lock@0x{X} {d} ms ra=0x{X} (no-smi fallback)\n", .{ cpu_id, @intFromPtr(self), ms, ra });
            }
        }
    }
}

/// This CPU's LAPIC id — the identity every per-CPU slot in this file is
/// indexed by. 0 before SMP init (early boot is single-threaded, so the
/// aliasing is harmless). One rdtscp (smp.myCpuId), not a LAPIC register
/// read: this sits inside every plain acquire's cli microwindow.
fn currentCpuId() u8 {
    return smp.myCpuId();
}

/// Print the [lock-spin] diagnostic with symbol-resolved caller and
/// holder addresses, then broadcast an NMI to capture every other
/// CPU's current RIP. Falls back to raw hex when the kernel symbol
/// table hasn't been loaded yet (early boot) or when the address
/// falls in a gap between known symbols.
///
/// The NMI broadcast is the key signal: holder_ra is just where the
/// holder ACQUIRED the lock — it doesn't tell us where the holder
/// currently IS (could be in the wait loop, past it but stuck on a
/// nested call, etc.). NMI snapshots dump live RIP from every CPU.
fn printSpinDiag(self: *SpinLock, ticket: u32, serving: u32, ra: usize) void {
    const caller = symbols.resolveKernel(ra);
    const holder = symbols.resolveKernel(self.holder_ra);
    serial.print("[lock-spin] cpu{d} waiting on lock@0x{X} ticket={d} now_serving={d} caller=", .{
        currentCpuId(), @intFromPtr(self), ticket, serving,
    });
    if (caller) |c| {
        serial.print("{s}+0x{X}", .{ c.name, c.offset });
    } else {
        serial.print("0x{X}", .{ra});
    }
    serial.print(" | holder cpu{d} ra=", .{self.holder_cpu});
    if (holder) |h| {
        serial.print("{s}+0x{X}\n", .{ h.name, h.offset });
    } else {
        serial.print("0x{X}\n", .{self.holder_ra});
    }
    // NMI broadcast → every other CPU prints `[nmi-snap cpuN] rip=...
    // fn=symbol+0xN` from inside its NMI handler. Tells us where the
    // holder is RIGHT NOW, not just where it acquired.
    kdbg.broadcastNMI();
}

fn saveAndDisableIrq() u64 {
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
    );
    return flags;
}

fn restoreIrq(flags: u64) void {
    if (flags & 0x200 != 0) asm volatile ("sti");
}

// =============================================================================
// Mutex — sleep-aware lock. Unlike SpinLock, holder is identified by PCB
// (owner_pid, not CPU), and contention causes the caller to blockOn(.mutex)
// instead of busy-spinning. Safe to hold ACROSS blockOn() calls — the
// scheduler will never pick another task and have it grab the same mutex,
// because the wait queue gates them via process.blockOnMutex.
//
// When to use Mutex (not SpinLock):
//   - locks held across kernel paths that may yield: virtio-gpu submit
//     (blockOn(.gpu_io) while holding ctrl_lock), long-running disk I/O
//     serialization, anything that may legally sleep while held.
//
// When to KEEP SpinLock:
//   - IRQ-context locks (an IRQ handler cannot sleep).
//   - tiny critical sections where one cache miss > context-switch cost.
//   - boot-time / pre-scheduler paths (no current_pid yet).
//
// Pre-scheduler safety: if smp.currentPid() is null (early init
// before the first task is dispatched), acquire/release degrade to a
// no-op stamp. The system is single-threaded at that point so no actual
// serialization is needed.
//
// Wake policy: thundering herd. release() wakes ALL .mutex waiters on
// this mutex's id; they re-CAS in parallel, one wins, losers re-sleep
// via blockOnMutex's compare-and-sleep. Acceptable because Mutex is
// reserved for low-contention long-wait locks; the spurious wake cost
// is negligible vs the wait time we're already paying.
// =============================================================================

/// Mutex.owner_pid sentinel: nobody holds it.
pub const NO_OWNER: u16 = tasks.NO_PID;

/// Mutex.owner_pid sentinel for holds taken from a context with no
/// current_pid. Outside the valid pid range (below tasks.MAX_PROCS) and distinct
/// from NO_OWNER, so forceReleaseIfOwnedBy(real pid) can never match it.
pub const NO_TASK_OWNER: u16 = 0xFFFE;

pub const Mutex = struct {
    /// NO_OWNER = unowned. NO_TASK_OWNER = held from a no-task context
    /// (pre-scheduler boot thread, or an IRQ that landed before the
    /// first dispatch). Otherwise = PID of holder.
    owner_pid: u16 = NO_OWNER,
    /// Diagnostic: where the current/last holder acquired the lock.
    /// Held across release as a "last holder" hint for post-mortems.
    holder_ra: u64 = 0,
    /// WITNESS lock-order class, set by registerMutex.
    witness_class: u8 = UNREGISTERED_CLASS,

    /// Non-blocking, non-trapping observe: is this mutex currently held by
    /// SOMEBODY (any pid)? Snapshot only — value may be stale by the time
    /// the caller acts. Used by panic_screen to decide whether to skip a
    /// GPU flush that would recursively acquire ctrl_lock and self-deadlock.
    pub fn isHeld(self: *const Mutex) bool {
        return @atomicLoad(u16, &self.owner_pid, .acquire) != NO_OWNER;
    }

    /// Runtime check that THIS PID holds the lock. Inline call at the
    /// entry of every Mutex-requiring method. See SpinLock.assertHeld
    /// for the rationale.
    pub inline fn assertHeld(self: *const Mutex) void {
        if (std.debug.runtime_safety) {
            const cur = smp.currentPid() orelse return;
            std.debug.assert(@atomicLoad(u16, &self.owner_pid, .acquire) == @as(u16, @intCast(cur)));
        }
    }

    /// Acquire, sleeping on contention (blockOnMutex — NOT IRQ-safe; task
    /// context only, though a no-task boot/IRQ caller degrades to a sentinel
    /// claim, see below). Recursive acquire by the owning pid would sleep
    /// waiting for itself, so it panics immediately with both acquire sites
    /// symbol-resolved (reproduced 2026-05-17: desktop's GPU flush nested
    /// ctrl_lock; root-caused via [lock-dump] + [wake-skip] cross-reference).
    pub fn acquire(self: *Mutex) void {
        const ra = @returnAddress();
        const cur_opt = smp.currentPid();
        if (cur_opt == null) {
            // No-task context — pre-scheduler boot. The old stamp-only
            // no-op assumed strict single-threadedness, but IRQ-context
            // callers exist (virtio_gpu's IF=0 inline-fallback tryAcquire
            // can fire mid-boot): an unclaimed hold let tryAcquire
            // "succeed" straight into this live critical section. CLAIM a
            // sentinel owner so exclusion is real; release()'s no-task
            // path clears it. On CAS failure proceed anyway like the old
            // code (a no-task acquire of a held mutex can only be the
            // boot thread self-nesting — excluding would self-wedge the
            // boot) but say so: it means the inner release will free the
            // outer hold early, which is worth a breadcrumb (rule 12).
            if (@cmpxchgStrong(u16, &self.owner_pid, NO_OWNER, NO_TASK_OWNER, .acquire, .monotonic) != null) {
                serial.print("[mutex] no-task acquire of held mutex@0x{X} (boot self-nest?)\n", .{@intFromPtr(self)});
            }
            self.holder_ra = ra;
            return;
        }
        const my_pid: u16 = @intCast(cur_opt.?);
        // May park below (blockOnMutex) — even the uncontended fast path
        // makes this call site a sleeping site (Linux might_sleep semantic).
        mightSleep(@src());
        // Recursive-acquire detector — see the doc comment. Panic HERE with
        // the original acquire site + the recursive caller so the bug is
        // debuggable at first occurrence, not after a timing-lucky boot.
        if (@atomicLoad(u16, &self.owner_pid, .acquire) == my_pid) {
            serial.print("\n!!! Mutex RECURSIVE ACQUIRE by pid={d} !!!\n", .{my_pid});
            serial.print("  mutex @ 0x{X:0>16}\n", .{@intFromPtr(self)});
            if (symbols.resolveKernel(self.holder_ra)) |h| {
                serial.print("  original acquire at: {s}+0x{X}\n", .{ h.name, h.offset });
            } else {
                serial.print("  original acquire at: 0x{X:0>16}\n", .{self.holder_ra});
            }
            if (symbols.resolveKernel(ra)) |c| {
                serial.print("  recursive acquire at: {s}+0x{X}\n", .{ c.name, c.offset });
            } else {
                serial.print("  recursive acquire at: 0x{X:0>16}\n", .{ra});
            }
            @panic("Mutex recursive acquire — self-deadlock prevented");
        }
        if (comptime witness.enabled) {
            // Before the (possibly blocking) CAS loop, so a "sleeping with a
            // spinlock held" violation is caught before we actually park.
            // Use currentCpuId() (LAPIC id) to match the spin hooks — both
            // index witness's spin_held[] and must agree on the numbering, or
            // the sleep-with-spinlock check reads the wrong CPU's held-set.
            if (self.witness_class != UNREGISTERED_CLASS) witness.mutexAcquire(self.witness_class, currentCpuId(), my_pid, ra);
        }
        while (true) {
            // Fast path: claim the lock atomically.
            if (@cmpxchgStrong(u16, &self.owner_pid, NO_OWNER, my_pid, .acquire, .monotonic) == null) {
                self.holder_ra = ra;
                process.sleepLockTaken(my_pid);
                return;
            }
            // Contended. Compare-and-sleep until released, then retry.
            // blockOnMutex re-reads owner_pid inside its critical section,
            // so a release that races our enrollment doesn't lose the wake.
            process.blockOnMutex(@truncate(@intFromPtr(self)), &self.owner_pid);
        }
    }

    /// Non-blocking acquire attempt. Returns true on success (caller owns
    /// the mutex and must release()). A lock already held — including by
    /// the calling pid itself — just returns false: the caller chose not
    /// to wait, so unlike acquire() there is no self-deadlock to panic
    /// about. No-task context mirrors acquire(): stamp and succeed.
    pub fn tryAcquire(self: *Mutex) bool {
        const ra = @returnAddress();
        const cur_opt = smp.currentPid();
        if (cur_opt == null) {
            // Honest even with no task: claim the sentinel or report
            // failure. (The old unconditional `return true` let an
            // IRQ-context tryAcquire during a boot-thread hold walk
            // straight into the live critical section.)
            if (@cmpxchgStrong(u16, &self.owner_pid, NO_OWNER, NO_TASK_OWNER, .acquire, .monotonic) != null) {
                return false;
            }
            self.holder_ra = ra;
            return true;
        }
        const my_pid: u16 = @intCast(cur_opt.?);
        if (@cmpxchgStrong(u16, &self.owner_pid, NO_OWNER, my_pid, .acquire, .monotonic) != null) {
            return false;
        }
        if (comptime witness.enabled) {
            // After the CAS (we never sleep here, so the pre-park ordering
            // concern in acquire() doesn't apply) — but still recorded, so
            // release()'s witness.mutexRelease stays balanced.
            if (self.witness_class != UNREGISTERED_CLASS) witness.mutexAcquire(self.witness_class, currentCpuId(), my_pid, ra);
        }
        self.holder_ra = ra;
        process.sleepLockTaken(my_pid);
        return true;
    }

    /// Release and wake ALL waiters (thundering-herd policy — see the
    /// banner). Contract: caller owns the mutex (or the no-task sentinel).
    /// Ownership clears BEFORE the wake so woken waiters observe the free
    /// state and can win their retry CAS.
    pub fn release(self: *Mutex) void {
        if (smp.currentPid() == null) {
            // No-task context: clear the sentinel claim (no-op if a boot
            // self-nest's inner release already freed it). Wake on success
            // is cheap pre-scheduler (procs[] all .unused → no-op) and
            // closes the lost-wake hole if a task ever DOES contend a
            // sentinel-held mutex.
            if (@cmpxchgStrong(u16, &self.owner_pid, NO_TASK_OWNER, NO_OWNER, .release, .monotonic) == null) {
                process.wakeMutexWaiters(@truncate(@intFromPtr(self)));
            }
            return;
        }
        if (comptime witness.enabled) {
            if (self.witness_class != UNREGISTERED_CLASS) witness.mutexRelease(self.witness_class, smp.currentPid().?);
        }
        // Clear ownership BEFORE waking waiters: they retry CAS on wake
        // and need to observe the free state. An exchange, not a store: a
        // waiter in blockOnMutex sets .sleeping (locked CAS) and then reads
        // owner_pid, and the waiter scan reads its state — a plain store can
        // be overtaken by that load (x86 StoreLoad) and both sides miss.
        const holder = @atomicRmw(u16, &self.owner_pid, .Xchg, NO_OWNER, .seq_cst);
        process.sleepLockDropped(holder);
        process.wakeMutexWaiters(@truncate(@intFromPtr(self)));
    }

    /// Death-while-holding cleanup. Called from tearDownTask on each
    /// registered mutex when a pid dies. Without this, a SIGKILL of a
    /// pid mid-blockOn() while it holds (say) virtio_gpu.ctrl_lock leaves
    /// the lock permanently owned by a dead pid — every subsequent
    /// submitter then deadlocks in `acquire`, looking like a hardware
    /// hang. Same idea as Linux's `__exit_robust_list` for futexes.
    ///
    /// Returns true if the mutex was force-released (caller can log).
    /// CAS is used so a racing legitimate `release` from the live holder
    /// (if the pid check were stale across teardown stages) doesn't
    /// double-wake. Wake waiters AFTER the CAS so they observe the free
    /// state and re-CAS for acquire.
    pub fn forceReleaseIfOwnedBy(self: *Mutex, pid: u16) bool {
        if (@cmpxchgStrong(u16, &self.owner_pid, pid, NO_OWNER, .release, .monotonic) != null) {
            return false; // not held by `pid` (or not held at all)
        }
        process.wakeMutexWaiters(@truncate(@intFromPtr(self)));
        return true;
    }
};

// =============================================================================
// RwMutex — sleep-aware readers-writer lock: any number of readers, or one
// writer. Holders are pids, as with Mutex, and contention sleeps
// (blockOnLockSeq) instead of spinning.
//
// When to use RwMutex (not Mutex): state that many tasks read at once on a
// hot path and that is edited rarely — a process's address-space map
// (PCB.as_lock), which every page fault of every thread reads and mmap,
// munmap and mprotect edit.
//
// Turns: a waiting writer holds new readers off, so a stream of faults can't
// starve an munmap; a writer that lets go lets in every reader that waits by
// then, before the next writer, so threads that map and unmap all the time
// can't starve a fault. A reader let in that gets no CPU for a tick or two (a
// busier band above it, a stopped process) loses its turn, or the writers
// would wait for the scheduler. A holder therefore must not take the lock
// again in either mode (a writer queued between a reader's two acquires
// would deadlock both); every acquire panics on that. The one reader that
// passes waiting writers is acquireReadPassingWriters.
//
// The lock counts its holders and waiters; who they are is in the tasks'
// records (RwTask), so tearDownTask gives back whatever a dying task held or
// waited for (dropRwMutexesOf).
//
// Wake policy: every release bumps `seq`; if anyone sleeps it wakes all
// sleepers (thundering herd, as Mutex) and each re-checks under `guard`.
// =============================================================================

/// What a task has to do with RwMutexes. Its own to change, with the guard of
/// the lock in question held, until it is dying.
pub const RwTask = struct {
    /// The locks it holds, either side.
    held: [4]?*RwMutex = @splat(null),
    /// The lock it waits for, in which way, and since which turn of the
    /// lock's (RwMutex.turn).
    waits_for: ?*RwMutex = null,
    way: RwMutex.Mode = .read,
    since: u64 = 0,
    /// Counted in that lock's `sleepers`.
    asleep: bool = false,
    /// The lock it has let go of, until it has woken those who sleep on it.
    waking: ?*RwMutex = null,

    fn holds(self: *const RwTask, lock: *const RwMutex) bool {
        for (self.held) |h| if (h == lock) return true;
        return false;
    }

    fn noteHeld(self: *RwTask, lock: *RwMutex) void {
        for (&self.held) |*h| if (h.* == null) {
            h.* = lock;
            return;
        };
        @panic("RwMutex: a task holds more of them than RwTask.held has room for");
    }

    fn noteDropped(self: *RwTask, lock: *const RwMutex) void {
        for (&self.held) |*h| if (h.* == lock) {
            h.* = null;
            return;
        };
    }
};
const rw_tasks = tasks.Field(.rw_tasks);

pub fn initSlot(slot: usize) void {
    rw_tasks.at(slot).* = .{};
}

/// Task `pid` is dying: give back every RwMutex it holds, forget that it
/// waits for one, and do the wake it may have died short of. Returns how many
/// locks had something of it.
pub fn dropRwMutexesOf(pid: usize) u32 {
    const t = rw_tasks.at(pid);
    var n: u32 = 0;
    for (t.held) |h| if (h) |lock| {
        lock.dropPid(pid);
        n += 1;
    };
    if (t.waits_for) |lock| {
        lock.dropPid(pid);
        n += 1;
    }
    if (t.waking) |lock| process.wakeMutexWaiters(lock.waitId());
    t.* = .{};
    return n;
}

pub const RwMutex = struct {
    /// Guards every field below but `seq` and `holder_ra`. Held for a few
    /// instructions with IRQs off, so tryAcquireRead works from an interrupt.
    guard: SpinLock = .{},
    /// (p:guard) Pid holding the write side, or NO_OWNER.
    writer: u16 = NO_OWNER,
    /// (p:guard) How many hold the read side.
    readers: u32 = 0,
    /// (p:guard) How many wait for the write side. Any of them holds new
    /// readers off.
    writers_waiting: u32 = 0,
    /// (p:guard) How many wait for the read side, those let in not counted.
    readers_waiting: u32 = 0,
    /// (p:guard) How many a writer's release has let in that have not run
    /// since: each makes itself a reader when it does. Writers wait for them
    /// until tick `granted_until`. They are those who have waited since
    /// before turn `granted_to`.
    granted: u32 = 0,
    granted_to: u64 = 0,
    granted_until: u64 = 0,
    /// (p:guard) Goes up as a writer lets readers in.
    turn: u64 = 0,
    /// (p:guard) How many are asleep in an acquire. A release with none skips
    /// the wake walk.
    sleepers: u32 = 0,
    /// Bumped by every release, under guard, with an atomic RMW: its full
    /// barrier orders the bump before the release's scan of waiter states,
    /// against the waiter's setState-then-reload in blockOnLockSeq.
    seq: u32 = 0,
    /// Where the current or last writer acquired the lock, for autopsies.
    holder_ra: u64 = 0,

    pub const Mode = enum { read, write };

    fn waitId(self: *const RwMutex) u32 {
        return @truncate(@intFromPtr(&self.seq));
    }

    fn currentPid(comptime what: []const u8) usize {
        return smp.currentPid() orelse @panic("RwMutex." ++ what ++ " outside a task");
    }

    /// Under guard: panic if `pid` already holds the lock.
    fn checkNotHeld(self: *RwMutex, pid: usize, flags: u64) void {
        if (!rw_tasks.at(pid).holds(self)) return;
        const writing = self.writer == pid;
        self.guard.releaseIrqRestore(flags);
        serial.print("\n!!! RwMutex@0x{X} re-acquired by pid={d}, which holds the {s} side\n", .{
            @intFromPtr(self), pid, if (writing) "write" else "read",
        });
        @panic("RwMutex re-acquired by a holder — deadlocks behind a waiting writer");
    }

    /// Under guard: advance seq; true when a sleeper must be woken.
    fn bumpLocked(self: *RwMutex) bool {
        _ = @atomicRmw(u32, &self.seq, .Add, 1, .seq_cst);
        return self.sleepers != 0;
    }

    /// Under guard: the write side is free again, and it is the turn of those
    /// who wait to read.
    fn endWriterTurn(self: *RwMutex) void {
        self.writer = NO_OWNER;
        if (self.readers_waiting == 0) return;
        self.turn += 1;
        self.granted_to = self.turn;
        self.granted += self.readers_waiting;
        self.readers_waiting = 0;
        self.granted_until = process.nowTick() + 2;
    }

    /// Under guard: `t` waits to read and a writer's release has let it in.
    fn isGranted(self: *const RwMutex, t: *const RwTask) bool {
        return t.waits_for == self and t.way == .read and t.since < self.granted_to;
    }

    /// Under guard: `t` waits here no more, whether it got the lock or not.
    fn endWait(self: *RwMutex, t: *RwTask) void {
        if (t.waits_for != self) return;
        if (t.asleep) {
            self.sleepers -= 1;
            t.asleep = false;
        }
        if (t.way == .write) {
            self.writers_waiting -= 1;
        } else if (self.isGranted(t)) {
            self.granted -= 1;
        } else self.readers_waiting -= 1;
        t.waits_for = null;
    }

    /// Under guard: `t` goes to sleep here, if it does not wait yet as of now.
    fn beginWait(self: *RwMutex, t: *RwTask, comptime way: Mode) void {
        if (t.waits_for == null) {
            t.way = way;
            t.since = self.turn;
            t.waits_for = self;
            switch (way) {
                .read => self.readers_waiting += 1,
                .write => self.writers_waiting += 1,
            }
        }
        if (!t.asleep) {
            self.sleepers += 1;
            t.asleep = true;
        }
    }

    /// Take the read side, sleeping while a writer holds or waits for the
    /// lock. Task context, IRQs on, no spinlock held. Panics if this task
    /// already holds the lock.
    pub fn acquireRead(self: *RwMutex) void {
        self.acquireReadImpl(false);
    }

    /// acquireRead that does not queue behind waiting writers: it sleeps
    /// only while a writer holds the lock. For a taker that may itself hold
    /// a sleeping lock some reader is waiting for (a kernel-mode page fault):
    /// behind a writer that waits for that reader it would never get in.
    pub fn acquireReadPassingWriters(self: *RwMutex) void {
        self.acquireReadImpl(true);
    }

    fn acquireReadImpl(self: *RwMutex, comptime pass_writers: bool) void {
        const pid = currentPid("acquireRead");
        const t = rw_tasks.at(pid);
        mightSleep(@src());
        while (true) {
            const f = self.guard.acquireIrqSave();
            self.checkNotHeld(pid, f);
            if (self.isGranted(t) or
                (self.writer == NO_OWNER and (pass_writers or self.writers_waiting == 0)))
            {
                self.endWait(t);
                self.readers += 1;
                t.noteHeld(self);
                self.guard.releaseIrqRestore(f);
                process.sleepLockTaken(pid);
                return;
            }
            self.beginWait(t, .read);
            const seen = self.seq;
            self.guard.releaseIrqRestore(f);
            process.blockOnLockSeq(self.waitId(), &self.seq, seen, 0);
        }
    }

    /// Take the read side if that needs no wait. Any context, interrupts
    /// included (signal delivery on IRQ return). False if a writer holds or
    /// waits, or this task already holds the lock or waits for it.
    pub fn tryAcquireRead(self: *RwMutex) bool {
        const pid = currentPid("tryAcquireRead");
        const t = rw_tasks.at(pid);
        const f = self.guard.acquireIrqSave();
        defer self.guard.releaseIrqRestore(f);
        if (t.holds(self) or t.waits_for == self) return false;
        if (self.writer != NO_OWNER or self.writers_waiting != 0) return false;
        self.readers += 1;
        t.noteHeld(self);
        process.sleepLockTaken(pid);
        return true;
    }

    /// Give back the read side this task holds; same context as the acquire.
    pub fn releaseRead(self: *RwMutex) void {
        self.drop(currentPid("releaseRead"), .read);
    }

    /// Take the write side, sleeping until nobody holds the lock. Task
    /// context, IRQs on, no spinlock held. Panics if this task already holds
    /// the lock.
    pub fn acquire(self: *RwMutex) void {
        const ra = @returnAddress();
        const pid = currentPid("acquire");
        const t = rw_tasks.at(pid);
        mightSleep(@src());
        while (true) {
            const f = self.guard.acquireIrqSave();
            self.checkNotHeld(pid, f);
            const free = self.writer == NO_OWNER and self.readers == 0;
            if (free and (self.granted == 0 or process.nowTick() >= self.granted_until)) {
                // Those let in who have not come are too late: they wait again.
                self.readers_waiting += self.granted;
                self.granted = 0;
                self.granted_to = 0;
                self.endWait(t);
                self.writer = @intCast(pid);
                t.noteHeld(self);
                self.holder_ra = ra;
                self.guard.releaseIrqRestore(f);
                process.sleepLockTaken(pid);
                return;
            }
            self.beginWait(t, .write);
            const seen = self.seq;
            const deadline = if (free) self.granted_until else 0;
            self.guard.releaseIrqRestore(f);
            process.blockOnLockSeq(self.waitId(), &self.seq, seen, deadline);
        }
    }

    /// Give back the write side this task holds.
    pub fn release(self: *RwMutex) void {
        self.drop(currentPid("release"), .write);
    }

    fn drop(self: *RwMutex, pid: usize, comptime mode: Mode) void {
        const t = rw_tasks.at(pid);
        const f = self.guard.acquireIrqSave();
        if (!t.holds(self) or (self.writer == pid) != (mode == .write)) {
            self.guard.releaseIrqRestore(f);
            serial.print("\n!!! RwMutex@0x{X} {s} side released by pid={d}, which doesn't hold it\n", .{
                @intFromPtr(self), @tagName(mode), pid,
            });
            @panic("RwMutex released by a non-holder");
        }
        t.noteDropped(self);
        switch (mode) {
            .read => self.readers -= 1,
            .write => self.endWriterTurn(),
        }
        const wake = self.bumpLocked();
        if (wake) t.waking = self;
        self.guard.releaseIrqRestore(f);
        process.sleepLockDropped(pid);
        if (wake) {
            process.wakeMutexWaiters(self.waitId());
            t.waking = null;
        }
    }

    /// True if the calling task holds the lock in `mode` (either mode if
    /// null). For code that requires the lock to assert it.
    pub fn heldByCurrent(self: *RwMutex, mode: ?Mode) bool {
        const pid = smp.currentPid() orelse return false;
        const f = self.guard.acquireIrqSave();
        defer self.guard.releaseIrqRestore(f);
        if (!rw_tasks.at(pid).holds(self)) return false;
        const m = mode orelse return true;
        return (self.writer == pid) == (m == .write);
    }

    /// Give back whatever `pid` holds and forget that it waits, so a task
    /// killed while it held or waited can't wedge the others
    /// (dropRwMutexesOf).
    fn dropPid(self: *RwMutex, pid: usize) void {
        const t = rw_tasks.at(pid);
        const f = self.guard.acquireIrqSave();
        self.endWait(t);
        if (t.holds(self)) {
            t.noteDropped(self);
            if (self.writer == pid) self.endWriterTurn() else self.readers -= 1;
        }
        const wake = self.bumpLocked();
        self.guard.releaseIrqRestore(f);
        if (wake) process.wakeMutexWaiters(self.waitId());
    }
};

/// Walk every registered Mutex and force-release any owned by `pid`.
/// Called from `tearDownTask` so a dying pid never strands a named lock.
/// O(named_lock_count) — small fixed bound, runs once per teardown.
/// Spin locks are skipped (no per-pid ownership; they're held by CPU).
pub fn releaseMutexesOwnedBy(pid: u16) void {
    // Drop WITNESS's per-pid mutex-held bits so a force-release doesn't
    // strand a stale bit into the next task that reuses this pid slot.
    if (comptime witness.enabled) witness.threadExit(pid);
    var i: u8 = 0;
    while (i < named_lock_count) : (i += 1) {
        const ent = &named_locks[i];
        if (ent.kind != .mutex or ent.ptr == 0) continue;
        const lock: *Mutex = @ptrFromInt(ent.ptr);
        if (lock.forceReleaseIfOwnedBy(pid)) {
            serial.print("[lock-dump] force-released {s} from dying pid={d}\n", .{ ent.name, pid });
        }
    }
}

// =============================================================================
// Lock registry — opt-in naming for SpinLocks and Mutexes so panic/wedge
// dumps can identify the holder of any contended lock by name. Each
// module that wants its lock named at autopsy calls registerLock or
// registerMutex once at boot. Unregistered locks are still functional;
// they just don't appear in autopsy dumps. Registry is fixed-size to
// avoid allocations and to make the dump itself lock-free.
// =============================================================================

const MAX_NAMED_LOCKS: usize = 32;

comptime {
    // Each registered lock's registry index doubles as its WITNESS class, so
    // the registry must not be able to hand out an index WITNESS can't track
    // (registerClass silently drops index >= MAX_CLASSES). Asserted here —
    // spinlock already imports witness, so this direction avoids a cycle.
    if (MAX_NAMED_LOCKS > @as(usize, witness.MAX_CLASSES)) {
        @compileError("MAX_NAMED_LOCKS exceeds witness.MAX_CLASSES — registered locks would be silently untracked");
    }
}

const LockKind = enum(u8) { spin, mutex };

const NamedLock = struct {
    name: []const u8 = "",
    kind: LockKind = .spin,
    ptr: usize = 0, // *SpinLock or *Mutex, discriminated by kind
};

var named_locks: [MAX_NAMED_LOCKS]NamedLock = [_]NamedLock{.{}} ** MAX_NAMED_LOCKS;
var named_lock_count: u8 = 0;

/// Register a SpinLock under `name`. Called once per lock at boot. Also
/// assigns the lock its WITNESS lock-order class (= the registry index).
pub fn registerLock(name: []const u8, lock: *SpinLock) void {
    if (named_lock_count >= MAX_NAMED_LOCKS) return;
    lock.witness_class = named_lock_count;
    named_locks[named_lock_count] = .{ .name = name, .kind = .spin, .ptr = @intFromPtr(lock) };
    witness.registerClass(named_lock_count, name, .spin);
    named_lock_count += 1;
}

/// Register a Mutex under `name`. Same idea as registerLock but the
/// dump path reads owner_pid (not cpu).
pub fn registerMutex(name: []const u8, lock: *Mutex) void {
    if (named_lock_count >= MAX_NAMED_LOCKS) return;
    lock.witness_class = named_lock_count;
    named_locks[named_lock_count] = .{ .name = name, .kind = .mutex, .ptr = @intFromPtr(lock) };
    witness.registerClass(named_lock_count, name, .mutex);
    named_lock_count += 1;
}

/// Register a per-CPU (or otherwise multi-instance) SpinLock FAMILY under a
/// single WITNESS lock-order class. Returns the class so the caller can tag
/// every instance (`lock.witness_class = class`); `representative` is tagged
/// here and is the instance the [lock-dump] autopsy will name (one class can't
/// name N distinct holders anyway). Returns UNREGISTERED_CLASS if the registry
/// is full, in which case the caller must skip tagging.
///
/// SOUND ONLY when no single CPU ever holds two instances of the family at
/// once: the held-set carries one bit per CPU, so a second same-class acquire
/// on the same CPU is indistinguishable and its release would clear the bit
/// early (a benign false-negative, never a false alarm). ZigOS's per-CPU
/// sched_lock satisfies this — schedule() only ever takes the running CPU's
/// own (see sched.zig); cross-CPU wakeups go through the reschedule IPI, which
/// makes the *remote* CPU take its own lock.
pub fn registerLockClass(name: []const u8, representative: *SpinLock) u8 {
    if (named_lock_count >= MAX_NAMED_LOCKS) return UNREGISTERED_CLASS;
    const class = named_lock_count;
    representative.witness_class = class;
    named_locks[class] = .{ .name = name, .kind = .spin, .ptr = @intFromPtr(representative) };
    witness.registerClass(class, name, .spin);
    named_lock_count += 1;
    return class;
}

/// Walk registered SpinLocks; emit one [smi-cause] line per currently-held
/// lock whose acquire_tsc indicates it has been held for at least
/// `threshold_ticks` TSC ticks (now − acquire_tsc ≥ threshold_ticks).
/// Mutexes are intentionally skipped — they sleep, so a long-held mutex
/// does not hold cli and cannot cause an SMI-style stall. Cheap O(N) over
/// MAX_NAMED_LOCKS (=32) — safe to call from smi.tick().
pub fn dumpHeldLocksOlderThan(now_tsc: u64, threshold_ticks: u64) void {
    var i: u8 = 0;
    while (i < named_lock_count) : (i += 1) {
        const ent = &named_locks[i];
        if (ent.ptr == 0 or ent.kind != .spin) continue;
        const lock: *SpinLock = @ptrFromInt(ent.ptr);
        const cpu = @atomicLoad(u8, &lock.holder_cpu, .acquire);
        if (cpu == NO_HOLDER_CPU) continue;
        const ts = @atomicLoad(u64, &lock.acquire_tsc, .acquire);
        if (ts == 0 or now_tsc <= ts) continue;
        const held = now_tsc - ts;
        if (held < threshold_ticks) continue;
        serial.print("[smi-cause]   {s}: HELD by cpu{d} for {d} tsc ra=", .{ ent.name, cpu, held });
        if (symbols.resolveKernel(lock.holder_ra)) |r| {
            serial.print("{s}+0x{X}\n", .{ r.name, r.offset });
        } else {
            serial.print("0x{X}\n", .{lock.holder_ra});
        }
    }
}

/// True if `cpu_id` currently holds any registered SpinLock. The watchdog
/// uses this to tell a peer that's frozen but holding NOTHING (host vCPU
/// pause — safe to wait for it to resume) from one frozen INSIDE a cli
/// critical section (a real wedge there can deadlock-propagate to us, so
/// halt sooner). Best-effort: only registered locks are visible —
/// an unregistered-lock wedge reads as "free" and just gets the longer
/// grace, still caught by the resume probe. Cheap O(N) over the registry.
pub fn cpuHoldsAnyLock(cpu_id: u8) bool {
    var i: u8 = 0;
    while (i < named_lock_count) : (i += 1) {
        const ent = &named_locks[i];
        if (ent.ptr == 0 or ent.kind != .spin) continue;
        const lock: *SpinLock = @ptrFromInt(ent.ptr);
        if (@atomicLoad(u8, &lock.holder_cpu, .acquire) == cpu_id) return true;
    }
    return false;
}

/// Resolve a lock address to its registered family/instance name, or null if
/// unregistered. Matches by pointer against the registry first (individually
/// registered locks + family representatives), then falls back to the lock's
/// own `witness_class` — so a per-CPU/per-instance member tagged with a
/// registered FAMILY class (registerLockClass) resolves to that family's name
/// even though only the representative is in the registry by pointer. Used by
/// the wedge profiler's contended-lock histogram. The address always comes
/// from spin_target (= `@intFromPtr(self)` of a live SpinLock), so the deref is
/// safe.
pub fn lockName(addr: usize) ?[]const u8 {
    if (addr == 0) return null;
    var i: u8 = 0;
    while (i < named_lock_count) : (i += 1) {
        if (named_locks[i].ptr == addr) return named_locks[i].name;
    }
    const lock: *const SpinLock = @ptrFromInt(addr);
    const cls = lock.witness_class;
    if (cls != UNREGISTERED_CLASS and cls < named_lock_count and named_locks[cls].kind == .spin)
        return named_locks[cls].name;
    return null;
}

/// Autopsy helper: dump, per CPU, the lock it is currently spinning to
/// acquire — address, registered class name if any, and the lock's
/// current/last holder + holder RA (the critical section on the FAR side of
/// the contention). dumpAllLocks() below lists only HELD, individually-
/// REGISTERED locks; a CPU wedged spinning on a momentarily-free or
/// unregistered lock (a slot's in sched.zig, per-rq rq.lock) is invisible
/// there — this is the line that names it. Call after peers are halted.
pub fn dumpSpinTargets() void {
    serial.print("[spin-targets] lock each CPU is spinning to acquire (the contended lock [lock-dump] can't show):\n", .{});
    var any = false;
    var c: usize = 0;
    while (c < MAX_HOLD_CPUS) : (c += 1) {
        const addr = @atomicLoad(usize, &lock_cpu[c].spin_target, .monotonic);
        if (addr == 0) continue;
        any = true;
        const lock: *SpinLock = @ptrFromInt(addr);
        serial.print("  cpu{d} -> lock@0x{X}", .{ c, addr });
        const cls = lock.witness_class;
        if (cls != UNREGISTERED_CLASS and cls < named_lock_count) serial.print(" '{s}'", .{named_locks[cls].name});
        const hcpu = @atomicLoad(u8, &lock.holder_cpu, .acquire);
        if (hcpu == NO_HOLDER_CPU) serial.print(" holder=free(last", .{}) else serial.print(" holder_cpu={d}(at", .{hcpu});
        if (lock.holder_ra != 0) {
            if (symbols.resolveKernel(lock.holder_ra)) |r| {
                serial.print(" {s}+0x{X})", .{ r.name, r.offset });
            } else {
                serial.print(" 0x{X})", .{lock.holder_ra});
            }
        } else serial.print(" ?)", .{});
        serial.print("\n", .{});
    }
    if (!any) serial.print("  (no CPU currently spinning)\n", .{});
}

/// Dump every registered lock's state: SpinLocks print holder cpu +
/// ticket distance, Mutexes print holder pid. Both symbol-resolve the
/// last acquire site. Called from the panic / watchdog autopsy AFTER
/// peer CPUs are halted via broadcastNMI.
pub fn dumpAllLocks() void {
    serial.print("[lock-dump] ({d} registered locks)\n", .{named_lock_count});
    var i: u8 = 0;
    while (i < named_lock_count) : (i += 1) {
        const ent = &named_locks[i];
        if (ent.ptr == 0) continue;
        switch (ent.kind) {
            .spin => {
                const lock: *SpinLock = @ptrFromInt(ent.ptr);
                const serving = @atomicLoad(u32, &lock.now_serving, .acquire);
                const ticket = @atomicLoad(u32, &lock.next_ticket, .acquire);
                const waiters = ticket -% serving;
                const held = lock.holder_cpu != NO_HOLDER_CPU;
                if (held) {
                    serial.print("[lock-dump]   {s}: HELD by cpu{d} (waiters={d}) ra=", .{
                        ent.name, lock.holder_cpu, if (waiters > 0) waiters - 1 else 0,
                    });
                    if (symbols.resolveKernel(lock.holder_ra)) |r| {
                        serial.print("{s}+0x{X}\n", .{ r.name, r.offset });
                    } else {
                        serial.print("0x{X}\n", .{lock.holder_ra});
                    }
                } else if (waiters != 0) {
                    serial.print("[lock-dump]   {s}: free but {d} stale waiters (lock-state inconsistency)\n", .{
                        ent.name, waiters,
                    });
                } else {
                    serial.print("[lock-dump]   {s}: free\n", .{ent.name});
                }
            },
            .mutex => {
                const lock: *Mutex = @ptrFromInt(ent.ptr);
                const owner = @atomicLoad(u16, &lock.owner_pid, .acquire);
                if (owner == NO_TASK_OWNER) {
                    serial.print("[lock-dump]   {s}: HELD by no-task ctx ra=", .{ent.name});
                    if (symbols.resolveKernel(lock.holder_ra)) |r| {
                        serial.print("{s}+0x{X}\n", .{ r.name, r.offset });
                    } else {
                        serial.print("0x{X}\n", .{lock.holder_ra});
                    }
                } else if (owner != NO_OWNER) {
                    serial.print("[lock-dump]   {s}: HELD by pid={d} ra=", .{ ent.name, owner });
                    if (symbols.resolveKernel(lock.holder_ra)) |r| {
                        serial.print("{s}+0x{X}\n", .{ r.name, r.offset });
                    } else {
                        serial.print("0x{X}\n", .{lock.holder_ra});
                    }
                } else {
                    serial.print("[lock-dump]   {s}: free\n", .{ent.name});
                }
            },
        }
    }
}
