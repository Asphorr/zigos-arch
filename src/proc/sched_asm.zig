//! Low-level context-switch and kernel→user primitives.
//!
//! `switchTo` is the kernel↔kernel context-switch primitive. It uses the
//! `ret` instruction — never `iretq` — so every task spends its switched-
//! out time paused inside `switchTo` (or wherever it last yielded via
//! `schedule()`) and resumes from that exact point when re-scheduled.
//! Every dispatch except a task's first one flows through `switchTo`.
//!
//! `retToUserStub` is the SOLE iretq site in the entire dispatch path.
//! It's planted as the synthetic "ret target" for newly-created tasks
//! (process.create / forkCurrent / cloneCurrent) and reached on first
//! dispatch when `switchTo` rets into it. After that single iretq the
//! task lives in user mode; the next IRQ/syscall pushes a new frame on
//! its kstack, and any subsequent dispatch resumes via `switchTo`'s ret
//! at the schedule() call site — NOT via this stub.
//!
//! Together these replace the legacy `enterUserMode` + `returnToKernel`
//! pair (deleted in the Linux-style dispatch refactor — one iretq site
//! for first-dispatch only, kernel↔kernel via plain `ret`). The legacy
//! names live on only as tombstone comments in this file and idt.zig
//! marking removed crash-diagnostic state that depended on them.

const std = @import("std");
const frames = @import("frames.zig");
const fd = frames.dispatch;

// Pull save_trace into the import graph so the `save_trace_record` export
// is present at link time — the inline asm in switchTo references it by
// symbol name, which Zig's dependency tracker can't see.
comptime {
    _ = @import("../debug/save_trace.zig");
}

/// Save the calling task's kernel context (6 callee-saves + RSP) and
/// switch to `next_kesp`'s kernel context. The next task resumes at
/// wherever it last called `switchTo` from. When THIS task is later
/// re-scheduled, `switchTo` "returns" to its caller as if nothing
/// happened.
///
/// Caller convention (SysV first/second/third args):
///   RDI = &prev.kernel_esp or NULL — current task's kernel_esp slot
///         to save into. NULL means "skip the save" (used when prev is
///         being torn down — destroyCurrentWithStatus's schedule call
///         clears cpu.current_pid first, then schedule() passes null
///         here so we don't write into a doomed PCB slot — and on the
///         first-dispatch paths enterFirstTask{,Ap} where there's no
///         PCB to save into).
///   RSI = next.kernel_esp — next task's saved RSP value.
///   RDX = &prev.on_cpu or NULL — cleared (single byte store) AFTER the
///         RSP swap onto next's kstack, i.e. once prev's context is
///         fully saved AND its kstack is quiesced. This is the publish
///         point for the cross-CPU dispatch gate (PCB.on_cpu): before
///         this store, another CPU dispatching prev would load a stale
///         kernel_esp and run prev's live kstack in parallel (the tgmt
///         RIP=0 double-dispatch, 2026-07-16). Passed for EVERY real
///         prev — including doomed ones whose kesp save is skipped.
///
/// (History: Phase 5 retired a third `save_in_flight_clear` arg + asm
/// clear on the reasoning that per-CPU dispatch (Phase 2) made the
/// cross-CPU dispatch race structurally impossible. Work stealing and
/// wake-time placement later reintroduced cross-CPU reach, and a 39ms
/// host pause inside sysSleep proved it — RDX resurrects that guard
/// with the clear at the correct point: after the stack switch, not
/// after the save.)
///
/// Callers must already have:
///   - committed CR3 to the next task's address space (vmm.switchAddressSpace)
///   - updated TSS.RSP0 to next task's kstack top (gdt.setTssRsp0)
///   - claimed the next task's state (.ready → .running CAS)
pub fn switchTo() callconv(.naked) void {
    // The callee-save geometry — WHICH registers, in WHAT order, and the
    // matching pops — is derived from frames.dispatch.switch_frame, the
    // same value lifecycle.zig's forges size their zero slots from. The
    // hand-written middle below is the SEMANTIC part (save skip, trace
    // hook, on_cpu publish); the spec owns only the frame arithmetic.
    asm volatile (fd.switch_frame.push_asm ++
        // Carry the on_cpu-clear pointer (RDX, may be 0) in RBX for the
        // whole switch body: prev's live RBX was just saved by the push
        // above, RBX is callee-saved across save_trace_record, and
        // next's RBX is restored by the pops below — so it's free here.
        \\ movq %%rdx, %%rbx
        // Save prev's RSP — but skip if RDI==0 (doomed-prev / first-dispatch).
        \\ testq %%rdi, %%rdi
        \\ jz 1f
        \\ movq %%rsp, (%%rdi)
        // ---- save_trace: record the kesp we just wrote -----------------
        // Byte facts: after the saves RSP = caller − 56, ≡ 8 (mod 16);
        // the pushq %%rsi below → ≡ 0; callq's own push enters the
        // callee at ≡ 8 ✓. frames.dispatch's comptime block re-checks
        // this arithmetic — but ONLY under the premise that exactly ONE
        // push sits between the saves and this callq. Nothing parses
        // this hand-written middle: if you add ANY push here, recount
        // and update the assert in frames.zig.
        // RSI carries next_kesp which the post-save path still needs, so
        // preserve it across the call. RDI is the kesp_ptr (= first SysV
        // arg), which save_trace_record consumes; we don't need it after.
        // Save trace can be globally disabled at link time by stubbing
        // save_trace_record to a `ret`, but the cost is ~30ns/save so
        // it stays armed.
        \\ pushq %%rsi
        \\ callq save_trace_record
        \\ popq %%rsi
        // ---------------------------------------------------------------
        \\ 1:
        \\ movq %%rsi, %%rsp
        // Prev's context is saved AND this CPU is off prev's kstack —
        // only NOW may another CPU dispatch prev. Publish by clearing
        // prev.on_cpu (x86 TSO orders this store after the kesp save and
        // every push above). Clearing after the RSP swap, not after the
        // save, is load-bearing: between save and swap this CPU still
        // EXECUTES on prev's kstack (the save_trace call above pushes to
        // it), so a remote dispatch in that window would still collide.
        \\ testq %%rbx, %%rbx
        \\ jz 2f
        \\ movb $0, (%%rbx)
        \\ 2:
        ++ "\n" ++ fd.switch_frame.pop_asm ++
        \\ retq
    );
}

/// Inline wrapper to call the naked `switchTo` from regular Zig code.
/// Sets RDI/RSI per SysV ABI, then does an indirect call into the naked
/// function. Clobber list matches what switchTo (and any code between
/// switch-out and switch-back) may touch — caller is allowed to rely on
/// saved/restored callee-saves only via Zig's normal frame, which the
/// indirect call preserves because it goes through the standard
/// call+ret pattern.
pub inline fn switchToCall(prev_save: ?*u64, next_kesp: u64, prev_on_cpu: ?*bool) void {
    asm volatile ("callq *%[addr]"
        :
        : [addr] "r" (@intFromPtr(&switchTo)),
          [_] "{rdi}" (if (prev_save) |p| @intFromPtr(p) else @as(usize, 0)),
          [_] "{rsi}" (next_kesp),
          [_] "{rdx}" (if (prev_on_cpu) |p| @intFromPtr(p) else @as(usize, 0)),
        : .{
            .rax = true, .rcx = true, .rdx = true,
            .rsi = true, .rdi = true,
            .r8 = true, .r9 = true, .r10 = true, .r11 = true,
            .memory = true,
        }
    );
}

/// Soft-yield to the scheduler via `int $0x20` (the LAPIC timer vector,
/// which `handleIRQ0` knows how to fold into a reschedule when
/// `cpu.pending_soft_yield` is set).
///
/// The CPU pushes 5 qwords (RIP/CS/RFLAGS/RSP/SS) at `int`, so RSP must
/// be 16-byte aligned at the int instruction or the downstream
/// `call handleIRQ0` enters with RSP misaligned. The save/align/restore
/// dance does this without trusting whatever the caller's prologue
/// (or Zig's codegen) left in RSP.
///
/// Caller responsibilities BEFORE calling:
///   - Call `process.setState(pid, .sleeping)` (or other non-.running) so
///     schedule() will pick someone else. setState routes through the
///     per-CPU runqueue book-keeping (Phase 1 parallel-track). Without
///     the state flip the IRQ0 path resumes the same PCB after a tick.
///   - Set any wait_kind / wait_target / wake_tick the caller depends on
///     for the wake-back-up signal.
/// NOTE: `softYield` is the CENTRAL descheduled-time accounting point. The
/// caller is descheduled across this call, so we bracket the raw yield with
/// rdtsc and add the span to the current task's `perf_gap_cyc` — that's how a
/// syscall's CPU-time excludes block/yield waits. EVERY voluntary yield/block
/// funnels through here, so this one spot covers them all. History: blocking
/// syscalls used to bracket their own yields and ~10 of 16 sites forgot, so a
/// normal multi-ms block read as on-CPU time → tripped [slow-sc] → the logging
/// cli-held serial.write long enough to starve a CPU's timer IRQ → watchdog
/// wedge (schedstress "serial-choke", 2026-06-20). Centralizing makes the
/// omission impossible. Preemption is a hardware IRQ0, not softYield, so this
/// counts exactly the voluntary-yield gaps the old per-site brackets did.
pub fn softYield() void {
    const perf = @import("../debug/perf.zig");
    const process = @import("../proc/process.zig");
    const t0 = perf.rdtsc();
    softYieldRaw();
    const t1 = perf.rdtsc();
    if (process.currentPCB()) |p| p.perf_gap_cyc +%= t1 -% t0;
}

/// Sets `pending_soft_yield` and issues the `int` with interrupts off: a
/// hardware tick landing between the two would take the flag for itself,
/// skip its EOI and timer re-arm, and — if this task then sleeps or moves
/// to another CPU before the `int` runs — leave this CPU's timer blocked.
fn softYieldRaw() void {
    var flags: u64 = undefined;
    asm volatile ("pushfq; pop %[f]; cli"
        : [f] "=r" (flags),
    );
    @import("../cpu/smp.zig").myCpu().pending_soft_yield = true;
    asm volatile (
        \\ movq %%rsp, %%rax
        \\ andq $-16, %%rsp
        \\ int $0x20
        \\ movq %%rax, %%rsp
        ::: .{ .rax = true, .memory = true });
    if (flags & 0x200 != 0) asm volatile ("sti");
}

/// Where a kernel thread starts. switchTo gets here with interrupts off, as
/// it gets to every task; the others turn them on again on their way back to
/// what they were doing, and a thread that is new must do so here, or it and
/// all it calls run with them off for good. Its entry lies where a return
/// address would; the entry finds a null there, the end of a backtrace.
pub fn kernelThreadStub() callconv(.naked) void {
    asm volatile (
        \\ movq (%%rsp), %%rax
        \\ movq $0, (%%rsp)
        \\ sti
        \\ jmpq *%%rax
    );
}

/// Common pre-iretq sanity check shared by `retToUserStub` (sched_asm.zig),
/// `isr_irq0`, `isr_common_exc`, and the dynamic-IRQ stubs (idt.zig).
///
/// Asserts that the iretq frame at the top of the kernel stack is
/// well-formed before letting the CPU consume it:
///   - CS (RSP+8) is 0x08 (kernel) or 0x23 (user) — anything else is
///     a corrupt frame.
///   - a kernel frame's RIP (RSP+0) >= 0x1000 — wild values like 0x3,
///     0x40, 0x37F fail this. (CS=0x08 alone is insufficient — the
///     wild-iretq-frame bug hit with valid CS but RIP=0x3.) A user
///     frame's RIP is the task's: it may have jumped anywhere, a page it
///     can never map included, and been interrupted before the fetch
///     faulted.
///
/// On match: `iretq`. On mismatch: `jmp isr_iretq_corrupt_panic` with the
/// frame's address — the panic cannot find it by its own RSP, which its
/// prologue has moved. Numeric labels 1f/2f are local to each `asm
/// volatile` block, so concatenating this constant into multiple stubs
/// doesn't cause symbol clashes.
pub const SAFE_IRETQ = "\n" ++
    \\ cmpq $0x23, 8(%%rsp)
    \\ je 1f
    \\ cmpq $0x08, 8(%%rsp)
    \\ jne 2f
    \\ cmpq $0x1000, 0(%%rsp)
    \\ jae 1f
    \\ 2:
    \\ movq %%rsp, %%rdi
    \\ jmp isr_iretq_corrupt_panic
    \\ 1:
    \\ iretq
++ "\n";

/// Iretq stub used as the synthetic "ret target" for newly created tasks.
/// NOT called via `call` — reached via `ret` from `switchTo` popping this
/// function's address from the new task's kstack.
///
/// Stack layout at entry (RSP = pcb.kernel_esp + 56 after switchTo's ret;
/// every number here is derived from frames.dispatch and pinned by its
/// comptime asserts):
///   [RSP+0    .. RSP+120] : 15 GPR slots (gprs order; zeroed for new task)
///   [RSP+120  .. RSP+160] : iretq frame  (RIP, CS, RFLAGS, user RSP, user SS)
///
/// FP state: the FXSAVE image the switch frame's rbx names (a forked or
/// cloned task's, its parent's — lifecycle.inheritFpu), else the global
/// `init_template` (.data). Never a copy on this kstack: earlier versions
/// copied init_template onto the kstack at stack_top - 672 and fxrstor'd
/// from (%rsp); that put MXCSR exactly at stack_top - 648, aliasing the
/// saved ret-addr slot of every subsequent syscall/IRQ on the same kstack.
///
/// Restores FP, pops GPRs, iretqs to user. No path back here on this
/// task — subsequent dispatches resume at the schedule() call site.
pub fn retToUserStub() callconv(.naked) void {
    // The 15-GPR pop order IS frames.dispatch.gprs — the same value the
    // three lifecycle forges index their slots by (fork's hand-transposed
    // f[0]=r15…f[14]=rax table is a derived loop now). Change the order
    // there and every forge follows; there is no second copy to update.
    asm volatile (
        \\ testq %%rbx, %%rbx
        \\ jz 8f
        \\ fxrstorq (%%rbx)
        \\ jmp 9f
        \\ 8:
        \\ fxrstorq init_template(%%rip)
        \\ 9:
        ++ "\n" ++ fd.gprs.pop_asm
        // Pre-iretq sanity check — corrupt frame here means the planted
        // iretq frame from process.create is wrong from the start or got
        // scribbled before first dispatch.
        ++ SAFE_IRETQ);
}
