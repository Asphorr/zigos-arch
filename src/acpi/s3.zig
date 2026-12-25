// S3 (suspend-to-RAM) suspend/resume.
//
// Entry (CP2a) writes SLP_TYP|SLP_EN to PM1a_CNT and the platform suspends.
// Resume (CP2b) is the hard half: on S3 wake the CPU comes back in 16-bit real
// mode with GDT/IDT/TR/MSRs/control-regs all reset, so the kernel cannot simply
// "return" from the SLP_EN write. The FACS firmware_waking_vector points at a
// real->long-mode trampoline (src/boot/wake_trampoline.asm, the same climb as
// the AP startup trampoline) which re-enters 64-bit kernel code here.
//
// s3ResumeEntry puts the BSP's processor state back (smp.reinitForS3Resume:
// the per-CPU list of cpu/cpu_state.zig) and longjmps into suspendToRam. That
// brings the APs back through INIT/SIPI, re-initializes the devices S3 powered
// down (NVMe, virtio-gpu, xHCI) and returns 0 to the syscall, so sysret lands
// the shutdown app in userspace with the scheduler ticking again.

const std = @import("std");
const acpi = @import("acpi.zig");
const paging = @import("../mm/paging.zig");
const io = @import("../io.zig");
const serial = @import("../debug/serial.zig");
const common = @import("../syscall/common.zig");
const smp = @import("../cpu/smp.zig");
const msr = @import("../cpu/arch/msr.zig");
const cr = @import("../cpu/arch/cr.zig");
const cpu_state = @import("../cpu/cpu_state.zig");
const protect = @import("../cpu/arch/protect.zig");
const fp = @import("../cpu/arch/fp.zig");
const sched = @import("../proc/sched.zig");
const virtio_gpu = @import("../driver.zig").virtio_gpu;
const xhci = @import("../driver.zig").xhci;
const nvme = @import("../driver.zig").nvme;

// `.wake`: the firmware enters it in real mode, so it lives in low memory,
// which S3 preserves. Its page is not the AP trampoline's: AP re-online on
// resume rewrites that one.
const trampoline = @import("../boot/trampoline.zig");

// Stack the trampoline hands to s3ResumeEntry. Kernel BSS (high VA), mapped by
// the resume CR3's shared kernel half.
var resume_stack: [16384]u8 align(16) = undefined;

// setjmp/longjmp buffer for the suspend -> resume hand-off. suspendToRam calls
// s3_save_context just before SLP_EN; the wake path (s3ResumeEntry, after the
// trampoline + smp.reinitForS3Resume) calls s3_longjmp to return into
// suspendToRam's resume branch as if s3_save_context had returned 1. Only
// callee-saved regs + rsp/rip/rflags survive the round trip — the resume branch
// must not rely on any caller-saved value computed before the suspend (it
// doesn't). Layout == JMPBUF_* in wake_trampoline.asm.
const JmpBuf = extern struct {
    rbx: u64 = 0,
    rbp: u64 = 0,
    r12: u64 = 0,
    r13: u64 = 0,
    r14: u64 = 0,
    r15: u64 = 0,
    rsp: u64 = 0,
    rip: u64 = 0,
    rflags: u64 = 0,
};
extern fn s3_save_context(ctx: *JmpBuf) callconv(.c) usize;
extern fn s3_longjmp(ctx: *JmpBuf) callconv(.c) noreturn;
var s3_ctx: JmpBuf = .{};

// The counter across the sleep. S3 powers every CPU down and their TSCs
// restart, together, near zero. The whole kernel measures time as `now -%
// start`, so a counter that went back makes the next such delta enormous (the
// suspending syscall's exit accounting overflows, the scheduler tick and the
// host-pause detector break); and deadlines and clock readings pass from CPU
// to CPU as raw counter values. So every CPU moves its counter forward again,
// and all by the same amount: what the BSP found missing when it woke.
var tsc_before_sleep: u64 = 0;
/// How far the BSP moved its counter on the last wake; the APs follow it.
/// Zero when no sleep took anything (the platform refused to suspend).
var tsc_lost: u64 = 0;

/// cpu_state's `time_stamp`. Nothing at boot: the counters are the
/// firmware's then, and already one.
pub fn restoreTsc(path: cpu_state.Path) void {
    switch (path) {
        .bsp_boot, .ap_boot => return,
        .bsp_resume => tsc_lost = tsc_before_sleep -% readTsc(),
        .ap_resume => {},
    }
    if (tsc_lost == 0) return;
    if (hasTscAdjust()) {
        // Moves the counter by exactly what is added here, however long the
        // write takes — the same on each CPU, which a write of the counter
        // itself cannot promise.
        msr.write(msr.TSC_ADJUST, msr.read(msr.TSC_ADJUST) +% tsc_lost);
    } else {
        msr.write(msr.TSC, readTsc() +% tsc_lost);
    }
}

/// CPUID.(EAX=7,ECX=0):EBX[1].
fn hasTscAdjust() bool {
    return protect.cpuidLeaf(0, 0).eax >= 7 and protect.cpuidLeaf(7, 0).ebx & (1 << 1) != 0;
}

// The suspending task's upper YMM halves. Its XMM registers are in the FXSAVE
// image its syscall entry took; the upper halves live only in the registers
// from one context switch to the next (cpu/arch/fp.zig), and the registers do
// not survive the sleep.
var ymm_before_sleep: [fp.UPPER_BYTES]u8 = undefined;
var ymm_before_sleep_live: bool = false;

/// SLP_EN (bit 13) | SLP_TYP (bits 12:10), masked to the 3-bit field so a stray
/// parse can't disturb adjacent PM1_CNT bits.
inline fn sleepWord(slp_typ: u8) u16 {
    return (@as(u16, slp_typ & 0x7) << 10) | (1 << 13);
}

fn readTsc() u64 {
    var hi: u32 = undefined;
    var lo: u32 = undefined;
    asm volatile ("rdtsc"
        : [lo] "={eax}" (lo),
          [hi] "={edx}" (hi),
    );
    return (@as(u64, hi) << 32) | @as(u64, lo);
}

/// Write a string straight to COM1 (0x3F8), bypassing serial.print's deferred-mode
/// ring buffer + write_lock entirely — the same raw path s3ResumeEntry uses for
/// S3WAKE. This is the ONLY reliable logging across the suspend window: the BSP is
/// cli'd and the APs are parked, so the deferred klog buffer is never drained (no
/// ksoftirqd runs) and a normal serial.print only buffers, never reaching the port
/// (serial.log). Raw outb always lands, so the suspend-progress markers below are
/// the trustworthy record of how far a suspend got — and, if it ever hangs, where.
fn rawDbg(s: []const u8) void {
    for (s) |c| io.outb(0x3F8, c);
}

/// Entry point the wake trampoline jumps to in 64-bit mode. Re-establishes the
/// BSP CPU state torn down by S3, then longjmps back into suspendToRam's resume
/// branch (never returns here).
export fn s3ResumeEntry() callconv(.c) noreturn {
    // Rawest possible breadcrumb FIRST: write straight to COM1 (0x3F8) before
    // touching any kernel infrastructure, so even if serial.print or per-CPU
    // (GS-based) state is unhappy this early post-resume, we still get proof the
    // trampoline reached 64-bit kernel code. QEMU's UART transmits a THR byte to
    // its backend regardless of line config. IF is 0 here (the trampoline cli'd).
    for ("\r\nS3WAKE\r\n") |c| io.outb(0x3F8, c);

    // The BSP's processor state, by the same list an AP runs — its counter
    // first (restoreTsc), before anything reads the clock. After this the CPU
    // is whole again: it knows which CPU it is, and NX pages are safe.
    smp.reinitForS3Resume();
    serial.print("[s3] RESUME: BSP CPU state re-established; longjmp -> suspendToRam\n", .{});

    // Hand control back to suspendToRam's resume branch (its s3_save_context call
    // appears to return 1 there). Never returns to this frame.
    s3_longjmp(&s3_ctx);
}

/// Undo installLowIdentity: restore the 0..2 MiB null-guard slot (PD[0] = 0) in
/// the current (post-resume) page tables so user null derefs fault again. Walks
/// the live CR3 rather than trusting a saved value. No-op if the tables aren't
/// shaped as installLowIdentity left them.
fn removeLowIdentity() void {
    const cr3 = cr.cr3.read();
    const pml4: [*]volatile u64 = @ptrFromInt(paging.physToVirt(cr3 & paging.PAGE_MASK));
    const pml4e = pml4[0];
    if (pml4e & paging.PRESENT == 0) return;
    const pdpt: [*]volatile u64 = @ptrFromInt(paging.physToVirt(pml4e & paging.PAGE_MASK));
    const pdpte = pdpt[0];
    if (pdpte & paging.PRESENT == 0) return;
    if (pdpte & paging.PAGE_SIZE_FLAG != 0) return;
    const pd: [*]volatile u64 = @ptrFromInt(paging.physToVirt(pdpte & paging.PAGE_MASK));
    pd[0] = 0;
    // Flush the stale VA-0 translation: the 2 MiB entry wasn't GLOBAL, so a
    // plain CR3 reload evicts it.
    cr.flushTlb();
}

/// Install a temporary 2 MiB identity page at VA 0 in the current (suspending)
/// process's page tables so phys 0x9000 stays mapped the instant the wake
/// trampoline turns paging on. The process already has PML4[0]->PDPT[0]->PD
/// present (its user image lives at 4 MiB = PD[2]); PD[0] (the 0..2 MiB null
/// guard) is empty, so we borrow it without disturbing user mappings. Returns
/// the CR3 to load on resume (PML4 phys with the low 12 bits stripped), or null
/// if the tables aren't shaped as expected.
fn installLowIdentity() ?u64 {
    const cr3 = cr.cr3.read();
    const pml4: [*]volatile u64 = @ptrFromInt(paging.physToVirt(cr3 & paging.PAGE_MASK));
    const pml4e = pml4[0];
    if (pml4e & paging.PRESENT == 0) return null;
    const pdpt: [*]volatile u64 = @ptrFromInt(paging.physToVirt(pml4e & paging.PAGE_MASK));
    const pdpte = pdpt[0];
    if (pdpte & paging.PRESENT == 0) return null;
    if (pdpte & paging.PAGE_SIZE_FLAG != 0) return null; // 1 GiB page: no PD to edit
    const pd: [*]volatile u64 = @ptrFromInt(paging.physToVirt(pdpte & paging.PAGE_MASK));
    // 2 MiB identity page VA 0..2 MiB -> phys 0..2 MiB (covers 0x9000 + slots).
    pd[0] = paging.PRESENT | paging.READ_WRITE | paging.PAGE_SIZE_FLAG;
    // No flush needed: nothing reads VA 0..2 MiB until the trampoline reloads
    // CR3 on resume, which flushes the whole TLB.
    //
    // Return the BARE PML4 phys (low 12 bits masked off): at a syscall CR3 also
    // carries the process's PCID in bits [11:0] (e.g. 0x...004), but the resume
    // path re-enables CR4.PCIDE in reinitForS3Resume -> applyEarlyCr4, and the
    // CPU #GPs if PCIDE is set while CR3[11:0] != 0. The trampoline therefore
    // loads CR3 with PCID=0 (harmless: PCIDE is off at that point so the tag is
    // ignored, and the process re-acquires its PCID on the next context switch).
    return cr3 & paging.PAGE_MASK;
}

fn installWakeTrampoline(resume_cr3: u64) void {
    trampoline.install(.wake);
    trampoline.arm(.wake, &s3ResumeEntry, resume_cr3, @intFromPtr(&resume_stack) + resume_stack.len);
}

/// Kernel side of `shutdown -s` (sysShutdown mode 2). Stages the resume path,
/// arms a setjmp, then writes SLP_EN; the platform suspends inside this call. On
/// S3 wake the trampoline -> s3ResumeEntry -> reinitForS3Resume -> s3_longjmp
/// re-enters here and this returns 0 (back to userspace via sysret). On any
/// staging failure, or if the platform ignores the request, it returns an errno
/// so the shell survives.
pub fn suspendToRam() u32 {
    // S3 resumes on the BSP only (the firmware waking vector brings up CPU 0), so
    // the context we save must belong to the BSP. If this syscall is running on
    // an AP, refuse rather than save a context we can't correctly resume.
    // (Migrating the caller onto the BSP first is a later refinement.)
    if (!smp.isBSP()) {
        serial.print("[s3] suspend syscall not on BSP — S3 needs the BSP; aborted\n", .{});
        return common.E_NOSYS;
    }

    const s3 = acpi.getS3SleepTypes() orelse {
        serial.print("[s3] no \\_S3_ sleep codes — S3 unavailable\n", .{});
        return common.E_NOSYS;
    };
    const f = acpi.getFadt() orelse {
        serial.print("[s3] no FADT — S3 unavailable\n", .{});
        return common.E_NOSYS;
    };
    if (f.pm1a_cnt_blk == 0) {
        serial.print("[s3] PM1a_CNT_BLK is 0 — S3 unavailable\n", .{});
        return common.E_NOSYS;
    }
    const facs = acpi.getFacs() orelse {
        serial.print("[s3] no FACS — cannot set wake vector; S3 unavailable\n", .{});
        return common.E_NOSYS;
    };
    if (!trampoline.pageIsUsable(.wake)) {
        serial.print("[s3] wake trampoline page 0x{x} is not usable RAM on this machine — S3 unavailable\n", .{trampoline.phys(.wake)});
        return common.E_NOSYS;
    }

    // From here we mutate the resume staging (trampoline page + FACS wake vector)
    // and arm the setjmp. Disable interrupts so nothing runs between arming and
    // the SLP_EN write — and so the resume branch, reached via s3_longjmp
    // restoring THIS rflags, runs with IF=0 until it returns to the syscall
    // dispatcher (sysret restores the app's own IF on the way back to userspace).
    asm volatile ("cli");

    // Stage resume: low identity for the trampoline page, copy the trampoline +
    // slots, point the FACS wake vector at it (32-bit real-mode entry).
    const resume_cr3 = installLowIdentity() orelse {
        serial.print("[s3] could not install low identity — S3 aborted\n", .{});
        asm volatile ("sti");
        return common.E_NOSYS;
    };
    if (resume_cr3 >= 0x1_0000_0000) {
        serial.print("[s3] CR3 0x{x} >= 4 GiB — trampoline 32-bit CR3 load would truncate; S3 aborted\n", .{resume_cr3});
        asm volatile ("sti");
        return common.E_NOSYS;
    }
    installWakeTrampoline(resume_cr3);
    facs.firmware_waking_vector = trampoline.phys(.wake);
    facs.x_firmware_waking_vector = 0; // force the 32-bit real-mode entry

    // Pre-suspend AP quiesce (CP2b-2c): park every AP at a lock-free safe point so
    // none is powered off holding a lock (which would deadlock the re-onlined AP on
    // its own surviving sched_lock) or running an unsaved task (lost regs →
    // stranded). Best-effort with a timeout; a busy/wedged AP is logged and left as
    // today's behavior. IF is already 0 (we cli'd above) so this wait can't be
    // preempted. APs in user mode or idle park within a tick or two; a kernel-busy
    // AP only parks when it next reaches schedule(), else the timeout falls through.
    const not_parked = smp.quiesceApsForS3(200);
    // Raw COM1 marker: quiesce returned without deadlocking (a parked AP that still
    // answered TLB shootdowns would have hung the BSP here). serial.print can't be
    // trusted from here on — the deferred klog buffer won't drain with the BSP cli'd.
    rawDbg("\r\n[s3] APs quiesced; arming sleep\r\n");
    if (not_parked != 0)
        serial.print("[s3] {d} AP(s) did not quiesce — suspending anyway (busy-suspend hazard remains for those)\n", .{not_parked});

    @import("../driver.zig").nic.suspendForS3();

    // setjmp: 0 = first pass (arm + suspend). On S3 wake the trampoline ->
    // s3ResumeEntry -> reinitForS3Resume -> s3_longjmp makes this "return" 1 and
    // execution falls through to the resume branch below.
    if (s3_save_context(&s3_ctx) == 0) {
        const word_a = sleepWord(s3.a);
        const word_b = sleepWord(s3.b);
        serial.print("[s3] suspending: wake_vector=0x{x} resume_cr3=0x{x}; PM1a_CNT port=0x{x} <- 0x{x}\n", .{ trampoline.phys(.wake), resume_cr3, @as(u16, @truncate(f.pm1a_cnt_blk)), word_a });
        // Last marker that reliably lands before the CPU halts (raw, see rawDbg).
        rawDbg("[s3] SLP_EN -> platform suspends\r\n");

        ymm_before_sleep_live = fp.saveUpper(&ymm_before_sleep);

        // Where the counter goes on from after the wake (restoreTsc). Taken as
        // late as possible, so that it resumes closest to real time.
        tsc_lost = 0;
        tsc_before_sleep = readTsc();
        asm volatile ("wbinvd");
        io.outw(@truncate(f.pm1a_cnt_blk), word_a);
        if (f.pm1b_cnt_blk != 0) io.outw(@truncate(f.pm1b_cnt_blk), word_b);

        // Reached only if the platform ignored the sleep request. The APs we
        // quiesced are parked in cli; hlt — bring them back the same way resume
        // does (INIT/SIPI re-online), clearing the request first so they don't
        // re-park, and restore the null guard the staging borrowed.
        serial.print("[s3] SLP_EN write returned — platform did not suspend; un-parking APs\n", .{});
        smp.endQuiesceAps();
        smp.offlineApsForS3Resume();
        smp.reonlineApsForS3Resume(resume_cr3);
        removeLowIdentity();
        _ = @import("../driver.zig").nic.resumeFromS3();
        asm volatile ("sti");
        return common.E_BUSY;
    }

    // ---- RESUME path (s3_longjmp landed here from s3ResumeEntry; IF=0) ----
    serial.print("[s3] resumed: back in suspendToRam via longjmp; TSC set forward {d} ms ({s})\n", .{
        @import("../irq/apic.zig").tscToUs(tsc_lost) / 1000,
        if (hasTscAdjust()) "IA32_TSC_ADJUST, each CPU" else "a write of the counter, each CPU",
    });
    // What the reset took from the task this CPU is in. No dispatch brought
    // the task back, so nothing loaded what a dispatch loads: its address
    // space under its PCID, its TLS base, its upper YMM halves.
    sched.reloadCurrentTaskRegisters();
    if (ymm_before_sleep_live) fp.loadUpper(&ymm_before_sleep);
    serial.print("[s3] resumed: the suspending task has PCID {d} and FS base 0x{x} again\n", .{ cr.cr3.read() & cr.cr3.PCID_MASK, msr.read(msr.FS_BASE) });
    // What the reset took from the machine, as opposed to this CPU, while the
    // BSP still runs alone: restartClock writes without a lock, and no TLB
    // shootdown may find the hypercall page without its overlay.
    @import("../time/time.zig").restartClock();
    @import("../virt/hyperv.zig").restoreAfterS3();
    // S3 powered the APs down — only the BSP woke. Mark them offline first (a
    // clean single-CPU baseline that clears the stale `alive` flags), then
    // re-online them (CP2b-2b) so the machine comes back full-SMP. The re-online
    // INIT/SIPIs the APs through the trampoline at phys 0x8000, which is still
    // covered by the 2 MiB low-identity the suspend path installed in this CR3 —
    // so it MUST run before removeLowIdentity tears that mapping down. The APs
    // load this same resume CR3 (PCID stripped), exactly as the BSP's own wake
    // trampoline did. IF is still 0, so the whole bring-up is atomic w.r.t. the
    // watchdog/scheduler (no IRQ0 fires until we sysret back to userspace).
    // Clear the pre-suspend quiesce request FIRST: the APs parked themselves before
    // suspend, and on re-online they pass through kernelIdle's park check again — if
    // the request were still set they'd immediately re-park instead of idling.
    smp.endQuiesceAps();
    smp.offlineApsForS3Resume();
    smp.reonlineApsForS3Resume(cr.cr3.read() & paging.PAGE_MASK);

    // Restore the 0..2 MiB null guard the suspend path borrowed for the
    // trampoline page (now that AP re-online is done with it).
    removeLowIdentity();

    // Disk first: the NVMe controllers (root fs + swap) were powered down by S3
    // like every other PCI device — BARs zeroed, controllers reset. Until they
    // are re-initialized, the first post-resume disk read (e.g. an app launch
    // loading its ELF) blocks forever on a dead controller and the desktop
    // appears frozen, even though the kernel keeps ticking. Re-init here (IF=0,
    // best-effort) ahead of the GPU/xHCI so storage is live before anything that
    // might touch it.
    if (nvme.resumeFromS3()) {
        serial.print("[s3] resumed: nvme re-initialized — disk I/O restored\n", .{});
    } else {
        serial.print("[s3] resumed: nvme re-init failed — disk I/O may hang\n", .{});
    }

    // Devices were powered down across S3. Bring the GPU back so the desktop
    // renders again. Runs here with IF=0 so it's atomic (no task can interleave
    // a half-initialized device) and uses the driver's polled submit path, which
    // needs no interrupts. Best-effort: a failure leaves the system running
    // headless (as it did before CP2c) rather than blocking the resume.
    if (virtio_gpu.resumeFromS3()) {
        serial.print("[s3] resumed: virtio-gpu re-initialized — display restored\n", .{});
    } else {
        serial.print("[s3] resumed: virtio-gpu re-init failed — staying headless\n", .{});
    }

    // USB keyboard + mouse hang off the xHCI controller, also powered down by
    // S3. Re-init it so input revives. Same IF=0 / best-effort contract.
    if (xhci.resumeFromS3()) {
        serial.print("[s3] resumed: xhci re-initialized — USB input restored\n", .{});
    } else {
        serial.print("[s3] resumed: xhci re-init failed — USB input stays dead\n", .{});
    }

    if (!@import("../driver.zig").nic.resumeFromS3()) {
        serial.print("[s3] resumed: the network card did not come back\n", .{});
    }

    if (!@import("../driver.zig").sound.resumeFromS3()) {
        serial.print("[s3] resumed: the sound device did not come back\n", .{});
    }

    serial.print("[s3] resumed: APs re-onlined, devices + low identity restored — returning to userspace\n", .{});
    // return 0 -> sysShutdown -> syscall dispatcher -> sysret restores the app's
    // RFLAGS (IF=1) and lands it back in userspace; the LAPIC timer re-armed in
    // reinitForS3Resume drives the scheduler again from the next tick.
    return 0;
}
