const std = @import("std");
const vga = @import("driver.zig").vga;
const gdt = @import("cpu/arch/gdt.zig");
const idt = @import("cpu/idt.zig");
const pmm = @import("mm/pmm.zig");
const paging = @import("mm/paging.zig");
const heap = @import("mm/heap.zig");
const pit = @import("time/pit.zig");
const cli = @import("cli.zig");
const multiboot = @import("boot/multiboot.zig");
const boot_info_mod = @import("boot/boot_info.zig");
const boot_protocol = @import("boot_protocol");
const cr = @import("cpu/arch/cr.zig");
const cpu_state = @import("cpu/cpu_state.zig");
const serial = @import("debug/serial.zig");
const debug = @import("debug/debug.zig");
const kasan = @import("debug/kasan.zig");
// memcpy/memset/memmove/__zig_probe_stack of the kernel's own: what the
// object of a sanitizer build (-Dkasan / -Dkcsan, through opt and llc)
// binds its lowered fills and copies to. See the file's header.
comptime {
    _ = @import("debug/kernel_builtins.zig");
}
const fat32 = @import("fs/fat32/fat32.zig");
const keyboard = @import("driver.zig").keyboard;
const xhci = @import("driver.zig").xhci;
const nic = @import("driver.zig").nic;

fn enableSSE() void {
    // In 64-bit long mode, SSE/SSE2 is always enabled by the CPU.
    // boot.asm already sets CR0/CR4 appropriately.
    // Verify the settings are correct.
    cr.cr0.write((cr.cr0.read() & ~cr.cr0.EM) | cr.cr0.MP);
    cr.cr4.set(cr.cr4.OSFXSR | cr.cr4.OSXMMEXCPT);
}

fn testSSE2() void {
    // SSE2 is always available on x86_64, but log for confirmation
    var edx: u64 = undefined;
    asm volatile ("cpuid"
        : [edx] "={edx}" (edx),
        : [eax] "{eax}" (@as(u64, 1)),
        : .{ .ebx = true, .ecx = true });
    if (edx & (1 << 26) != 0) {
        serial.print("[sse2] CPUID reports SSE2 supported\n", .{});
    } else {
        serial.print("[sse2] CPUID says NO SSE2!\n", .{});
        return;
    }
    // Check CR0/CR4 state
    const cr0_val = cr.cr0.read();
    const cr4_val = cr.cr4.read();
    serial.print("[sse2] CR0={X:0>16} CR4={X:0>16}\n", .{ cr0_val, cr4_val });
    serial.print("[sse2] CR0.EM={d} CR0.MP={d} CR4.OSFXSR={d} CR4.OSXMMEXCPT={d}\n", .{
        @intFromBool(cr0_val & cr.cr0.EM != 0),     @intFromBool(cr0_val & cr.cr0.MP != 0),
        @intFromBool(cr4_val & cr.cr4.OSFXSR != 0), @intFromBool(cr4_val & cr.cr4.OSXMMEXCPT != 0),
    });
    // Try a simple SSE2 instruction
    asm volatile (
        \\ xorps %%xmm0, %%xmm0
        ::: .{ .xmm0 = true });
    serial.print("[sse2] xorps xmm0 OK!\n", .{});
}

export fn kmain(magic: u64, info: *multiboot.MultibootInfo) noreturn {
    serial.init();
    serial.print("[boot] Multiboot entry\n", .{});

    // ---- (DR0 watchpoint removed — superseded by MMU page-watch armed
    // later, after symbols load. Under TCG, DR0+BS double-firing on the
    // count++ inc caused a #DB recursion at the handler entry that didn't
    // happen under KVM but completely wedged TCG. The MMU watch covers
    // the same target page and doesn't have this problem.)

    enableSSE();
    testSSE2();

    vga.clear();
    if (magic != 0x2BADB002) @panic("Bootloader error!");

    const boot_info = boot_info_mod.fromMultiboot(info);
    kernelMain(&boot_info);
}

/// The BSP's stack from either loader's handoff until its first task
/// (sched.enterFirstTask). Ours: the UEFI loader's is firmware memory, which
/// the PMM is about to hand out, and boot.asm hands over none. In .bss, so
/// it starts zeroed, which bootStackUsed counts on. Nothing guards the low
/// end, so kernelMain reports how deep boot got before it leaves the stack.
const BOOT_STACK_SIZE = 64 * 1024;
export var boot_stack: [BOOT_STACK_SIZE]u8 align(16) = undefined;

/// An entry's first two instructions: onto the boot stack, no frame above.
const ENTER_BOOT_STACK = "leaq boot_stack+" ++ std.fmt.comptimePrint("{d}", .{BOOT_STACK_SIZE}) ++ "(%%rip), %%rsp\n" ++
    "xorl %%ebp, %%ebp\n";

/// The boot stack's bytes that were ever written, counted from its low end
/// up to the first one that is not zero. Through a pointer and out of line:
/// indexing the array itself, inlined, left a copy of all of it in the
/// caller's frame — on the very stack it measures.
noinline fn bootStackUsed() usize {
    const bytes: [*]const volatile u8 = @ptrCast(&boot_stack);
    var untouched: usize = 0;
    while (untouched < BOOT_STACK_SIZE and bytes[untouched] == 0) untouched += 1;
    return BOOT_STACK_SIZE - untouched;
}

/// Multiboot entry point: boot.asm jumps here in long mode, the loader's
/// magic in edi and its info structure in esi.
export fn multiboot_entry() callconv(.naked) noreturn {
    asm volatile (ENTER_BOOT_STACK ++
            \\ call kmain
            \\ ud2
        );
}

/// UEFI entry point: the loader jumps here after ExitBootServices with
/// BootInfo in rdi (lib/boot_protocol.zig).
fn uefiEntry() callconv(.naked) noreturn {
    asm volatile (ENTER_BOOT_STACK ++
            \\ call uefiMain
            \\ ud2
        );
}

comptime {
    @export(&uefiEntry, .{ .name = boot_protocol.ENTRY_SYMBOL });
}

/// What a loader from before the protocol had a version looks for. Without
/// it such a loader jumps to the ELF entry point, which is the 32-bit
/// Multiboot code; with it the mismatch ends here, in one line on serial.
export fn kmain_uefi() callconv(.naked) noreturn {
    asm volatile (ENTER_BOOT_STACK ++
            \\ call refuseUnversionedLoader
            \\ ud2
        );
}

export fn refuseUnversionedLoader() callconv(.c) noreturn {
    serial.init();
    serial.print("[boot] FATAL: this BOOTX64.efi is older than kernel.elf and speaks no boot protocol version (kernel wants {d}). Copy both from one build.\n", .{boot_protocol.VERSION});
    while (true) asm volatile ("cli; hlt");
}

export fn uefiMain(boot_info: *const boot_info_mod.BootInfo) callconv(.c) noreturn {
    // Before anything is taken from it: a loader built from another
    // boot_protocol.zig laid this struct out its own way.
    if (boot_info.magic != boot_protocol.MAGIC or boot_info.version != boot_protocol.VERSION) {
        serial.init();
        serial.print("[boot] FATAL: the loader's boot protocol is not this kernel's: magic 0x{X} version {d}, want 0x{X} version {d}. Rebuild BOOTX64.efi and kernel.elf together.\n", .{
            boot_info.magic, boot_info.version, boot_protocol.MAGIC, boot_protocol.VERSION,
        });
        while (true) asm volatile ("cli; hlt");
    }
    // Next: every image address -> physical translation depends on it.
    @import("mm/memmap.zig").adoptImagePlacement(boot_info);
    serial.init();
    serial.print("[boot] UEFI entry\n", .{});
    boot_info_mod.is_uefi = true;
    enableSSE();
    vga.available = false;
    // Stash the RuntimeServices pointer so we can flip LastBootStatus
    // back to `success` (or `crashed`) before/after kernelMain runs.
    @import("boot/uefi_nvram.zig").init(boot_info);
    kernelMain(boot_info);
}

fn kernelMain(boot_info: *const boot_info_mod.BootInfo) noreturn {
    // Capture boot mode picked by the UEFI menu (always 0 on Multiboot).
    // Read by smp.init() and other gated paths.
    boot_info_mod.boot_mode = boot_info.boot_mode;
    serial.print("[boot] mode = {d} (0=normal, 1=verbose, 2=safe)\n", .{boot_info.boot_mode});

    // Phase 4: cross-check bootloader's build_id against ours. They came
    // from the same `zig build` if everything went right; divergence means
    // BOOTX64.efi or kernel.elf is stale on disk. We klog loudly but
    // don't halt — running stale-by-mistake is better than stuck-by-rule.
    {
        const my_build_id = @import("build_options").build_id;
        if (boot_info.bootloader_build_id != 0 and boot_info.bootloader_build_id != my_build_id) {
            serial.print("[boot] !!! BUILD ID MISMATCH !!!\n", .{});
            serial.print("[boot]   bootloader build_id = 0x{X:0>16}\n", .{boot_info.bootloader_build_id});
            serial.print("[boot]   kernel build_id     = 0x{X:0>16}\n", .{my_build_id});
            serial.print("[boot]   one of BOOTX64.efi or kernel.elf is stale on disk\n", .{});
        } else if (boot_info.bootloader_build_id != 0) {
            serial.print("[boot] bootloader build_id = 0x{X:0>16} (matches kernel)\n", .{boot_info.bootloader_build_id});
        }
    }

    // Phase 3: cmdline plumbing. UEFI path: comes from NVRAM `ZigOSCmdline`.
    // Multiboot path: empty. cmdline.find/value drives runtime config that
    // would otherwise need a recompile.
    @import("boot/cmdline.zig").init(boot_info);
    if (boot_info.cmdline_len > 0) {
        serial.print("[boot] cmdline=\"{s}\"\n", .{boot_info.cmdline[0..boot_info.cmdline_len]});
    }

    // Verbose mode: dump boot_info contents up front so we can see exactly
    // what the bootloader handed us. Useful for diagnosing UEFI/Multiboot
    // handoff mismatches without pulling out gdb.
    if (boot_info.boot_mode == 1) {
        serial.print("[boot/verbose] BootInfo dump:\n", .{});
        serial.print("[boot/verbose]   memory_map_count = {d}\n", .{boot_info.memory_map_count});
        serial.print("[boot/verbose]   has_framebuffer = {d}\n", .{boot_info.has_framebuffer});
        serial.print("[boot/verbose]   fb base=0x{x} {d}x{d} stride={d} fmt={d}\n", .{
            boot_info.framebuffer.base,
            boot_info.framebuffer.width,
            boot_info.framebuffer.height,
            boot_info.framebuffer.stride,
            @intFromEnum(boot_info.framebuffer.format),
        });
        serial.print("[boot/verbose]   pml4_phys = 0x{x}\n", .{boot_info.pml4_phys});
        serial.print("[boot/verbose]   rsdp_addr = 0x{x}\n", .{boot_info.rsdp_addr});
        serial.print("[boot/verbose]   kernel_phys_offset = 0x{x}\n", .{boot_info.kernel_phys_offset});
        serial.print("[boot/verbose]   boot_data = 0x{x} +0x{x}\n", .{ boot_info.boot_data_base, boot_info.boot_data_size });
        var i: u32 = 0;
        while (i < boot_info.memory_map_count and i < 16) : (i += 1) {
            const r = boot_info.memory_map[i];
            serial.print("[boot/verbose]   mmap[{d}] base=0x{x} len=0x{x} kind={d}\n", .{ i, r.base, r.length, @intFromEnum(r.kind) });
        }
        if (boot_info.memory_map_count > 16) {
            serial.print("[boot/verbose]   ... ({d} more entries)\n", .{boot_info.memory_map_count - 16});
        }
    }

    // Physical memory the kernel holds for good. Before early_fb: a GOP
    // console that blits draws into the guest framebuffer placed here.
    @import("mm/memmap.zig").init(boot_info);

    // Bring up an early framebuffer FIRST so the boot screen can render
    // graphically from Phase 1 onwards. Two paths inside early_fb.init:
    //   - UEFI: adopts the GOP framebuffer the bootloader already set up.
    //   - Multiboot: probes BGA via the Bochs VGA Adapter (works in
    //     QEMU's virtio-vga-gl compat layer and standard VGA devices).
    // boot.asm's 4 GB identity map covers BGA's BAR0 and OVMF's GOP FB
    // (when < 4 GB) — `paging.mapMMIO` is a no-op here because paging.init
    // hasn't run yet, but the writes still land via the boot identity map.
    // If neither path succeeds, boot_screen falls back to VGA text mode.
    _ = @import("ui/early_fb.zig").init(boot_info);

    const blog = @import("debug/boot_log.zig");
    blog.banner();
    blog.setTotalPhases(6);

    // ---- Phase 1: CPU bring-up -------------------------------------------
    blog.phase(.cpu, "\u{2699}", "CPU bring-up"); // ⚙
    // Verify required CPU features (FPU/TSC/MSR/APIC/CMOV/PAT/SSE2). Refuses
    // to boot with a clear message if any are missing, instead of GP-faulting
    // mute deep inside paging/syscall init. All x86_64 CPUs have these per
    // AMD64 spec, but a malformed `-cpu` model in a VM could omit one.
    @import("cpu/arch/cpuid_info.zig").requireFeatures();
    blog.ok("CPU features verified");
    // Clear sticky NMI status latches in port 0x61 (legacy "system control").
    // BIOSes occasionally leave parity / I/O-check NMI status set; a thermal
    // NMI on a hot real-HW CPU can fire 30 min after boot if these aren't
    // cleared. Bits 2,3 are the mask bits (write 1 to disarm); bits 6,7 are
    // sticky status. The toggle clears status without permanently disabling
    // checks.
    {
        const io = @import("io.zig");
        const sys_ctrl = io.inb(0x61);
        io.outb(0x61, (sys_ctrl & 0x0F) | 0x0C); // raise mask bits → clear sticky
        io.outb(0x61, sys_ctrl & 0xF3); // restore, leaving checks armed
    }
    gdt.init();
    blog.ok("GDT loaded");
    if (keyboard.initPS2()) {
        blog.ok("PS/2 keyboard");
    } else {
        blog.skip("PS/2 keyboard", "USB-only system", .{});
    }
    idt.init();
    blog.ok("IDT installed");
    // From here to the first task the boot CPU collects its entries of the
    // per-CPU list (cpu/cpu_state.zig) one by one, each as soon as what it
    // needs is up. APs and the S3 resume run the same list in one go.
    cpu_state.apply(.branch_record);
    blog.ok("LBR enabled");
    cpu_state.apply(.syscall);
    @import("ui/gui_window.zig").registerLocks();
    blog.ok("Syscall/sysret MSRs");
    // SMEP/UMIP — safe to enable on BSP now. SMAP is deferred until
    // desktop.taskEntry has dropped the low-half identity map: its pages
    // carry the USER bit, boot still reads firmware tables through it, and
    // on Multiboot the boot stack is there too.
    @import("cpu/arch/protect.zig").detectFeatures();
    cpu_state.apply(.cr4_protection);
    blog.ok("SMEP/UMIP (SMAP deferred to post-PML4[0] drop)");
    // AVX state for user tasks: whether there is any, then CR4.OSXSAVE and
    // XCR0 on this CPU.
    @import("cpu/arch/fp.zig").detect();
    cpu_state.apply(.extended_state);
    // Machine Check Exception: probe MCG_CAP for the banks, then enable
    // them and set CR4.MCE so vector 18 actually delivers. Must run after
    // detectFeatures (shares the cpuid helper) and before any code that
    // could fault on an MC bank state.
    @import("cpu/arch/mce.zig").detect();
    cpu_state.apply(.machine_check);
    blog.ok("MCE banks enabled");
    // MWAIT/MONITOR: detect support so kernelIdle can swap `sti; hlt`
    // for `sti; monitor; mwait` (faster IPI wake + deeper C-states).
    // No CR bits to flip — the instructions are gated purely on CPUID.
    @import("cpu/arch/mwait.zig").detect();
    blog.ok("MWAIT/MONITOR detected");
    // PMU (Performance Monitoring Unit) — PMC0 for cycles, PMI routed via
    // LAPIC LVT.PMI to vector 0xFE. Detection only: the per-CPU part masks
    // an LVT entry and waits for the LAPIC (smp.init). The sampling
    // profiler can be armed via pmu.start(...) at any later point.
    @import("cpu/arch/pmu.zig").detect();
    blog.ok("PMU detected");
    // Fault-tolerant MSR access: self-test the #GP fixup (reserved-MSR read
    // must recover to null; a valid MSR must still read) before any probe
    // relies on it. IDT is live (idt.init above), so a #GP here recovers.
    @import("cpu/arch/msr.zig").selfTest();
    blog.ok("safe-MSR fixup self-test");
    // Faultable user-copy: self-test the kernel #PF extable fixup (a copy
    // from an unmapped user VA must recover with 0 bytes, a valid copy
    // through the same site must complete, the NUL-scan must discriminate
    // found/saturated/faulted) before any syscall path relies on it.
    @import("cpu/arch/usercopy.zig").selfTest();
    blog.ok("usercopy fault-fixup self-test");
    // Thermal + power telemetry: enumerate DTS / RAPL / APERF-MPERF via
    // CPUID leaf 6, latch Tj_max + the RAPL energy unit. Read-only, no CR
    // bits, no interrupt. MSR reads stay suppressed under a hypervisor
    // (CPUID may advertise a sensor whose MSR would #GP); the real-HW pass
    // gets the full readout. Surfaced via `thermal` + /proc/thermal.
    @import("cpu/arch/thermal.zig").detect();
    blog.ok("thermal/power telemetry");
    // Capture the FPU/SSE "init" state used to seed every new process. Must
    // run after enableSSE() (CR0/CR4 already set) and before process.create()
    // can be called.
    @import("cpu/arch/fp.zig").captureInitTemplate();
    blog.ok("FPU/SSE init template");
    // GDB stub on COM2 (remote debug via QEMU TCP serial)
    @import("debug/gdb_stub.zig").init();
    blog.ok("GDB stub on COM2");

    // ---- Phase 2: Memory & paging ----------------------------------------
    blog.phase(.memory, "\u{25A3}", "Memory & paging"); // ▣
    pmm.init();
    blog.okNote("Physical memory manager", "{d} MB free", .{pmm.freeFrameCount() * 4 / 1024});
    paging.init(boot_info);
    blog.ok("4-level paging");
    // PAT slot 4 = WC. Required on real HW so the GOP framebuffer doesn't
    // get UC-mapped (which drops desktop draws to ~10 fps). No-op on QEMU+KVM
    // where MTRR coercion already gives us a sensible memory type.
    cpu_state.apply(.pat);
    blog.ok("PAT (PA4=WC)");
    if (boot_info.has_framebuffer != 0 and boot_info.framebuffer.base != 0) {
        const fb = boot_info.framebuffer;
        const fb_size: u64 = @as(u64, fb.stride) * @as(u64, fb.height) * 4;
        paging.setRangeWriteCombining(fb.base, fb_size);
        blog.okNote("Framebuffer WC", "phys 0x{X} size {d} KB", .{ fb.base, fb_size / 1024 });
    }
    heap.init();
    blog.ok("Kernel heap");
    kasan.init();
    blog.ok("KASAN shadow");
    heap.selfTest();
    blog.ok("Heap free-path self-test");
    @import("mm/vmalloc.zig").init();
    blog.ok("vmalloc arena");
    // Unified page cache (file-backed mmap and read()). init() takes its
    // index from PMM, sized from the RAM free now, and registers
    // page_cache.lock with WITNESS so the first fault-path acquire
    // participates in lock-order checking (order: as_lock -> page_cache.lock
    // -> pmm).
    @import("mm/page_cache.zig").init();
    blog.ok("Page cache");
    @import("debug/symbols.zig").init();
    const kcsan = @import("debug/kcsan.zig");
    kcsan.init();
    if (kcsan.ENABLE) blog.ok("KCSAN runtime");
    @import("proc/process.zig").initKstackGuards();
    blog.ok("Kstack guard pages");
    {
        const config = @import("config.zig");
        const proc = @import("proc/process.zig");
        kasan.installKstackRedZones(
            @intFromPtr(&proc.kstack_pool[0]),
            config.MAX_PROCS,
            config.KSTACK_SLOT_SIZE,
            config.KSTACK_SIZE,
        );
        blog.ok("Kstack KASAN red zones");
    }

    // Multiboot path: with PMM + paging + heap up, we can finally bring
    // virtio-gpu online and upgrade the boot screen to graphical mode.
    // (UEFI already had GOP from kernelMain's first instruction via
    // early_fb.init.) BGA on virtio-vga-gl doesn't actually scan out,
    // so this is the only way to get a real graphical boot screen on
    // QEMU's `-kernel` path.
    if (@import("ui/early_fb.zig").tryVirtioGpu()) {
        @import("ui/boot_screen.zig").upgradeToGraphical();
    }

    // ---- Phase 3: Time & SMP ---------------------------------------------
    blog.phase(.time_smp, "\u{231A}", "Time & SMP"); // ⌚
    pit.init();
    blog.ok("PIT calibrated");
    // ACPI: parse RSDP/XSDT and cache FADT/MADT/HPET/MCFG. Must run before
    // APIC, HPET, SMP, PCI ECAM.
    @import("acpi/acpi.zig").init(boot_info.rsdp_addr);
    blog.ok("ACPI tables parsed");
    // NVDIMM: discover the persistent-memory region (static NFIT) + the AML
    // control interface (\_SB.NVDR _FIT/_DSM), then bring up the crash-consistent
    // persistent log on it. Needs the parsed ACPI tables and the AML namespace,
    // both ready once acpi.init returns. (logBoot lives in a separate module so
    // pmem.zig doesn't import its own consumer — keeps the dependency one-way.)
    @import("mm/pmem.zig").init();
    @import("mm/pmem_log.zig").logBoot();
    // Pure observability: dump CPU vendor/family/model/stepping/microcode/
    // LAPIC IDs to serial. These are the data points needed first the time
    // something feels off on real HW. No-op for QEMU + KVM (always identical).
    @import("cpu/arch/cpuid_info.zig").dumpCpuInfo();
    @import("cpu/arch/cpuid_info.zig").dumpMtrrs();
    // PCI ECAM — uses MCFG if present.
    @import("driver.zig").pci.applyAcpi();
    blog.ok("PCI configuration");
    // One-shot bus walk → device cache. Drivers below use the cache
    // instead of re-walking the bus per init() call.
    @import("driver.zig").pci.enumerate();
    blog.ok("PCI bus enumeration");
    // GPU inventory — name every display controller (vendor/family/kind,
    // BAR apertures, PCIe link) into gpu.zig's boot cache. Runs here, before
    // any of OUR display drivers bind: the aperture probe flips each BAR's
    // memory decode for a few config cycles — the same restore-exact sizing
    // walk Linux does at this exact point, with firmware GOP scanout equally
    // live. Safe because the probe is synchronous under the IRQ-disabled PCI
    // lock: nothing reads or writes the aperture (or legacy VGA windows,
    // which the same bit gates) during the microwindow, and the display
    // engine's own scanout DMA doesn't go through host-side BAR decode.
    // What it must NOT become is a `gpu`-CLI-time poke at a BAR the running
    // compositor draws into — the CLI reads this cache instead.
    const gpu_count = @import("driver.zig").gpu.init();
    blog.okNote("GPU inventory", "{d} found", .{gpu_count});
    // IOMMU (Intel VT-d) — identity-translation phase (the comment used
    // to say "pass-through", which is a different context-entry type the
    // module deliberately does NOT use). Every PCI device's context entry
    // runs REAL second-level translation through a shared identity map
    // covering PMM's whole allocatable range, so DMA is 1:1 but off-range
    // DMA faults; drivers opt into per-device isolation (enableIsolation/
    // dmaMap) on top. No-op when no DMAR table is present (no -device
    // intel-iommu in QEMU, or VT-d disabled in firmware on real hardware).
    @import("driver.zig").iommu.init();
    blog.ok("IOMMU (VT-d pass-through)");
    // SMI / scheduler stall detector. Reads FADT.pm_tmr_blk for sampling.
    // Has to come after acpi.init (FADT cached) but before apic.init starts
    // the BSP IRQ0 — IRQ0's first tick will sample PM_TMR for baseline.
    @import("time/smi.zig").init();
    // HPET — high-precision monotonic clock. Brought up BEFORE APIC so
    // apic.calibrateTimer() can use it as the calibration reference (PIT
    // Channel 2 is disabled in firmware on some modern UEFI laptops, where
    // PIT-based calibration would silently produce tsc_per_quantum=0).
    @import("time/hpet.zig").init();
    blog.ok("HPET");
    // VT-x (VMX) probe + the full ZigOS-as-hypervisor boot diagnostic on the
    // BSP. detect() is pure CPUID/MSR reads (logs host-a-guest capability +
    // EPT/unrestricted availability); enableBsp() then runs VMXON → VMCS
    // lifecycle proof → first real-mode guest VMLAUNCH → the Phase-2c
    // trap-and-emulate dispatch loop (guest console I/O + spoofed CPUID) →
    // VMXOFF. No-op unless USABLE; single-threaded here before AP startup;
    // holds no VMX root state once it returns.
    //
    // ORDER NOTE: this deliberately runs BEFORE the Hyper-V hypercall
    // activation below. enableHypercalls() writes HV GUEST_OS_ID + HYPERCALL,
    // which flips KVM's Hyper-V emulation ON for this vCPU — after which
    // KVM-under-Hyper-V may expect the *enlightened* VMCS protocol for nested
    // VMX. (The original VMXON VMfail this order was chasing turned out to be
    // the base+disp operand-GVA mis-decode — fixed with register-indirect
    // operands in vmx.zig — but pre-announcement remains the conservative,
    // boot-verified order, so it stays.)
    @import("virt/vmx.zig").detect();
    @import("virt/vmx.zig").enableBsp();
    // Hyper-V enlightenment detection. When QEMU exposes the frequency
    // MSRs (`-cpu host,hv-frequencies`) apic.calibrateTimer() reads them
    // directly instead of running the 10 ms HPET gate. enableHypercalls()
    // installs the hypercall thunk page through which tlb.zig flushes an
    // address space on other CPUs without IPIs.
    @import("virt/hyperv.zig").detect();
    @import("virt/hyperv.zig").enableHypercalls();
    // KVM PV leaf probe (relocated to 0x40000100 when hv-* flags are on),
    // then the frame for the per-CPU PV areas, and the BSP arms its own:
    // steal time (ground-truth host-preemption for perf's stall
    // quarantine) + PV EOI (elides the EOI vmexit on every edge interrupt).
    @import("virt/kvm.zig").detect();
    @import("virt/kvm.zig").allocPvAreas();
    cpu_state.apply(.paravirt);
    // Stall detector's wall ruler, measured: PM_TMR port read vs kvmclock
    // record read, and which one the first BSP tick will latch (kvmclock
    // when the BSP just armed and proved it — that is why this sits
    // between that and apic.init, which starts IRQ0).
    @import("time/smi.zig").benchRulers();
    if (@import("irq/apic.zig").init()) {
        blog.ok("Local APIC + IOAPIC");
    } else {
        blog.warn("Local APIC + IOAPIC", "falling back to legacy PIC+PIT", .{});
    }
    // IOMMU fault MSI — couldn't be armed during iommu.init() because the
    // LAPIC wasn't running yet. Now that it is, hardware can deliver
    // fault-event MSIs to our IDT vector instead of accumulating silently
    // in FSTS/FRR.
    @import("driver.zig").iommu.armFaultMsi();
    // Dynamic ACPI: enable ACPI mode and wire the fixed power button to a clean
    // OS shutdown via the SCI. Needs the FADT (acpi.init) and the IOAPIC
    // (apic.init) — both up by here. Best-effort; logs and continues on quirks.
    @import("acpi/sci.zig").init();
    // The clocks: the reference for the TSC clock is picked here, the wall
    // clock set from the RTC.
    @import("time/time.zig").init();
    blog.ok("Wall-clock epoch");
    // On the boot CPU alone, with the TSC calibrated: how INVLPG/INVPCID
    // behave on this machine and where flushing everything gets cheaper
    // than page by page.
    @import("cpu/mmu/tlb.zig").selfTest();
    // SMP: boot additional CPUs
    @import("cpu/smp.zig").init();
    blog.ok("SMP (additional CPUs)");
    // Static aliasing audit: assert no two alive CPUs share idle_pid /
    // current_pid / tss.rsp0 right at the end of SMP init. If they do,
    // the per-CPU bring-up itself is buggy and we'd rather panic with
    // the colliding pair named than diagnose a wild dispatch in some
    // downstream driver init.
    @import("debug/cpu_alias.zig").checkAtBoot();
    blog.ok("Cross-CPU alias audit");
    // S7: snapshot GDT/IDT/TSS-of-every-alive-CPU FNV hash as the post-
    // init baseline. From here forward `pcb_invariants` verifies the
    // hash 1Hz; any wild write into the descriptor tables surfaces in
    // O(1s) instead of as a #GP / #PF in unrelated code later.
    @import("debug/cpu_struct_hash.zig").captureBaseline();
    blog.ok("Descriptor-table hash baseline");
    // DR-watchpoint cross-CPU sync via IPI — must come AFTER smp.init()
    // (so cpu.alive[] is populated) and BEFORE any arm() that needs cross-CPU
    // semantics. See project_iretq_race_ipi_fix.md.
    cpu_state.apply(.debug_registers);
    @import("debug/watch.zig").initIpi();
    blog.ok("DR-sync IPI vector");
    @import("proc/process.zig").initKillKickIpi();
    blog.ok("Kill-kick IPI vector");
    @import("proc/process.zig").initWakeIpi();
    blog.ok("Wake-only IPI vector");
    // Cross-CPU hang detector. Each CPU watches the next; if a peer's
    // IRQ0 tick stops advancing for ~3s, broadcast NMI + autopsy. Arm
    // AFTER smp.init() so cpu.alive[] is populated.
    @import("debug/watchdog.zig").arm();
    blog.ok("Hang watchdog");
    // C.1 supersedes the iretq RIP watchpoints — uses the same DR0-DR3 slots
    // for rotating kernel_esp watch (per-PCB write detection), driven by
    // handleIRQ0 every KESP_REROTATE_TICKS. The smoking gun for the wild-RIP
    // hunt now points at procs[].kernel_esp corruption (cross-stack aliasing),
    // not iretq frame RIP — covering kernel_esp directly catches the writer.
    // To re-enable iretq RIP coverage, swap this back; can't run both since
    // they share DR slots.
    // @import("debug/iretq_canary.zig").armPermanentWatchpoints();
    blog.ok("kernel_esp rotation watchpoints (C.1, via timer)");

    // ---- Phase 4: Storage & filesystems ----------------------------------
    blog.phase(.storage, "\u{25A4}", "Storage & filesystems"); // ▤
    // The klog drain's cheap way out, when QEMU offers a virtconsole.
    if (@import("driver.zig").virtio_console.init()) blog.ok("virtio console (klog)");
    @import("driver.zig").block.init();
    blog.ok("Block layer (NVMe/AHCI/IDE)");
    fat32.init();
    blog.ok("FAT32");
    @import("fs/tarfs.zig").buildIndex();
    blog.ok("TARFS index");
    // ext2 try-mount: whole-disk image on controller 1 first (the dev
    // topology), then a GPT scan for an installed root partition — the
    // shape our own installer writes. Silently fails when neither exists.
    if (@import("fs/ext2/ext2.zig").initAuto()) {
        blog.ok("ext2 root");
        // pgflushd — background page-cache writeback daemon (Slice 3d-2). Spawn
        // it only when ext2 mounts (the sole cache populator). 32 KB kstack covers
        // the writeback chain (vfs → ext2 → block → nvme). Runs once the scheduler
        // starts switching tasks at end of boot.
        if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&pgflushdEntry), "pgflushd", 0, .normal, 32 * 1024) == null)
            blog.warn("pgflushd", "spawn failed — MAP_SHARED dirty pages won't auto-persist", .{});
    }
    // filed — releases the files a dying task's teardown could not (a release
    // that sleeps: a connection's close, a FAT flush).
    if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&filedEntry), "filed", 0, .normal, 32 * 1024) == null)
        blog.warn("filed", "spawn failed — files of killed tasks stay unreleased", .{});
    // netd — the network's clock: TCP's timers run from it, and a NIC
    // without interrupts is read from it.
    if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&netdEntry), "netd", 0, .normal, 32 * 1024) == null)
        blog.warn("netd", "spawn failed — no TCP retransmission, closes never finish", .{});
    // Route AML Notify()s to a dispatcher: the PCI-hotplug \_GPE._E01 Notifies
    // the affected slot, and acpid rescans the bus so a hot-added device is
    // detected + registered. Registered before acpid spawns (the only thing that
    // runs GPE handlers) so the very first event is covered.
    @import("acpi/aml.zig").setNotifyHook(&acpiNotifyDispatch);
    // acpid — consumes the power-button flag set by the SCI handler (sci.zig)
    // and runs the graceful shutdown in thread context (FS flush + S5 enter),
    // which must NOT happen inside the SCI IRQ. Spawned unconditionally so the
    // power button works regardless of which filesystem mounted.
    if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&acpidEntry), "acpid", 0, .normal, 16 * 1024)) |acpid_pid| {
        @import("acpi/sci.zig").setAcpidPid(@intCast(acpid_pid));
    } else {
        blog.warn("acpid", "spawn failed — ACPI power button won't trigger shutdown", .{});
    }
    verifyBuildId();
    blog.ok("Build-ID stamp");
    @import("debug/symbols.zig").loadKernelSymbols();
    blog.ok("Kernel symbols loaded");
    @import("debug/dwarf_line.zig").init();
    blog.ok("Kernel line table loaded");

    // ---- Phase 5: Lockdown -----------------------------------------------
    blog.phase(.lockdown, "\u{2295}", "Lockdown"); // ⊕
    cpu_state.apply(.write_protect);
    blog.ok("CR0.WP (RO supervisor)");
    paging.protectKdataInit();
    blog.ok(".kdata_protected R/O");
    asm volatile ("sti");
    // virtio-gpu's sendCmd can now switch from polling to sti+hlt for
    // MSI-X completions — LAPIC is enabled (apic.init in Phase 3), IDT is
    // installed, and IF is now globally on. See msix_safe_to_use comment.
    @import("driver.zig").virtio_gpu.msix_safe_to_use = true;
    blog.ok("Interrupts enabled");
    @import("debug/abi_check.zig").runBootTests();
    blog.ok("ABI self-tests");

    // ---- Phase 6: Hardware probe -----------------------------------------
    blog.phase(.hardware, "\u{26A1}", "Hardware probe"); // ⚡
    const xhci_up = xhci.init();
    if (xhci_up) {
        blog.ok("xHCI USB 3.0");
    } else {
        blog.skip("xHCI USB 3.0", "controller not present", .{});
    }
    // Sanity check the input path. On real-HW USB-only systems where xhci
    // came up but enumerated no HID devices (BIOS quirk, controller errata,
    // or a Bluetooth-only built-in keyboard which we can't drive yet),
    // the desktop will boot but you can't interact with it. Warn loudly.
    if (!keyboard.ps2_present and (!xhci_up or !xhci.hasUsbKeyboard())) {
        blog.skip("Input devices", "no PS/2 nor USB HID keyboard found", .{});
        serial.print("[boot] WARNING: no keyboard input source detected — system will boot but won't be interactive.\n", .{});
    }
    // If a USB keyboard came up alongside PS/2, drop PS/2 IRQ1 — USB is
    // the real input path and PS/2 is dead weight. (The old "QEMU asserts
    // IRQ1 at ~2200/sec" rationale was falsified 2026-07-13: that storm
    // was our own reEnable-per-yield traffic, gone since 2026-05-26; see
    // keyboard.disableIRQ1's doc.)
    if (keyboard.ps2_present and xhci_up and xhci.hasUsbKeyboard()) {
        keyboard.disableIRQ1();
    }
    if (nic.init()) {
        blog.ok("Network interface");
        // DHCP runs in the BACKGROUND (dhcpdEntry) so boot no longer blocks on
        // the lease. It was ~1007 ms — 32% of a ~3.1 s boot — because QEMU's
        // polled e1000/SLIRP takes ~1 s to answer the first DISCOVER, and
        // NOTHING at boot needs the IP yet (the TLS probe task below runs on the
        // static defaults). The hardcoded SLIRP IP/gateway/DNS triple in
        // src/net/net.zig keeps the network usable
        // until (and if) the real lease lands. net.poll() is net_lock-serialized
        // so the task polling concurrently with the desktop/apps is safe.
        if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&dhcpdEntry), "dhcpd", 0, .normal, 32 * 1024)) |_| {
            blog.okNote("DHCP lease", "acquiring in background (dhcpd)", .{});
        } else {
            blog.skip("DHCP lease", "dhcpd spawn failed — using static SLIRP defaults", .{});
        }
    } else {
        blog.skip("Network interface", "no NIC found", .{});
    }
    @import("driver.zig").sound.init();
    blog.ok("Sound");

    // TLS step-1 spike: confirm std.crypto.{Sha256, ChaCha20Poly1305, X25519}
    // compile and execute freestanding in the kernel. If this fails to
    // build, the "hand-roll TLS on std.crypto primitives" plan is dead and
    // we'd pivot to vendoring BearSSL. Output goes through klog → serial,
    // not the boot panel — it's a one-shot diagnostic, not a routine boot
    // step. Remove this call once TLS infrastructure is wired in for real.
    @import("crypto/spike.zig").run();

    // Mozilla NSS root CA bundle — decode all 150-ish trust anchors at
    // boot so the TLS chain walker can resolve issuer DNs at handshake
    // time. Done once; idempotent if called again.
    @import("crypto/tls/trust_store.zig").init();

    // TLS smoke test against the dev server (crypto/tls/probe.zig), in its
    // own task: with nothing listening it waits out the 5 s TCP connect
    // deadline, and boot used to wait with it. Full kstack: the handshake's
    // RSA verification needs it.
    if (nic.isReady()) {
        if (@import("proc/lifecycle.zig").createKernelTask(@intFromPtr(&tlsProbeEntry), "tlsprobe", 0, .normal, @import("config.zig").KSTACK_SIZE) == null)
            @import("debug/debug.zig").klog("[tls] probe task spawn failed\n", .{});
    } else {
        @import("debug/debug.zig").klog("[tls] skipping probe — no NIC\n", .{});
    }

    blog.done("Boot complete -- {d} MB RAM free, {d} CPUs online", .{
        pmm.freeFrameCount() * 4 / 1024,
        @import("cpu/smp.zig").aliveCpuCount(),
    });
    // S10: enumerate every trap-style diagnostic and whether it's
    // armed in this build/session. Single grep-friendly line so log
    // archaeology can ask "was kasan even on when this wedged?".
    @import("debug/diag.zig").printManifest();

    // Audit the kernel's page-table mapping granularity. Surfaces TLB
    // working-set size and detects over-splitting (every 2 MB or 4 KB
    // page = extra TLB pressure). Healthy baseline: a couple of 1 GB
    // entries, a handful of 2 MB, double-digit 4 KB. Order: run AFTER
    // guard pages + kdata RO + write-watches so all splits are visible.
    @import("mm/paging.zig").dumpKernelMappingStats();

    // Hold the finished boot panel for ~1.2 s so the user can actually see
    // the all-OK state before desktop wipes the framebuffer with its splash.
    // No-op in VGA text mode — only matters in graphical mode where the
    // pretty layout is brief otherwise.
    @import("ui/boot_screen.zig").holdMinimum(1200);

    // Boot complete — record success in BOTH the ring (canonical) and the
    // legacy singleton (so the bootloader's pre-ring fallback path still
    // works). The ring stamps `kernel_build_id` so the next boot's About
    // screen can flag bootloader/kernel build skew. No-op on Multiboot
    // path; uefi_nvram.init bailed if there's no RuntimeServices.
    {
        const nvram = @import("boot/uefi_nvram.zig");
        const bo = @import("build_options");
        nvram.historyMarkCurrent(nvram.STATUS_SUCCESS, bo.build_id, &.{});
        nvram.setBootStatus(nvram.STATUS_SUCCESS);
    }

    // Convert from kmain bootstrap context to a real kernel task (task #235).
    // The desktop becomes a PCB with its own kstack; kmain's stack is
    // abandoned. From this point every CPU always has a current task —
    // no more "scheduler context" failure modes. enterFirstTask creates
    // the BSP idle + first kernel task and switchTo's into it; never returns.
    //
    // boot_mode dispatch:
    //   0/1/2  → desktop (Normal / Verbose / Safe; SMP/IO mode is gated upstream)
    //   3      → stress test (replaces desktop with kstack-churn loop; see
    //            src/test/stress_kstack.zig — used to repro task #267 KASAN UAF)
    //   4      → stress test (ring-3 spinners + kernel-task churn; see
    //            src/test/stress_iretq.zig — hunts the cross-CPU iretq frame
    //            race documented in project_iretq_race_ipi_fix.md)
    //   13     → WITNESS self-test (deliberate lock-order reversal; see
    //            src/test/witness_selftest.zig — proves the detector fires so
    //            a clean boot's silence can be trusted)
    //   14     → page cache self-test (mm/page_cache.zig in isolation: hit/
    //            miss, set eviction frees the victim frame, refcount pinning
    //            prevents eviction, no frame leak — see
    //            src/test/page_cache_selftest.zig)
    //   16     → disk self-test (GPT + mkfs.ext2 + mkfs.fat32 against the
    //            install-target disk; see src/test/disk_selftest.zig — the
    //            only non-interactive driver of the partitioning path, and
    //            the one a host-side sgdisk/e2fsck/fsck.fat run checks)
    //   15     → zBPF verifier self-test (bpf/verifier.zig in the freestanding
    //            kernel: accepts the builtin + pointer-arith + branch joins,
    //            rejects loops / OOB / uninit / r10-write / bad helper / atomics
    //            — the in-kernel mirror of tools/bpf-test/verify_test.zig; see
    //            src/test/bpf_verifier_selftest.zig)
    const desktop_mod = @import("ui/desktop.zig");
    // From the module global (set at the top of kernelMain), not through
    // `boot_info`: that is a low-identity pointer, and the window goes.
    // -Dboot-mode=N overrides the menu selection. Absent (the normal build),
    // the menu's choice stands — so this cannot change a user-facing boot,
    // only a build someone deliberately asked to be scripted.
    const live_mode = @import("build_options").forced_boot_mode orelse boot_info_mod.boot_mode;

    // Verify the zBPF builtin in the live kernel before any syscall can run it
    // (M3a). Off-target the harness proves the verifier's logic; this proves the
    // same code compiled freestanding accepts our own program, and gates the
    // syscall hook on that result. Logs "[zbpf] verifier: builtin verified OK".
    @import("bpf/kernel.zig").init();

    const entry: usize = switch (live_mode) {
        3 => @intFromPtr(&@import("test/stress_kstack.zig").taskEntry),
        4 => @intFromPtr(&@import("test/stress_iretq.zig").taskEntry),
        5 => @intFromPtr(&@import("test/stress_phase3.zig").taskEntry),
        6 => @intFromPtr(&@import("test/stress_kill_race.zig").taskEntry),
        7 => @intFromPtr(&@import("test/panic_test.zig").taskEntry),
        8 => @intFromPtr(&@import("test/stress_async_exec.zig").taskEntry),
        10 => @intFromPtr(&@import("test/stress_wake_ipi.zig").taskEntry),
        11 => @intFromPtr(&@import("test/stress_io_chain.zig").taskEntry),
        12 => @intFromPtr(&@import("test/stress_pmm.zig").taskEntry),
        13 => @intFromPtr(&@import("test/witness_selftest.zig").taskEntry),
        14 => @intFromPtr(&@import("test/page_cache_selftest.zig").taskEntry),
        15 => @intFromPtr(&@import("test/bpf_verifier_selftest.zig").taskEntry),
        // Used to be gated behind -Dboot-mode: with disk_selftest.zig and
        // the desktop in one binary, Zig 0.15.2 + LLVM 20.1.2 aborted the
        // link with "Invalid TYPE table: Only named structs can be forward
        // referenced". The culprit turned out to be anonymous struct types
        // (named during the installer work), so the combination links clean
        // now and mode 16 dispatches like every other selftest.
        16 => @intFromPtr(&@import("test/disk_selftest.zig").taskEntry),
        // The graphical installer. Unlike mode 16 this one IS meant to be
        // reachable from the boot menu — installing is something a person
        // does, not a script — so it is compiled in unconditionally.
        17 => @intFromPtr(&@import("ui/installer.zig").taskEntry),
        18 => @intFromPtr(&@import("test/user_selftest.zig").taskEntry),
        19 => @intFromPtr(&@import("test/linux_selftest.zig").taskEntry),
        // Mode 9 (GPU compositor) boots the regular desktop; the desktop
        // detects boot_mode==9 and spawns ui/gpu_compositor.zig as a
        // side-by-side kernel task so they share one screen.
        else => @intFromPtr(&desktop_mod.taskEntry),
    };
    debug.klog("[boot] boot_mode={d} (param={d}) entry=0x{X:0>16}\n", .{ live_mode, boot_info.boot_mode, entry });
    // The boot stack's whole life is behind it here. Used to the last page
    // means boot ran past its end, over whatever .bss lies below.
    {
        const used = bootStackUsed();
        debug.klog("[boot] boot stack: {d} of {d} KiB used\n", .{ (used + 1023) / 1024, BOOT_STACK_SIZE / 1024 });
        if (BOOT_STACK_SIZE - used < 4096) @panic("boot overran its stack: raise BOOT_STACK_SIZE");
        if (used > BOOT_STACK_SIZE / 4 * 3) debug.kwarn(@src(), "boot stack three quarters used ({d} KiB): raise BOOT_STACK_SIZE", .{used / 1024});
    }
    // enterFirstTask switches stacks with interrupts off; the desktop and the
    // installer turn them back on themselves, the selftest/stress entries go
    // through bootTaskWithIrqs.
    if (live_mode == 17 or entry == @intFromPtr(&desktop_mod.taskEntry)) {
        @import("proc/process.zig").enterFirstTask(entry);
    } else {
        boot_task_body = entry;
        @import("proc/process.zig").enterFirstTask(@intFromPtr(&bootTaskWithIrqs));
    }
}

var boot_task_body: usize = 0;

/// First task of a selftest/stress boot mode: interrupts on, then the mode's
/// entry. Without it the whole run kept the BSP's timer masked.
fn bootTaskWithIrqs() callconv(.c) noreturn {
    cpu_state.completeBootWithoutSmap();
    asm volatile ("sti");
    const body: *const fn () callconv(.c) noreturn = @ptrFromInt(boot_task_body);
    body();
}

pub fn panic(msg: []const u8, _: ?*std.builtin.StackTrace, ret_addr: ?usize) noreturn {
    asm volatile ("cli");
    // One plain line first: the dump below can itself go wrong.
    const cl = @import("cpu/smp.zig").myCpu();
    serial.emergencyPrint("[panic-early] cpu{d} pid={d} ret=0x{X} rsp=0x{X} msg={s}\n", .{
        cl.cpu_id, cl.current_pid orelse 0xFF, ret_addr orelse 0,
        asm volatile ("movq %%rsp, %[ret]"
            : [ret] "=r" (-> u64),
        ), msg[0..@min(msg.len, 120)],
    });
    // Publish crash to Hyper-V crash MSRs FIRST — five wrmsrs, no allocations,
    // no locks. On real Hyper-V the host surfaces these as a BugCheck entry
    // in Event Viewer (source: "Hyper-V-Hypervisor"), so the crash is
    // readable post-mortem even if our own NVRAM write or serial print dies
    // mid-autopsy. No-op when crash MSRs aren't exposed.
    {
        const hyperv = @import("virt/hyperv.zig");
        const ret_u64: u64 = if (ret_addr) |a| @intCast(a) else 0;
        const rsp_u64 = asm volatile ("movq %%rsp, %[ret]"
            : [ret] "=r" (-> u64),
        );
        // P0 = sentinel marking "ZigOS @panic" (low 32 = bug code).
        // P1 = ret_addr (panic origin). P2 = rsp. P3/P4 = first/second
        // 8 bytes of the panic message, LE-packed.
        hyperv.writeCrash(0x5A49474F_53504E43, ret_u64, rsp_u64, hyperv.packMsg(msg, 0), hyperv.packMsg(msg, 8));
    }
    // Persist crash to NVRAM FIRST — before anything that might double-fault
    // (serial print can spuriously fail if the IO port state is corrupt;
    // VGA might be detached; the autopsy walks page tables). The earlier
    // we flip LastBootStatus = crashed, the more reliable the
    // crash-recovery hint on the next boot's menu becomes.
    {
        const nvram = @import("boot/uefi_nvram.zig");
        const bo = @import("build_options");
        // Cap msg to 240 bytes so there's room for the prefix and we stay
        // under the 256-byte NVRAM cap that uefi_nvram.setCrashFp enforces.
        var buf: [256]u8 = undefined;
        const prefix = "@panic: ";
        const msg_room = buf.len -| prefix.len;
        const msg_len = @min(msg.len, msg_room);
        @memcpy(buf[0..prefix.len], prefix);
        @memcpy(buf[prefix.len..][0..msg_len], msg[0..msg_len]);
        const fp = buf[0 .. prefix.len + msg_len];
        // Write to the ring first (canonical), then the legacy singletons
        // so the bootloader's pre-ring fallback also sees the crash.
        nvram.historyMarkCurrent(nvram.STATUS_CRASHED, bo.build_id, fp);
        nvram.setBootStatus(nvram.STATUS_CRASHED);
        nvram.setCrashFp(fp);
    }

    // Enter the panic critical section — idempotent per-CPU (handles the
    // common chain iretq_canary.report → @panic → main.panic where each
    // step would otherwise re-acquire). Other CPUs spin-wait or steal
    // after timeout. Output stays per-CPU sequential, not byte-interleaved.
    @import("debug/kdbg.zig").enterCritical();

    // Halt peers FIRST, before any serial output. Without this, the
    // panic banner / crashSummary / backtrace below byte-interleave with
    // whatever peer CPUs were klog'ing (slow-sc traces, perf dumps,
    // heartbeats) and the autopsy log is illegible at the moment we
    // need it most. broadcastNMI waits ~50 ms for peer snapshots to
    // land and halt; after it returns we have exclusive serial access.
    // Each peer still prints its own [nmi-snap cpuN] line before halting
    // so we don't lose the "what was the other CPU doing" signal.
    @import("debug/kdbg.zig").nmi_halt_after_snapshot = true;
    @import("debug/kdbg.zig").broadcastNMI();

    serial.print("\n!!! KERNEL PANIC !!!\n", .{});

    // Snapshot RSP for the stack-overflow heuristic in classifyCrash before
    // serial.print scribbles registers.
    const rsp = asm volatile ("movq %%rsp, %[ret]"
        : [ret] "=r" (-> u64),
    );

    // TL;DR + greppable [crash-fp] line — same path as a true exception,
    // just with int_no=255 (sentinel for @panic).
    @import("debug/kdbg.zig").crashSummary(.{
        .int_no = 255,
        .crash_rip = if (ret_addr) |a| @intCast(a) else null,
        .kernel_rsp = rsp,
        .msg = msg,
    });

    const sym = @import("debug/symbols.zig");

    // Control registers
    serial.print("  CR3=0x{X:0>16}\n", .{cr.cr3.read()});

    // Full backtrace with symbol resolution. Stop on any sign of stack
    // corruption: misaligned rbp, out-of-range, non-monotonic. Without
    // these guards an `@ptrFromInt(rbp)` on a corrupted rbp triggers
    // incorrectAlignment → recursive panic loop, hiding the real cause.
    //
    // Phase 3 layout: rbp is on a kstack which lives in either the
    // kernel-image .bss (kstack_pool) at 0xFFFFFFFF80... or the physmap
    // window (heap-allocated kstacks for kernel tasks) at
    // 0xFFFF800000... — both are in the canonical-high-half range. Reject
    // anything that's not in the kernel half OR not in the legacy boot
    // stack range (the boot stack is dead post-enterFirstTask but @panic
    // can still fire during early init from the boot stack at low phys).
    serial.print("  Backtrace:\n", .{});
    var rbp = asm volatile ("movq %%rbp, %[ret]"
        : [ret] "=r" (-> usize),
    );
    var depth: u32 = 0;
    while (depth < 16) : (depth += 1) {
        const in_low_boot = rbp >= 0x100000 and rbp < 0x4000000;
        const in_kernel_half = rbp >= 0xFFFF_8000_0000_0000;
        if (!in_low_boot and !in_kernel_half) break;
        if ((rbp & 7) != 0) {
            serial.print("    [{d}] (stop: rbp=0x{X:0>16} misaligned)\n", .{ depth, rbp });
            break;
        }
        // A wild rbp can point into the kernel half and still at nothing:
        // the image window is mapped no further than the image.
        if (!paging.isMapped(rbp) or !paging.isMapped(rbp +| 15)) {
            serial.print("    [{d}] (stop: rbp=0x{X:0>16} not mapped)\n", .{ depth, rbp });
            break;
        }
        const frame: [*]const usize = @ptrFromInt(rbp);
        const addr: u64 = @intCast(frame[1]);
        const dwarf = @import("debug/dwarf_line.zig");
        if (sym.resolveKernel(addr)) |r| {
            if (dwarf.lookup(addr)) |loc| {
                serial.print("    [{d}] {s}+0x{X} at {s}:{d} (0x{X:0>16})\n", .{ depth, r.name, r.offset, loc.file, loc.line, addr });
            } else {
                serial.print("    [{d}] {s}+0x{X} (0x{X:0>16})\n", .{ depth, r.name, r.offset, addr });
            }
        } else if (sym.resolveKernelNearest(addr)) |r| {
            if (r.offset < 0x4000) {
                if (dwarf.lookup(addr)) |loc| {
                    serial.print("    [{d}] (near {s}+0x{X}) at {s}:{d} (0x{X:0>16})\n", .{ depth, r.name, r.offset, loc.file, loc.line, addr });
                } else {
                    serial.print("    [{d}] (near {s}+0x{X}) (0x{X:0>16})\n", .{ depth, r.name, r.offset, addr });
                }
            } else {
                serial.print("    [{d}] 0x{X:0>16}\n", .{ depth, addr });
            }
        } else {
            serial.print("    [{d}] 0x{X:0>16}\n", .{ depth, addr });
        }
        const next = frame[0];
        if (next <= rbp) break; // non-monotonic — stack walked past end
        rbp = next;
    }

    // (NMI broadcast moved up — peers halted before any serial output so
    // the autopsy log isn't byte-interleaved.)

    // Dump every registered lock with holder + return-address. Catches
    // the "wedge because X held the lock and slept" class of bugs that
    // the wedged-CPU snapshot alone doesn't reveal.
    @import("proc/spinlock.zig").dumpAllLocks();

    // Per-PID syscall ring of whatever was running on this CPU. Last
    // 8 syscalls leading up to the panic — often points right at the
    // class of operation that triggered the fault (heavy fread loop,
    // mid-fork, etc.).
    {
        const process = @import("proc/process.zig");
        const cpu = @import("cpu/smp.zig").myCpu();
        if (cpu.current_pid) |cur| {
            process.dumpSyscallRing(@intCast(cur));
        }
    }

    // Slab cache forensics — which subsystems were live at crash time.
    // No-op when no caches were ever created.
    @import("mm/slab.zig").printAllCaches();

    serial.print("  SYSTEM HALTED.\n", .{});

    // Drop the boot_screen layout so its redirect_fn doesn't swallow our
    // panic text into the klog ring. Tear down BGA if it owned the
    // scanout — without this the VGA text fallback would be invisible
    // because BGA is scanning out its own buffer instead of the text mode
    // memory at 0xB8000.
    @import("ui/boot_screen.zig").disable();
    @import("ui/early_fb.zig").release();

    @import("debug/panic_screen.zig").draw(.{
        .int_no = 255,
        .msg = msg,
        .crash_rip = if (ret_addr) |a| @intCast(a) else null,
    });
    while (true) asm volatile ("cli; hlt");
}

// Verify the BUILD.ID file inside disk.tar matches the build_id embedded in
// this kernel. Mismatch means kernel.elf and disk.tar came from different
// builds — we screamed about it after losing an hour debugging stale code.

/// pgflushd kernel-thread entry (Slice 3d-2). Periodically writes back dirty
/// page-cache pages so MAP_SHARED file writes persist to disk without an explicit
/// msync (and so any orphaned dirty page gets cleaned + made reclaimable), then
/// the root's dirty ext2 buffers. Spawned once ext2 mounts. Never returns.
/// Sleeps PGFLUSH_INTERVAL_MS between passes; the flush itself parks on NVMe I/O
/// (no spinlock held) so it never hogs its CPU.
const PGFLUSH_INTERVAL_MS: u32 = 2000;
/// Cached pages each pass checks against their checksums (page_cache.VERIFY).
const PGFLUSH_VERIFY_PAGES: u32 = 512;
fn pgflushdEntry() callconv(.c) noreturn {
    const vfs = @import("fs/vfs.zig");
    const sched = @import("proc/sched.zig");
    while (true) {
        sched.kernelSleepMs(PGFLUSH_INTERVAL_MS);
        _ = vfs.flushAllDirty();
        @import("mm/page_cache.zig").countUnevictable();
        // Unlinked files whose last mapping went with a process's teardown.
        @import("fs/ext2/ext2.zig").freeQueued();
        @import("fs/ext2/ext2.zig").sync();
        _ = @import("mm/page_cache.zig").verifySome(PGFLUSH_VERIFY_PAGES);
        vfs.reportCacheCorruption();
    }
}

/// filed kernel-thread entry: releases the files task teardowns queued
/// (file.dropAll), from a context that may sleep. Its steady pace also
/// takes the load-average samples.
const FILED_INTERVAL_MS: u32 = 1000;
fn filedEntry() callconv(.c) noreturn {
    const file = @import("fs/file.zig");
    const sched = @import("proc/sched.zig");
    while (true) {
        sched.kernelSleepMs(FILED_INTERVAL_MS);
        if (file.reapPending()) file.reap();
        @import("proc/loadavg.zig").sample();
    }
}

/// netd kernel-thread entry: net.poll at a steady pace. That retransmits
/// what TCP has waited too long for, finishes the closes of connections
/// whose sockets are gone, and takes frames off a NIC that raises no
/// interrupt. Slower while no socket is open.
const NETD_BUSY_MS: u32 = 50;
const NETD_IDLE_MS: u32 = 500;
fn netdEntry() callconv(.c) noreturn {
    const net = @import("net/net.zig");
    const sched = @import("proc/sched.zig");
    while (true) {
        sched.kernelSleepMs(if (net.busy()) NETD_BUSY_MS else NETD_IDLE_MS);
        // Here alone: its looks must be a period apart.
        @import("driver.zig").nic.watchdog();
        net.poll();
        net.trimRings(net.TCP_RING_SPARE);
    }
}

/// One-shot task for the TLS dev-server probe; exits when done. A new
/// kernel task starts with IRQs off (it leaves schedule() straight into
/// its entry), and the net stack won't allocate its TCP table that way.
fn tlsProbeEntry() callconv(.c) noreturn {
    asm volatile ("sti");
    @import("crypto/tls/probe.zig").run();
    @import("proc/lifecycle.zig").destroyCurrent();
    unreachable;
}

/// dhcpd kernel-thread entry. Runs the DHCP DISCOVER→OFFER→REQUEST→ACK exchange
/// in the BACKGROUND so boot no longer blocks on the ~1 s lease (it was 32% of a
/// ~3.1 s boot — QEMU's polled e1000/SLIRP is slow to answer the first DISCOVER,
/// and nothing at boot needs the IP). waitForReply self-drives net.poll() and
/// yields via kernelSleepMs, so the task doesn't hog its CPU; net_lock serializes
/// the poll against the desktop/app network paths. One-shot: a 24 h SLIRP lease
/// needs no near-term renewal for this workload, so after it lands (or fails to)
/// the task parks. On failure the static SLIRP defaults in net.zig stay in force.
// ctx: lock-ok — dhcp.acquire takes a lease, not a lock
fn dhcpdEntry() callconv(.c) noreturn {
    const dhcp = @import("net/dhcp.zig");
    const net = @import("net/net.zig");
    const proc = @import("proc/process.zig");
    const sched = @import("proc/sched.zig");
    const klog = @import("debug/debug.zig").klog;
    if (dhcp.acquire(proc.tick_count + 500)) {
        klog("[dhcp] background lease OK — {d}.{d}.{d}.{d} via {d}.{d}.{d}.{d}\n", .{
            net.local_ip[0],   net.local_ip[1],   net.local_ip[2],   net.local_ip[3],
            net.gateway_ip[0], net.gateway_ip[1], net.gateway_ip[2], net.gateway_ip[3],
        });
    } else {
        klog("[dhcp] background acquire failed — keeping static SLIRP defaults\n", .{});
    }
    @import("net/resolv_conf.zig").publish(net.dns_ip);
    while (true) sched.kernelSleepMs(3_600_000); // one-shot; park (lease is 24 h)
}

/// acpid kernel-thread entry (dynamic-ACPI Slice A). Polls the power-button flag
/// the SCI handler sets (sci.takePowerOffRequest) and, on a press, runs the same
/// graceful power-off as the shutdown(0) syscall — FS cache flush + NVMe sync +
/// S5 enter. This must run here, in thread context, not in the SCI IRQ:
/// sysShutdown takes FS locks and polls device I/O. Event-driven since
/// 2026-09-17: the SCI handler stamps this thread's wake_tick (sci.wakeAcpid)
/// and it parks on .acpid in between; the backstop below only bounds a
/// stamp that somehow went missing. It used to poll every 250 ms, which
/// made acpid the idle desktop's busiest sleeper — 4 wakes/s that each cost
/// the BSP three or four timer fires under the tickless stretch.
const ACPID_BACKSTOP_TICKS: u64 = 100;

/// Park acpid until the SCI handler stamps it or the backstop expires — the
/// same shape as desktop.parkOrYield / gpu_compositor.parkUntilRender:
/// wake_tick stored, deadline registered, blockOn (whose wake_pending
/// handshake catches a stamp that raced the caller's flag checks), wake_tick
/// cleared afterwards so a stale one-shot can't trip the orphan diagnostics.
fn parkAcpid() void {
    const process = @import("proc/process.zig");
    const me: usize = process.getCurrentPid();
    const pcb = &process.procs[me];
    const deadline = process.tick_count + ACPID_BACKSTOP_TICKS;
    @atomicStore(u64, &pcb.wake_tick, deadline, .release);
    @import("proc/sched.zig").registerWakeDeadline(deadline);
    process.blockOn(.acpid, 0);
    @atomicStore(u64, &pcb.wake_tick, 0, .release);
}
// PCI hotplug: set by acpiNotifyDispatch (the aml Notify hook) when a GPE
// handler signals a topology change; drained once per acpid poll so a handler
// that Notifies several slots triggers a single rescan, and the heavy bus walk
// runs OUTSIDE the AML interpreter's call stack. acpid is the sole reader and
// writer of this flag, so no atomics are needed.
var pci_rescan_requested: bool = false;

/// aml's Notify hook. ACPI device-presence notifications — 0x00 Bus Check,
/// 0x01 Device Check, 0x03 Eject Request — all mean the PCI topology changed:
/// request a rescan. Device-specific notifications — 0x80 (status changed) and
/// 0x81 (info changed) — are queued for deferred re-evaluation of the device's
/// _BST/_TMP method (the hook runs mid-GPE-handler under the interpreter lock, so
/// the re-eval can't happen here; acpid drains the queue). Runs in acpid context.
fn acpiNotifyDispatch(obj_path: []const u8, value: u64) void {
    // acpid drains both flags; it parks between SCI events (parkAcpid), so a
    // Notify raised outside its own loop pass (boot-time init, a self-test)
    // needs the same stamp the SCI handler gives it.
    switch (value) {
        0x00, 0x01, 0x03 => {
            pci_rescan_requested = true;
            @import("acpi/sci.zig").wakeAcpid();
        },
        0x80, 0x81 => {
            @import("acpi/aml.zig").queueNotifyReeval(obj_path, value);
            @import("acpi/sci.zig").wakeAcpid();
        },
        else => {},
    }
}

fn acpidEntry() callconv(.c) noreturn {
    const sci = @import("acpi/sci.zig");
    const aml = @import("acpi/aml.zig");
    var did_selftest = false;
    while (true) {
        parkAcpid();
        if (sci.takePowerOffRequest()) {
            debug.klog("[acpid] power-off requested — flushing caches + entering S5\n", .{});
            _ = @import("syscall/sys.zig").sysShutdown(0); // never returns
        }
        // GPE events recorded by the SCI handler (Slice C): run each fired bit's
        // AML handler here in thread context — the method does field I/O / Notify,
        // which is unsafe in the IRQ. The SCI already W1C-acked the status.
        const pend = sci.takePendingGpes();
        if (pend != 0) {
            var n: u32 = 0;
            while (n < 64) : (n += 1) {
                if (pend & (@as(u64, 1) << @as(u6, @intCast(n))) != 0) {
                    debug.klog("[acpid] GPE 0x{X:0>2} fired -> running handler\n", .{n});
                    _ = aml.runGpeHandler(@intCast(n));
                }
            }
        }
        // A GPE handler that Notify'd a PCI topology change (hotplug) asked for a
        // rescan; do it here — once — outside the AML interpreter's call stack.
        if (pci_rescan_requested) {
            pci_rescan_requested = false;
            const added = @import("driver.zig").pci.rescan();
            if (added != 0) debug.klog("[acpid] PCI hotplug: {d} new device(s) online\n", .{added});
        }
        // A GPE handler that Notify'd a device-specific change (0x80 status / 0x81
        // info on a battery or thermal zone) queued a re-eval; run it here, outside
        // the interpreter call stack, so the fresh _BST/_TMP reading is logged.
        const reevaled = aml.drainNotifyReevals();
        if (reevaled != 0) debug.klog("[acpid] re-evaluated {d} ACPI device notification(s)\n", .{reevaled});
        // One-time GPE dispatch self-test, once boot has settled (Slice C).
        if (!did_selftest) {
            did_selftest = true;
            sci.gpeDispatchSelfTest();
        }
    }
}

fn verifyBuildId() void {
    const build_options = @import("build_options");
    const vfs = @import("fs/vfs.zig");
    const expected: u64 = build_options.build_id;
    var buf: [32]u8 align(4) = undefined;
    // Try ext2 root first (canonical post-migration), fall back to tarfs
    // so older images keep working during the transition.
    const size = vfs.loadFile("/BUILD.ID", &buf, null) orelse vfs.loadFile("BUILD.ID", &buf, null) orelse {
        debug.klog("[buildid] WARNING: BUILD.ID missing from disk (kernel ID = {X:0>16})\n", .{expected});
        return;
    };
    if (size != 16) {
        debug.klog("[buildid] WARNING: BUILD.ID size {d} != 16 — malformed\n", .{size});
        return;
    }
    const disk_id = parseHex16(buf[0..16]) orelse {
        debug.klog("[buildid] WARNING: BUILD.ID '{s}' not valid hex\n", .{buf[0..16]});
        return;
    };
    if (disk_id != expected) {
        debug.klog("\n!!! STALE DISK IMAGE — REBUILD WITH `zig build` !!!\n", .{});
        debug.klog("  kernel build_id = 0x{X:0>16}\n", .{expected});
        debug.klog("  disk    id      = 0x{X:0>16}\n", .{disk_id});
        debug.klog("  apps loaded from disk are FROM A DIFFERENT BUILD — bugs you see\n", .{});
        debug.klog("  may already be fixed in source. Run `zig build` to refresh.\n\n", .{});
    } else {
        debug.klog("[buildid] OK 0x{X:0>16}\n", .{expected});
    }
}

fn parseHex16(s: []const u8) ?u64 {
    if (s.len != 16) return null;
    var v: u64 = 0;
    for (s) |c| {
        const d: u4 = switch (c) {
            '0'...'9' => @intCast(c - '0'),
            'a'...'f' => @intCast(c - 'a' + 10),
            'A'...'F' => @intCast(c - 'A' + 10),
            else => return null,
        };
        v = (v << 4) | d;
    }
    return v;
}
