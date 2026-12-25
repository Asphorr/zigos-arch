//! Syscall handlers (sys) — split out of syscall.zig (#797).
//! Dispatched from syscall.zig doSyscallInner; named in SYSCALLS.

const std = @import("std");
const vga = @import("../driver.zig").vga;
const elf_loader = @import("../proc/elf_loader.zig");
const keyboard = @import("../driver.zig").keyboard;
const process = @import("../proc/process.zig");
const vmm = @import("../mm/vmm.zig");
const pmm = @import("../mm/pmm.zig");
const paging = @import("../mm/paging.zig");
const bga = @import("../driver.zig").bga;
const vfs = @import("../fs/vfs.zig");
const desktop = @import("../ui/desktop.zig");
const xhci = @import("../driver.zig").xhci;
const debug = @import("../debug/debug.zig");
const perf = @import("../debug/perf.zig");
const pipe = @import("../proc/pipe.zig");
const memmap = @import("../mm/memmap.zig");
const config = @import("../config.zig");
const smp = @import("../cpu/smp.zig");
const signals = @import("../proc/signals.zig");
const errno = @import("../proc/errno.zig");
const sched_asm = @import("../proc/sched_asm.zig");
const apic = @import("../irq/apic.zig");
const random = @import("../crypto/random.zig");

const common = @import("common.zig");
const validateUserPtr = common.validateUserPtr;
const validateUserPtrAligned = common.validateUserPtrAligned;
const validateUserPtrWrite = common.validateUserPtrWrite;
const validateUserPtrWriteAligned = common.validateUserPtrWriteAligned;
const USER_SPACE_START = common.USER_SPACE_START;
const USER_SPACE_END = common.USER_SPACE_END;
const E_INVAL = common.E_INVAL;
const E_NOENT = common.E_NOENT;
const E_FAULT = common.E_FAULT;
const E_BADF = common.E_BADF;
const E_NOMEM = common.E_NOMEM;
const E_AGAIN = common.E_AGAIN;
const E_BUSY = common.E_BUSY;
const E_NAMETOOLONG = common.E_NAMETOOLONG;
const E_PIPE = common.E_PIPE;
const E_SRCH = common.E_SRCH;
const E_NOSYS = common.E_NOSYS;
const E_PERM = common.E_PERM;
const E_CHILD = common.E_CHILD;
const E_INTR = common.E_INTR;

/// audio_write(buf, frames): play 16-bit stereo sound at 22050 Hz. Returns how
/// many frames the mixer has taken: all of them, after a wait if need be - it
/// holds a fifth of a second, and a program that has more than that is kept to
/// the speed it is played at - or fewer when a signal or a dead device ends
/// the wait, an error when it was none.
pub fn sysAudioWrite(buf_ptr: u32, num_samples: u32) u32 {
    const sound = @import("../driver.zig").sound;
    const usercopy = @import("../cpu/arch/usercopy.zig");
    if (num_samples == 0 or num_samples > 8192) return E_INVAL;
    if (buf_ptr & 1 != 0) return E_FAULT;
    if (!sound.isReady()) return E_INVAL;
    const pcb = process.currentPCB() orelse return E_FAULT;
    var chunk: [256]sound.Frame = undefined;
    var done: u32 = 0;
    var waited_ms: u32 = 0;
    while (done < num_samples) {
        const n = @min(num_samples - done, chunk.len);
        // The mixer adds up under a lock, where a fault on the program's page
        // can't be served.
        if (!usercopy.copyFromUser(@import("std").mem.sliceAsBytes(chunk[0..n]), @as(usize, buf_ptr) + done * 4)) return if (done != 0) done else E_FAULT;
        const taken: u32 = @intCast(sound.write(pcb.tgid, chunk[0..n]));
        done += taken;
        if (taken == n) continue;
        if (@import("../proc/signals.zig").interrupts(pcb)) return if (done != 0) done else E_INTR;
        // A device that plays nothing for a second will not play this either.
        waited_ms = if (taken != 0) 0 else waited_ms + 10;
        if (waited_ms > 1000 or !sound.isReady()) return if (done != 0) done else E_AGAIN;
        process.kernelSleepMs(10);
    }
    return done;
}

/// getrandom(buf, len) — fill a user buffer with cryptographically-secure
/// bytes from the kernel CSPRNG (RDRAND/RDSEED-backed; crypto/random.zig).
/// Returns the byte count on success, E_FAULT on a bad pointer, E_INVAL on
/// an absurd length, E_NOSYS on a CPU without RDRAND: what fillRandom makes up
/// there is no material for keys, and keys are what programs ask for (TLS,
/// MTProto). A single call fills the whole range.
pub fn sysGetRandom(buf_ptr: u32, len: u32) u32 {
    if (len == 0) return 0;
    if (len > (1 << 20)) return E_INVAL; // 1 MiB sanity cap
    if (!validateUserPtrWrite(buf_ptr, len)) return E_FAULT;
    const dst: [*]u8 = @ptrFromInt(@as(usize, buf_ptr));
    return if (random.fillRandom(dst[0..len])) len else E_NOSYS;
}

pub fn sysSetConfig(key: u32, value: u32) u32 {
    // Range-check the FULL u32 before truncating. Truncating first
    // (`@truncate(value)` then `if (val <= N)`) lets a large value alias
    // onto an in-range one: setConfig(bg, 0x100) truncated to 0 and set the
    // background to blue instead of rejecting the garbage. The desktop conf
    // parser (config.zig applyKv) already checks the pre-truncation value;
    // this is the syscall side of the same contract.
    switch (key) {
        0 => { // resolution: 0=720p, 1=1080p
            if (value <= 1) desktop.conf.resolution = @truncate(value);
        },
        1 => { // background: 0=blue, 1=purple, 2=green, 3=red
            if (value <= 3) desktop.conf.bg = @truncate(value);
        },
        2 => { // theme: 0=light, 1=dark
            if (value <= 1) desktop.conf.theme = @truncate(value);
        },
        3 => { // mouse speed: 0=slow, 1=normal, 2=fast
            if (value <= 2) desktop.conf.mouse_speed = @truncate(value);
        },
        4 => { // dock position: 0=bottom, 1=top
            if (value <= 1) desktop.conf.dock_pos = @truncate(value);
        },
        5 => { // UTC offset: signed minutes east, as an i32 bit pattern
            _ = @import("../time/time.zig").setUtcOffsetMinutes(@bitCast(value));
        },
        255 => { // apply
            desktop.config_changed = true;
            // Wake the event-driven compositor so the apply path runs
            // promptly instead of waiting for the next input event.
            desktop.wake.requestWake();
        },
        else => return 0xFFFFFFFF,
    }
    return 0;
}

pub fn sysMeminfo(buf_ptr: u32) u32 {
    if (!validateUserPtrWriteAligned(buf_ptr, 8, 4)) return E_FAULT;
    const buf: [*]u32 = @ptrFromInt(@as(usize, buf_ptr));
    buf[0] = pmm.freeFrameCount();
    buf[1] = pmm.managedFrameCount();
    return 0;
}

/// Per-CPU time stats — `(total_cyc, idle_cyc)` u64 pair per alive CPU,
/// packed sequentially: the TSC now and the TSC cycles the CPU has spent
/// idle. Caller passes a buffer sized for `max_cpus` entries (16 bytes
/// each); we fill up to the alive count and return the actual count
/// written. Returns E_FAULT on bad user pointer or buf too small.
///
/// Used by sysmon / top-style tools: compute `(d_total - d_idle) / d_total * 100`
/// across two snapshots to get utilization per CPU.
const CpuStat = extern struct {
    total_cyc: u64,
    idle_cyc: u64,
};

pub fn sysCpuStats(buf_ptr: u32, max_cpus: u32) u32 {
    if (max_cpus == 0) return E_INVAL;
    // Clamp BEFORE computing byte_len — the redteam fuzzer hands us
    // max_cpus=0x7fffffff which would overflow u32 in the multiply
    // below (`* 16`). MAX_CPUS is tiny (single digits typically), so
    // capping here costs nothing for honest callers.
    const clamped: u32 = if (max_cpus > smp.MAX_CPUS) smp.MAX_CPUS else max_cpus;
    const byte_len: u32 = clamped * @sizeOf(CpuStat);
    if (!validateUserPtrWriteAligned(buf_ptr, byte_len, @alignOf(CpuStat))) return E_FAULT;
    const buf: [*]CpuStat = @ptrFromInt(@as(usize, buf_ptr));
    var written: u32 = 0;
    const now = apic.readTsc();
    for (&smp.cpus) |*c| {
        if (!c.alive) continue;
        if (written >= clamped) break;
        buf[written] = .{ .total_cyc = now, .idle_cyc = smp.idleCycles(c, now) };
        written += 1;
    }
    return written;
}

/// klog(buf, len) — write `buf[0..len]` directly to kernel serial, prefixed
/// with the calling PID. Bypasses the fd table, so apps whose stdout is wired
/// to a pipe (children of the shell, GUI launches that go through a terminal
/// host) can still emit traceable diagnostics that show up in serial.log.
/// Truncates len to 256 to keep the kernel from spending serial bandwidth on
/// runaway output.
pub fn sysKlog(buf_ptr: u32, len: u32) u32 {
    if (len == 0) return 0;
    const safe_len: u32 = @min(len, 256);
    if (!validateUserPtr(buf_ptr, safe_len)) return E_FAULT;
    const ptr: [*]const u8 = @ptrFromInt(@as(usize, buf_ptr));
    const pcb = process.currentPCB() orelse return E_FAULT;
    @import("../debug/serial.zig").print("[klog pid={d}] {s}", .{ pcb.pid_nr, ptr[0..safe_len] });
    return 0;
}

/// shutdown(mode) — flush filesystem caches and ask the platform to power
/// off (mode 0) or reboot (mode 1). For poweroff: prefers FADT.PM1a_CNT
/// (and PM1b_CNT if present) so real hardware is supported, then falls
/// back to the legacy QEMU/Bochs/VBox port magic for environments where
/// ACPI parsing failed. Reboot uses the standard PCI reset register
/// (0xCF9) with an 8042 fallback. Never returns on success.
///
/// SLP_TYPa/b come from the DSDT's `\_S5_` package (parsed at boot by the
/// minimal AML scan in acpi.zig), falling back to the spec-default 5 when no
/// parseable `_S5_` was found. The legacy port-magic writes below still fire
/// unconditionally, so shutdown survives even firmware whose SLP_TYP we read
/// wrong — and QEMU accepts any SLP_TYP when SLP_EN=1 regardless.
pub fn sysShutdown(mode: u32) u32 {
    const io = @import("../io.zig");
    const fat32 = @import("../fs/fat32/fat32.zig");
    const acpi = @import("../acpi/acpi.zig");

    // Best-effort: flush dirty FS caches before yanking the power.
    if (fat32.isInitialized()) fat32.flushAll();
    _ = vfs.flushAllDirty();
    @import("../fs/ext2/ext2.zig").sync();
    // Then commit any in-flight NVMe writes to non-volatile storage —
    // without this, the device write cache can lose recent writes on
    // power-off even after fat32.flushAll has drained the OS-side caches.
    @import("../driver.zig").nvme.flushAll();

    if (mode == 1) {
        // Reboot path, preferred order:
        //   1. Hyper-V reset MSR — clean hypervisor-mediated reset on QEMU
        //      with `-cpu host,hv-reset` or real Hyper-V. Synchronous; we
        //      don't return if the host honors it. Skipped when the MSR
        //      isn't exposed.
        //   2. ACPI reset register (FADT.reset_reg + reset_value). Modern
        //      Intel ME / AMD PSP hold reset state in a way only ACPI's
        //      preferred reset path clears cleanly. No-op when the BIOS
        //      didn't fill in FADT.reset_reg (older systems).
        //   3. PCI reset register (port 0xCF9, bit 1 = system reset,
        //      bit 2 pulsed = full reset) — modern QEMU honors this.
        //   4. 8042 keyboard controller pulse — bare-metal fallback that
        //      works on every PC since the AT, but is occasionally
        //      ignored by VMs.
        // Each attempt does nothing if the previous already triggered;
        // the kernel just keeps writing reset registers until something
        // takes.
        const hyperv = @import("../virt/hyperv.zig");
        _ = hyperv.tryReset();
        acpi.tryReset();
        io.outb(0xCF9, 0x06);
        var d = @import("../util/deadline.zig").Deadline.ms(10, "kbd-ctrl reboot drain");
        while ((io.inb(0x64) & 0x02) != 0 and d.live()) {}
        io.outb(0x64, 0xFE);
    } else if (mode == 2) {
        // Enter S3 (suspend-to-RAM). All staging — resume trampoline, the
        // temporary low identity it needs, the FACS wake vector, then the
        // PM1_CNT SLP_TYP|SLP_EN write — lives in acpi/s3.zig. On a honored
        // request the platform suspends inside this call; on resume (CP2b) it
        // returns 0; if S3 is unavailable or the write was ignored it returns
        // an errno and the caller's shell survives.
        return @import("../acpi/s3.zig").suspendToRam();
    } else {
        // Enter S5 (soft off): write SLP_TYP|SLP_EN to PM1a_CNT (and PM1b_CNT
        // when present). SLP_EN is bit 13; SLP_TYP is bits 12:10. The codes come
        // from the DSDT's \_S5_ package (acpi.getS5SleepTypes) with a fallback to
        // 5. PM1a and PM1b legitimately take *different* codes (SLP_TYPa vs
        // SLP_TYPb), so the two words are built apart; each is masked to the
        // 3-bit field so a stray parse can't disturb adjacent PM1 control bits.
        const s5 = acpi.getS5SleepTypes();
        const slp_a: u16 = if (s5) |st| (st.a & 0x7) else 5;
        const slp_b: u16 = if (s5) |st| (st.b & 0x7) else 5;
        const word_a: u16 = (slp_a << 10) | (1 << 13);
        const word_b: u16 = (slp_b << 10) | (1 << 13);
        if (acpi.getFadt()) |f| {
            if (f.pm1a_cnt_blk != 0) io.outw(@truncate(f.pm1a_cnt_blk), word_a);
            if (f.pm1b_cnt_blk != 0) io.outw(@truncate(f.pm1b_cnt_blk), word_b);
        }
        // Belt-and-suspenders for hosts where FADT was unparseable or
        // the FADT-named port isn't actually wired (some emulator
        // configs leave PM1a_CNT_BLK as zero and rely on the port magic).
        io.outw(0x604, 0x2000); // QEMU
        io.outw(0xB004, 0x2000); // Bochs
        io.outw(0x4004, 0x3400); // VirtualBox
    }

    // If we're still alive, halt forever.
    while (true) asm volatile ("cli; hlt");
}

/// User-visible USB MSC info struct. Layout matches libc's UsbInfo.
const UsbInfoUser = extern struct {
    present: u8,
    _pad: [3]u8 = .{ 0, 0, 0 },
    block_size: u32,
    block_count: u32,
};

/// usb_info(info_ptr) — fill `info_ptr` with the present/size of the first
/// USB Mass Storage device. Returns 0 if a device exists, 0xFFFFFFFF if no
/// MSC device is connected. Either way the struct is zero-initialised first
/// so callers can read `present` to be sure.
pub fn sysUsbInfo(info_ptr: u32) u32 {
    if (!validateUserPtrWriteAligned(info_ptr, @sizeOf(UsbInfoUser), @alignOf(UsbInfoUser))) return E_INVAL;
    const dst: *UsbInfoUser = @ptrFromInt(@as(usize, info_ptr));
    dst.* = .{ .present = 0, .block_size = 0, .block_count = 0 };
    if (!xhci.usbBlockPresent()) return E_INVAL;
    dst.* = .{
        .present = 1,
        .block_size = xhci.usbBlockSize(),
        .block_count = xhci.usbBlockCount(),
    };
    return 0;
}

/// usb_read_sector(lba, buf) — read one MSC block (typically 512 B) from
/// `lba` into the user buffer. Caller is responsible for sizing the buffer
/// to match the device's reported block_size — we only validate the page
/// containing the buffer pointer; mistaken caller sizing risks overflowing
/// later memory. Returns 0 on success.
pub fn sysUsbReadSector(lba: u32, buf_ptr: u32) u32 {
    if (!xhci.usbBlockPresent()) return E_INVAL;
    const block_size = xhci.usbBlockSize();
    if (block_size == 0 or block_size > 4096) return E_INVAL;
    if (!validateUserPtrWrite(buf_ptr, block_size)) return E_FAULT;
    const buf: [*]u8 = @ptrFromInt(@as(usize, buf_ptr));
    if (!xhci.usbReadSectors(lba, 1, buf)) return E_INVAL;
    return 0;
}

/// usb_write_sector(lba, buf) — write one MSC block. Same sizing contract
/// as `sysUsbReadSector`. Returns 0 on success, 0xFFFFFFFF if no device or
/// the underlying SCSI WRITE(10) failed.
pub fn sysUsbWriteSector(lba: u32, buf_ptr: u32) u32 {
    if (!xhci.usbBlockPresent()) return E_INVAL;
    const block_size = xhci.usbBlockSize();
    if (block_size == 0 or block_size > 4096) return E_INVAL;
    if (!validateUserPtr(buf_ptr, block_size)) return E_FAULT;
    const buf: [*]const u8 = @ptrFromInt(@as(usize, buf_ptr));
    if (!xhci.usbWriteSectors(lba, 1, buf)) return E_INVAL;
    return 0;
}

/// debug_crash(variant) — deliberately trigger one kernel crash class
/// to exercise the panic / autopsy / halt-all-CPUs machinery. Used by
/// app/crashtest.elf as a CI / regression smoke for the panic path.
///
/// Modeled on style9's `cmd_crash` (BSD-style sibling project) which
/// validates the same five fault classes from its in-kernel shell.
/// ZigOS has no in-kernel shell, so we route through a syscall instead.
///
///   1 = dfree     — heap double-free (heap detects mismatched header)
///   2 = wild      — kfree at offset +64 of a real allocation (header magic mismatch)
///   3 = assert    — @panic from kernel code path
///   4 = unmapped  — write to canonical-unmapped kernel VA (#PF in ring 0)
///   5 = nonc      — write to non-canonical VA (#GP, vec 13)
///   6 = panic     — direct @panic("crashtest: user-requested")
///   7 = slablock  — @panic with a slab cache's lock held, as slab.alloc
///                   and slab.free do on a corrupted slab
///   8 = uaf       — read of a freed heap block (-Dkasan reports it)
///   9 = race      — unlocked writes to one word; two callers at once are
///                   a race (-Dkcsan reports it). Returns 0.
///
/// The two last are how a sanitizer build is shown to be alive: a run with
/// no report proves nothing until one of these has drawn a report.
///
/// Returns 0xFFFFFFFF for unknown variant (the others, 9 aside, never
/// return — they trigger panic which halts the system).
pub fn sysDebugCrash(variant: u32) u32 {
    // Crashes the kernel from ring 3 on request: in a kernel built without
    // `-Ddebug-crash` it is an unimplemented syscall, or any process — a
    // syscall fuzzer too — could take the OS down by calling it.
    if (!@import("build_options").debug_crash) return E_NOSYS;

    const heap = @import("../mm/heap.zig");
    debug.klog("[crashtest] sysDebugCrash variant={d}\n", .{variant});

    switch (variant) {
        1 => {
            // dfree: kalloc → kfree → kfree. The second kfree should trip
            // heap's free-list / canary check and panic.
            const p = heap.kalloc(64) orelse @panic("crashtest dfree: kalloc returned null");
            heap.kfree(p);
            debug.klog("[crashtest] dfree: freeing {*} a second time...\n", .{p});
            heap.kfree(p);
            @panic("crashtest dfree: kfree double-free should have panicked");
        },
        2 => {
            // wild: kfree at the wrong offset. The 64-byte header in front
            // of `p + 64` is allocation payload, not a heap header — the
            // canary / size check fires.
            const p = heap.kalloc(128) orelse @panic("crashtest wild: kalloc returned null");
            debug.klog("[crashtest] wild: kfree({*} + 64)...\n", .{p});
            heap.kfree(@as([*]u8, @ptrCast(p)) + 64);
            @panic("crashtest wild: misaligned kfree should have panicked");
        },
        3 => {
            // assert: deliberate kernel @panic — tests the dump pipeline
            // independently of any specific corruption shape.
            @panic("crashtest assert: deliberate KASSERT-equivalent");
        },
        4 => {
            // unmapped: high-half VA in an empty PML4 slot. Kernel
            // physmap = PML4[256] (0xFFFF800000000000), vmalloc = PML4[258].
            // PML4[273] = 0xFFFF888000000000 is left empty by setup —
            // write triggers a kernel-mode #PF that the exception handler
            // panics on (ring-3-only fault servicing).
            const up: *volatile u64 = @ptrFromInt(0xFFFF888000000000);
            debug.klog("[crashtest] unmapped: writing 0xDEAD to {*}...\n", .{up});
            up.* = 0xDEAD;
            @panic("crashtest unmapped: write to empty PML4 slot should have faulted");
        },
        5 => {
            // nonc: bit 47 set, bits 48-63 zero → non-canonical. Touching
            // it raises #GP (vector 13), distinct fault class from #PF.
            const up: *volatile u64 = @ptrFromInt(0x0000800000000000);
            debug.klog("[crashtest] nonc: writing 0xDEAD to non-canonical {*}...\n", .{up});
            up.* = 0xDEAD;
            @panic("crashtest nonc: write to non-canonical should have GP'd");
        },
        6 => {
            @panic("crashtest panic: user-requested deliberate panic");
        },
        7 => @import("../mm/slab.zig").panicLocked(),
        8 => {
            // uaf: a read through a pointer to a freed block. KASAN reports
            // the load; a kernel without it notices nothing, and says so.
            const p = heap.kalloc(64) orelse @panic("crashtest uaf: kalloc returned null");
            heap.kfree(p);
            const stale: *const volatile u8 = @ptrCast(p);
            debug.klog("[crashtest] uaf: reading freed {*}...\n", .{p});
            const read = stale.*;
            debug.klog("[crashtest] uaf: read 0x{X:0>2}\n", .{read});
            @panic("crashtest uaf: a read of freed memory went unnoticed (kernel built without -Dkasan?)");
        },
        9 => {
            raceOnAWord();
            return 0;
        },
        else => return 0xFFFFFFFF,
    }
}

/// What `crashtest race` writes, from every CPU a caller is on, with no lock.
var raced_word: u64 = 0;

/// Long enough for two callers started together to overlap. KCSAN reports
/// the writes; nothing crashes.
fn raceOnAWord() void {
    var i: u32 = 0;
    while (i < 1_000_000) : (i += 1) {
        raced_word +%= 1;
        // Clobbers memory: each pass is a load and a store of its own.
        asm volatile ("pause" ::: .{ .memory = true });
    }
}

