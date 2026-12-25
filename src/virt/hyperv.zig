// Hyper-V (TLFS) enlightenment detection + the four features we actually
// use. QEMU/KVM exposes a Hyper-V-compatible CPUID interface when launched
// with `-cpu host,hv-time,hv-frequencies,hv-vapic,...`. The signature lives
// at CPUID 0x40000000.{EBX,ECX,EDX} = "Microsoft Hv".
//
// Active features (each gated on its own CPUID feature bit):
//
//   1. Frequency MSRs (CPUID 0x40000003.EAX bit 11)
//      HV_X64_MSR_TSC_FREQUENCY / APIC_FREQUENCY — one rdmsr each instead
//      of the 10ms HPET calibration gate. See apic.calibrateTimerHpet.
//
//   2. Crash MSRs (CPUID 0x40000003.EDX bit 10)
//      P0..P4 hold context (panic origin, msg, rsp); writing CRASH_CTL with
//      bit 63 set tells the host to surface a BugCheck event in the Hyper-V
//      Event Viewer. Wired into main.zig panic() so a kernel crash on a
//      real Hyper-V box is post-mortem-readable from the host.
//
//   3. Hypercall page (CPUID 0x40000003.EAX bit 5)
//      Required infrastructure for any actual hypercall. We allocate a 4KB
//      frame, write its GPA | Enable into HV_X64_MSR_HYPERCALL; the host
//      overlays the VMCALL/VMMCALL thunk into the page. Callers invoke it
//      with the RCX/RDX/R8 ABI from TLFS § 3.10.
//
//   4. HvCallFlushVirtualAddressSpace / List (0x0002 / 0x0003, need #3)
//      One hypercall flushes an address space, whole or a run of pages,
//      on the VPs named in a mask (by VP index, when the VP index MSR is
//      there) or on all of them — in place of tlb's xcall. tlb falls back
//      to the xcall when a call fails.
//
//   5. Reset MSR (CPUID 0x40000003.EAX bit 7)
//      HV_X64_MSR_RESET = 1 triggers a clean hypervisor-mediated reboot —
//      preferred over PCI 0xCF9 / 8042 KBD pulse / triple-fault.
//
// Reference: Microsoft Hypervisor Top-Level Functional Specification
// (TLFS) §§ 2 (CPUID), 3 (MSR map + hypercall ABI), 7 (privileges),
// 8 (call codes), 12.7 (crash MSRs).

const std = @import("std");
const debug = @import("../debug/debug.zig");
const msr = @import("../cpu/arch/msr.zig");
const smp = @import("../cpu/smp.zig");
const CpuSet = @import("../cpu/cpuset.zig").CpuSet;

const HV_CPUID_VENDOR_AND_MAX = 0x40000000;
const HV_CPUID_FEATURES = 0x40000003;

// Synthetic MSRs (TLFS § 3.4 & 12.7)
const HV_MSR_GUEST_OS_ID = 0x40000000;
const HV_MSR_HYPERCALL = 0x40000001;
const HV_MSR_VP_INDEX = 0x40000002;
const HV_MSR_RESET = 0x40000003;
const HV_MSR_TSC_FREQUENCY = 0x40000022;
const HV_MSR_APIC_FREQUENCY = 0x40000023;
const HV_MSR_CRASH_P0 = 0x40000100;
const HV_MSR_CRASH_P1 = 0x40000101;
const HV_MSR_CRASH_P2 = 0x40000102;
const HV_MSR_CRASH_P3 = 0x40000103;
const HV_MSR_CRASH_P4 = 0x40000104;
const HV_MSR_CRASH_CTL = 0x40000105;
const HV_CRASH_CTL_NOTIFY: u64 = 1 << 63;

/// HV_MSR_HYPERCALL: bit 0 enables the overlay, bits 11:1 are not address.
const HYPERCALL_ENABLE: u64 = 1 << 0;
const HYPERCALL_GPA_MASK: u64 = ~@as(u64, 0xFFF);

/// What this kernel calls itself in GUEST_OS_ID: Vendor[63:48] |
/// OSType[47:40] | OSVer[39:0]. Vendor 1 is the Microsoft-OS sentinel
/// (QEMU+KVM accepts it); the OSType is ours, so a host's Event Viewer
/// tells this guest from Linux and Windows ones.
const GUEST_OS_ID: u64 = (@as(u64, 1) << 48) | (@as(u64, 0x5A) << 40) | 0x1;

// Partition-privilege bits in CPUID 0x40000003.EAX (TLFS § 7.4).
const HV_FEATURE_HYPERCALL_MSR: u32 = 1 << 5;
const HV_FEATURE_VP_INDEX_MSR: u32 = 1 << 6;
const HV_FEATURE_RESET_MSR: u32 = 1 << 7;
const HV_FEATURE_FREQUENCY_MSRS: u32 = 1 << 11;

// Misc features in CPUID 0x40000003.EDX.
const HV_FEATURE_CRASH_MSRS_EDX: u32 = 1 << 10;

// Hypercall call codes (TLFS § 8.1). The list call is a rep call: the
// count of list entries goes in bits 43:32 of the control word.
const HV_CALL_FLUSH_VIRTUAL_ADDRESS_SPACE: u64 = 0x0002;
const HV_CALL_FLUSH_VIRTUAL_ADDRESS_LIST: u64 = 0x0003;
const HV_REP_COUNT_SHIFT: u6 = 32;

// HV_INPUT_FLUSH_VIRTUAL_ADDRESS_SPACE flags (TLFS § 8.4).
pub const HV_FLUSH_ALL_PROCESSORS: u64 = 1 << 0;
pub const HV_FLUSH_ALL_VIRTUAL_ADDRESS_SPACES: u64 = 1 << 1;
pub const HV_FLUSH_NON_GLOBAL_MAPPINGS_ONLY: u64 = 1 << 2;

var available: bool = false;
var has_frequency_msrs: bool = false;
var has_hypercall_msrs: bool = false;
var has_vp_index: bool = false;
var has_reset_msr: bool = false;
var has_crash_msrs: bool = false;

// Hypercall plumbing. `hypercall_page` is a kernel VA aliased onto the
// hypercall-thunk frame; calling into it issues VMCALL/VMMCALL with the
// RCX/RDX/R8 ABI. The flush input lives in one frame cut into a slot per
// CPU: a flush runs with interrupts off on its CPU, so a slot has one user.
var hypercall_page: usize = 0;
var hypercall_page_pa: u64 = 0;
var flush_input_va: usize = 0;
var flush_input_pa: u64 = 0;

/// HV_INPUT_FLUSH_VIRTUAL_ADDRESS_SPACE / _LIST: the list call appends its
/// entries, each a page-aligned address with the count of further pages in
/// bits 11:0.
const FlushInput = extern struct {
    address_space: u64,
    flags: u64,
    processor_mask: u64,
    gva: [1]u64,
};
const INPUT_SLOT: usize = 64;
comptime {
    if (@sizeOf(FlushInput) > INPUT_SLOT or smp.MAX_CPUS * INPUT_SLOT > 4096) @compileError("hyperv: flush input slots must fit one frame");
}

/// Each CPU's VP index, from its own HV_MSR_VP_INDEX; NO_VP until read.
const NO_VP: u32 = 0xFFFF_FFFF;
var vp_index: [smp.MAX_CPUS]u32 = [_]u32{NO_VP} ** smp.MAX_CPUS;

// Named return type — the anonymous-struct-in-call-graph LLVM bitcode trap.
const CpuidRegs = struct { eax: u32, ebx: u32, ecx: u32, edx: u32 };

inline fn cpuid(leaf: u32, sub: u32) CpuidRegs {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (leaf),
          [_] "{ecx}" (sub),
    );
    return .{ .eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx };
}

/// Check the standard hypervisor-present bit (CPUID 1.ECX[31]). When this
/// is clear, the hypervisor leaves at 0x40000000+ are not architecturally
/// guaranteed to be readable — some real CPUs return junk for unknown
/// CPUID leaves. Skip detection entirely on bare metal.
fn hypervisorPresent() bool {
    return (cpuid(1, 0).ecx & (1 << 31)) != 0;
}

/// One-shot detection. Safe to call multiple times. Logs the signature
/// and the features we recognize. Call before `apic.init()` so timer
/// calibration can use Hyper-V frequency MSRs instead of the HPET gate.
pub fn detect() void {
    if (!hypervisorPresent()) {
        debug.klog("[hyperv] no hypervisor (CPUID 1.ECX bit 31 clear) — running on bare metal\n", .{});
        return;
    }

    const r = cpuid(HV_CPUID_VENDOR_AND_MAX, 0);
    var sig: [12]u8 = undefined;
    inline for (.{ r.ebx, r.ecx, r.edx }, 0..) |reg, i| {
        sig[i * 4 + 0] = @truncate(reg);
        sig[i * 4 + 1] = @truncate(reg >> 8);
        sig[i * 4 + 2] = @truncate(reg >> 16);
        sig[i * 4 + 3] = @truncate(reg >> 24);
    }

    debug.klog("[hyperv] cpuid 0x40000000: vendor=\"{s}\" max_leaf=0x{X}\n", .{ sig, r.eax });

    if (!std.mem.eql(u8, &sig, "Microsoft Hv")) {
        debug.klog("[hyperv] not Microsoft Hv — Hyper-V emulation disabled (try -cpu host,hv-passthrough)\n", .{});
        return;
    }
    available = true;

    if (r.eax < HV_CPUID_FEATURES) {
        debug.klog("[hyperv] features leaf 0x{X} not exposed (max_leaf=0x{X})\n", .{ HV_CPUID_FEATURES, r.eax });
        return;
    }

    const feat = cpuid(HV_CPUID_FEATURES, 0);
    has_frequency_msrs = (feat.eax & HV_FEATURE_FREQUENCY_MSRS) != 0;
    has_hypercall_msrs = (feat.eax & HV_FEATURE_HYPERCALL_MSR) != 0;
    has_vp_index = (feat.eax & HV_FEATURE_VP_INDEX_MSR) != 0;
    has_reset_msr = (feat.eax & HV_FEATURE_RESET_MSR) != 0;
    has_crash_msrs = (feat.edx & HV_FEATURE_CRASH_MSRS_EDX) != 0;
    debug.klog(
        "[hyperv] features.eax=0x{X} edx=0x{X} freq={s} hcall={s} vp_index={s} reset={s} crash={s}\n",
        .{
            feat.eax, feat.edx,
            if (has_frequency_msrs) "yes" else "no",
            if (has_hypercall_msrs) "yes" else "no",
            if (has_vp_index) "yes" else "no",
            if (has_reset_msr) "yes" else "no",
            if (has_crash_msrs) "yes" else "no",
        },
    );
}

pub fn isAvailable() bool {
    return available;
}

pub fn hasFrequencyMsrs() bool {
    return has_frequency_msrs;
}

/// Guest TSC frequency in Hz. Only valid when `hasFrequencyMsrs()` is true.
/// Reading it on a host that lacks the MSR will #GP.
pub fn tscFrequencyHz() u64 {
    return msr.read(HV_MSR_TSC_FREQUENCY);
}

/// LAPIC bus frequency in Hz (the rate the LAPIC counter decrements at,
/// before the divide-by-N stage in LAPIC_TIMER_DCR).
pub fn apicFrequencyHz() u64 {
    return msr.read(HV_MSR_APIC_FREQUENCY);
}

// --- Crash MSRs (TLFS § 12.7) ----------------------------------------

/// Surface a kernel panic on the host's Hyper-V crash channel. P0..P4 are
/// freeform context words; writing CRASH_CTL with the NOTIFY bit set tells
/// the host a crash has been published — on Windows this becomes a BugCheck
/// entry in Event Viewer (source: "Hyper-V-Hypervisor"). No-op when crash
/// MSRs aren't exposed (KVM-TCG, real hardware). Safe to call from @panic:
/// no allocations, no locks, just five wrmsrs.
pub fn writeCrash(p0: u64, p1: u64, p2: u64, p3: u64, p4: u64) void {
    if (!has_crash_msrs) return;
    msr.write(HV_MSR_CRASH_P0, p0);
    msr.write(HV_MSR_CRASH_P1, p1);
    msr.write(HV_MSR_CRASH_P2, p2);
    msr.write(HV_MSR_CRASH_P3, p3);
    msr.write(HV_MSR_CRASH_P4, p4);
    msr.write(HV_MSR_CRASH_CTL, HV_CRASH_CTL_NOTIFY);
}

// --- Hypercall page + flush hypercall --------------------------------

/// Pack up to 8 bytes of `msg` starting at `offset` into a u64 (LE),
/// zero-padded past the end of the message. Used by panic() to fit the
/// message into the crash MSR context words (P3 = offset 0, P4 = offset 8).
pub fn packMsg(msg: []const u8, offset: usize) u64 {
    var out: u64 = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        const src_i = offset + i;
        if (src_i >= msg.len) break;
        out |= @as(u64, msg[src_i]) << @intCast(i * 8);
    }
    return out;
}

/// Install the hypercall page + flush-input scratch frame. Call once
/// from BSP after PMM is up. Idempotent: subsequent calls are no-ops.
/// Quiet no-op if Hyper-V isn't present or doesn't expose hypercalls.
/// Off: Hyper-V's calls stay unused and KVM's own work (an A/B switch for
/// tlb.zig's paths; under KVM the two cannot both be had, see ownsVmcall).
pub const want_hypercalls = true;

pub fn enableHypercalls() void {
    if (!want_hypercalls or !available or !has_hypercall_msrs or hypercall_page != 0) return;

    const pmm = @import("../mm/pmm.zig");

    // GUEST_OS_ID — required write before HYPERCALL MSR (TLFS § 3.6).
    msr.write(HV_MSR_GUEST_OS_ID, GUEST_OS_ID);
    @atomicStore(bool, &guest_os_id_set, true, .release);

    // Allocate the thunk page. Physmap pages are mapped with NX clear
    // (boot.asm uses 0x183 = G|RW|PS|P, no bit 63) so calling into it
    // via paging.physToVirt(phys) is legal.
    const phys_call = pmm.allocFrame() orelse {
        debug.klog("[hyperv] enableHypercalls: PMM exhausted, hypercalls disabled\n", .{});
        return;
    };
    const call_va = phys_call.toVirt().raw();
    @memset(@as([*]u8, @ptrFromInt(call_va))[0..4096], 0);

    // Enable: write phys | bit 0. Host overlays the VMCALL/VMMCALL thunk
    // into the page; subsequent calls into call_va issue the hypercall.
    msr.write(HV_MSR_HYPERCALL, phys_call.raw() | HYPERCALL_ENABLE);
    hypercall_page_pa = phys_call.raw();
    hypercall_page = call_va;

    // The flush input frame, a slot per CPU (see FlushInput).
    const phys_in = pmm.allocFrame() orelse {
        debug.klog("[hyperv] enableHypercalls: PMM exhausted for input page\n", .{});
        return;
    };
    flush_input_va = phys_in.toVirt().raw();
    flush_input_pa = phys_in.raw();
    @memset(@as([*]u8, @ptrFromInt(flush_input_va))[0..4096], 0);

    debug.klog("[hyperv] hypercall page @ gpa=0x{X} input @ gpa=0x{X}\n", .{ phys_call.raw(), phys_in.raw() });
}

pub fn hasHypercalls() bool {
    return hypercall_page != 0;
}

/// GUEST_OS_ID is written: under KVM every VMCALL is a Hyper-V call from
/// then on, KVM's own included (kvm.zig).
var guest_os_id_set: bool = false;

pub fn ownsVmcall() bool {
    return @atomicLoad(bool, &guest_os_id_set, .acquire);
}

/// After S3. The wake is a reset of the partition with its RAM kept:
/// GUEST_OS_ID and HYPERCALL are zero again and the overlay is off the
/// page, while `hypercall_page` still says it is there — a call into it
/// then runs what lies under the overlay, not a hypercall. Same frame, same
/// order as enableHypercalls.
///
/// On the BSP, while it is the only CPU up: before anything can shoot down
/// a TLB through the page.
pub fn restoreAfterS3() void {
    if (hypercall_page == 0) return;
    const want = hypercall_page_pa | HYPERCALL_ENABLE;
    const found = msr.read(HV_MSR_HYPERCALL);
    if (found & (HYPERCALL_GPA_MASK | HYPERCALL_ENABLE) == want) return;
    msr.write(HV_MSR_GUEST_OS_ID, GUEST_OS_ID);
    msr.write(HV_MSR_HYPERCALL, want);
    if (msr.read(HV_MSR_HYPERCALL) & HYPERCALL_ENABLE == 0) {
        // No overlay, no hypercalls: flushAllProcessors answers false from
        // here on and the shootdown goes by IPI.
        hypercall_page = 0;
        debug.kwarn(@src(), "hyperv: the hypercall page did not come back after S3 (HYPERCALL was 0x{X}) — hypercalls off", .{found});
        return;
    }
    debug.klog("[hyperv] hypercall page re-enabled after S3 (HYPERCALL was 0x{X})\n", .{found});
}

/// Invoke a slow hypercall. RCX = call_code, RDX = input GPA, R8 = output
/// GPA. R9-R11 are clobbered per TLFS § 3.10. Returns HV_STATUS in the
/// low 16 bits of RAX (0 == success).
///
/// RCX/RDX/R8 are declared as OUTPUTS too (same-register in+out, the
/// pattern cpuid() above uses): the hypercall ABI makes them volatile —
/// the hypervisor may hand them back clobbered — so passing them as plain
/// inputs would promise LLVM they survive the call, a latent miscompile
/// the moment the optimizer reuses one afterwards. (Linux's
/// hv_do_hypercall marks them "+c"/"+d" for the same reason.)
inline fn hypercall(call_code: u64, input_gpa: u64, output_gpa: u64) u64 {
    var status: u64 = undefined;
    var rcx_out: u64 = undefined;
    var rdx_out: u64 = undefined;
    var r8_out: u64 = undefined;
    asm volatile ("callq *%[page]"
        : [_] "={rax}" (status),
          [_] "={rcx}" (rcx_out),
          [_] "={rdx}" (rdx_out),
          [_] "={r8}" (r8_out),
        : [_] "{rcx}" (call_code),
          [_] "{rdx}" (input_gpa),
          [_] "{r8}" (output_gpa),
          [page] "r" (hypercall_page),
        : .{ .r9 = true, .r10 = true, .r11 = true, .memory = true, .cc = true });
    return status;
}

/// cpu_state's `paravirt`, on each CPU: its VP index, which a flush's
/// processor mask is made of.
pub fn noteVpIndex(cpu: u8) void {
    if (!has_vp_index or cpu >= smp.MAX_CPUS) return;
    vp_index[cpu] = @truncate(msr.read(HV_MSR_VP_INDEX));
}

/// The processor mask for `cpus`; null when a VP index is unknown or past
/// the 64 one mask holds (the sparse "Ex" calls would take those).
fn vpMask(cpus: CpuSet) ?u64 {
    var mask: u64 = 0;
    var it = cpus.iterator();
    while (it.next()) |c| {
        const vp = vp_index[c];
        if (vp >= 64) return null;
        mask |= @as(u64, 1) << @intCast(vp);
    }
    return mask;
}

/// Flush the non-global entries of the address space rooted at `root` (CR3
/// without PCID bits; the PCIDs do not matter to the call) on `cpus`:
/// `pages` pages from `start`, or all of it (pages 0). `me` is the calling
/// CPU, interrupts off. False when the call is not there or failed: the
/// caller flushes by IPI.
pub fn flushSpace(me: u8, root: u64, cpus: CpuSet, start: u64, pages: u32) bool {
    if (hypercall_page == 0 or flush_input_va == 0 or me >= smp.MAX_CPUS) return false;
    if (pages > 4096) return false; // one list entry holds 4096 pages
    const off = @as(usize, me) * INPUT_SLOT;
    const inp: *FlushInput = @ptrFromInt(flush_input_va + off);
    inp.address_space = root & ~@as(u64, 0xFFF);
    if (vpMask(cpus)) |mask| {
        inp.flags = 0;
        inp.processor_mask = mask;
    } else {
        inp.flags = HV_FLUSH_ALL_PROCESSORS;
        inp.processor_mask = 0;
    }
    var status: u64 = undefined;
    if (pages == 0) {
        inp.flags |= HV_FLUSH_NON_GLOBAL_MAPPINGS_ONLY;
        status = hypercall(HV_CALL_FLUSH_VIRTUAL_ADDRESS_SPACE, flush_input_pa + off, 0);
    } else {
        inp.gva[0] = (start & ~@as(u64, 0xFFF)) | (pages - 1);
        const control = HV_CALL_FLUSH_VIRTUAL_ADDRESS_LIST | (@as(u64, 1) << HV_REP_COUNT_SHIFT);
        // A rep call may come back early, successful with fewer reps done
        // (bits 43:32); the one rep is then issued again.
        var tries: u32 = 0;
        while (true) : (tries += 1) {
            status = hypercall(control, flush_input_pa + off, 0);
            if (status & 0xFFFF != 0 or (status >> HV_REP_COUNT_SHIFT) & 0xFFF == 1) break;
            if (tries == 8) return false;
        }
    }
    return (status & 0xFFFF) == 0;
}

// --- Reset MSR --------------------------------------------------------

/// Trigger a clean hypervisor-mediated reboot. Per TLFS § 3.5 the write
/// is synchronous: we don't return if the MSR is honored. Returns false
/// when the MSR isn't available so the caller can fall back to ACPI /
/// PCI 0xCF9 / 8042 KBD pulse.
pub fn tryReset() bool {
    if (!has_reset_msr) return false;
    msr.write(HV_MSR_RESET, 1);
    // Reaching this line at all means the host ignored the write (an
    // honored reset never returns) — report failure so the caller's
    // fallback chain (ACPI / 0xCF9 / 8042) keeps going.
    return false;
}
