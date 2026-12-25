//! QEMU's fw_cfg: what the machine's command line has for the loader.
//!
//! `-fw_cfg name=opt/zigos/cmdline,string=...` is the kernel command line for
//! one run of the machine. It stands in for the one kept in NVRAM, and with
//! `boot_mode=N` in it the menu does not come up: that is how the test scripts
//! start one kernel in any of its modes.

const std = @import("std");

pub const CMDLINE = "opt/zigos/cmdline";

const SELECT: u16 = 0x510;
const DATA: u16 = 0x511;
const KEY_SIGNATURE: u16 = 0x0000;
const KEY_DIRECTORY: u16 = 0x0019;

/// The file `name` into `buf`, cut to its size; null outside QEMU and when
/// there is no such file.
pub fn read(name: []const u8, buf: []u8) ?usize {
    // The ports are QEMU's. A real machine may have anything there.
    if (!underHypervisor()) return null;
    var signature: [4]u8 = undefined;
    select(KEY_SIGNATURE);
    receive(&signature);
    if (!std.mem.eql(u8, &signature, "QEMU")) return null;

    select(KEY_DIRECTORY);
    var count: [4]u8 = undefined;
    receive(&count);
    // size u32, key u16, reserved u16, name — big-endian, one after another.
    var left = @min(std.mem.readInt(u32, &count, .big), 1024);
    while (left != 0) : (left -= 1) {
        var entry: [64]u8 = undefined;
        receive(&entry);
        if (!std.mem.eql(u8, std.mem.sliceTo(entry[8..], 0), name)) continue;
        const n = @min(std.mem.readInt(u32, entry[0..4], .big), buf.len);
        select(std.mem.readInt(u16, entry[4..6], .big));
        receive(buf[0..n]);
        return n;
    }
    return null;
}

fn underHypervisor() bool {
    var ecx: u32 = undefined;
    asm volatile ("cpuid"
        : [ecx] "={ecx}" (ecx),
        : [leaf] "{eax}" (@as(u32, 1)),
          [sub] "{ecx}" (@as(u32, 0)),
        : .{ .eax = true, .ebx = true, .edx = true });
    return ecx & (1 << 31) != 0;
}

fn select(key: u16) void {
    asm volatile ("outw %[key], %[port]"
        :
        : [key] "{ax}" (key),
          [port] "{dx}" (SELECT),
    );
}

/// The next bytes of the selected item. A string instruction: one exit to
/// the hypervisor for the lot, not one per byte.
fn receive(buf: []u8) void {
    asm volatile ("cld; rep insb"
        :
        : [to] "{rdi}" (buf.ptr),
          [n] "{rcx}" (buf.len),
          [port] "{dx}" (DATA),
        : .{ .rdi = true, .rcx = true, .memory = true, .cc = true });
}
