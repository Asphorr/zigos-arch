//! HID report descriptors, read for one thing: where a pointing device keeps
//! its buttons, X, Y and wheel.
//!
//! A boot-protocol keyboard or mouse has a report of a fixed shape. Every
//! other HID interface says in its report descriptor what its bytes mean, and
//! most of them are not pointers at all: volume keys, a power button, a
//! vendor's own channel. findPointer() answers null for those.
//!
//! Pure: no MMIO, no allocation, nothing of the kernel's.

/// A number inside a report.
pub const Field = struct {
    bit: u16 = 0,
    size: u8 = 0, // 0 = the device has no such field
    min: i32 = 0,
    max: i32 = 0,

    /// The field's value, or null if the report ends before it does.
    fn read(self: Field, report: []const volatile u8) ?i32 {
        if (self.size == 0 or @as(usize, self.bit) + self.size > report.len * 8) return null;
        var v: u32 = 0;
        for (0..self.size) |i| {
            const at = @as(usize, self.bit) + i;
            const one: u32 = (report[at / 8] >> @intCast(at % 8)) & 1;
            v |= one << @intCast(i);
        }
        if (self.min < 0 and self.size < 32 and v >> @intCast(self.size - 1) != 0) {
            v |= ~@as(u32, 0) << @intCast(self.size);
        }
        return @bitCast(v);
    }
};

pub const Sample = struct { buttons: u8, x: i32, y: i32, wheel: i32 };

pub const Pointer = struct {
    report_id: u8 = 0, // 0 = the reports carry no ID byte
    absolute: bool = false,
    buttons: Field = .{}, // up to three one-bit buttons in a row
    x: Field = .{},
    y: Field = .{},
    wheel: Field = .{},

    /// What `report` says, or null when it is some other report of the same
    /// interface or too short to hold X and Y.
    pub fn decode(self: *const Pointer, report: []const volatile u8) ?Sample {
        if (self.report_id != 0 and (report.len == 0 or report[0] != self.report_id)) return null;
        return .{
            .x = self.x.read(report) orelse return null,
            .y = self.y.read(report) orelse return null,
            .buttons = @intCast(self.buttons.read(report) orelse 0),
            .wheel = self.wheel.read(report) orelse 0,
        };
    }
};

// Usages, page in the high half.
const POINTER = 0x0001_0001;
const MOUSE = 0x0001_0002;
const X = 0x0001_0030;
const Y = 0x0001_0031;
const WHEEL = 0x0001_0038;
const BUTTON_1 = 0x0009_0001;
const BUTTON_3 = 0x0009_0003;

/// Item state that lives until it is changed, and that Push/Pop save.
const Global = struct {
    page: u32 = 0,
    min: i32 = 0,
    max: i32 = 0,
    size: u32 = 0,
    count: u32 = 0,
    report_id: u8 = 0,
};

/// The first mouse or pointer collection of a report descriptor. A joystick
/// has X and Y as well, so the collection's own usage decides, not the axes.
pub fn findPointer(desc: []const u8) ?Pointer {
    var g: Global = .{};
    var saved: [4]Global = undefined;
    var nsaved: usize = 0;
    // Local state: gone after every main item.
    var usages: [16]u32 = undefined;
    var nusages: usize = 0;
    var usage_min: u32 = 0;
    var usage_max: u32 = 0;

    var depth: u32 = 0;
    var is_pointer = false; // inside a mouse or pointer application collection
    var bit: u32 = 0; // where the next field of the current report starts
    var found: Pointer = .{};

    var at: usize = 0;
    while (at < desc.len) {
        const prefix = desc[at];
        if (prefix == 0xFE) { // long item: nothing standard uses one
            if (at + 1 >= desc.len) break;
            at += 3 + @as(usize, desc[at + 1]);
            continue;
        }
        const len: usize = switch (prefix & 3) {
            3 => 4,
            else => |n| n,
        };
        if (at + 1 + len > desc.len) break;
        var raw: u32 = 0;
        for (desc[at + 1 ..][0..len], 0..) |b, i| raw |= @as(u32, b) << @intCast(i * 8);
        const signed: i32 = switch (len) {
            1 => @as(i8, @bitCast(@as(u8, @truncate(raw)))),
            2 => @as(i16, @bitCast(@as(u16, @truncate(raw)))),
            else => @bitCast(raw),
        };
        at += 1 + len;

        switch (prefix & 0xFC) {
            // --- global items ---
            0x04 => g.page = raw & 0xFFFF,
            0x14 => g.min = signed,
            0x24 => g.max = signed,
            0x74 => g.size = raw,
            0x94 => g.count = raw,
            0x84 => {
                // Fields of two reports never make one pointer.
                if (complete(&found)) return found;
                found = .{};
                g.report_id = @truncate(raw);
                bit = 8;
            },
            0xA4 => {
                if (nsaved == saved.len) return null;
                saved[nsaved] = g;
                nsaved += 1;
            },
            0xB4 => {
                if (nsaved == 0) return null;
                nsaved -= 1;
                g = saved[nsaved];
            },
            // --- local items ---
            0x08 => if (nusages < usages.len) {
                usages[nusages] = withPage(raw, len, g.page);
                nusages += 1;
            },
            0x18 => usage_min = withPage(raw, len, g.page),
            0x28 => usage_max = withPage(raw, len, g.page),
            // --- main items ---
            0xA0 => {
                if (depth == 0) {
                    const usage = if (nusages != 0) usages[0] else usage_min;
                    is_pointer = raw == 1 and (usage == MOUSE or usage == POINTER);
                }
                depth += 1;
                nusages = 0;
                usage_min = 0;
                usage_max = 0;
            },
            0xC0 => {
                depth -|= 1;
                if (depth == 0) {
                    if (complete(&found)) return found;
                    found = .{};
                    is_pointer = false;
                }
            },
            0x80 => {
                const constant = raw & 1 != 0;
                const variable = raw & 2 != 0;
                if (g.size > 256 or g.count > 4096) return null;
                if (is_pointer and variable and !constant and g.size <= 32) {
                    for (0..g.count) |i| {
                        const usage = if (nusages != 0)
                            usages[@min(i, nusages - 1)]
                        else
                            @min(usage_min +| @as(u32, @intCast(i)), usage_max);
                        const pos = bit + @as(u32, @intCast(i)) * g.size;
                        if (pos > 0xFFFF) return null;
                        note(&found, usage, &g, @intCast(pos), raw & 4 == 0);
                    }
                }
                bit += g.size * g.count;
                if (bit > 0xFFFF) return null;
                nusages = 0;
                usage_min = 0;
                usage_max = 0;
            },
            0x90, 0xB0 => { // output and feature reports are laid out apart
                nusages = 0;
                usage_min = 0;
                usage_max = 0;
            },
            else => {},
        }
    }
    return if (complete(&found)) found else null;
}

fn withPage(raw: u32, len: usize, page: u32) u32 {
    return if (len == 4) raw else page << 16 | raw;
}

fn complete(p: *const Pointer) bool {
    return p.x.size != 0 and p.y.size != 0;
}

fn note(p: *Pointer, usage: u32, g: *const Global, bit: u16, absolute: bool) void {
    var field: Field = .{ .bit = bit, .size = @intCast(g.size), .min = g.min, .max = g.max };
    // "25 FF" is meant as 255 by a good many devices, and reads as -1.
    if (field.max < field.min and field.size < 32) field.max = @intCast((@as(u32, 1) << @intCast(field.size)) - 1);
    switch (usage) {
        X => {
            p.x = field;
            p.absolute = absolute;
            p.report_id = g.report_id;
        },
        Y => p.y = field,
        WHEEL => p.wheel = field,
        BUTTON_1...BUTTON_3 => if (field.size == 1) {
            const n: u8 = @intCast(usage - BUTTON_1);
            if (n == 0) {
                p.buttons = .{ .bit = bit, .size = 1 };
            } else if (p.buttons.size == n and p.buttons.bit + n == bit) {
                p.buttons.size = n + 1;
            }
        },
        else => {},
    }
}
