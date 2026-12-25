//! logfmt against std.fmt: the same text for every specifier the kernel
//! uses, in a buffer of any size down to none. See README.md.

const std = @import("std");
const logfmt = @import("logfmt");

/// Both formatters, for a buffer that fits and for each one too small.
fn same(comptime format: []const u8, args: anytype) !void {
    var want_buf: [512]u8 = undefined;
    var got_buf: [512]u8 = undefined;
    const whole = try std.fmt.bufPrint(&want_buf, format, args);
    var room: usize = 0;
    while (room <= whole.len) : (room += 1) {
        var got_small: [512]u8 = @splat('#');
        const got = logfmt.bufPrint(got_small[0..room], format, args);
        if (room < whole.len) {
            try std.testing.expectError(error.NoSpaceLeft, got);
            // What fitted is the text's beginning, as std's writer leaves it.
            var w: std.Io.Writer = .fixed(got_buf[0..room]);
            w.print(format, args) catch {};
            const r = logfmt.print(got_small[0..room], format, args);
            try std.testing.expect(!r.whole);
            try std.testing.expectEqualStrings(w.buffered(), r.text);
        } else try std.testing.expectEqualStrings(whole, try got);
        // Nothing past the end of the room given.
        for (got_small[room..]) |c| try std.testing.expectEqual('#', c);
    }
}

const Color = enum(u8) { red = 3, green, blue = 200 };
const Open = enum(i16) { low = -7, _ };
const Point = struct { x: i32, y: ?u8 };
const Shaped = struct {
    n: u32,
    pub fn format(s: Shaped, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("<{d}>", .{s.n});
    }
};
const Failure = error{ BadCrc, Timeout };

test "text and braces" {
    try same("", .{});
    try same("plain\n", .{});
    try same("{{}} a {{b}} {{{d}}}", .{@as(u32, 7)});
    try same("{d}{d}", .{ @as(u8, 1), @as(u8, 2) });
}

test "integers of every width, sign and base" {
    inline for (.{ u1, u3, u8, u12, u16, u32, u48, u64, usize, i2, i8, i16, i32, i64, isize }) |T| {
        for ([_]T{ 0, 1, std.math.maxInt(T), std.math.minInt(T), std.math.maxInt(T) / 2 }) |v| {
            try same("{d} {} {any}", .{ v, v, v });
            try same("{x} {X} {o} {b}", .{ v, v, v, v });
            try same("[{d:>6}] [{d:<6}] [{d:^7}] [{d:0>4}] [{d:_^9}]", .{ v, v, v, v, v });
            try same("0x{X:0>16} {x:0>8} {X:0>2} {d:03}", .{ v, v, v, v });
        }
    }
}

test "integers known at compile time" {
    try same("{d} {d} {x} {X:0>4} {}", .{ 5, -5, 255, 0xAB, 0 });
    try same("{d} {d}", .{ std.math.maxInt(u64), std.math.minInt(i64) });
}

test "integers wider than a word" {
    try same("{d} {x}", .{ @as(u128, 1) << 100, @as(i128, -1) << 90 });
    try same("{d}", .{(1 << 80) + 1});
}

test "strings, in every type that holds one" {
    const s: []const u8 = "slice";
    var array = "array".*;
    const z: [:0]const u8 = "zero";
    const many: [*:0]const u8 = "many";
    const c: [*c]const u8 = "c";
    try same("{s}|{s}|{s}|{s}|{s}|{s}|{s}", .{ s, &array, array, z, many, c, "literal" });
    try same("{s:>8}|{s:<8}|{s:^8}|{s:*^9}|{s:<2}", .{ s, s, s, s, s });
    try same("{s}|{s:<3}|", .{ s[0..0], "" });
    const mutable: []u8 = &array;
    try same("{s}", .{mutable});
}

test "characters" {
    try same("{c}{c}{c:>3}", .{ @as(u8, 'a'), 'b', @as(u8, 'c') });
    try same("{u}", .{@as(u21, 0x2713)});
}

test "bools, enums, errors" {
    var t = true;
    _ = &t;
    try same("{} {any} {}", .{ t, !t, true });
    try same("{:>6}", .{t});
    const color: Color = .blue;
    try same("{t} {s} {d} {x} {any} {}", .{ color, @tagName(color), color, color, color, color });
    const open: Open = @enumFromInt(55);
    try same("{any} {any} {d}", .{ open, Open.low, Open.low });
    const e: Failure = error.BadCrc;
    const any: anyerror = error.Timeout;
    try same("{t} {any} {} {s} {}", .{ e, e, any, @errorName(any), error.Unknown });
}

test "what goes by its address" {
    const n: ?u32 = null;
    const some: ?u32 = 12;
    try same("{?d} {?d} {any}", .{ n, some, some });
    try same("{any}", .{Point{ .x = -4, .y = 9 }});
    try same("{f}|{f}", .{ Shaped{ .n = 3 }, Shaped{ .n = 4 } });
    try same("{d:.2} {d}", .{ @as(f64, 3.14159), @as(f32, 0.5) });
    try same("{d:.1}", .{2.25});
    try same("{x}", .{"\x01\xfe"});
    const bytes = [_]u8{ 1, 2, 3 };
    try same("{any} {any}", .{ bytes, @as([]const u8, &bytes) });
    const p: *const u32 = @ptrFromInt(0xFFFF_8000_0000_1000);
    try same("{*} {any}", .{ p, p });
}

test "arguments by position and by name" {
    try same("{1d} {0s} {1x}", .{ "a", @as(u32, 31) });
    try same("{[size]d} at {[at]x}", .{ .at = @as(u64, 0x1000), .size = @as(usize, 64) });
}

test "a line as the kernel writes them" {
    const rip: u64 = 0xFFFF_FFFF_8012_3456;
    try same("  RAX={X:0>16} RBX={X:0>16}\n", .{ rip, @as(u64, 0) });
    try same("  \u{251C}\u{2500} {s:<42}[ \u{2713} ]", .{"Physical memory manager"});
    try same("[nvme] {s} qid={d} cid={d} lba={d}+{d} status=0x{x:0>4}\n", .{ "read", @as(u16, 1), @as(u16, 77), rip, @as(u32, 8), @as(u16, 0x281) });
}
