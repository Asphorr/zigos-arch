//! Formatted text for the kernel's log, without a formatter per call.
//!
//! std.fmt compiles a formatter of its own for every format string. A kernel
//! with 2700 log lines had 10500 of those functions, for the serial port and
//! again for the screen: nearly half of all the code LLVM was given, and most
//! of what a kernel build waited for.
//!
//! Here a format string becomes a table at compile time (`Plan`), and one
//! function (`render`) prints any of them. What is compiled per call is the
//! call; putting the arguments into the array `render` reads takes a function
//! per list of argument types (`send`). The syntax and the output are
//! std.fmt's: its parser reads the placeholders, its Writer prints the values,
//! and tools/logfmt-test compares the two. What the table has no word for
//! (floats, structs, optionals) goes through a small function per type.
//!
//! A sink takes a table and its values: see serial.printv, vga.printv.

const std = @import("std");
const Writer = std.Io.Writer;

/// An argument as `render` takes it. What the words hold is up to the
/// piece's kind: a number, a slice's address and length, or the address of
/// the argument itself.
pub const Val = extern struct { a: u64, b: u64 };

const Kind = enum(u8) {
    /// Text only: the end of the format.
    none,
    unsigned,
    signed,
    string,
    char,
    err,
    /// `custom` prints it from its address.
    custom,
};

pub const Piece = struct {
    /// The text in front of the value.
    text: []const u8,
    kind: Kind = .none,
    base: u8 = 10,
    case: std.fmt.Case = .lower,
    options: std.fmt.Options = .{},
    custom: ?*const fn (w: *Writer, arg: *const anyopaque) Writer.Error!void = null,
};

/// Print `table` with its values into `w`.
pub fn render(w: *Writer, table: []const Piece, vals: []const Val) Writer.Error!void {
    for (table, 0..) |*p, i| {
        if (p.text.len != 0) try w.writeAll(p.text);
        if (p.kind == .none) continue;
        const v = vals[i];
        switch (p.kind) {
            .none => unreachable,
            .unsigned => try w.printInt(v.a, p.base, p.case, p.options),
            .signed => try w.printInt(@as(i64, @bitCast(v.a)), p.base, p.case, p.options),
            .string => {
                const s: []const u8 = if (v.b == 0) "" else @as([*]const u8, @ptrFromInt(v.a))[0..v.b];
                try w.alignBufferOptions(s, p.options);
            },
            .char => try w.printAsciiChar(@truncate(v.a), p.options),
            .err => {
                try w.writeAll("error.");
                try w.writeAll(@errorName(@errorFromInt(@as(std.meta.Int(.unsigned, @bitSizeOf(anyerror)), @intCast(v.a)))));
            },
            .custom => try p.custom.?(w, @ptrFromInt(v.a)),
        }
    }
}

/// `render` into a buffer. Too small a buffer holds the text's beginning.
pub const Rendered = struct { text: []u8, whole: bool };

pub noinline fn renderInto(buf: []u8, table: []const Piece, vals: []const Val) Rendered {
    var w: Writer = .fixed(buf);
    const whole = if (render(&w, table, vals)) |_| true else |_| false;
    return .{ .text = w.buffered(), .whole = whole };
}

/// Hand `format` and `args` to `sink`.
pub inline fn to(comptime sink: fn ([]const Piece, []const Val) void, comptime format: []const u8, args: anytype) void {
    const plan = Plan(format, @TypeOf(args));
    if (plan.count == 0) return sink(plan.table, &.{});
    send(sink, plan.count, plan.slots, plan.table, args);
}

noinline fn send(comptime sink: fn ([]const Piece, []const Val) void, comptime n: usize, comptime slots: [n]Slot, table: []const Piece, args: anytype) void {
    var vals: [n]Val = undefined;
    pack(n, slots, &vals, &args);
    sink(table, &vals);
}

/// std.fmt.bufPrint, the same result by way of `render`.
pub inline fn bufPrint(buf: []u8, comptime format: []const u8, args: anytype) std.fmt.BufPrintError![]u8 {
    const r = print(buf, format, args);
    return if (r.whole) r.text else error.NoSpaceLeft;
}

/// `bufPrint` that keeps the beginning of a text too long for `buf`.
pub inline fn print(buf: []u8, comptime format: []const u8, args: anytype) Rendered {
    const plan = Plan(format, @TypeOf(args));
    if (plan.count == 0) return renderInto(buf, plan.table, &.{});
    return printPacked(plan.count, plan.slots, buf, plan.table, args);
}

noinline fn printPacked(comptime n: usize, comptime slots: [n]Slot, buf: []u8, table: []const Piece, args: anytype) Rendered {
    var vals: [n]Val = undefined;
    pack(n, slots, &vals, &args);
    return renderInto(buf, table, &vals);
}

/// Where a placeholder's value comes from. Two calls whose argument types
/// and slots agree share their packing, whatever their texts say.
const Slot = struct { field: u8, how: How };
const How = enum { number, char, string, err, address, known };

/// The values may point into `args`, which has to outlive them.
inline fn pack(comptime n: usize, comptime slots: [n]Slot, vals: *[n]Val, args: anytype) void {
    const arg_fields = @typeInfo(@TypeOf(args.*)).@"struct".fields;
    inline for (slots, vals) |slot, *v| {
        const arg = &@field(args, arg_fields[slot.field].name);
        switch (slot.how) {
            .number => v.a = word(arg.*),
            .char => v.a = @as(u8, arg.*),
            .err => v.a = @intFromError(@as(anyerror, arg.*)),
            .string => {
                const s = text(arg);
                v.a = @intFromPtr(s.ptr);
                v.b = s.len;
            },
            .address => v.a = @intFromPtr(arg),
            // Its printer has the value; the address only must not be null.
            .known => v.a = 1,
        }
    }
}

/// A number or an enum's value, widened to 64 bits the way its sign asks.
inline fn word(value: anytype) u64 {
    const n = if (@typeInfo(@TypeOf(value)) == .@"enum") @intFromEnum(value) else value;
    const signed = switch (@typeInfo(@TypeOf(n))) {
        .int => |info| info.signedness == .signed,
        .comptime_int => n < 0,
        else => comptime unreachable,
    };
    return if (signed) @bitCast(@as(i64, n)) else n;
}

inline fn text(ptr: anytype) []const u8 {
    const T = @TypeOf(ptr.*);
    return switch (@typeInfo(T)) {
        .bool => if (ptr.*) "true" else "false",
        .error_set => @errorName(ptr.*),
        .@"enum", .@"union" => @tagName(ptr.*),
        .array => ptr,
        .pointer => |info| switch (info.size) {
            .one, .slice => ptr.*,
            .many, .c => std.mem.span(ptr.*),
        },
        else => comptime unreachable,
    };
}

/// `format` read once: its table, and a slot per placeholder.
fn Plan(comptime format: []const u8, comptime Args: type) type {
    @setEvalBranchQuota(2000 + format.len * 1000);
    const arg_fields = @typeInfo(Args).@"struct".fields;
    var state: std.fmt.ArgState = .{ .args_len = arg_fields.len };
    var list: []const Piece = &.{};
    var from: []const Slot = &.{};
    var lit: []const u8 = "";
    var i: usize = 0;
    while (true) {
        const start = i;
        while (i < format.len and format[i] != '{' and format[i] != '}') i += 1;
        if (i + 1 < format.len and format[i + 1] == format[i]) {
            // {{ and }} stand for one brace.
            lit = lit ++ format[start .. i + 1];
            i += 2;
            continue;
        }
        lit = lit ++ format[start..i];
        if (i >= format.len) break;
        if (format[i] == '}') @compileError("missing opening { in '" ++ format ++ "'");
        const inner = i + 1;
        while (i < format.len and format[i] != '}') i += 1;
        if (i >= format.len) @compileError("missing closing } in '" ++ format ++ "'");
        const spec_text = format[inner..i].*;
        i += 1;

        const spec = std.fmt.Placeholder.parse(&spec_text);
        const at = state.nextArg(switch (spec.arg) {
            .none => null,
            .number => |n| n,
            .named => |n| std.meta.fieldIndex(Args, n) orelse @compileError("no argument with name '" ++ n ++ "'"),
        }) orelse @compileError("too few arguments for '" ++ format ++ "'");
        const f = arg_fields[at];
        var piece = pieceOf(spec.specifier_arg, .{
            .fill = spec.fill,
            .alignment = spec.alignment,
            .width = fixedNumber(spec.width),
            .precision = fixedNumber(spec.precision),
        }, f);
        piece.text = constText(lit);
        lit = "";
        list = list ++ .{piece};
        from = from ++ .{Slot{ .field = at, .how = switch (piece.kind) {
            .none => unreachable,
            .unsigned, .signed => .number,
            .char => .char,
            .string => .string,
            .err => .err,
            .custom => if (f.is_comptime) .known else .address,
        } }};
    }
    if (state.hasUnusedArgs()) @compileError("unused argument in '" ++ format ++ "'");
    const n = list.len;
    if (lit.len != 0) list = list ++ .{Piece{ .text = constText(lit) }};
    const final = list[0..list.len].*;
    const final_from = from[0..n].*;
    return struct {
        const count = n;
        const table: []const Piece = &final;
        const slots: [n]Slot = final_from;
    };
}

fn constText(comptime s: []const u8) []const u8 {
    const copy = s[0..s.len].*;
    return &copy;
}

fn fixedNumber(comptime s: std.fmt.Specifier) ?usize {
    return switch (s) {
        .none => null,
        .number => |n| n,
        .named => @compileError("a width taken from an argument: use std.fmt"),
    };
}

/// How an argument of `field`'s type prints under the specifier `spec`.
fn pieceOf(comptime spec: []const u8, comptime options: std.fmt.Options, comptime field: std.builtin.Type.StructField) Piece {
    const T = field.type;
    const plain = spec.len == 0 or std.mem.eql(u8, spec, "any");
    const letter: u8 = if (spec.len == 1) spec[0] else 0;
    var p: Piece = .{ .text = "", .options = options };

    const base: ?u8 = if (plain) 10 else switch (letter) {
        'd' => 10,
        'x', 'X' => 16,
        'o' => 8,
        'b' => 2,
        else => null,
    };
    if (base) |b| if (numberKind(field, plain)) |kind| {
        p.kind = kind;
        p.base = b;
        p.case = if (letter == 'X') .upper else .lower;
        return p;
    };
    const as_text = switch (@typeInfo(T)) {
        .bool => plain,
        .error_set, .@"enum", .@"union" => letter == 't',
        .array, .pointer => letter == 's',
        else => false,
    };
    if (as_text) {
        p.kind = .string;
        return p;
    }
    if (letter == 'c') {
        p.kind = .char;
        return p;
    }
    if (plain and @typeInfo(T) == .error_set) {
        p.kind = .err;
        return p;
    }
    p.kind = .custom;
    p.custom = if (field.is_comptime) &struct {
        fn print(w: *Writer, _: *const anyopaque) Writer.Error!void {
            return w.printValue(spec, options, field.defaultValue().?, std.options.fmt_max_depth);
        }
    }.print else &struct {
        fn print(w: *Writer, arg: *const anyopaque) Writer.Error!void {
            const value: *const T = @ptrCast(@alignCast(arg));
            return w.printValue(spec, options, value.*, std.options.fmt_max_depth);
        }
    }.print;
    return p;
}

/// Null for what is not a number of at most 64 bits. An enum counts as its
/// value, but only when a base was asked for.
fn numberKind(comptime field: std.builtin.Type.StructField, comptime plain: bool) ?Kind {
    const Int = switch (@typeInfo(field.type)) {
        .@"enum" => |info| if (plain) return null else info.tag_type,
        else => field.type,
    };
    switch (@typeInfo(Int)) {
        .int => |info| {
            if (info.bits > 64) return null;
            return if (info.signedness == .signed) .signed else .unsigned;
        },
        .comptime_int => {
            const value = field.defaultValue().?;
            if (value >= 0) return if (value <= std.math.maxInt(u64)) .unsigned else null;
            return if (value >= std.math.minInt(i64)) .signed else null;
        },
        else => return null,
    }
}
