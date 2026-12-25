//! The mixer against a device that writes down what it is given. See README.md.

const std = @import("std");
const mixer = @import("driver/sound/mixer.zig");
const Frame = mixer.Frame;

var heard: [200_000]Frame = undefined;
var got: usize = 0;
/// Frames the device holds, and the most it takes at once.
var holding: u32 = 0;
var bite: u32 = mixer.CHUNK;

fn queued() u32 {
    return holding;
}

fn submit(frames: []const Frame) u32 {
    const n = @min(frames.len, bite);
    @memcpy(heard[got..][0..n], frames[0..n]);
    got += n;
    holding += @intCast(n);
    return @intCast(n);
}

/// A tick later: the device has played `frames` of what it holds.
fn play(frames: u32) void {
    holding -|= frames;
    mixer.tick();
}

fn drain() void {
    while (mixer.isBusy()) play(220);
}

fn reset() !void {
    if (!mixer.isReady()) try std.testing.expect(mixer.init(.{ .queued = queued, .submit = submit }));
    drain();
    got = 0;
    bite = mixer.CHUNK;
}

var filled: [20_000]Frame = undefined;

/// `n` frames of the same; good until the next call.
fn constant(n: usize, l: i16, r: i16) []const Frame {
    for (filled[0..n]) |*f| f.* = .{ .left = l, .right = r };
    return filled[0..n];
}

test "two programs are added, a loud sum is cut off" {
    try reset();
    bite = 0; // both are there before the device takes anything
    try std.testing.expectEqual(1000, mixer.write(10, constant(1000, 100, -7)));
    try std.testing.expectEqual(500, mixer.write(11, constant(500, 32767, -32768)));
    bite = mixer.CHUNK;
    drain();
    try std.testing.expectEqual(1000, got);
    for (heard[0..500]) |f| try std.testing.expectEqual(Frame{ .left = 32767, .right = -32768 }, f);
    for (heard[500..1000]) |f| try std.testing.expectEqual(Frame{ .left = 100, .right = -7 }, f);
}

test "every frame comes out once and in order, whatever the device takes" {
    for ([_]u32{ 1, 7, 100, 255, 256 }) |b| {
        try reset();
        bite = b;
        var next: u16 = 0;
        var rounds: u32 = 0;
        while (next < 30_000) : (rounds += 1) {
            var piece: [333]Frame = undefined;
            const want = @min(piece.len, 30_000 - next);
            for (piece[0..want], 0..) |*f, i| f.* = .{ .left = @intCast(next + i), .right = 1 };
            next += @intCast(mixer.write(3, piece[0..want]));
            play(220);
            try std.testing.expect(rounds < 100_000);
        }
        drain();
        try std.testing.expectEqual(30_000, got);
        for (heard[0..got], 0..) |f, i| try std.testing.expectEqual(@as(i16, @intCast(i)), f.left);
    }
}

test "a program is held to its ring, and voices are given back" {
    try reset();
    const lot = constant(20_000, 1, 1);
    const first = mixer.write(5, lot);
    try std.testing.expect(first < 10_000);
    // The device is full and the ring too: room comes only with time.
    try std.testing.expect(mixer.write(5, lot) + mixer.write(5, lot) < 5000);
    try std.testing.expectEqual(0, mixer.write(5, lot));
    play(220);
    try std.testing.expectEqual(220, mixer.write(5, lot));
    drain();
    // More programs than voices, one after another.
    for (20..60) |owner| {
        try std.testing.expectEqual(10, mixer.write(@intCast(owner), constant(10, 1, 1)));
        drain();
    }
}

test "an effect has the length and the pitch of its notes" {
    try reset();
    mixer.play(&.{ .{ .hz = 500, .ms = 200 }, .{ .hz = 0, .ms = 100 }, .{ .hz = 900, .ms = 100, .square = true } });
    drain();
    try std.testing.expectEqual(mixer.RATE * 4 / 10, got);
    var crossings: u32 = 0;
    const tone = heard[0 .. mixer.RATE / 5];
    for (tone[0 .. tone.len - 1], tone[1..]) |a, b| {
        if (a.left < 0 and b.left >= 0) crossings += 1;
    }
    try std.testing.expect(crossings >= 98 and crossings <= 101);
    for (heard[mixer.RATE / 5 .. mixer.RATE * 3 / 10]) |f| try std.testing.expectEqual(Frame{}, f);
    // It swells and fades: no step a loudspeaker would click at.
    try std.testing.expect(@abs(@as(i32, heard[0].left)) < 200 and @abs(@as(i32, heard[got - 1].left)) < 200);
    var peak: u32 = 0;
    for (tone) |f| peak = @max(peak, @abs(@as(i32, f.left)));
    try std.testing.expect(peak > 5800 and peak <= 6000);
}

test "an effect sounds over a program" {
    try reset();
    bite = 0;
    _ = mixer.write(9, constant(2000, 1000, 1000));
    mixer.play(&.{.{ .hz = 700, .ms = 50, .level = 4000 }});
    bite = mixer.CHUNK;
    drain();
    try std.testing.expectEqual(2000, got);
    var above: u32 = 0;
    for (heard[0..mixer.RATE / 20]) |f| above += @intFromBool(f.left > 3000);
    try std.testing.expect(above > 200);
    for (heard[mixer.RATE / 20 .. 2000]) |f| try std.testing.expectEqual(@as(i16, 1000), f.left);
}

test "a melody and a program that end together, end together" {
    try reset();
    bite = 0;
    _ = mixer.write(9, constant(100, 500, 500));
    mixer.play(&.{.{ .hz = 700, .ms = 5 }}); // 110 frames
    bite = mixer.CHUNK;
    drain();
    try std.testing.expectEqual(110, got);
}
