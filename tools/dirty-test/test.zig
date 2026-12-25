//! What dirty.zig hands to the screen, against what was marked. See README.md.

const std = @import("std");
const gfx = @import("gfx.zig");
const dirty = @import("desktop/dirty.zig");

const FRAMES = 1500;
var covered: [2560 * 1920]u8 = undefined;

/// Random frames on a `w`×`h` screen; how many of them had to be full.
fn frames(w: u32, h: u32) !u32 {
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    gfx.screen_w = w;
    gfx.screen_h = h;
    var full: u32 = 0;
    for (0..FRAMES) |_| {
        dirty.reset();
        var marked: [6][4]u32 = undefined;
        const n = r.intRangeAtMost(usize, 1, marked.len);
        for (marked[0..n]) |*m| {
            m.* = .{ r.uintLessThan(u32, w), r.uintLessThan(u32, h), r.intRangeAtMost(u32, 1, 500), r.intRangeAtMost(u32, 1, 300) };
            dirty.add(m[0], m[1], m[2], m[3]);
        }
        const count = dirty.rectCount();
        if (dirty.isFull()) {
            full += 1;
            continue;
        }
        const screen = covered[0 .. w * h];
        @memset(screen, 0);
        for (0..count) |i| {
            const q = dirty.getRect(@intCast(i));
            try std.testing.expect(q[0] + q[2] <= w and q[1] + q[3] <= h);
            for (q[1]..q[1] + q[3]) |y| {
                for (screen[y * w + q[0] ..][0..q[2]]) |*p| p.* += 1;
            }
        }
        try std.testing.expect(std.mem.max(u8, screen) <= 1);
        for (marked[0..n]) |m| {
            for (m[1]..@min(m[1] + m[3], h)) |y| {
                const row = screen[y * w + m[0] ..][0..@min(m[2], w - m[0])];
                try std.testing.expect(std.mem.indexOfScalar(u8, row, 0) == null);
            }
        }
    }
    return full;
}

test "every marked pixel is flushed once, on every shape of screen" {
    const screens = [_][2]u32{
        .{ 1280, 720 },  .{ 1366, 768 },  .{ 1920, 1080 }, .{ 1280, 1024 }, .{ 1600, 1200 },
        .{ 800, 1280 },  .{ 1080, 1920 }, .{ 768, 1366 },  .{ 1200, 1600 }, .{ 2560, 800 },
        .{ 2560, 1920 },
    };
    for (screens) |s| {
        const full = try frames(s[0], s[1]);
        // The tracker is there to avoid full frames.
        try std.testing.expect(full < FRAMES / 4);
    }
}

test "a screen larger than the grid is repainted whole" {
    gfx.screen_w = 3440;
    gfx.screen_h = 600;
    dirty.reset();
    dirty.add(3000, 10, 5, 5);
    try std.testing.expect(dirty.isFull());
    try std.testing.expectEqual(0, dirty.rectCount());
}

test "marked full after a rect: no rects, the caller flushes everything" {
    gfx.screen_w = 1280;
    gfx.screen_h = 720;
    dirty.reset();
    dirty.add(10, 10, 5, 5);
    dirty.markFull();
    try std.testing.expectEqual(0, dirty.rectCount());
    dirty.reset();
    try std.testing.expect(!dirty.isFull());
    dirty.add(10, 10, 5, 5);
    try std.testing.expectEqual(1, dirty.rectCount());
}
