//! The sounds there are, added up into the one stream a sound device plays.
//!
//! A program's audio_write goes into its own ring (a voice); the desktop's
//! effects are computed from notes. pump() adds them and hands the sum to the
//! device, keeping LATENCY frames there: enough to outlast a late tick, short
//! enough for a click to belong to its button. It runs from the timer while
//! there is something to play, and right after new sound comes in.
//!
//! Everything here is 22050 Hz, 16 bit, stereo. A device that wants another
//! rate converts in its driver.

const std = @import("std");
const heap = @import("../../mm/heap.zig");
const SpinLock = @import("../../proc/spinlock.zig").SpinLock;
const tasks = @import("../../proc/tasks.zig");

pub const RATE: u32 = 22050;

pub const Frame = extern struct {
    left: i16 = 0,
    right: i16 = 0,
};

/// What a sound device's driver does for the mixer. All of it is called under
/// the mixer's lock, interrupts off.
pub const Device = struct {
    /// Frames taken and not played yet.
    queued: *const fn () u32,
    /// Take these frames to play after those; how many there was room for.
    submit: *const fn ([]const Frame) u32,
};

pub const Note = struct {
    /// 0 is a rest.
    hz: u16,
    ms: u16,
    level: i16 = 6000,
    square: bool = false,
};

/// 100 ms in the device: ten ticks.
const LATENCY: u32 = RATE / 10;
/// The most frames handed over in one go; drivers size their buffers by it.
pub const CHUNK: u32 = 256;

const VOICES = 8;
/// 186 ms of a program's sound beyond what the device has.
const VOICE_FRAMES: u32 = 4096;

const Voice = struct {
    /// The process (tgid) whose sound this is. It keeps the voice until
    /// another one needs it and it has nothing left to play.
    owner: tasks.Pid = tasks.NO_PID,
    /// Counters of frames, ring positions modulo VOICE_FRAMES.
    written: u32 = 0,
    played: u32 = 0,

    fn left(self: *const Voice) u32 {
        return self.written -% self.played;
    }
};

var lock: SpinLock = .{};
var device: ?Device = null;
/// (p:lock) VOICES rings of VOICE_FRAMES, one after another.
var rings: [*]Frame = undefined;
var voices: [VOICES]Voice = @splat(.{}); // (p:lock)
var notes: []const Note = &.{}; // (p:lock) what is left of the desktop's effect
var note_at: u32 = 0; // (p:lock) frames of notes[0] played
/// Something is on its way to the ear, here or in the device.
var busy: bool = false; // (a)

pub fn init(dev: Device) bool {
    const bytes = heap.kmallocAligned(VOICES * VOICE_FRAMES * @sizeOf(Frame), @alignOf(Frame)) orelse return false;
    rings = @ptrCast(@alignCast(bytes));
    device = dev;
    return true;
}

pub fn isReady() bool {
    return device != null;
}

/// The device did not come back from S3: programs are told that there is none.
pub fn deviceLost() void {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    device = null;
    @atomicStore(bool, &busy, false, .monotonic);
}

/// The timer has to come every tick. A look without the lock: the answer is
/// asked for again at the next one.
pub fn isBusy() bool {
    return @atomicLoad(bool, &busy, .monotonic);
}

/// Sound of process `owner`: how many of the frames there was room for.
/// `frames` is kernel memory.
pub fn write(owner: tasks.Pid, frames: []const Frame) usize {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    if (device == null) return 0;
    const i = voiceOf(owner) orelse return 0;
    const v = &voices[i];
    const n = @min(frames.len, VOICE_FRAMES - v.left());
    const ring = rings[i * VOICE_FRAMES ..][0..VOICE_FRAMES];
    for (frames[0..n]) |x| {
        ring[v.written % VOICE_FRAMES] = x;
        v.written +%= 1;
    }
    pump();
    return n;
}

/// Under the lock: `owner`'s voice, or one that has fallen silent.
fn voiceOf(owner: tasks.Pid) ?usize {
    var silent: ?usize = null;
    for (&voices, 0..) |*v, i| {
        if (v.owner == owner) return i;
        if (silent == null and v.left() == 0) silent = i;
    }
    const i = silent orelse return null;
    voices[i].owner = owner;
    return i;
}

/// An effect of the desktop, in place of the one that may still sound.
/// `melody` stays where it is: a constant.
pub fn play(melody: []const Note) void {
    const f = lock.acquireIrqSave();
    defer lock.releaseIrqRestore(f);
    notes = melody;
    note_at = 0;
    pump();
}

/// From the timer interrupt.
pub fn tick() void {
    if (!isBusy()) return;
    lock.acquire();
    defer lock.release();
    pump();
}

/// Under the lock: fill the device up to LATENCY.
fn pump() void {
    const dev = device orelse return;
    var have = dev.queued();
    while (have < LATENCY) {
        var sum: [CHUNK]Frame = undefined;
        const n = mix(sum[0..@min(CHUNK, LATENCY - have)]);
        if (n == 0) break;
        const taken = dev.submit(sum[0..n]);
        advance(taken);
        have += taken;
        if (taken < n) break;
    }
    @atomicStore(bool, &busy, have != 0 or remaining() != 0, .monotonic);
}

/// Frames until the last of the sounds ends, CHUNK at the most.
fn remaining() u32 {
    var melody: u32 = 0;
    var at = note_at;
    for (notes) |note| {
        melody += length(note) - at;
        at = 0;
    }
    var most = melody;
    for (&voices) |*v| most = @max(most, v.left());
    return @min(most, CHUNK);
}

/// The next frames of everything, added; none of it is used up yet. How many
/// there are.
fn mix(out: []Frame) u32 {
    const n = @min(out.len, remaining());
    var melody = Melody{ .notes = notes, .at = note_at };
    for (out[0..n], 0..) |*o, k| {
        const e: i32 = melody.next();
        var l = e;
        var r = e;
        for (&voices, 0..) |*v, i| {
            if (k >= v.left()) continue;
            const x = rings[i * VOICE_FRAMES + (v.played +% @as(u32, @intCast(k))) % VOICE_FRAMES];
            l += x.left;
            r += x.right;
        }
        o.* = .{ .left = std.math.lossyCast(i16, l), .right = std.math.lossyCast(i16, r) };
    }
    return @intCast(n);
}

/// `n` frames of the mix are the device's now.
fn advance(n: u32) void {
    for (&voices) |*v| v.played +%= @min(n, v.left());
    var melody = Melody{ .notes = notes, .at = note_at };
    melody.skip(n);
    notes = melody.notes;
    note_at = melody.at;
}

fn length(note: Note) u32 {
    return @as(u32, note.ms) * RATE / 1000;
}

const Melody = struct {
    notes: []const Note,
    at: u32,

    fn next(self: *Melody) i16 {
        if (self.notes.len == 0) return 0;
        const s = sample(self.notes[0], self.at);
        self.skip(1);
        return s;
    }

    fn skip(self: *Melody, frames: u32) void {
        var n = frames;
        while (self.notes.len != 0) {
            const rest = length(self.notes[0]) - self.at;
            if (n < rest) {
                self.at += n;
                return;
            }
            n -= rest;
            self.at = 0;
            self.notes = self.notes[1..];
        }
    }
};

/// Frame `at` of a note: a square or a triangle wave that swells and fades
/// over 2 ms, for a wave that starts at full height clicks.
fn sample(note: Note, at: u32) i16 {
    if (note.hz == 0) return 0;
    const EDGE = RATE / 500;
    // Position in the wave, 2^16 being a whole one.
    const phase: i32 = @intCast(@as(u64, at) * note.hz * 0x1_0000 / RATE & 0xFFFF);
    const unit: i32 = if (note.square)
        (if (phase < 0x8000) @as(i32, 0x4000) else -0x4000)
    else if (phase < 0x8000) phase - 0x4000 else 0xC000 - phase; // -0x4000 up to 0x4000 and back
    const edge: i32 = @intCast(@min(EDGE, at, length(note) - 1 - at));
    return @intCast(@divTrunc(@divTrunc(unit * note.level, 0x4000) * edge, EDGE));
}
