//! Sound: the one device that plays it, and what it is asked to play.
//!
//! The first of virtio-sound, Intel HDA and AC97 that comes up gets everything:
//! programs (audio_write) and the desktop's effects are added up in
//! sound/mixer.zig. A machine with none of them still has the PC speaker,
//! which can do the effects.

const virtio_snd = @import("sound/virtio_sound.zig");
const hda = @import("sound/hda.zig");
const ac97 = @import("sound/ac97.zig");
const mixer = @import("sound/mixer.zig");
const speaker = @import("sound/speaker.zig");
const debug = @import("../debug/debug.zig");
const tasks = @import("../proc/tasks.zig");

pub const Frame = mixer.Frame;
const Note = mixer.Note;

const Card = enum { none, virtio, hda, ac97 };
var card: Card = .none;

pub fn init() void {
    card = if (virtio_snd.init()) .virtio else if (hda.init()) .hda else if (ac97.init()) .ac97 else .none;
    const device = switch (card) {
        .virtio => virtio_snd.device,
        .hda => hda.device,
        .ac97 => ac97.device,
        .none => {
            debug.klog("[sound] no sound device, PC speaker for the desktop\n", .{});
            return;
        },
    };
    debug.klog("[sound] {s}{s}\n", .{ @tagName(card), if (mixer.init(device)) "" else ": no memory for the mixer" });
}

/// S3 has switched the device off; bring it back. False when it stays silent.
pub fn resumeFromS3() bool {
    const back = switch (card) {
        .none => return true,
        .virtio => virtio_snd.resumeFromS3(),
        .hda => hda.resumeFromS3(),
        .ac97 => ac97.resumeFromS3(),
    };
    if (!back) mixer.deviceLost();
    return back;
}

/// There is a device for programs' sound.
pub fn isReady() bool {
    return mixer.isReady();
}

/// Sound of process `owner`, from kernel memory: how many of the frames there
/// was room for.
pub fn write(owner: tasks.Pid, frames: []const Frame) usize {
    return mixer.write(owner, frames);
}

pub fn startup() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 523, .ms = 100, .level = 8000 }, // C5
        .{ .hz = 659, .ms = 100, .level = 8000 }, // E5
        .{ .hz = 784, .ms = 150, .level = 8000 }, // G5
    }) else speaker.startup();
}

pub fn click() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 1400, .ms = 15, .level = 4000, .square = true },
    }) else speaker.click();
}

pub fn open() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 600, .ms = 40 },
        .{ .hz = 900, .ms = 40 },
    }) else speaker.open();
}

pub fn close() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 800, .ms = 40 },
        .{ .hz = 500, .ms = 40 },
    }) else speaker.close();
}

pub fn err() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 250, .ms = 60, .square = true },
        .{ .hz = 0, .ms = 30 },
        .{ .hz = 200, .ms = 80, .square = true },
    }) else speaker.err();
}

pub fn notify() void {
    if (mixer.isReady()) mixer.play(&.{
        .{ .hz = 880, .ms = 50 }, // A5
        .{ .hz = 1100, .ms = 70 }, // about C#6
    }) else speaker.notify();
}

/// Called from the timer interrupt.
pub fn tick() void {
    if (mixer.isReady()) mixer.tick() else speaker.tick();
}

/// Something plays that needs the timer every tick: the idle CPU must not
/// stretch it. A look without a lock, asked again at the next tick.
pub fn needsTick() bool {
    return if (mixer.isReady()) mixer.isBusy() else speaker.isActive();
}
