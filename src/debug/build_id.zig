//! Which build this kernel is of: build.zig's timestamp, the one BUILD.ID and
//! the loader carry.
//!
//! It comes from an object of its own (build.zig, buildIdObject), so that a
//! new build has a new id without the kernel's code being compiled again.

extern const zigos_build_id: u64;

pub inline fn get() u64 {
    return zigos_build_id;
}
