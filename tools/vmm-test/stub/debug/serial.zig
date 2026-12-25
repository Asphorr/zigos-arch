pub fn print(comptime fmt: []const u8, args: anytype) void {
    @import("std").debug.print(fmt, args);
}
