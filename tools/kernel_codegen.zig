//! kernel_codegen — the kernel's machine code, in parts and in parallel.
//!
//! The kernel is one Zig module, and Zig hands LLVM one module on one
//! thread: that is where the minutes of a kernel build go, whatever was
//! edited. This tool takes the module as Zig's front end leaves it (bitcode,
//! nothing optimized yet), splits it by source file into parts, and compiles
//! the parts side by side with the passes Zig would have run. A part whose
//! code came out the same as in an earlier build is taken from the cache, so
//! an edit costs the parts it reached.
//!
//! What differs from a plain build: no inlining across parts (an `inline fn`
//! is the front end's work and stays inlined), and the debug information is
//! line tables alone. `zig build` without -Dfast-kernel is still what ships.
//!
//! How a part is cut: the module is read once, and every part is a fork of
//! that process which drops the bodies of the other parts' functions. Names
//! that carry a compiler counter (`send__anon_41873`) shift with every edit,
//! so they are replaced by the function's shape before anything is hashed.
//!
//! Usage: kernel_codegen <kernel.bc> <cache dir> <jobs> <part0.o> <part1.o> …
//! KERNEL_CODEGEN_VERBOSE=1 prints what each part took. KERNEL_CODEGEN_DUMP=dir
//! writes each part's text as it is hashed: diff two builds' to learn why a
//! part was compiled again.

const std = @import("std");
const posix = std.posix;

// --- LLVM's C interface, as much of it as is used here ---
const Ref = ?*anyopaque;
extern fn LLVMContextCreate() Ref;
extern fn LLVMContextSetDiagnosticHandler(ctx: Ref, handler: *const fn (Ref, Ref) callconv(.c) void, arg: Ref) void;
extern fn LLVMGetDiagInfoDescription(info: Ref) [*:0]u8;
extern fn LLVMGetDiagInfoSeverity(info: Ref) c_uint;
extern fn LLVMCreateMemoryBufferWithContentsOfFile(path: [*:0]const u8, out: *Ref, msg: *?[*:0]u8) c_int;
extern fn LLVMParseBitcodeInContext2(ctx: Ref, buf: Ref, out: *Ref) c_int;
extern fn LLVMPrintModuleToString(m: Ref) [*:0]u8;
extern fn LLVMSetModuleInlineAsm2(m: Ref, text: [*]const u8, len: usize) void;
extern fn LLVMGetTarget(m: Ref) [*:0]const u8;

extern fn LLVMGetFirstFunction(m: Ref) Ref;
extern fn LLVMGetNextFunction(f: Ref) Ref;
extern fn LLVMGetFirstGlobal(m: Ref) Ref;
extern fn LLVMGetNextGlobal(g: Ref) Ref;
extern fn LLVMGetFirstGlobalAlias(m: Ref) Ref;
extern fn LLVMGetNextGlobalAlias(g: Ref) Ref;
extern fn LLVMAliasGetAliasee(a: Ref) Ref;
extern fn LLVMIsDeclaration(v: Ref) c_int;
extern fn LLVMIsGlobalConstant(v: Ref) c_int;
extern fn LLVMGetLinkage(v: Ref) c_uint;
extern fn LLVMSetLinkage(v: Ref, linkage: c_uint) void;
extern fn LLVMSetVisibility(v: Ref, visibility: c_uint) void;
extern fn LLVMGetValueName2(v: Ref, len: *usize) [*]const u8;
extern fn LLVMSetValueName2(v: Ref, name: [*]const u8, len: usize) void;

extern fn LLVMGetFirstUse(v: Ref) Ref;
extern fn LLVMGetNextUse(u: Ref) Ref;
extern fn LLVMGetUser(u: Ref) Ref;
extern fn LLVMGetInstructionParent(i: Ref) Ref;
extern fn LLVMGetBasicBlockParent(b: Ref) Ref;
extern fn LLVMGetInitializer(g: Ref) Ref;
extern fn LLVMIsConstantString(c: Ref) c_int;
extern fn LLVMGetAsString(c: Ref, len: *usize) [*]const u8;
extern fn LLVMGetElementAsConstant(c: Ref, i: c_uint) Ref;
extern fn LLVMGetArrayLength2(t: Ref) u64;
extern fn LLVMGetVersion(major: *c_uint, minor: *c_uint, patch: *c_uint) void;

extern fn LLVMGetFirstBasicBlock(f: Ref) Ref;
extern fn LLVMGetNextBasicBlock(b: Ref) Ref;
extern fn LLVMGetFirstInstruction(b: Ref) Ref;
extern fn LLVMGetNextInstruction(i: Ref) Ref;
extern fn LLVMGetInstructionOpcode(i: Ref) c_uint;
extern fn LLVMGetNumOperands(v: Ref) c_int;
extern fn LLVMGetOperand(v: Ref, i: c_uint) Ref;
extern fn LLVMGetValueKind(v: Ref) c_uint;
extern fn LLVMTypeOf(v: Ref) Ref;
extern fn LLVMGetTypeKind(t: Ref) c_uint;
extern fn LLVMGetIntTypeWidth(t: Ref) c_uint;
extern fn LLVMConstIntGetZExtValue(v: Ref) u64;

extern fn LLVMGetSubprogram(f: Ref) Ref;
extern fn LLVMDIScopeGetFile(scope: Ref) Ref;
extern fn LLVMDIFileGetFilename(file: Ref, len: *c_uint) ?[*]const u8;
extern fn LLVMDIFileGetDirectory(file: Ref, len: *c_uint) ?[*]const u8;

extern fn LLVMInitializeX86TargetInfo() void;
extern fn LLVMInitializeX86Target() void;
extern fn LLVMInitializeX86TargetMC() void;
extern fn LLVMInitializeX86AsmPrinter() void;
extern fn LLVMInitializeX86AsmParser() void;
extern fn LLVMGetTargetFromTriple(triple: [*:0]const u8, out: *Ref, msg: *?[*:0]u8) c_int;
extern fn LLVMCreateTargetMachine(t: Ref, triple: [*:0]const u8, cpu: [*:0]const u8, features: [*:0]const u8, level: c_uint, reloc: c_uint, model: c_uint) Ref;
extern fn LLVMTargetMachineEmitToFile(tm: Ref, m: Ref, path: [*:0]const u8, kind: c_uint, msg: *?[*:0]u8) c_int;
extern fn LLVMCreatePassBuilderOptions() Ref;
extern fn LLVMPassBuilderOptionsSetLoopInterleaving(o: Ref, on: c_int) void;
extern fn LLVMPassBuilderOptionsSetLoopVectorization(o: Ref, on: c_int) void;
extern fn LLVMPassBuilderOptionsSetSLPVectorization(o: Ref, on: c_int) void;
extern fn LLVMPassBuilderOptionsSetLoopUnrolling(o: Ref, on: c_int) void;
extern fn LLVMPassBuilderOptionsSetMergeFunctions(o: Ref, on: c_int) void;
extern fn LLVMRunPasses(m: Ref, passes: [*:0]const u8, tm: Ref, o: Ref) Ref;
extern fn LLVMGetErrorMessage(e: Ref) [*:0]u8;

const External = 0;
const AvailableExternally = 1;
const Internal = 8;
const Private = 9;
const Hidden = 1;
// LLVMValueKind
const FunctionKind = 5;
const GlobalVariableKind = 8;
const ConstantDataArrayKind = 16;
const ConstantIntKind = 18;
const InstructionKind = 24;

/// Bump when the output for the same input changes: it is part of the key.
const VERSION = "1";
/// The pipeline ReleaseSafe gets (codegen/llvm.zig, zig_llvm.cpp).
const PASSES = "default<O3>";
const CUT = "elim-avail-extern,globaldce,strip-nonlinetable-debuginfo,strip-dead-prototypes";

var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
const gpa = arena_state.allocator();
var timer: std.time.Timer = undefined;
var verbose = false;

fn die(comptime f: []const u8, args: anytype) noreturn {
    std.debug.print("kernel_codegen: " ++ f ++ "\n", args);
    posix.exit(1);
}

fn stage(name: []const u8) void {
    if (verbose) std.debug.print("  {d:>6} ms  {s}\n", .{ timer.read() / std.time.ns_per_ms, name });
}

fn onDiagnostic(info: Ref, _: Ref) callconv(.c) void {
    // 0 error, 1 warning, 2 remark, 3 note.
    if (LLVMGetDiagInfoSeverity(info) > 1) return;
    std.debug.print("kernel_codegen: LLVM: {s}\n", .{LLVMGetDiagInfoDescription(info)});
    if (LLVMGetDiagInfoSeverity(info) == 0) posix.exit(1);
}

/// One function or variable the module defines.
const Def = struct { value: Ref, part: u16 };

/// A source file: the unit parts are made of.
const Unit = struct { weight: u64 = 0, part: ?u16 = null };

pub fn main() !void {
    timer = try std.time.Timer.start();
    const args = try std.process.argsAlloc(gpa);
    if (args.len < 5) die("usage: kernel_codegen <kernel.bc> <cache dir> <jobs> <part.o>…", .{});
    verbose = posix.getenv("KERNEL_CODEGEN_VERBOSE") != null;
    const cache_path = args[2];
    const outputs = args[4..];
    if (outputs.len > Reach.bit_length) die("at most {d} parts", .{Reach.bit_length});
    const jobs = @max(1, std.fmt.parseInt(usize, args[3], 10) catch die("bad job count '{s}'", .{args[3]}));
    var cache = try std.fs.cwd().makeOpenPath(cache_path, .{});
    defer cache.close();

    const m = readModule(args[1]);
    stage("read");

    var defs: std.ArrayListUnmanaged(Def) = .empty;
    var units: std.StringArrayHashMapUnmanaged(Unit) = .empty;
    try collect(m, &defs, &units);
    try plan(cache, &units, @intCast(outputs.len));
    // `part` was the unit's index until here.
    for (defs.items) |*d| d.part = units.values()[d.part].part.?;
    try placeConstants(m, &defs);
    stage("named and planned");

    // One worker per job, each with a hand of parts dealt from the heaviest
    // down. A worker drops what none of its parts needs once, and only then
    // forks for each of them.
    const order = try gpa.alloc(u16, outputs.len);
    const weights = try gpa.alloc(u64, outputs.len);
    @memset(weights, 0);
    for (units.values()) |u| weights[u.part.?] += u.weight;
    for (order, 0..) |*o, i| o.* = @intCast(i);
    std.mem.sort(u16, order, weights, struct {
        fn heavier(w: []const u64, a: u16, b: u16) bool {
            return w[a] > w[b];
        }
    }.heavier);
    const hands = try gpa.alloc(std.ArrayListUnmanaged(u16), @min(jobs, outputs.len));
    const held = try gpa.alloc(u64, hands.len);
    @memset(hands, .empty);
    @memset(held, 0);
    for (order) |part| {
        const lightest = std.mem.indexOfMin(u64, held);
        try hands[lightest].append(gpa, part);
        held[lightest] += weights[part] + 1;
    }

    initTarget();
    for (hands) |hand| {
        if (try posix.fork() != 0) continue;
        const tm = targetMachine(m);
        cut(m, tm, defs.items, hand.items);
        stage("a worker's hand cut");
        for (hand.items) |part| {
            const pid = try posix.fork();
            if (pid == 0) {
                compilePart(m, tm, defs.items, part, cache, outputs[part]) catch |e| die("part {d}: {t}", .{ part, e });
                posix.exit(0);
            }
            if (!reap()) posix.exit(1);
        }
        posix.exit(0);
    }
    var failed = false;
    for (hands) |_| failed = !reap() or failed;
    stage("compiled");
    if (failed) posix.exit(1);
    try prune(cache);
}

fn reap() bool {
    const r = posix.waitpid(-1, 0);
    return posix.W.IFEXITED(r.status) and posix.W.EXITSTATUS(r.status) == 0;
}

fn readModule(path: [:0]const u8) Ref {
    const ctx = LLVMContextCreate();
    LLVMContextSetDiagnosticHandler(ctx, onDiagnostic, null);
    var buf: Ref = null;
    var msg: ?[*:0]u8 = null;
    if (LLVMCreateMemoryBufferWithContentsOfFile(path, &buf, &msg) != 0) die("{s}: {s}", .{ path, msg.? });
    var m: Ref = null;
    if (LLVMParseBitcodeInContext2(ctx, buf, &m) != 0) die("{s}: not a module LLVM {s} reads", .{ path, "20" });
    return m;
}

fn nameOf(v: Ref) []const u8 {
    var len: usize = 0;
    const p = LLVMGetValueName2(v, &len);
    return p[0..len];
}

/// Every definition gets a name that other parts can link against and the
/// next build will give it again, and the source file it belongs to.
fn collect(m: Ref, defs: *std.ArrayListUnmanaged(Def), units: *std.StringArrayHashMapUnmanaged(Unit)) !void {
    var taken: std.StringHashMapUnmanaged(u32) = .empty;
    var shapes: std.ArrayListUnmanaged(u64) = .empty;

    var f = LLVMGetFirstFunction(m);
    while (f != null) : (f = LLVMGetNextFunction(f)) {
        if (LLVMIsDeclaration(f) != 0) continue;
        const shape = shapeOf(f);
        const unit = try units.getOrPut(gpa, try unitOf(f, nameOf(f)));
        if (!unit.found_existing) unit.value_ptr.* = .{};
        unit.value_ptr.weight += shape.size;
        try shapes.append(gpa, shape.hash);
        try defs.append(gpa, .{ .value = f, .part = @intCast(unit.index) });
    }
    // Only now: a shape is made of the names as the front end left them.
    for (defs.items, shapes.items) |d, shape| if (isLocal(d.value)) try publish(d.value, &taken, shape);

    var g = LLVMGetFirstGlobal(m);
    while (g != null) : (g = LLVMGetNextGlobal(g)) {
        if (LLVMIsDeclaration(g) != 0) continue;
        const name = nameOf(g);
        // placeConstants has these.
        if (isUnnamedConstant(g)) continue;
        const unit = try units.getOrPut(gpa, try unitOfVariable(units, name));
        if (!unit.found_existing) unit.value_ptr.* = .{};
        unit.value_ptr.weight += 1;
        if (isLocal(g)) try publish(g, &taken, 0);
        try defs.append(gpa, .{ .value = g, .part = @intCast(unit.index) });
    }
}

/// A constant the source gave no name, or that nothing uses by its name.
fn isUnnamedConstant(g: Ref) bool {
    if (!isLocal(g) or LLVMIsGlobalConstant(g) == 0) return false;
    const name = nameOf(g);
    return name.len == 0 or std.mem.startsWith(u8, name, "__anon_") or LLVMGetFirstUse(g) == null;
}

/// A set of parts, or the walk that finds one.
const Reach = std.StaticBitSet(256);

/// Strings, tables and the like go where they are used. Most are used in one
/// part and need no name there. One that several parts use still has to be
/// one object, as code may compare its address (`ops == &pipe_ops`): it gets
/// a name made of its contents, and lives in the first of them.
fn placeConstants(m: Ref, defs: *std.ArrayListUnmanaged(Def)) !void {
    var owner: std.AutoHashMapUnmanaged(Ref, u16) = .empty;
    for (defs.items) |d| try owner.put(gpa, d.value, d.part);
    var shared: std.ArrayListUnmanaged(struct { value: Ref, part: u16, shape: u64 }) = .empty;
    var seen: std.AutoHashMapUnmanaged(Ref, void) = .empty;

    var g = LLVMGetFirstGlobal(m);
    while (g != null) : (g = LLVMGetNextGlobal(g)) {
        if (LLVMIsDeclaration(g) != 0 or !isUnnamedConstant(g)) continue;
        var reach: Reach = .initEmpty();
        seen.clearRetainingCapacity();
        try findUsers(g, &owner, &seen, &reach);
        const part = reach.findFirstSet() orelse 0;
        if (reach.count() < 2) {
            LLVMSetLinkage(g, Private);
            continue;
        }
        var h = std.hash.Wyhash.init(0);
        hashConstant(&h, LLVMGetInitializer(g), 0);
        try shared.append(gpa, .{ .value = g, .part = @intCast(part), .shape = h.final() });
    }
    var taken: std.StringHashMapUnmanaged(u32) = .empty;
    for (shared.items) |c| {
        LLVMSetValueName2(c.value, "", 0);
        try publish(c.value, &taken, c.shape);
        try defs.append(gpa, .{ .value = c.value, .part = c.part });
    }
    // Last, as the walk above goes by the names.
    g = LLVMGetFirstGlobal(m);
    while (g != null) : (g = LLVMGetNextGlobal(g)) {
        if (LLVMGetLinkage(g) == Private) LLVMSetValueName2(g, "", 0);
    }
}

/// The parts whose code or variables lead to `v`.
fn findUsers(v: Ref, owner: *const std.AutoHashMapUnmanaged(Ref, u16), seen: *std.AutoHashMapUnmanaged(Ref, void), reach: *Reach) !void {
    var use = LLVMGetFirstUse(v);
    while (use != null) : (use = LLVMGetNextUse(use)) {
        const user = LLVMGetUser(use);
        switch (LLVMGetValueKind(user)) {
            InstructionKind => {
                const f = LLVMGetBasicBlockParent(LLVMGetInstructionParent(user));
                reach.set(owner.get(f) orelse 0);
                continue;
            },
            GlobalVariableKind => if (owner.get(user)) |part| {
                reach.set(part);
                continue;
            },
            else => {},
        }
        // Another constant: whoever uses that one uses this one.
        if (!(try seen.getOrPut(gpa, user)).found_existing) try findUsers(user, owner, seen, reach);
    }
}

/// What a constant holds, whatever the compiler called it and the constants
/// it points to.
fn hashConstant(h: *std.hash.Wyhash, c: Ref, depth: u32) void {
    if (c == null) return h.update("none");
    const kind = LLVMGetValueKind(c);
    h.update(std.mem.asBytes(&kind));
    switch (kind) {
        ConstantIntKind => {
            const width = LLVMGetIntTypeWidth(LLVMTypeOf(c));
            h.update(std.mem.asBytes(&width));
            if (width <= 64) h.update(std.mem.asBytes(&LLVMConstIntGetZExtValue(c)));
        },
        FunctionKind => h.update(withoutCounters(nameOf(c))),
        GlobalVariableKind => if (!isUnnamedConstant(c)) {
            h.update(withoutCounters(nameOf(c)));
        } else if (depth < 6) hashConstant(h, LLVMGetInitializer(c), depth + 1),
        ConstantDataArrayKind => {
            if (LLVMIsConstantString(c) != 0) {
                var len: usize = 0;
                const bytes = LLVMGetAsString(c, &len);
                return h.update(bytes[0..len]);
            }
            const len = LLVMGetArrayLength2(LLVMTypeOf(c));
            h.update(std.mem.asBytes(&len));
            for (0..@intCast(@min(len, 256))) |i| hashConstant(h, LLVMGetElementAsConstant(c, @intCast(i)), depth);
        },
        else => {
            const n: c_uint = @intCast(@max(0, LLVMGetNumOperands(c)));
            h.update(std.mem.asBytes(&n));
            var i: c_uint = 0;
            while (i < @min(n, 256)) : (i += 1) hashConstant(h, LLVMGetOperand(c, i), depth);
        },
    }
}

fn isLocal(v: Ref) bool {
    const l = LLVMGetLinkage(v);
    return l == Internal or l == Private;
}

const Shape = struct { hash: u64, size: u64 };

/// The function's code without the names in it.
fn shapeOf(f: Ref) Shape {
    var h = std.hash.Wyhash.init(0);
    var size: u64 = 0;
    var b = LLVMGetFirstBasicBlock(f);
    while (b != null) : (b = LLVMGetNextBasicBlock(b)) {
        h.update("b");
        var i = LLVMGetFirstInstruction(b);
        while (i != null) : (i = LLVMGetNextInstruction(i)) {
            size += 1;
            const n: c_uint = @intCast(LLVMGetNumOperands(i));
            h.update(std.mem.asBytes(&[2]c_uint{ LLVMGetInstructionOpcode(i), n }));
            var k: c_uint = 0;
            while (k < n) : (k += 1) {
                const op = LLVMGetOperand(i, k);
                const kind = LLVMGetValueKind(op);
                h.update(std.mem.asBytes(&kind));
                if (kind == ConstantIntKind) {
                    const width = LLVMGetIntTypeWidth(LLVMTypeOf(op));
                    h.update(std.mem.asBytes(&width));
                    if (width <= 64) h.update(std.mem.asBytes(&LLVMConstIntGetZExtValue(op)));
                } else if (kind == FunctionKind) {
                    h.update(withoutCounters(nameOf(op)));
                } else {
                    const t = LLVMGetTypeKind(LLVMTypeOf(op));
                    h.update(std.mem.asBytes(&t));
                }
            }
        }
    }
    return .{ .hash = h.final(), .size = size };
}

/// Where a name's first compiler counter begins: `__anon_123`, `__struct_9`.
fn counterAt(name: []const u8) ?struct { start: usize, end: usize } {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, name, from, "__")) |at| {
        from = at + 2;
        inline for (.{ "anon_", "struct_", "union_", "enum_", "opaque_" }) |word| {
            if (std.mem.startsWith(u8, name[from..], word)) {
                var end = from + word.len;
                while (end < name.len and std.ascii.isDigit(name[end])) end += 1;
                if (end != from + word.len) return .{ .start = from + word.len, .end = end };
            }
        }
    }
    return null;
}

/// `text` without the counters, in place; its new length.
fn dropCounters(text: []u8) usize {
    var from: usize = 0;
    var to: usize = 0;
    while (counterAt(text[from..])) |c| {
        std.mem.copyForwards(u8, text[to..], text[from..][0..c.start]);
        to += c.start;
        from += c.end;
    }
    std.mem.copyForwards(u8, text[to..], text[from..]);
    return to + text.len - from;
}

/// The name up to its first counter.
fn withoutCounters(name: []const u8) []const u8 {
    return if (counterAt(name)) |c| name[0..c.start] else name;
}

/// Make a local symbol one that other parts can name.
fn publish(v: Ref, taken: *std.StringHashMapUnmanaged(u32), shape: u64) !void {
    var name: std.ArrayListUnmanaged(u8) = .empty;
    var rest = nameOf(v);
    var counted = rest.len == 0;
    while (counterAt(rest)) |c| {
        try name.appendSlice(gpa, rest[0..c.start]);
        rest = rest[c.end..];
        counted = true;
    }
    try name.appendSlice(gpa, rest);
    if (counted) {
        if (name.items.len == 0) try name.appendSlice(gpa, "constant.");
        // Not a digit first: that would read as a counter again.
        try name.print(gpa, "h{x:0>8}", .{@as(u32, @truncate(shape))});
        const seen = try taken.getOrPut(gpa, try gpa.dupe(u8, name.items));
        if (!seen.found_existing) seen.value_ptr.* = 0;
        seen.value_ptr.* += 1;
        if (seen.value_ptr.* > 1) try name.print(gpa, ".{d}", .{seen.value_ptr.*});
        LLVMSetValueName2(v, name.items.ptr, name.items.len);
    }
    LLVMSetLinkage(v, External);
    LLVMSetVisibility(v, Hidden);
}

fn unitOf(f: Ref, name: []const u8) ![]const u8 {
    if (LLVMGetSubprogram(f)) |sub| if (LLVMDIScopeGetFile(sub)) |file| {
        var dl: c_uint = 0;
        var nl: c_uint = 0;
        const d = LLVMDIFileGetDirectory(file, &dl);
        const n = LLVMDIFileGetFilename(file, &nl);
        if (n != null) return std.fmt.allocPrint(gpa, "{s}/{s}", .{ if (d) |p| p[0..dl] else "", n.?[0..nl] });
    };
    return gpa.dupe(u8, withoutCounters(name));
}

/// `debug.serial.port_lost_bytes` lives with src/debug/serial.zig's functions.
fn unitOfVariable(units: *std.StringArrayHashMapUnmanaged(Unit), name: []const u8) ![]const u8 {
    var end = name.len;
    while (std.mem.lastIndexOfScalar(u8, name[0..end], '.')) |dot| : (end = dot) {
        const path = try gpa.dupe(u8, name[0..dot]);
        std.mem.replaceScalar(u8, path, '.', '/');
        const tail = try std.fmt.allocPrint(gpa, "/{s}.zig", .{path});
        for (units.keys()) |k| if (std.mem.endsWith(u8, k, tail)) return k;
    }
    return "(variables)";
}

/// Which part each file goes to. An earlier build's answer stands, or every
/// edit would move files about and nothing would be found in the cache; the
/// plan is made anew once a part has outgrown the others.
fn plan(cache: std.fs.Dir, units: *std.StringArrayHashMapUnmanaged(Unit), parts: u16) !void {
    const plan_name = try std.fmt.allocPrint(gpa, "plan-{d}.txt", .{parts});
    const load = try gpa.alloc(u64, parts);
    @memset(load, 0);
    var total: u64 = 0;
    var largest: u64 = 0;
    for (units.values()) |u| {
        total += u.weight;
        largest = @max(largest, u.weight);
    }

    if (cache.readFileAlloc(gpa, plan_name, 1 << 20)) |old| {
        var lines = std.mem.tokenizeScalar(u8, old, '\n');
        while (lines.next()) |line| {
            const space = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
            const part = std.fmt.parseInt(u16, line[0..space], 10) catch continue;
            const u = units.getPtr(line[space + 1 ..]) orelse continue;
            if (part >= parts) continue;
            u.part = part;
            load[part] += u.weight;
        }
        if (std.mem.max(u64, load) > @max(largest, total / parts) * 3 / 2) {
            for (units.values()) |*u| u.part = null;
            @memset(load, 0);
        }
    } else |_| {}

    const Heavier = struct {
        fn first(all: []const Unit, a: usize, b: usize) bool {
            return if (all[a].weight != all[b].weight) all[a].weight > all[b].weight else a < b;
        }
    };
    const order = try gpa.alloc(usize, units.count());
    for (order, 0..) |*o, i| o.* = i;
    std.mem.sort(usize, order, units.values(), Heavier.first);
    var changed = false;
    for (order) |i| {
        const u = &units.values()[i];
        if (u.part != null) continue;
        const lightest = std.mem.indexOfMin(u64, load);
        u.part = @intCast(lightest);
        load[lightest] += u.weight;
        changed = true;
    }
    if (!changed) return;
    var text: std.ArrayListUnmanaged(u8) = .empty;
    for (units.keys(), units.values()) |k, u| try text.print(gpa, "{d} {s}\n", .{ u.part.?, k });
    try writeWhole(cache, plan_name, text.items);
}

fn writeWhole(dir: std.fs.Dir, name: []const u8, bytes: []const u8) !void {
    var tmp_buf: [64]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tmp_buf, "tmp-{d}", .{std.os.linux.getpid()});
    try dir.writeFile(.{ .sub_path = tmp, .data = bytes });
    try dir.rename(tmp, name);
}

/// The forked child's work: cut the part out of the module, and compile it
/// unless the cache has it.
fn compilePart(m: Ref, tm: Ref, defs: []const Def, part: u16, cache: std.fs.Dir, output: []const u8) !void {
    var own = try std.time.Timer.start();
    cut(m, tm, defs, &.{part});
    const cut_ms = own.lap() / std.time.ns_per_ms;

    // The text names the module's types, some of them by a counter.
    var h = std.crypto.hash.Blake3.init(.{});
    h.update(VERSION ++ PASSES);
    var llvm: [3]c_uint = undefined;
    LLVMGetVersion(&llvm[0], &llvm[1], &llvm[2]);
    h.update(std.mem.asBytes(&llvm));
    const printed = std.mem.span(LLVMPrintModuleToString(m));
    // Its first line is the file it was read from.
    const body = printed[std.mem.indexOfScalar(u8, printed, '\n') orelse 0 ..];
    const text = body[0..dropCounters(body)];
    h.update(text);
    if (posix.getenv("KERNEL_CODEGEN_DUMP")) |dir_path| {
        var dir = try std.fs.cwd().makeOpenPath(dir_path, .{});
        defer dir.close();
        var dump_buf: [32]u8 = undefined;
        try dir.writeFile(.{ .sub_path = try std.fmt.bufPrint(&dump_buf, "part{d}.ll", .{part}), .data = text });
    }
    var key: [16]u8 = undefined;
    h.final(&key);
    var name_buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "{x}.o", .{&key});
    const hash_ms = own.lap() / std.time.ns_per_ms;

    const hit = if (cache.statFile(name)) |_| true else |_| false;
    if (!hit) {
        run(m, tm, PASSES);
        var tmp_buf: [64]u8 = undefined;
        const tmp = try std.fmt.bufPrint(&tmp_buf, "tmp-{d}.o", .{std.os.linux.getpid()});
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        const full = try std.fs.path.joinZ(gpa, &.{ try cache.realpath(".", &dir_buf), tmp });
        var msg: ?[*:0]u8 = null;
        if (LLVMTargetMachineEmitToFile(tm, m, full, 1, &msg) != 0) die("part {d}: {s}", .{ part, msg.? });
        try cache.rename(tmp, name);
    }
    // The time of last use is what `prune` goes by.
    const file = try cache.openFile(name, .{ .mode = .read_write });
    defer file.close();
    const now = std.time.nanoTimestamp();
    try file.updateTimes(now, now);
    try cache.copyFile(name, std.fs.cwd(), output, .{});
    if (verbose) std.debug.print("  part {d:>2}: cut {d} ms, hash {d} ms, {s} {d} ms, {d} KB of IR\n", .{ part, cut_ms, hash_ms, if (hit) "cached" else "compiled", own.read() / std.time.ns_per_ms, text.len / 1024 });
}

/// Leave the module with the definitions of `parts` alone.
fn cut(m: Ref, tm: Ref, defs: []const Def, parts: []const u16) void {
    for (defs) |d| if (std.mem.indexOfScalar(u16, parts, d.part) == null and LLVMIsDeclaration(d.value) == 0) {
        LLVMSetLinkage(d.value, AvailableExternally);
    };
    if (std.mem.indexOfScalar(u16, parts, 0) == null) LLVMSetModuleInlineAsm2(m, "", 0);
    // An alias is defined where its target is.
    var a = LLVMGetFirstGlobalAlias(m);
    while (a != null) : (a = LLVMGetNextGlobalAlias(a)) {
        const target = LLVMAliasGetAliasee(a);
        if (LLVMGetLinkage(target) == AvailableExternally) LLVMSetLinkage(a, AvailableExternally);
    }
    run(m, tm, CUT);
}

fn initTarget() void {
    LLVMInitializeX86TargetInfo();
    LLVMInitializeX86Target();
    LLVMInitializeX86TargetMC();
    LLVMInitializeX86AsmPrinter();
    LLVMInitializeX86AsmParser();
}

fn targetMachine(m: Ref) Ref {
    const triple = LLVMGetTarget(m);
    var target: Ref = null;
    var msg: ?[*:0]u8 = null;
    if (LLVMGetTargetFromTriple(triple, &target, &msg) != 0) die("{s}", .{msg.?});
    // Level "aggressive", static relocations, the "kernel" code model. The
    // CPU and its features are attributes of every function already.
    return LLVMCreateTargetMachine(target, triple, "x86-64", "", 3, 1, 4) orelse die("no target machine for {s}", .{triple});
}

fn run(m: Ref, tm: Ref, passes: [*:0]const u8) void {
    const o = LLVMCreatePassBuilderOptions();
    LLVMPassBuilderOptionsSetLoopUnrolling(o, 1);
    LLVMPassBuilderOptionsSetLoopInterleaving(o, 1);
    LLVMPassBuilderOptionsSetLoopVectorization(o, 1);
    LLVMPassBuilderOptionsSetSLPVectorization(o, 1);
    LLVMPassBuilderOptionsSetMergeFunctions(o, 1);
    if (LLVMRunPasses(m, passes, tm, o)) |e| die("{s}: {s}", .{ passes, LLVMGetErrorMessage(e) });
}

/// Objects no build has asked for in two weeks go.
fn prune(cache: std.fs.Dir) !void {
    var dir = try cache.openDir(".", .{ .iterate = true });
    defer dir.close();
    const cutoff = std.time.nanoTimestamp() - 14 * std.time.ns_per_day;
    var it = dir.iterate();
    while (try it.next()) |e| {
        if (e.kind != .file or !std.mem.endsWith(u8, e.name, ".o")) continue;
        const st = dir.statFile(e.name) catch continue;
        if (st.mtime < cutoff) dir.deleteFile(e.name) catch {};
    }
}
