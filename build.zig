const std = @import("std");
const boot_protocol = @import("lib/boot_protocol.zig");

pub fn build(b: *std.Build) void {
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .freestanding,
        .abi = .none,
    });

    const optimize = b.standardOptimizeOption(.{});

    // --- Sanitizer builds (LLVM IR passes) ---
    // -Dkasan and -Dkcsan build the very kernel module a plain build does —
    // same options, same imports — but by way of LLVM IR: a script marks
    // the functions to instrument, `opt` runs the sanitizer pass over them,
    // `llc` makes the object, and that object is linked where the plain
    // build links its Zig code (instrumentedObject below).
    //
    // KASAN (`asan<kernel>`, dynamic shadow): a shadow check at every memory
    // access in instrumented functions, so a wild write reports at the
    // writer and not at a later iretq. KCSAN (`tsan`): a call to
    // __tsan_read*/__tsan_write* at every access; src/debug/kcsan.zig
    // implements the watchpoint protocol behind them (sample, pause,
    // resample, and a cross-CPU watchpoint table).
    //
    // One pass per build: the two are mutually exclusive.
    const kasan_enabled = b.option(bool, "kasan", "Build kernel with LLVM IR-pass KASAN (slower, slow-spots wild writes)") orelse false;
    const kcsan_enabled = b.option(bool, "kcsan", "Build kernel with LLVM IR-pass KCSAN (~10x slower, finds concurrent-access races)") orelse false;
    if (kasan_enabled and kcsan_enabled) {
        @panic("-Dkasan and -Dkcsan are mutually exclusive");
    }
    const sanitizer: ?Sanitizer = if (kasan_enabled) .kasan else if (kcsan_enabled) .kcsan else null;
    // The kernel's machine code made in parts, side by side, and only the
    // parts an edit reached: tools/kernel_codegen.zig says how and what is
    // different about the result. For the edit-and-test loop; needs the
    // libLLVM the sanitizer builds need.
    const fast_kernel = b.option(bool, "fast-kernel", "Compile the kernel in parallel parts with a cache (edit-and-test builds; needs libLLVM-20)") orelse
        // For the run-*.sh scripts, which build with their own flags.
        b.graph.env_map.hash_map.contains("ZIGOS_FAST_KERNEL");
    if (fast_kernel and sanitizer != null) @panic("-Dfast-kernel does not go with a sanitizer");

    // --- BUILD ID ---
    // Each `zig build` invocation gets a unique 64-bit ID. The kernel links
    // it in (buildIdObject); mktar writes the same value to BUILD.ID inside
    // disk.tar. At boot the kernel compares them and shouts if they don't
    // match — so we never silently run with a stale tar again.
    //
    // We reuse the existing BUILD.ID when no source file is newer than the
    // last build — that's the common dev-loop case. If anything under src/
    // or build.zig has been touched, we mint a fresh timestamp. Without this
    // every `zig build` links the kernel and the loader again and rebuilds
    // the images, even when the change was confined to userspace.
    const build_id_value: u64 = blk: {
        if (cachedBuildId(b)) |existing| break :blk existing;
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        break :blk @intCast(ts.sec);
    };
    // Force boot_mode at compile time, bypassing the interactive UEFI menu.
    // Every self-test entry (13 witness, 14 page cache, 15 bpf verifier, 16
    // disk) was previously reachable only by selecting it in a graphical menu
    // with a keyboard, which makes them unrunnable from a script or over ssh.
    // With this set, a headless QEMU run boots straight into the chosen mode.
    const forced_boot_mode = b.option(u32, "boot-mode", "Force boot_mode, bypassing the UEFI menu (scripted self-test runs)");
    const linuxtest_only = b.option([]const u8, "linuxtest-only", "Boot mode 19 runs only the cases whose path or arguments contain this") orelse "";
    const swap_trace = b.option(bool, "swap-trace", "Log every step of swap eviction and swap-in ([mtswap-trace]; a dozen lines per page)") orelse false;
    const debug_crash = b.option(bool, "debug-crash", "Answer crashtest.elf (sys 117): crash the kernel on request, to test the panic path") orelse false;

    const build_options = b.addOptions();
    build_options.addOption(bool, "kasan_enabled", kasan_enabled);
    build_options.addOption(bool, "kcsan_enabled", kcsan_enabled);
    build_options.addOption(?u32, "forced_boot_mode", forced_boot_mode);
    build_options.addOption([]const u8, "linuxtest_only", linuxtest_only);
    build_options.addOption(bool, "swap_trace", swap_trace);
    build_options.addOption(bool, "debug_crash", debug_crash);

    // --- 1. KERNEL ---
    // Forward-declare the shapes module here so the kernel module can
    // import it. The full graphics_mod / ui_mod / etc. are created later
    // (only userspace needs those).
    const kernel_shapes_mod = b.createModule(.{
        .root_source_file = b.path("lib/shapes.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Single source of truth for SF Pro / SF Mono atlas .bin blobs. Lives in
    // lib/ so its @embedFile resolves inside lib/assets/, the same files
    // patched by tools/patch_atlas_blocks.py. Both kernel
    // (src/ui/aa_font.zig) and userspace (lib/font_atlas.zig) import from
    // this module, eliminating the prior dual-copy drift.
    const font_blobs_mod = b.createModule(.{
        .root_source_file = b.path("lib/font_blobs.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The boot handoff: one definition for the kernel and the UEFI loader.
    const boot_protocol_mod = b.createModule(.{
        .root_source_file = b.path("lib/boot_protocol.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The kernel's Zig code: one module, whichever way it is compiled.
    const kernel_code = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        // Higher-half kernel — default code-model "small" assumes
        // symbols fit in the low 2 GB. We link the kernel at -2 GB
        // (0xFFFFFFFF80000000), so LLVM needs the "kernel" code model
        // to emit sign-extended 32-bit relocations (`R_X86_64_32S`)
        // instead of unsigned `R_X86_64_32`. Without this every
        // .rodata reference panics ld.lld with "relocation out of
        // range: 18446744071… is not in [0, 4294967295]".
        .code_model = .kernel,
        // Error-return traces regardless of optimize mode: ReleaseSafe
        // leaves them off by default, but util/errtrace.zig turns them
        // into symbolized birth-to-boundary error paths — the cost is
        // a per-frame trace buffer on functions that can error, paid
        // only on error returns (cold by definition). See STYLE.md
        // "fail() + errtrace".
        .error_tracing = true,
        .imports = &.{
            .{ .name = "shapes", .module = kernel_shapes_mod },
            .{ .name = "font_blobs", .module = font_blobs_mod },
            .{ .name = "boot_protocol", .module = boot_protocol_mod },
        },
    });
    kernel_code.addOptions("build_options", build_options);

    // A plain build links that module itself. A sanitizer or a fast build
    // links the objects made of it, under a root module with no source.
    const kernel = b.addExecutable(.{
        .name = "kernel.elf",
        .root_module = if (sanitizer == null and !fast_kernel) kernel_code else b.createModule(.{
            .target = target,
            .optimize = optimize,
            .code_model = .kernel,
        }),
        // Zig 0.16's self-hosted x86 backend can't yet encode some of our
        // inline-asm forms (moffs r64, indirect via [%[addr]]). Force LLVM
        // for the kernel until the encoder catches up. Userspace and the
        // UEFI bootloader don't use those forms and use the new backend.
        .use_llvm = true,
    });
    kernel.setLinkerScript(b.path("src/linker.ld"));
    kernel.root_module.addObject(buildIdObject(b, target, .kernel, build_id_value));
    if (sanitizer) |pass| kernel.root_module.addObjectFile(instrumentedObject(b, kernel_code, pass));
    if (fast_kernel) for (partObjects(b, kernel_code)) |part| kernel.root_module.addObjectFile(part);

    // --- ASM LINTER ---
    // tools/asm_lint.zig reads src/ as text: stack alignment at every `call`
    // inside a hand-written asm template, and the asm output shape Zig
    // 0.15.2 miscompiles. A failure aborts the build. (The entry stubs are
    // generated, with alignment a comptime result and a run-time test
    // besides — see the tool's header.) Host tool like ctx_lint below, so
    // the kernel build needs no interpreter.
    const asm_lint_exe = b.addExecutable(.{
        .name = "asm_lint",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/asm_lint.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });
    const asm_lint = b.addRunArtifact(asm_lint_exe);
    asm_lint.addDirectoryArg(b.path("src"));
    kernel.step.dependOn(&asm_lint.step);

    // --- CONTEXT / LOCK-DISCIPLINE LINTER ---
    // tools/ctx_lint.zig walks src/ with std.zig.Ast: `.data__` outside
    // util/guarded.zig, a `// ctx: irq` root (or any handler passed to
    // registerIrq/allocVector/armOne) reaching a mightSleep-bearing
    // sleeper, stale `(p:lock)` field tags — errors that abort the kernel
    // build; sleep-under-spinlock is a warning. Host tool; the src/
    // directory is its hashed input, so it re-runs only when a source
    // file changes. `zig run tools/ctx_lint.zig -- src --verbose` lists
    // roots and sleepers; `--unresolved` lists the calls no callee was
    // found for (diff the list when that count moves).
    const ctx_lint_exe = b.addExecutable(.{
        .name = "ctx_lint",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/ctx_lint.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });
    const ctx_lint = b.addRunArtifact(ctx_lint_exe);
    ctx_lint.addDirectoryArg(b.path("src"));
    kernel.step.dependOn(&ctx_lint.step);

    // Use addFileArg / addPrefixedFileArg so Zig tracks the .asm content for
    // its build-cache hash. Passing the path as a bare string literal in the
    // argv tuple looks fine but means Zig never sees the file as an input —
    // the cache then keeps a stale boot.o forever, even after the asm changes.
    // (Found out the hard way switching the boot identity map to 1 GB pages.)
    //
    // The Multiboot entry. It builds the address space the UEFI loader
    // builds, so the windows come from the file both loaders answer to.
    const nasm = b.addSystemCommand(&.{ "nasm", "-f", "elf64" });
    nasm.addPrefixedDirectoryArg("-i", b.path("src/boot"));
    nasm.addFileInput(b.path("src/boot/cpu.inc"));
    nasm.addArgs(&.{
        b.fmt("-DIDENTITY_GIB={d}", .{boot_protocol.IDENTITY_SIZE >> 30}),
        b.fmt("-DPHYSMAP_GIB={d}", .{boot_protocol.PHYSMAP_SIZE >> 30}),
        b.fmt("-DPHYSMAP_BASE=0x{X}", .{boot_protocol.PHYSMAP_BASE}),
        b.fmt("-DKERNEL_VIRT_BASE=0x{X}", .{boot_protocol.KERNEL_VIRT_BASE}),
    });
    nasm.addFileArg(b.path("src/boot/boot.asm"));
    nasm.addArg("-o");
    const boot_obj = nasm.addOutputFileArg("boot.o");
    kernel.root_module.addObjectFile(boot_obj);

    // AP startup and S3 wake trampolines: one body, src/boot/trampoline.inc.
    // The .inc files are inputs of their own, for the same cache reason.
    const nasm_ap = b.addSystemCommand(&.{ "nasm", "-f", "elf64" });
    nasm_ap.addPrefixedDirectoryArg("-i", b.path("src/boot"));
    nasm_ap.addFileInput(b.path("src/boot/trampoline.inc"));
    nasm_ap.addFileInput(b.path("src/boot/cpu.inc"));
    nasm_ap.addFileArg(b.path("src/boot/ap_trampoline.asm"));
    nasm_ap.addArg("-o");
    const ap_obj = nasm_ap.addOutputFileArg("ap_trampoline.o");
    kernel.root_module.addObjectFile(ap_obj);

    const nasm_wake = b.addSystemCommand(&.{ "nasm", "-f", "elf64" });
    nasm_wake.addPrefixedDirectoryArg("-i", b.path("src/boot"));
    nasm_wake.addFileInput(b.path("src/boot/trampoline.inc"));
    nasm_wake.addFileInput(b.path("src/boot/cpu.inc"));
    nasm_wake.addFileArg(b.path("src/boot/wake_trampoline.asm"));
    nasm_wake.addArg("-o");
    const wake_obj = nasm_wake.addOutputFileArg("wake_trampoline.o");
    kernel.root_module.addObjectFile(wake_obj);

    b.installArtifact(kernel);

    // `zig build kernel` — kernel.elf alone, no apps and no images. This is
    // the step a build inside ZigOS runs: besides the compiler it needs only
    // nasm (the two linters are built by the same compiler).
    const kernel_step = b.step("kernel", "Build kernel.elf alone (no apps, no images)");
    kernel_step.dependOn(&b.addInstallArtifact(kernel, .{}).step);

    // Convert ELF64 to ELF32 for QEMU Multiboot loading
    const objcopy = b.addSystemCommand(&.{
        "objcopy", "-I", "elf64-x86-64", "-O", "elf32-i386",
    });
    objcopy.addArtifactArg(kernel);
    const kernel32 = objcopy.addOutputFileArg("kernel32.elf");
    const install32 = b.addInstallBinFile(kernel32, "kernel32.elf");
    b.getInstallStep().dependOn(&install32.step);

    // --- Shared library modules ---
    //
    // libc_heap.zig (per-process malloc/free/realloc + heap state) is the
    // hottest file in lib/; we want edits there to NOT trigger every app
    // to recompile. Neither `addLibrary + linkLibrary` nor
    // `addLibrary + addObjectFile(getEmittedBin())` decouples the source
    // hash — both propagate the Zig-internal module hash to consumers, so
    // touching libc_heap.zig re-runs ~50 app compiles (~2 min).
    //
    // The real decoupling: invoke `zig build-lib` as an external system
    // command, producing a .a file that Zig's higher-level build cache
    // treats as a plain opaque input. Consumers then `addObjectFile` the
    // .a's path — when its bytes change, only the *link* step on each app
    // re-runs (~100-300ms each); the Zig compile cache hits.
    const libc_heap_compile = b.addSystemCommand(&.{
        "/opt/zig-x86_64-linux-0.15.2/zig",
        "build-lib",
        "-target",
        "x86_64-freestanding-none",
        "-mcpu",
        "baseline",
        "-O",
        "ReleaseSafe",
    });
    libc_heap_compile.addFileArg(b.path("lib/libc_heap.zig"));
    const libc_heap_a = libc_heap_compile.addPrefixedOutputFileArg("-femit-bin=", "libc_heap.a");

    // The TLS client the same way: six programs speak HTTPS, and each took
    // 20 s and more to compile it for itself.
    const libtls_compile = b.addSystemCommand(&.{
        "/opt/zig-x86_64-linux-0.15.2/zig",
        "build-lib",
        "-target",
        "x86_64-freestanding-none",
        "-mcpu",
        "baseline",
        "-O",
        "ReleaseSafe",
    });
    libtls_compile.addFileArg(b.path("lib/libtls.zig"));
    libtls_compile.addFileInput(b.path("lib/libc.zig"));
    addTreeInputs(b, libtls_compile, "lib/tls");
    const libtls_a = libtls_compile.addPrefixedOutputFileArg("-femit-bin=", "libtls.a");

    const libc_mod = b.createModule(.{
        .root_source_file = b.path("lib/libc.zig"),
        .target = target,
        .optimize = optimize,
    });
    libc_mod.addObjectFile(libc_heap_a);
    libc_mod.addObjectFile(libtls_a);
    const font_mod = b.createModule(.{
        .root_source_file = b.path("lib/font.zig"),
        .target = target,
        .optimize = optimize,
    });
    const font16_mod = b.createModule(.{
        .root_source_file = b.path("lib/font8x16.zig"),
        .target = target,
        .optimize = optimize,
    });
    const font24_mod = b.createModule(.{
        .root_source_file = b.path("lib/font12x24.zig"),
        .target = target,
        .optimize = optimize,
    });
    // Shared 2D rasterization primitives — kernel gfx.zig and userspace
    // Canvas both wrap these. Kept in lib/ so both targets can import.
    const shapes_mod = b.createModule(.{
        .root_source_file = b.path("lib/shapes.zig"),
        .target = target,
        .optimize = optimize,
    });
    const graphics_mod = b.createModule(.{
        .root_source_file = b.path("lib/graphics.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "font", .module = font_mod },
            .{ .name = "font8x16", .module = font16_mod },
            .{ .name = "font12x24", .module = font24_mod },
            .{ .name = "shapes", .module = shapes_mod },
        },
    });
    const font_atlas_mod = b.createModule(.{
        .root_source_file = b.path("lib/font_atlas.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "graphics", .module = graphics_mod },
        },
    });
    const ui_mod = b.createModule(.{
        .root_source_file = b.path("lib/ui.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "graphics", .module = graphics_mod },
            .{ .name = "font", .module = font_mod },
            .{ .name = "font_atlas", .module = font_atlas_mod },
            .{ .name = "libc", .module = libc_mod },
        },
    });
    const app_mod = b.createModule(.{
        .root_source_file = b.path("lib/app.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "graphics", .module = graphics_mod },
            .{ .name = "libc", .module = libc_mod },
            .{ .name = "font_atlas", .module = font_atlas_mod },
            .{ .name = "ui", .module = ui_mod },
        },
    });
    const virgl_mod = b.createModule(.{
        .root_source_file = b.path("lib/virgl.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
        },
    });

    const venus_mod = b.createModule(.{
        .root_source_file = b.path("lib/venus.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
        },
    });

    const spirv_mod = b.createModule(.{
        .root_source_file = b.path("lib/spirv.zig"),
        .target = target,
        .optimize = optimize,
    });

    // HTTP/1.1 client + JSON parser. Both sit on top of libc (TLS / TCP
    // syscalls for http; malloc for json). Userspace apps import either
    // via the standard gui_imports tuple below.
    const http_mod = b.createModule(.{
        .root_source_file = b.path("lib/http.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
        },
    });
    const json_mod = b.createModule(.{
        .root_source_file = b.path("lib/json.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
        },
    });
    // Open-Meteo client built on http + json. Used by both the
    // terminal wx.elf and the GUI weather.elf so the API + WMO code
    // mapping lives in one place.
    const weather_mod = b.createModule(.{
        .root_source_file = b.path("lib/weather.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
            .{ .name = "http", .module = http_mod },
            .{ .name = "json", .module = json_mod },
        },
    });

    // Browser primitives. `render` is a generic allocation-free rich-text
    // layout/paint engine; `html` turns HTML into a render.Document; `webnav`
    // is URL normalize/resolve + back-forward history. Built on graphics/
    // font_atlas (render) and http (webnav) so the baby browser (app/web.zig)
    // — and any future reader — share one rendering + navigation core.
    const render_mod = b.createModule(.{
        .root_source_file = b.path("lib/render.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "graphics", .module = graphics_mod },
            .{ .name = "font_atlas", .module = font_atlas_mod },
        },
    });
    const html_mod = b.createModule(.{
        .root_source_file = b.path("lib/html.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "render", .module = render_mod },
        },
    });
    const webnav_mod = b.createModule(.{
        .root_source_file = b.path("lib/webnav.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http", .module = http_mod },
        },
    });

    // MTProto client library (tl/ige/factorize/rsa_pad/transport). The pure
    // crypto is zig-test'd off-target; transport/auth are the live pieces.
    const mtproto_mod = b.createModule(.{
        .root_source_file = b.path("lib/mtproto/mtproto.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libc", .module = libc_mod },
        },
    });

    // Helper to create a user-space app executable
    const gui_imports: []const std.Build.Module.Import = &.{
        .{ .name = "libc", .module = libc_mod },
        .{ .name = "graphics", .module = graphics_mod },
        .{ .name = "font", .module = font_mod },
        .{ .name = "ui", .module = ui_mod },
        .{ .name = "app", .module = app_mod },
        .{ .name = "font_atlas", .module = font_atlas_mod },
        .{ .name = "http", .module = http_mod },
        .{ .name = "json", .module = json_mod },
        .{ .name = "weather", .module = weather_mod },
        .{ .name = "mtproto", .module = mtproto_mod },
        .{ .name = "render", .module = render_mod },
        .{ .name = "html", .module = html_mod },
        .{ .name = "webnav", .module = webnav_mod },
    };

    // --- 2. USER APPS ---
    const app = b.addExecutable(.{
        .name = "app.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/shell.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
            },
        }),
    });
    app.setLinkerScript(b.path("app/linker.ld"));
    b.installArtifact(app);

    // GUI apps
    const gui_apps = .{
        .{ "gui_demo.elf", "app/gui_demo.zig" },
        .{ "sysmon.elf", "app/sysmon.zig" },
        .{ "calc.elf", "app/calc.zig" },
        // settings.elf moved below — it needs stb_image for the wallpaper
        // picker's thumbnail decode, which isn't wired into gui_imports.
        .{ "paint.elf", "app/paint.zig" },
        .{ "files.elf", "app/files.zig" },
        .{ "editor.elf", "app/editor.zig" },
        .{ "doom.elf", "app/doom.zig" },
        .{ "wc.elf", "app/wc.zig" },
        .{ "ls.elf", "app/ls.zig" },
        .{ "pipetest.elf", "app/pipetest.zig" },
        .{ "cat.elf", "app/cat.zig" },
        .{ "echo.elf", "app/echo.zig" },
        .{ "grep.elf", "app/grep.zig" },
        .{ "head.elf", "app/head.zig" },
        .{ "mmaptest.elf", "app/mmaptest.zig" },
        .{ "mapshare.elf", "app/mapshare.zig" },
        .{ "flushtest.elf", "app/flushtest.zig" },
        .{ "bareexit.elf", "app/bareexit.zig" },
        .{ "pmemdax.elf", "app/pmemdax.zig" },
        .{ "swaptest.elf", "app/swaptest.zig" },
        .{ "swapsys.elf", "app/swapsys.zig" },
        .{ "mtswap.elf", "app/mtswap.zig" },
        .{ "shmtest.elf", "app/shmtest.zig" },
        .{ "iouringtest.elf", "app/iouringtest.zig" },
        .{ "crashtest.elf", "app/crashtest.zig" },
        .{ "diskbench.elf", "app/diskbench.zig" },
        .{ "threadtest.elf", "app/threadtest.zig" },
        .{ "threadbrot.elf", "app/threadbrot.zig" },
        .{ "wintest.elf", "app/wintest.zig" },
        .{ "synctest.elf", "app/synctest.zig" },
        .{ "babel.elf", "app/babel.zig" },
        .{ "sigtest.elf", "app/sigtest.zig" },
        .{ "entrytest.elf", "app/entrytest.zig" },
        .{ "stoptest.elf", "app/stoptest.zig" },
        .{ "forktest.elf", "app/forktest.zig" },
        .{ "daemontest.elf", "app/daemontest.zig" },
        .{ "doortest.elf", "app/doortest.zig" },
        .{ "schedstress.elf", "app/schedstress.zig" },
        .{ "wakelat.elf", "app/wakelat.zig" },
        .{ "logd.elf", "app/logd.zig" },
        .{ "sleep.elf", "app/sleep.zig" },
        .{ "taskset.elf", "app/taskset.zig" },
        .{ "nice.elf", "app/nice.zig" },
        .{ "yes.elf", "app/yes.zig" },
        .{ "iretq_spin.elf", "app/iretq_spin.zig" },
        .{ "wget.elf", "app/wget.zig" },
        .{ "nslookup.elf", "app/nslookup.zig" },
        .{ "nc.elf", "app/nc.zig" },
        .{ "httpd.elf", "app/httpd.zig" },
        .{ "beep.elf", "app/beep.zig" },
        .{ "ps.elf", "app/ps.zig" },
        .{ "usbinfo.elf", "app/usbinfo.zig" },
        .{ "usbcat.elf", "app/usbcat.zig" },
        .{ "usbwrite.elf", "app/usbwrite.zig" },
        .{ "mkdir.elf", "app/mkdir.zig" },
        .{ "rmdir.elf", "app/rmdir.zig" },
        .{ "rm.elf", "app/rm.zig" },
        .{ "touch.elf", "app/touch.zig" },
        .{ "shutdown.elf", "app/shutdown.zig" },
        .{ "dmesg.elf", "app/dmesg.zig" },
        .{ "zbpf.elf", "app/zbpf.zig" },
        .{ "about.elf", "app/about.zig" },
        .{ "fastfetch.elf", "app/fastfetch.zig" },
        .{ "zigtop.elf", "app/zigtop.zig" },
        .{ "sigil.elf", "app/sigil.zig" },
        .{ "tg.elf", "app/tg.zig" },
        .{ "redteam.elf", "app/redteam.zig" },
        .{ "netstat.elf", "app/netstat.zig" },
        .{ "httpsget.elf", "app/httpsget.zig" },
        .{ "curl.elf", "app/curl.zig" },
        .{ "rndtest.elf", "app/rndtest.zig" },
        // tgmt.elf is built separately below — it links the truetype static
        // lib + a bundled Cyrillic font for its GUI (the shared gui_imports
        // tuple carries neither).
        .{ "jq.elf", "app/jq.zig" },
        .{ "wx.elf", "app/wx.zig" },
        .{ "weather.elf", "app/weather.zig" },
        // web.elf is built standalone below — it links stb_image for <img> decode.
    };

    inline for (gui_apps) |entry| {
        const exe = b.addExecutable(.{
            .name = entry[0],
            .root_module = b.createModule(.{
                .root_source_file = b.path(entry[1]),
                .target = target,
                .optimize = optimize,
                .imports = gui_imports,
            }),
        });
        exe.setLinkerScript(b.path("app/linker.ld"));
        b.installArtifact(exe);
    }

    // --- Linux-personality test programs (boot mode 19) ---
    // C against static musl, built the way a Linux toolchain builds them, then
    // stamped EI_OSABI=3 (ELFOSABI_LINUX): the loader routes OSABI 3 to the
    // Linux syscall layer (syscall/linux.zig), and toolchains emit 0, the same
    // as native apps. Installed into zig-out/bin, so they land in /bin.
    const linux_target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl });
    const lt_cflags = [_][]const u8{ "-std=gnu11", "-Wall", "-Werror" };
    const linux_tests = .{ "lt_basic", "lt_mm", "lt_thread", "lt_fs", "lt_proc", "lt_signal", "lt_tty", "lt_pty", "lt_procfs", "lt_net", "lt_oom" };
    inline for (linux_tests) |name| {
        const exe = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .target = linux_target,
                .optimize = .ReleaseSafe,
                .link_libc = true,
            }),
            .linkage = .static,
        });
        exe.root_module.addCSourceFile(.{ .file = b.path("linux-tests/" ++ name ++ ".c"), .flags = &lt_cflags });
        exe.pie = false;
        b.getInstallStep().dependOn(&b.addInstallBinFile(stampOsabi(b, exe.getEmittedBin(), name ++ ".elf"), name ++ ".elf").step);
        // Also unstamped, as a binary built inside ZigOS comes out: a Linux
        // process's execve must run it as Linux all the same.
        if (comptime std.mem.eql(u8, name, "lt_proc")) {
            b.getInstallStep().dependOn(&b.addInstallBinFile(exe.getEmittedBin(), name ++ "_plain.elf").step);
        }
    }

    // A dynamically linked one, position independent: against musl's shared
    // libc, a library of its own and a plugin it opens with dlopen. The
    // libraries go to /lib (the image step takes zig-out/bin/*.so there);
    // musl's dynamic linker comes from tools/add_musl_to_image.sh.
    const lt_lib = b.addLibrary(.{
        .name = "ltdyn",
        .linkage = .dynamic,
        .root_module = b.createModule(.{ .target = linux_target, .optimize = .ReleaseSafe, .link_libc = true }),
    });
    lt_lib.root_module.addCSourceFile(.{ .file = b.path("linux-tests/lt_dynlib.c"), .flags = &lt_cflags });
    const lt_plug = b.addLibrary(.{
        .name = "ltplug",
        .linkage = .dynamic,
        .root_module = b.createModule(.{ .target = linux_target, .optimize = .ReleaseSafe, .link_libc = true }),
    });
    lt_plug.root_module.addCSourceFile(.{ .file = b.path("linux-tests/lt_dynplug.c"), .flags = &lt_cflags });
    lt_plug.root_module.linkLibrary(lt_lib);
    const lt_dyn = b.addExecutable(.{
        .name = "lt_dyn",
        .root_module = b.createModule(.{ .target = linux_target, .optimize = .ReleaseSafe, .link_libc = true }),
        .linkage = .dynamic,
    });
    lt_dyn.root_module.addCSourceFile(.{ .file = b.path("linux-tests/lt_dyn.c"), .flags = &lt_cflags });
    lt_dyn.root_module.linkLibrary(lt_lib);
    lt_dyn.pie = true;
    b.getInstallStep().dependOn(&b.addInstallBinFile(stampOsabi(b, lt_dyn.getEmittedBin(), "lt_dyn.elf"), "lt_dyn.elf").step);
    inline for (.{ lt_lib, lt_plug }) |lib| {
        b.getInstallStep().dependOn(&b.addInstallArtifact(lib, .{ .dest_dir = .{ .override = .bin } }).step);
    }

    // --- DOOM (real engine via doomgeneric) ---
    const doom_real = b.addExecutable(.{
        .name = "doom_real.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/doom_real.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
            },
        }),
    });
    doom_real.setLinkerScript(b.path("app/linker.ld"));
    doom_real.root_module.addCSourceFiles(.{
        .root = b.path("doom_src"),
        .files = &.{
            "am_map.c",    "d_event.c",   "d_items.c",   "d_iwad.c",
            "d_loop.c",    "d_main.c",    "d_mode.c",    "d_net.c",
            "doomdef.c",   "doomgeneric.c", "doomstat.c", "dstrings.c",
            "dummy.c",     "f_finale.c",  "f_wipe.c",    "g_game.c",
            "hu_lib.c",    "hu_stuff.c",  "i_cdmus.c",   "i_endoom.c",
            "i_input.c",   "i_joystick.c", "i_scale.c",  "i_sound.c",
            "i_system.c",  "i_timer.c",   "i_video.c",   "info.c",
            "m_argv.c",    "m_bbox.c",    "m_cheat.c",   "m_config.c",
            "m_controls.c", "m_fixed.c",  "m_menu.c",    "m_misc.c",
            "m_random.c",  "memio.c",     "p_ceilng.c",  "p_doors.c",
            "p_enemy.c",   "p_floor.c",   "p_inter.c",   "p_lights.c",
            "p_map.c",     "p_maputl.c",  "p_mobj.c",    "p_plats.c",
            "p_pspr.c",    "p_saveg.c",   "p_setup.c",   "p_sight.c",
            "p_spec.c",    "p_switch.c",  "p_telept.c",  "p_tick.c",
            "p_user.c",    "r_bsp.c",     "r_data.c",    "r_draw.c",
            "r_main.c",    "r_plane.c",   "r_segs.c",    "r_sky.c",
            "r_things.c",  "s_sound.c",   "sha1.c",      "sounds.c",
            "st_lib.c",    "st_stuff.c",  "statdump.c",  "tables.c",
            "v_video.c",   "w_checksum.c", "w_file.c",   "w_file_stdc.c",
            "w_main.c",    "w_wad.c",     "wi_stuff.c",  "z_zone.c",
        },
        .flags = &.{
            "-DDOOMGENERIC_RESX=640",
            "-DDOOMGENERIC_RESY=400",
            "-fno-stack-protector",
            "-Wno-implicit-function-declaration",
            "-Wno-int-conversion",
            "-Wno-pointer-sign",
            "-Wno-return-type",
            "-Wno-format",
            "-Wno-missing-declarations",
            "-Wno-shift-negative-value",
        },
    });
    doom_real.root_module.addSystemIncludePath(b.path("doom_src/include"));
    doom_real.root_module.addIncludePath(b.path("doom_src"));
    b.installArtifact(doom_real);

    // --- ABI oracle header (P6) ---
    // Run tools/gen_abi_header.zig to emit zig-out/abi/zigos_app_exports.h
    // with one C prototype per Zig export listed in the generator. Force-
    // include the header into the Quake C TUs below so missing/wrong
    // prototypes can never silently mis-decode return registers — fixing
    // the bug class that hid the 2026-05-21 Q_atof regression.
    const abi_gen = b.addExecutable(.{
        .name = "gen_abi_header",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/gen_abi_header.zig"),
            .target = b.graph.host,
            .optimize = .Debug,
        }),
    });
    const run_abi_gen = b.addRunArtifact(abi_gen);
    const abi_header_file = run_abi_gen.addOutputFileArg("zigos_app_exports.h");
    const abi_install = b.addInstallFileWithDir(abi_header_file, .{ .custom = "abi" }, "zigos_app_exports.h");
    b.getInstallStep().dependOn(&abi_install.step);

    // --- Quake 1 (real engine via vendored id WinQuake 1999 source) ---
    const quake1 = b.addExecutable(.{
        .name = "quake1.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/quake1.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
            },
        }),
    });
    quake1.setLinkerScript(b.path("app/linker.ld"));
    quake1.root_module.addCSourceFiles(.{
        .root = b.path("quake_src"),
        .files = &.{
            "cl_demo.c",   "cl_input.c",  "cl_main.c",   "cl_parse.c",  "cl_tent.c",
            "chase.c",     "cmd.c",       "common.c",    "console.c",   "crc.c",
            "cvar.c",      "draw.c",
            "d_edge.c",    "d_fill.c",    "d_init.c",    "d_modech.c",  "d_part.c",
            "d_polyse.c",  "d_scan.c",    "d_sky.c",     "d_sprite.c",  "d_surf.c",
            "d_vars.c",    "d_zpoint.c",
            "host.c",      "host_cmd.c",  "keys.c",      "menu.c",      "mathlib.c",
            "model.c",
            "net_loop.c",  "net_main.c",  "net_none.c",
            "nonintel.c",
            "pr_cmds.c",   "pr_edict.c",  "pr_exec.c",
            "r_aclip.c",   "r_alias.c",   "r_bsp.c",     "r_light.c",   "r_draw.c",
            "r_efrag.c",   "r_edge.c",    "r_misc.c",    "r_main.c",    "r_sky.c",
            "r_sprite.c",  "r_surf.c",    "r_part.c",    "r_vars.c",
            "screen.c",    "sbar.c",
            "snd_dma.c",   "snd_mem.c",   "snd_mix.c",
            "sv_main.c",   "sv_phys.c",   "sv_move.c",   "sv_user.c",
            "view.c",      "wad.c",       "world.c",     "zone.c",
            "cd_null.c",
            "sys_zigos.c",
        },
        .flags = &.{
            "-fno-stack-protector",
            "-fno-strict-aliasing",
            "-fno-builtin",
            "-ffreestanding",
            "-Wno-implicit-function-declaration",
            "-Wno-int-conversion",
            "-Wno-pointer-sign",
            "-Wno-return-type",
            "-Wno-format",
            "-Wno-missing-declarations",
            "-Wno-shift-negative-value",
            "-Wno-incompatible-pointer-types",
            "-Wno-parentheses",
            "-Wno-date-time",
            // GCC <10 default. Q1's renderer has tentative defs that
            // collide under lld's default strict mode (sadjust, tadjust,
            // bbextents et al appear in several r_*.c files).
            "-fcommon",
        },
    });
    quake1.root_module.addSystemIncludePath(b.path("quake_src/include"));
    quake1.root_module.addSystemIncludePath(b.path("doom_src/include"));
    quake1.root_module.addIncludePath(b.path("quake_src"));
    b.installArtifact(quake1);

    // --- STB_IMAGE — promoted to lib/image.zig 2026-05-28 ---
    //
    // Was: per-app translate-c + addCSourceFile + addIncludePath repeated
    // for each consumer (photo, settings, wallpaper).
    // Now: one static library bundles vendor/photo_lib.c + lib/stb_shims.zig
    // exports; one Zig module (lib/image.zig) provides the idiomatic
    // Pixel/decode API on top of the translate-c'd C surface. Consumers
    // need two lines: addImport("image", image_mod) + linkLibrary(stb_lib).
    //
    // Foundation for the upcoming VN-engine port (DDLC needs PNG+JPG
    // decode on the same shape as the photo viewer).
    const stb_tc = b.addTranslateC(.{
        .root_source_file = b.path("vendor/photo_lib.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const stb_mod = stb_tc.createModule();

    // C compile flags for the stb_image implementation TU.
    const stb_cflags = &[_][]const u8{
        "-fno-stack-protector",
        "-Wno-unused-but-set-variable",
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-shift-negative-value",
        "-DSTBI_NO_THREAD_LOCALS",
    };

    // Static library bundling the stb_image C impl + the Zig-side libc
    // shims (malloc/realloc/free/memset/memcpy/memmove/memcmp/abs) that
    // the C code calls. Linked once into each consumer; symbols pulled
    // in on demand.
    const stb_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "stb_image",
        .root_module = b.createModule(.{
            .root_source_file = b.path("lib/stb_shims.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            // No libc import — stb_shims.zig declares `extern fn __libc_*`
            // for the heap entrypoints it needs, and importing libc_mod
            // here would transitively bundle libc_heap.a inside stb_lib.a
            // (yields `ld.lld: archive member ... neither ET_REL nor LLVM
            // bitcode` warnings at every consumer link).
        }),
    });
    stb_lib.root_module.addCSourceFile(.{
        .file = b.path("vendor/photo_lib.c"),
        .flags = stb_cflags,
    });
    stb_lib.root_module.addIncludePath(b.path("vendor"));
    stb_lib.root_module.addSystemIncludePath(b.path("doom_src/include"));

    // Consumer-facing wrapper module — `@import("image")` from any app.
    // Imports the translate-c'd C surface internally; exposes Pixel +
    // decode() and a `raw` escape hatch for the rare direct-C-API caller.
    const image_mod = b.createModule(.{
        .root_source_file = b.path("lib/image.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stb", .module = stb_mod },
        },
    });

    // --- STB_TRUETYPE — vendored 2026-05-28 for the upcoming VN engine ---
    //
    // Same shape as stb_image above: translate-c'd slim C surface +
    // static library bundling the impl + Zig wrapper module. Math
    // overrides in vendor/text_lib.c keep us off libm (freestanding
    // builds break on the @floor / @cos lowering — see
    // [[zig-floor-freestanding-baseline]]).
    const tt_tc = b.addTranslateC(.{
        .root_source_file = b.path("vendor/text_lib.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const truetype_raw_mod = tt_tc.createModule();

    const tt_cflags = &[_][]const u8{
        "-fno-stack-protector",
        "-Wno-unused-but-set-variable",
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-shift-negative-value",
    };

    const truetype_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "truetype",
        .root_module = b.createModule(.{
            .root_source_file = b.path("lib/stb_shims.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            // No libc import — see stb_lib above for the rationale.
        }),
    });
    truetype_lib.root_module.addCSourceFile(.{
        .file = b.path("vendor/text_lib.c"),
        .flags = tt_cflags,
    });
    truetype_lib.root_module.addIncludePath(b.path("vendor"));

    const truetype_mod = b.createModule(.{
        .root_source_file = b.path("lib/truetype.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "truetype_raw", .module = truetype_raw_mod },
        },
    });

    // Force the static library to actually build even before the first
    // consumer comes online — catches C compilation issues now rather
    // than at first-use.
    b.installArtifact(truetype_lib);

    // --- TGMT (MTProto Telegram client) — first truetype consumer ---
    //
    // Pulled out of the gui_apps loop because its GUI renders real Cyrillic
    // contact names / messages, which the ASCII-only SF Pro atlas can't do.
    // It rasterizes a bundled DejaVu Sans TTF on the fly (lib/ttf_text.zig
    // over stb_truetype) and links the truetype static lib for that.
    const tg_font_mod = b.createModule(.{
        .root_source_file = b.path("lib/tg_font.zig"),
        .target = target,
        .optimize = optimize,
    });
    const ttf_text_mod = b.createModule(.{
        .root_source_file = b.path("lib/ttf_text.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "truetype", .module = truetype_mod },
            .{ .name = "graphics", .module = graphics_mod },
        },
    });
    const tgmt_exe = b.addExecutable(.{
        .name = "tgmt.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/tgmt.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "graphics", .module = graphics_mod },
                .{ .name = "ui", .module = ui_mod },
                .{ .name = "font_atlas", .module = font_atlas_mod },
                .{ .name = "mtproto", .module = mtproto_mod },
                .{ .name = "ttf_text", .module = ttf_text_mod },
                .{ .name = "tg_font", .module = tg_font_mod },
            },
        }),
    });
    tgmt_exe.setLinkerScript(b.path("app/linker.ld"));
    tgmt_exe.linkLibrary(truetype_lib);
    b.installArtifact(tgmt_exe);

    // --- STB_VORBIS — vendored 2026-05-28 for the VN-engine BGM path ---
    //
    // Same shape as stb_image / stb_truetype. Compiles stb_vorbis.c
    // with STB_VORBIS_NO_STDIO; vendor/c_math.c provides external-
    // linkage libm symbols (sqrt/cos/sin/exp/log/...) that stb_vorbis
    // calls by their standard names, backed by the same fsm_*
    // freestanding implementations the truetype lib uses internally.
    const vb_tc = b.addTranslateC(.{
        .root_source_file = b.path("vendor/vorbis_lib.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const vorbis_raw_mod = vb_tc.createModule();

    const vb_cflags = &[_][]const u8{
        "-fno-stack-protector",
        "-Wno-unused-but-set-variable",
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-shift-negative-value",
        "-Wno-parentheses",
        "-Wno-tautological-compare",
        "-Wno-tautological-pointer-compare",
        "-Wno-implicit-function-declaration",
    };

    const vorbis_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "vorbis",
        .root_module = b.createModule(.{
            .root_source_file = b.path("lib/stb_shims.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            // No libc import — see stb_lib above for the rationale.
        }),
    });
    vorbis_lib.root_module.addCSourceFile(.{
        .file = b.path("vendor/vorbis_lib.c"),
        .flags = vb_cflags,
    });
    vorbis_lib.root_module.addCSourceFile(.{
        .file = b.path("vendor/c_math.c"),
        .flags = vb_cflags,
    });
    vorbis_lib.root_module.addIncludePath(b.path("vendor"));
    vorbis_lib.root_module.addSystemIncludePath(b.path("doom_src/include"));

    const vorbis_mod = b.createModule(.{
        .root_source_file = b.path("lib/vorbis.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "vorbis_raw", .module = vorbis_raw_mod },
        },
    });
    b.installArtifact(vorbis_lib);
    _ = vorbis_mod; // suppress unused-var; first audio consumer wires it up

    // --- MIXER — userspace multi-voice mixer for VN-engine audio paths ---
    //
    // No C deps; just a Zig module callers import alongside vorbis. The
    // VN engine will plug stb_vorbis decoders into the mixer's pull
    // callbacks and submit the mixed buffer via audio_write.
    const mixer_mod = b.createModule(.{
        .root_source_file = b.path("lib/mixer.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = mixer_mod; // suppress unused-var; first VN-engine consumer wires it up

    // --- SETTINGS (uses image.decode for wallpaper-picker thumbnails) ---
    const settings_exe = b.addExecutable(.{
        .name = "settings.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/settings.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "graphics", .module = graphics_mod },
                .{ .name = "font", .module = font_mod },
                .{ .name = "ui", .module = ui_mod },
                .{ .name = "app", .module = app_mod },
                .{ .name = "font_atlas", .module = font_atlas_mod },
                .{ .name = "image", .module = image_mod },
            },
        }),
    });
    settings_exe.setLinkerScript(b.path("app/linker.ld"));
    settings_exe.linkLibrary(stb_lib);
    b.installArtifact(settings_exe);

    // --- PHOTO VIEWER ---
    const photo = b.addExecutable(.{
        .name = "photo.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/photo.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "image", .module = image_mod },
                .{ .name = "graphics", .module = graphics_mod },
                .{ .name = "ui", .module = ui_mod },
                .{ .name = "app", .module = app_mod },
                .{ .name = "font_atlas", .module = font_atlas_mod },
            },
        }),
    });
    photo.setLinkerScript(b.path("app/linker.ld"));
    photo.linkLibrary(stb_lib);
    b.installArtifact(photo);

    // --- WEB BROWSER (standalone — links stb_image for <img> decode) ---
    // Moved out of the gui_apps loop because, like photo/settings, it needs
    // the image module + stb_image static lib (the shared gui_imports tuple
    // carries neither). Keeps its render/html/webnav/http primitives.
    const web = b.addExecutable(.{
        .name = "web.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/web.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "graphics", .module = graphics_mod },
                .{ .name = "font_atlas", .module = font_atlas_mod },
                .{ .name = "ui", .module = ui_mod },
                .{ .name = "http", .module = http_mod },
                .{ .name = "render", .module = render_mod },
                .{ .name = "html", .module = html_mod },
                .{ .name = "webnav", .module = webnav_mod },
                .{ .name = "image", .module = image_mod },
            },
        }),
    });
    web.setLinkerScript(b.path("app/linker.ld"));
    web.linkLibrary(stb_lib);
    b.installArtifact(web);

    // --- WALLPAPER (one-shot boot helper) ---
    const wallpaper = b.addExecutable(.{
        .name = "wallpaper.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/wallpaper.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "image", .module = image_mod },
            },
        }),
    });
    wallpaper.setLinkerScript(b.path("app/linker.ld"));
    wallpaper.linkLibrary(stb_lib);
    b.installArtifact(wallpaper);

    // --- VN ENGINE (skeleton — assets / scripting iteratively land 2026-W22+) ---
    //
    // Standalone exec because the VN engine pulls in the asset/audio side
    // (image + mixer + vorbis + truetype) that the standard gui_imports
    // tuple intentionally doesn't carry. The current skeleton doesn't yet
    // @import the audio/text libs, but the wiring is here so the next
    // iteration can drop them in without touching build.zig.
    const vn = b.addExecutable(.{
        .name = "vn.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/vn.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "graphics", .module = graphics_mod },
                .{ .name = "ui", .module = ui_mod },
                .{ .name = "font_atlas", .module = font_atlas_mod },
                .{ .name = "image", .module = image_mod },
                .{ .name = "json", .module = json_mod },
            },
        }),
    });
    vn.setLinkerScript(b.path("app/linker.ld"));
    vn.linkLibrary(stb_lib);
    b.installArtifact(vn);

    // --- GPU TEST APP ---
    const gpu_test = b.addExecutable(.{
        .name = "gpu_test.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/gpu_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "virgl", .module = virgl_mod },
            },
        }),
    });
    gpu_test.setLinkerScript(b.path("app/linker.ld"));
    b.installArtifact(gpu_test);

    // --- VENUS TEST APP ---
    const venus_test = b.addExecutable(.{
        .name = "venus_test.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/venus_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "venus", .module = venus_mod },
            },
        }),
    });
    venus_test.setLinkerScript(b.path("app/linker.ld"));
    b.installArtifact(venus_test);

    const vulkan_triangle = b.addExecutable(.{
        .name = "vulkan_triangle.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/vulkan_triangle.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "venus", .module = venus_mod },
            },
        }),
    });
    vulkan_triangle.setLinkerScript(b.path("app/linker.ld"));
    b.installArtifact(vulkan_triangle);

    // --- VULKAN CUBE APP ---
    const vulkan_cube = b.addExecutable(.{
        .name = "vulkan_cube.elf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("app/vulkan_cube.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libc", .module = libc_mod },
                .{ .name = "venus", .module = venus_mod },
                .{ .name = "spirv", .module = spirv_mod },
            },
        }),
    });
    vulkan_cube.setLinkerScript(b.path("app/linker.ld"));
    b.installArtifact(vulkan_cube);

    // --- 3. KERNEL.SYM (binary symbol table for in-kernel backtraces) ---
    // Reads kernel.elf, runs nm + gen_kernel_syms.py, drops KERNEL.SYM into
    // zig-out/bin. Hashed by kernel artifact, so it only re-runs when the
    // kernel actually relinks — same as any other Zig artifact.
    const mksym = b.addSystemCommand(&.{
        "bash", "-c",
        \\nm -nS "$1" | grep ' [TtBbDdRr] ' | python3 tools/gen_kernel_syms.py "$2"
        ,
        "mksym",
    });
    mksym.addArtifactArg(kernel);
    const sym_lazy = mksym.addOutputFileArg("KERNEL.SYM");
    const install_sym = b.addInstallBinFile(sym_lazy, "KERNEL.SYM");
    b.getInstallStep().dependOn(&install_sym.step);

    const sym_step = b.step("sym", "Generate KERNEL.SYM");
    sym_step.dependOn(&install_sym.step);

    // --- KERNEL.LINE (DWARF line-table dump for source-level backtraces) ---
    // Pre-resolves every kernel RIP to (file, line) at build time so the
    // in-kernel autopsy can print `sysFoo+0xN at file.zig:123` without
    // shipping the full DWARF info. Same lifetime semantics as KERNEL.SYM.
    const mklines = b.addSystemCommand(&.{
        "bash", "-c",
        \\objdump --dwarf=decodedline "$1" | LC_ALL=C python3 tools/gen_kernel_lines.py "$2"
        ,
        "mklines",
    });
    mklines.addArtifactArg(kernel);
    const lines_lazy = mklines.addOutputFileArg("KERNEL.LINE");
    const install_lines = b.addInstallBinFile(lines_lazy, "KERNEL.LINE");
    b.getInstallStep().dependOn(&install_lines.step);

    const lines_step = b.step("lines", "Generate KERNEL.LINE (DWARF line table)");
    lines_step.dependOn(&install_lines.step);

    // --- Generate BUILD.ID file (matches the build_id linked into the kernel) ---
    // Written as 16 ASCII hex chars (uppercase, no newline) so it parses identically
    // on the kernel side. Lives in zig-out/bin so mktar picks it up.
    const mk_buildid = b.addSystemCommand(&.{
        "bash", "-c",
        b.fmt(
            \\mkdir -p zig-out/bin
            \\printf '%016X' {d} > zig-out/bin/BUILD.ID
            \\echo "[build] ID = $(cat zig-out/bin/BUILD.ID)"
        , .{build_id_value}),
    });

    // --- Create FAT32 disk image (64MB) with ELF binaries + KERNEL.SYM + WAD ---
    const mkdisk = b.addSystemCommand(&.{
        "bash", "-c",
        \\set -e
        \\T0=$(date +%s%3N)
        \\# Skip if disk.img is newer than every input — saves ~1s on kernel-only edits.
        \\if [ -f disk.img ]; then
        \\  newest=$(ls -t zig-out/bin/*.elf zig-out/bin/KERNEL.SYM zig-out/bin/BUILD.ID doom1.wad 2>/dev/null | head -1 || true)
        \\  if [ -n "$newest" ] && [ "$newest" -ot disk.img ]; then
        \\    echo "[disk] up-to-date $(($(date +%s%3N)-T0))ms"
        \\    exit 0
        \\  fi
        \\fi
        \\dd if=/dev/zero of=disk.img bs=1M count=256 2>/dev/null
        \\mkfs.fat -F 32 disk.img >/dev/null
        \\for f in zig-out/bin/*.elf; do
        \\  [ -f "$f" ] && mcopy -i disk.img "$f" ::
        \\done
        \\[ -f zig-out/bin/KERNEL.SYM ] && mcopy -i disk.img zig-out/bin/KERNEL.SYM ::
        \\[ -f zig-out/bin/BUILD.ID ] && mcopy -i disk.img zig-out/bin/BUILD.ID ::
        \\[ -f doom1.wad ] && mcopy -i disk.img doom1.wad ::
        \\for f in www/*; do
        \\  [ -f "$f" ] && mcopy -i disk.img "$f" ::
        \\done
        \\echo "[disk] rebuilt $(($(date +%s%3N)-T0))ms"
        ,
    });
    mkdisk.step.dependOn(b.getInstallStep());
    mkdisk.step.dependOn(&install_sym.step);
    mkdisk.step.dependOn(&mk_buildid.step);
    const populate_disk = b.step("disk", "Create FAT32 disk.img with ELFs + KERNEL.SYM + doom1.wad");
    populate_disk.dependOn(&mkdisk.step);

    // --- Create ext2 disk image (512 MB) via genext2fs ---
    // No sudo, no losetup, no mkfs.ext2 — `genext2fs` creates a fully-formed
    // rev-1 ext2 image from a staging directory in one shot. Reproducible:
    // same staging tree → byte-identical image (modulo timestamps, which
    // `-f` can fix if we ever need that for build caching).
    //
    // Layout: 4 KB blocks (matches our driver's clamp), 16 384 blocks =
    // 64 MB, ~512 inodes (lots of headroom for ~50 files we currently
    // ship). `-q` squashes uid/perm so everything is root-owned with
    // sane defaults — kernel ignores both, but it makes images
    // byte-deterministic.
    //
    // Staging tree mirrors the runtime layout we want once ext2 is rooted
    // at `/`:
    //   /bin/*.elf   — every shipped app
    //   /KERNEL.SYM  — symbol table for in-kernel backtraces
    //   /BUILD.ID    — bootloader/kernel build_id check
    //   /share/*     — doom1.wad + www/* assets
    //   /etc/motd    — sanity-check string read by ext2 smoke tests
    const mkext2 = b.addSystemCommand(&.{
        "bash", "-c",
        \\set -e
        \\T0=$(date +%s%3N)
        \\IMG=ext2.img
        \\STAGE=zig-out/ext2-stage
        \\MB=$1
        \\
        \\# Skip rebuild if every input file is older than the image and the
        \\# image has the size asked for.
        \\if [ -f $IMG ] && [ "$(stat -c %s $IMG)" = "$((MB * 1048576))" ]; then
        \\  newest=$( { ls -t zig-out/bin/*.elf zig-out/bin/*.so zig-out/bin/KERNEL.SYM zig-out/bin/BUILD.ID zig-out/bin/BOOTX64.efi doom1.wad www/* linux-bin/* lib/tls/ca-bundle.pem 2>/dev/null; find share -type f -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2; } | head -1 || true)
        \\  if [ -n "$newest" ] && [ "$newest" -ot $IMG ]; then
        \\    echo "[ext2] up-to-date $(($(date +%s%3N)-T0))ms"
        \\    exit 0
        \\  fi
        \\fi
        \\
        \\rm -rf $STAGE
        \\mkdir -p $STAGE/bin $STAGE/lib $STAGE/etc $STAGE/share $STAGE/var/log
        \\for f in zig-out/bin/*.elf; do
        \\  [ -f "$f" ] && cp "$f" $STAGE/bin/
        \\done
        \\# Shared libraries of the Linux test programs, where musl's dynamic
        \\# linker looks by default.
        \\for f in zig-out/bin/*.so; do
        \\  [ -f "$f" ] && cp "$f" $STAGE/lib/
        \\done
        \\# Linux-personality test binaries: hand-built static x86-64 ELFs
        \\# (EI_OSABI=3) staged into /bin next to native apps. The loader routes
        \\# them to the Linux syscall layer (syscall/linux.zig) by their OSABI.
        \\for f in linux-bin/*; do
        \\  [ -f "$f" ] && cp "$f" $STAGE/bin/
        \\done
        \\[ -f zig-out/bin/KERNEL.SYM ] && cp zig-out/bin/KERNEL.SYM $STAGE/
        \\[ -f zig-out/bin/KERNEL.LINE ] && cp zig-out/bin/KERNEL.LINE $STAGE/
        \\[ -f zig-out/bin/BUILD.ID ] && cp zig-out/bin/BUILD.ID $STAGE/
        \\# /boot payload — the raw bootloader + kernel images the installer
        \\# copies onto a target disk's ESP. The running kernel cannot read its
        \\# own boot ESP (QEMU fat:rw: over IDE, invisible to the NVMe-only
        \\# block layer), so the bytes to install must live on the root fs.
        \\mkdir -p $STAGE/boot
        \\[ -f zig-out/bin/BOOTX64.efi ] && cp zig-out/bin/BOOTX64.efi $STAGE/boot/BOOTX64.EFI
        \\[ -f zig-out/bin/kernel.elf ] && cp zig-out/bin/kernel.elf $STAGE/boot/kernel.elf
        \\[ -f doom1.wad ] && cp doom1.wad $STAGE/share/
        \\for f in www/*; do
        \\  [ -f "$f" ] && cp "$f" $STAGE/share/
        \\done
        \\# Recursive copy so nested data dirs land at the right path —
        \\# e.g. share/quake/id1/pak0.pak → /share/quake/id1/pak0.pak.
        \\if [ -d share ]; then
        \\  cp -r share/. $STAGE/share/
        \\fi
        \\printf "ext2 read test, hello from /etc/motd\n" > $STAGE/etc/motd
        \\# Root certificates: lib/tls reads them here, and so do musl programs.
        \\mkdir -p $STAGE/etc/ssl
        \\cp lib/tls/ca-bundle.pem $STAGE/etc/ssl/cert.pem
        \\# Pre-touch /var/log/messages so logd can O_APPEND it (ext2 driver
        \\# has no createFile yet, so files must exist before first open).
        \\: > $STAGE/var/log/messages
        \\cat > $STAGE/etc/zigos.conf <<'EOF'
        \\# ZigOS UI configuration
        \\# Edit values 0..N to change appearance / input. Saved by the Settings
        \\# app and read by the desktop at boot. The editor opens this file too:
        \\# Ctrl+S to save your changes.
        \\#
        \\# resolution    0=1280x720, 1=1920x1080
        \\# background    0=blue, 1=purple, 2=green, 3=red
        \\# theme         0=light, 1=dark
        \\# mouse_speed   0=slow, 1=normal, 2=fast
        \\# dock_pos      0=bottom, 1=top
        \\resolution=1
        \\background=0
        \\theme=1
        \\mouse_speed=1
        \\dock_pos=0
        \\EOF
        \\
        \\# -B 4096 block size; per MiB 256 blocks and 16 inodes, so the default
        \\# 512 MiB image has 131072 blocks and 8192 inodes. The on-disk file
        \\# ends up sparse so unused capacity costs ~nothing. The inode table
        \\# covers DDLC's ~1500 small assets (442 PNG + 64 OGG + ~1000 misc)
        \\# with headroom for system files.
        \\# genext2fs won't cleanly overwrite an existing image — remove first
        \\# so a triggered rebuild (e.g. a new input under linux-bin/) succeeds.
        \\rm -f $IMG
        \\genext2fs -B 4096 -b $((MB * 256)) -N $((MB * 16)) -d $STAGE -q $IMG
        \\echo "[ext2] rebuilt ($(du -h $IMG | cut -f1)) $(($(date +%s%3N)-T0))ms"
        ,
        "mkext2",
    });
    // A build inside ZigOS wants room for the compiler, its lib/ and the
    // caches of a kernel build: -Dext2-mb=2048.
    const ext2_mb = b.option(u32, "ext2-mb", "Size of ext2.img in MiB (default 512)") orelse 512;
    mkext2.addArg(b.fmt("{d}", .{ext2_mb}));
    mkext2.step.dependOn(b.getInstallStep());
    mkext2.step.dependOn(&mk_buildid.step);
    const ext2_step = b.step("ext2", "Create ext2.img via genext2fs (no sudo)");
    ext2_step.dependOn(&mkext2.step);

    // --- Create tarfs disk.tar (project root, used as IDE index=0) ---
    const mktar = b.addSystemCommand(&.{
        "bash", "-c",
        \\set -e
        \\T0=$(date +%s%3N)
        \\# Skip if disk.tar is newer than every app .elf AND BUILD.ID — kernel-only
        \\# edits don't need a fresh tar, but app edits and new build IDs absolutely do.
        \\if [ -f disk.tar ]; then
        \\  newest=$(ls -t zig-out/bin/*.elf zig-out/bin/BUILD.ID 2>/dev/null | head -1 || true)
        \\  if [ -n "$newest" ] && [ "$newest" -ot disk.tar ]; then
        \\    echo "[tar] up-to-date $(($(date +%s%3N)-T0))ms"
        \\    exit 0
        \\  fi
        \\fi
        \\cd zig-out/bin
        \\# Order matters — before its index is built, tarfs scans only the
        \\# first 8000 sectors (4 MB). KERNEL.SYM goes early so symbols.loadKernelSymbols
        \\# always finds it regardless of what's on IDE2 (FAT32 or ext2 in
        \\# Phase 1-2 dev). app.elf next so the shell is always loadable.
        \\# Then tiny + CLI staples + GUI apps.
        \\tar cf ../../disk.tar \
        \\  BUILD.ID KERNEL.SYM KERNEL.LINE \
        \\  app.elf \
        \\  gui_demo.elf pipetest.elf sigtest.elf entrytest.elf stoptest.elf \
        \\  cat.elf ls.elf wc.elf echo.elf grep.elf head.elf sleep.elf taskset.elf nice.elf yes.elf iretq_spin.elf \
        \\  ps.elf dmesg.elf mkdir.elf rmdir.elf rm.elf touch.elf shutdown.elf beep.elf \
        \\  sysmon.elf calc.elf settings.elf files.elf about.elf fastfetch.elf zigtop.elf sigil.elf tg.elf \
        \\  paint.elf editor.elf doom.elf vn.elf gpu_test.elf vulkan_triangle.elf \
        \\  venus_test.elf vulkan_cube.elf doom_real.elf \
        \\  mmaptest.elf mapshare.elf flushtest.elf bareexit.elf threadtest.elf threadbrot.elf wintest.elf synctest.elf babel.elf forktest.elf daemontest.elf schedstress.elf logd.elf photo.elf wallpaper.elf \
        \\  shmtest.elf iouringtest.elf redteam.elf wakelat.elf doortest.elf
        \\echo "[tar] rebuilt $(($(date +%s%3N)-T0))ms"
        ,
    });
    mktar.step.dependOn(b.getInstallStep());
    mktar.step.dependOn(&mk_buildid.step);
    mktar.step.dependOn(b.getInstallStep());
    const tar_step = b.step("tar", "Create disk.tar (tarfs)");
    tar_step.dependOn(&mktar.step);

    // --- UEFI BOOTLOADER ---
    const uefi_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .uefi,
        .abi = .msvc,
    });

    // SF Pro AA atlases for the UEFI menu/splash. Lives in `lib/` so its
    // `@embedFile("assets/font_16.bin")` resolves inside the lib/ package.
    // Built as a module with the uefi/msvc target so it links into the
    // bootloader's PE/COFF output without ABI mismatch.
    const bootloader_aa_font_mod = b.createModule(.{
        .root_source_file = b.path("lib/aa_font_uefi.zig"),
        .target = uefi_target,
        .optimize = .ReleaseSafe,
    });

    // The same file as the kernel's boot_protocol: Zig wants a module
    // instance per target.
    const bootloader_boot_protocol_mod = b.createModule(.{
        .root_source_file = b.path("lib/boot_protocol.zig"),
        .target = uefi_target,
        .optimize = .ReleaseSafe,
    });

    const bootloader = b.addExecutable(.{
        .name = "BOOTX64",
        .root_module = b.createModule(.{
            .root_source_file = b.path("uefi/uefi_boot.zig"),
            .target = uefi_target,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "aa_font", .module = bootloader_aa_font_mod },
                .{ .name = "boot_protocol", .module = bootloader_boot_protocol_mod },
            },
        }),
    });
    // Embed the same build_id into the bootloader so it can stamp every
    // BootInfo it produces. The kernel compares this to its own
    // build_id at startup — divergence means kernel.elf
    // and BOOTX64.efi came from different builds (one stale on disk).
    bootloader.root_module.addObject(buildIdObject(b, bootloader.root_module.resolved_target.?, .default, build_id_value));
    b.installArtifact(bootloader);

    // `zig build bootloader` — BOOTX64.efi alone, the loader's `zig build kernel`.
    const bootloader_step = b.step("bootloader", "Build BOOTX64.efi alone (no kernel, no apps, no images)");
    bootloader_step.dependOn(&b.addInstallArtifact(bootloader, .{}).step);

    // --- Create ESP (EFI System Partition) FAT32 image with MBR ---
    // Uses fdisk + losetup for proper partition table (required by OVMF)
    const mkesp = b.addSystemCommand(&.{
        "bash", "-c",
        \\set -e
        \\IMG=zig-out/bin/esp.img
        \\dd if=/dev/zero of=$IMG bs=1M count=34 2>/dev/null
        \\printf 'o\nn\np\n1\n2048\n\nt\nef\na\nw\n' | fdisk $IMG >/dev/null 2>&1
        \\LOOP=$(sudo losetup -f --show -o 1048576 --sizelimit 34603008 $IMG)
        \\sudo mkfs.fat -F 32 $LOOP >/dev/null 2>&1
        \\sudo mkdir -p /tmp/zigos_esp
        \\sudo mount $LOOP /tmp/zigos_esp
        \\sudo mkdir -p /tmp/zigos_esp/EFI/BOOT
        \\sudo cp zig-out/bin/BOOTX64.efi /tmp/zigos_esp/EFI/BOOT/BOOTX64.EFI
        \\sudo cp zig-out/bin/kernel.elf /tmp/zigos_esp/kernel.elf
        \\sync
        \\sudo umount /tmp/zigos_esp
        \\sudo losetup -d $LOOP
        \\[ -f ovmf_vars.fd ] || cp /usr/share/OVMF/OVMF_VARS_4M.fd ovmf_vars.fd
        \\echo "[build] ESP image ready: $IMG"
        ,
    });
    mkesp.step.dependOn(&bootloader.step);
    mkesp.step.dependOn(&kernel.step);
    const esp_step = b.step("esp", "Build UEFI ESP image (real partitioned image, needs sudo)");
    esp_step.dependOn(&mkesp.step);

    // --- ESP DIRECTORY for QEMU's fat:rw: virtual filesystem ---
    // Plain directory tree mirroring the ESP layout. QEMU exposes it as a
    // virtual FAT block device via `-drive file=fat:32:rw:zig-out/esp,...`,
    // so OVMF sees a real ESP without losetup/mount/sudo. Rebuild cost is
    // two `cp` calls per kernel change. Used by run-uefi.sh.
    const mkesp_dir = b.addSystemCommand(&.{
        "bash", "-c",
        \\set -e
        \\T0=$(date +%s%3N)
        \\mkdir -p zig-out/esp/EFI/BOOT
        \\cp zig-out/bin/BOOTX64.efi zig-out/esp/EFI/BOOT/BOOTX64.EFI
        \\cp zig-out/bin/kernel.elf zig-out/esp/kernel.elf
        \\echo "[esp-dir] rebuilt $(($(date +%s%3N)-T0))ms"
        ,
    });
    mkesp_dir.step.dependOn(&bootloader.step);
    mkesp_dir.step.dependOn(&kernel.step);
    // The cp commands read from zig-out/bin/{kernel.elf,BOOTX64.efi} —
    // which only exist AFTER the install step copies them out of the
    // compile cache. Depending on kernel.step + bootloader.step alone
    // is NOT enough: those produce cache-path artifacts, not zig-out/bin
    // files. Without this dependency mkesp_dir can fire between compile
    // and install, reading a STALE zig-out/bin/kernel.elf from the
    // previous build — the exact symptom observed 2026-05-20 (esp had
    // build_id 24CC, bin had 253B, both touched within 35ms).
    mkesp_dir.step.dependOn(b.getInstallStep());
    // Declare the real file inputs so the step's input-hash flips when
    // either binary changes. Without this, Zig's addSystemCommand cache
    // treats the bash-script argv as the only input and skips the cp
    // forever after the first successful run — leaving zig-out/esp/
    // serving a stale kernel.elf even though kernel.step rebuilt.
    // (Captured 2026-05-15 in feedback_esp_kernel_cp_after_build memory;
    // 2026-05-20: structurally fixed here rather than via post-build cp.)
    mkesp_dir.addFileInput(kernel.getEmittedBin());
    mkesp_dir.addFileInput(bootloader.getEmittedBin());
    const esp_dir_step = b.step("esp-dir", "Create ESP dir tree for QEMU fat:rw: (no sudo)");
    esp_dir_step.dependOn(&mkesp_dir.step);

    // --- 4. META STEPS ---

    // `zig build all` — rebuild everything in one shot:
    // kernel + apps + KERNEL.SYM + disk.img + disk.tar + ext2.img + esp.img.
    // Skips per-step work that's already up-to-date (Zig hashes inputs).
    const all_step = b.step("all", "Build kernel, apps, KERNEL.SYM, disk.img, disk.tar, ext2.img, esp.img");
    all_step.dependOn(b.getInstallStep());
    all_step.dependOn(&mkdisk.step);
    all_step.dependOn(&mktar.step);
    all_step.dependOn(&mkext2.step);
    all_step.dependOn(&mkesp.step);

    // Make `zig build` (no args) regenerate disk.tar + disk.img + ext2.img too
    // — that way the running OS always boots fresh app binaries, no more
    // silently booting last hour's tar with this hour's kernel. ESP stays
    // out (needs sudo for the partitioned image, though `mkesp_dir` provides
    // a no-sudo dir-tree variant for QEMU's `fat:rw:`). We DO warn loudly if
    // esp.img is older than kernel.elf.
    const esp_stale_check = b.addSystemCommand(&.{
        "bash", "-c",
        \\if [ -f zig-out/bin/esp.img ] && [ zig-out/bin/kernel.elf -nt zig-out/bin/esp.img ]; then
        \\  echo "[esp] WARNING: zig-out/bin/esp.img is older than kernel.elf — run 'sudo zig build esp' before booting under UEFI" >&2
        \\fi
        \\true
        ,
    });
    esp_stale_check.step.dependOn(b.getInstallStep());

    const default_with_disk = b.step("default", "");
    default_with_disk.dependOn(b.getInstallStep());
    default_with_disk.dependOn(&mkdisk.step);
    default_with_disk.dependOn(&mktar.step);
    default_with_disk.dependOn(&mkext2.step);
    default_with_disk.dependOn(&mkesp_dir.step);
    default_with_disk.dependOn(&esp_stale_check.step);
    b.default_step = default_with_disk;

    // `zig build clean` — wipe local + global caches and zig-out.
    // Only needed when the cache poisons itself (rare); used to force a
    // full rebuild when source changes are silently ignored.
    const clean_cmd = b.addSystemCommand(&.{
        "bash", "-c",
        \\rm -rf .zig-cache zig-out
        \\rm -rf "$HOME/.cache/zig"
        \\echo "[clean] caches and zig-out cleared"
        ,
    });
    const clean_step = b.step("clean", "Wipe .zig-cache, ~/.cache/zig, and zig-out");
    clean_step.dependOn(&clean_cmd.step);

    // `zig build debug` — boot QEMU with QEMU's gdbstub on :1234 and our
    // in-kernel stub bridged via COM2 on :1235. Doesn't halt at boot; gdb can
    // attach any time (e.g. after a kernel crash drops into the stub). Pass
    // `-Dhalt=true` to halt CPU until gdb sends `continue`.
    const halt_at_boot = b.option(bool, "halt", "Halt CPU at boot until gdb attaches and continues") orelse false;
    const debug_args = if (halt_at_boot)
        &[_][]const u8{ "bash", "-c", "./run-debug.sh --halt" }
    else
        &[_][]const u8{ "bash", "-c", "./run-debug.sh" };
    const debug_cmd = b.addSystemCommand(debug_args);
    // Build kernel first so the .elf is fresh.
    debug_cmd.step.dependOn(b.getInstallStep());
    const debug_step = b.step("debug", "Boot under QEMU with gdbstub on :1234 (use -Dhalt=true to pause at boot)");
    debug_step.dependOn(&debug_cmd.step);
}

const Sanitizer = enum { kasan, kcsan };

/// The build id as an object of one constant. Linked, not compiled in: a new
/// id then costs a link and not the whole kernel.
fn buildIdObject(b: *std.Build, target: std.Build.ResolvedTarget, code_model: std.builtin.CodeModel, id: u64) *std.Build.Step.Compile {
    const source = b.addWriteFiles().add("build_id.zig", b.fmt("export const zigos_build_id: u64 = 0x{X};\n", .{id}));
    return b.addObject(.{
        .name = "build_id",
        .root_module = b.createModule(.{
            .root_source_file = source,
            .target = target,
            .optimize = .ReleaseSmall,
            .code_model = code_model,
        }),
    });
}

/// The LLVM whose tools read what this compiler writes: Zig 0.15 emits IR
/// for LLVM 20.
const LLVM_TOOLS = "20";

/// The kernel's Zig code as an object with one sanitizer pass run over it:
/// LLVM IR out of the compiler, the functions to instrument marked by
/// tools/<pass>_inject.py, the pass, code generation. Every stage is a step
/// with its file as input, so the build's cache covers the chain, and the
/// module is the one a plain build compiles — there is no second list of
/// options or imports to keep up with it.
fn instrumentedObject(b: *std.Build, kernel_code: *std.Build.Module, pass: Sanitizer) std.Build.LazyPath {
    const to_ir = b.addObject(.{
        .name = "kernel-ir",
        .root_module = kernel_code,
        .use_llvm = true,
    });

    // The path filter in kcsan_inject.py is by where the tree is: what the
    // kernel pulls in from the standard library stays as it was.
    const mark = b.addSystemCommand(&.{"python3"});
    mark.addFileArg(b.path(switch (pass) {
        .kasan => "tools/kasan_inject.py",
        .kcsan => "tools/kcsan_inject.py",
    }));
    mark.addFileArg(to_ir.getEmittedLlvmIr());
    const marked_ll = mark.addOutputFileArg("kernel-marked.ll");
    if (pass == .kcsan) mark.addArg(b.build_root.path orelse ".");

    const assemble = b.addSystemCommand(&.{"llvm-as-" ++ LLVM_TOOLS});
    assemble.addFileArg(marked_ll);
    assemble.addArg("-o");
    const marked_bc = assemble.addOutputFileArg("kernel-marked.bc");

    // What each runtime (src/debug/kasan.zig, kcsan.zig) was written
    // against: its callbacks and its shadow follow from these.
    const flags: []const []const u8 = switch (pass) {
        .kasan => &.{
            "-passes=asan<kernel>",
            "--asan-force-dynamic-shadow",
            "--asan-stack=false",
            "--asan-globals=false",
            "--asan-instrumentation-with-call-threshold=0",
        },
        .kcsan => &.{
            "-passes=tsan-module,function(tsan)",
            "--tsan-instrument-func-entry-exit=false",
            // The kernel's atomics are its own, not the pass's shims.
            "--tsan-instrument-atomics=false",
            "--tsan-instrument-memintrinsics=true",
            "--tsan-distinguish-volatile=true",
        },
    };
    const instrument = b.addSystemCommand(&.{"opt-" ++ LLVM_TOOLS});
    instrument.addArgs(flags);
    instrument.addFileArg(marked_bc);
    instrument.addArg("-o");
    const instrumented_bc = instrument.addOutputFileArg("kernel-instrumented.bc");

    const codegen = b.addSystemCommand(&.{
        "llc-" ++ LLVM_TOOLS,
        "-filetype=obj",
        "-relocation-model=static",
        "-code-model=kernel",
    });
    codegen.addFileArg(instrumented_bc);
    codegen.addArg("-o");
    return codegen.addOutputFileArg("kernel-instrumented.o");
}

/// How many parts tools/kernel_codegen.zig makes of the kernel. More of them
/// leave less to compile after an edit and more to cut.
const KERNEL_PARTS = 24;

/// The kernel's Zig code as the objects of a -Dfast-kernel build.
fn partObjects(b: *std.Build, kernel_code: *std.Build.Module) []const std.Build.LazyPath {
    // The front end alone. A Compile step cannot be told to stop there: with
    // bitcode as its output it still runs LLVM over the whole module.
    const front = b.addSystemCommand(&.{
        b.graph.zig_exe, "build-obj", "-fllvm", "-ferror-tracing", "-fno-emit-bin",
        "--name",        "kernel",
    });
    front.setName("kernel front end");
    const bitcode = front.addPrefixedOutputFileArg("--verbose-llvm-bc=", "kernel.bc");
    const target = kernel_code.resolved_target.?;
    const mode = b.fmt("-O{t}", .{kernel_code.optimize.?});
    const triple = target.query.zigTriple(b.allocator) catch @panic("OOM");
    const cpu = target.query.serializeCpuAlloc(b.allocator) catch @panic("OOM");
    var it = kernel_code.import_table.iterator();
    while (it.next()) |import| front.addArgs(&.{ "--dep", import.key_ptr.* });
    front.addArgs(&.{ mode, "-target", triple, "-mcpu", cpu, "-mcmodel", "kernel" });
    front.addPrefixedFileArg("-Mroot=", kernel_code.root_source_file.?);
    it = kernel_code.import_table.iterator();
    while (it.next()) |import| {
        const module = import.value_ptr.*;
        if (module.import_table.count() != 0) @panic("a module the kernel imports has imports of its own: name them in partObjects");
        front.addArgs(&.{ mode, "-target", triple, "-mcpu", cpu });
        front.addPrefixedFileArg(b.fmt("-M{s}=", .{import.key_ptr.*}), module.root_source_file.?);
    }
    front.addArgs(&.{ "--cache-dir", b.cache_root.path orelse ".", "--global-cache-dir", b.graph.global_cache_root.path orelse "." });
    // Everything the kernel's code may import or embed.
    addTreeInputs(b, front, "src");
    addTreeInputs(b, front, "lib");

    const codegen_exe = b.addExecutable(.{
        .name = "kernel_codegen",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/kernel_codegen.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
            .link_libc = true,
        }),
    });
    codegen_exe.root_module.linkSystemLibrary("LLVM-" ++ LLVM_TOOLS, .{});
    const codegen = b.addRunArtifact(codegen_exe);
    codegen.setName("kernel code generation");
    codegen.addFileArg(bitcode);
    codegen.addArg(b.cache_root.join(b.allocator, &.{"kernel-parts"}) catch @panic("OOM"));
    codegen.addArg(b.fmt("{d}", .{std.Thread.getCpuCount() catch 4}));
    const parts = b.allocator.alloc(std.Build.LazyPath, KERNEL_PARTS) catch @panic("OOM");
    for (parts, 0..) |*part, i| part.* = codegen.addOutputFileArg(b.fmt("kernel-{d}.o", .{i}));
    return parts;
}

/// Every file under `path` as an input of `run`.
fn addTreeInputs(b: *std.Build, run: *std.Build.Step.Run, path: []const u8) void {
    var dir = b.build_root.handle.openDir(path, .{ .iterate = true }) catch |e| std.debug.panic("{s}: {t}", .{ path, e });
    defer dir.close();
    var walker = dir.walk(b.allocator) catch @panic("OOM");
    defer walker.deinit();
    while (walker.next() catch |e| std.debug.panic("{s}: {t}", .{ path, e })) |entry| {
        if (entry.kind == .file) run.addFileInput(b.path(b.pathJoin(&.{ path, entry.path })));
    }
}

/// `bin` as `name`, stamped EI_OSABI=3 (ELFOSABI_LINUX): the loader routes
/// OSABI 3 to the Linux syscall layer, and toolchains write 0 there.
fn stampOsabi(b: *std.Build, bin: std.Build.LazyPath, name: []const u8) std.Build.LazyPath {
    const stamp = b.addSystemCommand(&.{
        "sh", "-c",
        \\cp "$1" "$2" && chmod u+w "$2" && printf '\003' | dd of="$2" bs=1 seek=7 count=1 conv=notrunc status=none
        , "stamp-osabi",
    });
    stamp.addFileArg(bin);
    return stamp.addOutputFileArg(name);
}

/// Reuse the existing BUILD.ID's value when no source under src/, lib/,
/// app/, or build.zig itself is newer than the stored ID file. Returns the
/// cached u64 on cache-hit, null otherwise (caller mints a fresh timestamp).
///
/// Without this, the build id changes on every `zig build`, and the kernel,
/// the loader and the images are put together again even when the edit was
/// confined to a single user-space file.
fn cachedBuildId(b: *std.Build) ?u64 {
    _ = b; // kept for forward-compat (e.g. b.path() if we add more sources)
    const id_path = "zig-out/bin/BUILD.ID";
    const cwd = std.fs.cwd();
    const id_stat = cwd.statFile(id_path) catch return null;

    // Watch the *kernel's* source surface only: anything not under src/ or
    // build.zig itself can't affect kernel.elf (libc_heap edits, vn.zig
    // tweaks, etc.). Zig's own compile cache invalidates the kernel when
    // a referenced lib/ file changes, and our reused build_id still gets
    // baked into the new kernel + written to the BUILD.ID file by mktar
    // — they stay matched.
    if (anyChildNewer(cwd, "src", id_stat.mtime)) return null;
    if (cwd.statFile("build.zig")) |bz| {
        if (bz.mtime > id_stat.mtime) return null;
    } else |_| return null;

    // Parse the existing BUILD.ID — 16-hex-char file, no trailing newline.
    var buf: [32]u8 = undefined;
    const f = cwd.openFile(id_path, .{}) catch return null;
    defer f.close();
    const n = f.read(&buf) catch return null;
    if (n < 16) return null;
    return std.fmt.parseInt(u64, buf[0..16], 16) catch null;
}

/// Recursively check whether any regular file under `path` has mtime
/// strictly greater than `cutoff`. Returns true on first hit.
fn anyChildNewer(root: std.fs.Dir, path: []const u8, cutoff: i128) bool {
    var dir = root.openDir(path, .{ .iterate = true }) catch return false;
    defer dir.close();
    var it = dir.iterate();
    while (it.next() catch return false) |entry| {
        switch (entry.kind) {
            .file => {
                const st = dir.statFile(entry.name) catch continue;
                if (st.mtime > cutoff) return true;
            },
            .directory => {
                // Skip generated/cache subtrees so .zig-cache doesn't
                // racily look "new" mid-build.
                if (std.mem.eql(u8, entry.name, ".zig-cache")) continue;
                if (std.mem.eql(u8, entry.name, "zig-out")) continue;
                if (anyChildNewer(dir, entry.name, cutoff)) return true;
            },
            else => {},
        }
    }
    return false;
}
