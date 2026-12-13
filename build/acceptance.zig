const std = @import("std");

const Translator = @import("translate_c").Translator;

const sevenzip = @import("acceptance/benchmark/ref/sevenzip.zig");
const reference = @import("acceptance/benchmark/refs.zig");
const modules = @import("modules.zig");
const common = @import("platform/common.zig");
const providers = @import("providers.zig");

pub const Kind = enum { oracles, benchmark };

pub const Unit = common.KindedUnit(Kind);

pub const units = [_]Unit{
    .{ .name = "oracles", .kind = .oracles },
    .{ .name = "benchmark", .kind = .benchmark },
};

pub fn expand(b: *std.Build, ctx: *common.Settings) void {
    const refs = ctx.refs orelse @panic("the references must expand before the acceptance units.");
    inline for (units) |unit| switch (unit.kind) {
        .oracles => addOracles(b, ctx, refs),
        .benchmark => addBenchmark(b, ctx, refs),
    };
    addOraclesUbsan(b, ctx, refs);
}

const AcceptanceApp = struct {
    exe: *std.Build.Step.Compile,
    run: *std.Build.Step.Run,
};

fn addAcceptanceApp(
    b: *std.Build,
    ctx: *common.Settings,
    name: []const u8,
    comptime vendor: modules.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    extra_imports: []const std.Build.Module.Import,
    host: common.HostLibraries,
    step_name: []const u8,
    step_description: []const u8,
    bind_step: bool,
    passthru: bool,
) AcceptanceApp {
    const module = modules.createFor(b, vendor, target, optimize, ctx);
    for (extra_imports) |import| module.addImport(import.name, import.module);
    const exe = b.addExecutable(.{ .name = name, .root_module = module });
    exe.root_module.linkLibrary(host.dynamic_library);
    const run = b.addRunArtifact(exe);
    if (passthru) run.addPassthruArgs();
    if (bind_step) b.step(step_name, step_description).dependOn(&run.step);
    return .{ .exe = exe, .run = run };
}

fn translateCModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    const translate_c = b.dependency("translate_c", .{});
    const translator: Translator = .init(translate_c, .{
        .c_source_file = b.path("build/acceptance/oracles/c/c.h"),
        .target = target,
        .optimize = optimize,
    });
    return translator.mod;
}

fn checkedModule(b: *std.Build, root: []const u8, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize_c: ?std.zig.SanitizeC) *std.Build.Module {
    const module = b.createModule(.{ .root_source_file = b.path(root), .target = target, .optimize = optimize });
    if (sanitize_c) |sanitize| module.sanitize_c = sanitize;
    return module;
}

fn linkOracleRefs(app: AcceptanceApp, refs: reference.Refs, catalog: std.Build.LazyPath) void {
    inline for ([_][]const u8{ "z", "lzma", "bz2", "archive" }) |name| {
        app.exe.root_module.linkSystemLibrary(name, .{});
    }
    inline for ([_]std.Build.LazyPath{ refs.zstd_lib, refs.lz4_lib }) |object| {
        app.exe.root_module.addObjectFile(object);
    }
    app.run.addFileArg2(catalog, .{});
}

fn addTrapRun(b: *std.Build, ctx: *const common.Settings, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, exe_name: []const u8) *std.Build.Step.Run {
    const trap_module = modules.createFor(b, modules.trap, target, optimize, ctx);
    const trap_exe = b.addExecutable(.{ .name = exe_name, .root_module = trap_module });
    return b.addRunArtifact(trap_exe);
}

fn addContractCheck(b: *std.Build, interface: *std.Build.Module, components: *std.Build.Module, ctx: *const common.Settings, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize_c: ?std.zig.SanitizeC, exe_name: []const u8, catalog: std.Build.LazyPath) *std.Build.Step.Run {
    const kernel_module = checkedModule(b, "src/kernel.zig", target, optimize, sanitize_c);
    kernel_module.addImport("interface", interface);
    kernel_module.addImport("components", components);
    kernel_module.addImport("options", ctx.options);
    kernel_module.addImport("seam", modules.createFor(b, modules.seam, target, optimize, ctx));
    const contract_module = checkedModule(b, "build/acceptance/oracles/contract.zig", target, optimize, sanitize_c);
    contract_module.addImport("interface", interface);
    contract_module.addImport("kernel", kernel_module);
    const contract_exe = b.addExecutable(.{ .name = exe_name, .root_module = contract_module });
    const contract_run = b.addRunArtifact(contract_exe);
    contract_run.addFileArg2(catalog, .{});
    return contract_run;
}

fn linkBenchmarkExe(b: *std.Build, exe: *std.Build.Step.Compile, run: *std.Build.Step.Run, refs: reference.Refs, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, catalog: std.Build.LazyPath, sdk_usr_lib: ?[]const u8) void {
    _ = sevenzip.addReference(b, target, optimize, exe);
    refs.link(b, exe.root_module);
    exe.root_module.addCSourceFile(.{ .file = b.path("build/acceptance/benchmark/ref/libzip.c") });
    exe.root_module.addCSourceFile(.{ .file = b.path("build/acceptance/benchmark/ref/unrar.c") });
    if (sdk_usr_lib) |lib| exe.root_module.addLibraryPath(.{ .cwd_relative = lib });
    exe.root_module.linkSystemLibrary("c++", .{});
    exe.root_module.linkSystemLibrary("z", .{});
    exe.step.dependOn(&refs.libzip_build.step);
    refs.dependOnTools(&run.step);
    refs.dependOnBins(&run.step);
    run.addFileArg2(catalog, .{});
}

fn addOracleApp(
    b: *std.Build,
    ctx: *common.Settings,
    refs: reference.Refs,
    exe_name: []const u8,
    modules_pair: modules.Components,
    c_module: *std.Build.Module,
    host: common.HostLibraries,
    step_name: []const u8,
    step_description: []const u8,
) AcceptanceApp {
    const app = addAcceptanceApp(b, ctx, exe_name, modules.oracles, ctx.target, ctx.optimize, &.{
        .{ .name = "c", .module = c_module },
        .{ .name = "components", .module = modules_pair.components },
    }, host, step_name, step_description, false, false);
    linkOracleRefs(app, refs, ctx.generated.catalog);
    return app;
}

const OracleApp = struct {
    app: AcceptanceApp,
    trap: *std.Build.Step.Run,
    contract: *std.Build.Step.Run,
    modules_pair: modules.Components,
    c_module: *std.Build.Module,
    run_ctx: common.Settings,
};

fn baselineOracle(
    b: *std.Build,
    ctx: *common.Settings,
    refs: reference.Refs,
    sanitize_c: ?std.zig.SanitizeC,
    exe_name: []const u8,
    step_name: []const u8,
    step_description: []const u8,
    trap_name: []const u8,
    contract_name: []const u8,
) OracleApp {
    var run_ctx = ctx.*;
    run_ctx.sanitize_c = sanitize_c;
    if (sanitize_c != null) {
        run_ctx.host = common.addHostLibrariesWithOptions(b, ctx.target, ctx.optimize, ctx.portable, ctx.options, sanitize_c, ctx.demand);
    }

    const modules_pair = modules.componentsWithInterface(b, &run_ctx, ctx.target, ctx.target, ctx.optimize);
    const c_module = translateCModule(b, ctx.target, ctx.optimize);
    const app = addOracleApp(b, &run_ctx, refs, exe_name, modules_pair, c_module, run_ctx.host, step_name, step_description);

    const trap = addTrapRun(b, &run_ctx, ctx.target, ctx.optimize, trap_name);
    const contract = addContractCheck(b, modules_pair.interface, modules_pair.components, &run_ctx, ctx.target, ctx.optimize, sanitize_c, contract_name, ctx.generated.catalog);

    return .{ .app = app, .trap = trap, .contract = contract, .modules_pair = modules_pair, .c_module = c_module, .run_ctx = run_ctx };
}

fn addOracles(b: *std.Build, ctx: *common.Settings, refs: reference.Refs) void {
    const oracle = baselineOracle(b, ctx, refs, ctx.sanitize_c, "oracles", "oracles", "Run the oracle suite against the system libraries", "oracles_trap", "contract_check");
    const app = oracle.app;
    const state = b.step("oracles", "Run the oracle suite against the system libraries");
    state.dependOn(&oracle.trap.step);
    state.dependOn(&oracle.contract.step);
    refs.dependOnTools(state);

    const compose_ab_module = b.createModule(.{
        .root_source_file = b.path("src/compose.zig"),
        .target = modules.withKernelFeatures(ctx.target, ctx.kernel_isa),
        .optimize = ctx.optimize,
    });
    compose_ab_module.addImport("options", ctx.options);
    compose_ab_module.addImport("seam", modules.create(b, modules.seam, ctx));
    providers.attach(b, compose_ab_module, ctx.target, ctx.optimize, ctx);
    const compose_ab_exe = b.addExecutable(.{ .name = "compose_ab", .root_module = compose_ab_module });
    const compose_ab_run = b.addRunArtifact(compose_ab_exe);
    state.dependOn(&compose_ab_run.step);

    const suites = b.option([]const u8, "suites", "Comma-separated oracle suites to run; absent runs every suite");
    const strict = b.option(bool, "strict", "Fail the oracle run on any unverified or skipped scenario") orelse false;
    if (suites) |list| {
        var selected: usize = 0;
        var tokens = std.mem.splitScalar(u8, list, ',');
        while (tokens.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            selected += 1;
            const run = b.addRunArtifact(app.exe);
            run.addArg("--suite");
            run.addArg(name);
            if (strict) run.addArg("--strict");
            run.addFileArg2(ctx.generated.catalog, .{});
            const log = run.captureStdOut(.{ .basename = b.fmt("{s}.txt", .{name}) });
            state.dependOn(&run.step);
            const install = b.addInstallFileWithDir(log, .prefix, b.fmt("oracles-summary-{s}.txt", .{name}));
            state.dependOn(&install.step);
        }
        if (selected == 0) @panic("the suites option names no suite.");
    } else {
        if (strict) app.run.addArg("--strict");
        const log = app.run.captureStdOut(.{ .basename = "oracles.txt" });
        const install = b.addInstallFileWithDir(log, .prefix, "oracles-summary.txt");
        state.dependOn(&app.run.step);
        state.dependOn(&install.step);
    }

    const build_only = b.addInstallArtifact(app.exe, .{ .dest_sub_path = "oracles" });
    b.step("oracles_build", "Build the oracle app without running it").dependOn(&build_only.step);
}

fn addOraclesUbsan(b: *std.Build, ctx: *common.Settings, refs: reference.Refs) void {
    const oracle = baselineOracle(b, ctx, refs, .full, "ubsan", "ubsan", "Run the oracle suite with UBSan", "oracles_trap_ubsan", "contract_check_ubsan");
    const state = b.step("ubsan", "Run the oracle suite with UBSan");
    state.dependOn(&oracle.app.run.step);
    state.dependOn(&oracle.trap.step);
    state.dependOn(&oracle.contract.step);
    refs.dependOnTools(state);
    if (b.option([]const u8, "suite", "Restrict the ubsan oracle run to one suite")) |suite| {
        oracle.app.run.addArg("--suite");
        oracle.app.run.addArg(suite);
    }
}

fn addBenchmarkApp(
    b: *std.Build,
    ctx: *common.Settings,
    refs: reference.Refs,
    exe_name: []const u8,
    host: common.HostLibraries,
    step_name: []const u8,
    step_description: []const u8,
    target: std.Build.ResolvedTarget,
    components_module: *std.Build.Module,
    bypass_module: ?*std.Build.Module,
    sdk_usr_lib: ?[]const u8,
    catalog: std.Build.LazyPath,
) AcceptanceApp {
    var extra: [2]std.Build.Module.Import = undefined;
    var extra_count: usize = 0;
    extra[extra_count] = .{ .name = "components", .module = components_module };
    extra_count += 1;
    if (bypass_module) |bypass| {
        extra[extra_count] = .{ .name = "bypass", .module = bypass };
        extra_count += 1;
    }
    const app = addAcceptanceApp(b, ctx, exe_name, modules.benchmark, target, ctx.optimize, extra[0..extra_count], host, step_name, step_description, true, true);
    linkBenchmarkExe(b, app.exe, app.run, refs, target, ctx.optimize, catalog, sdk_usr_lib);
    return app;
}

fn addBenchmark(b: *std.Build, ctx: *common.Settings, refs: reference.Refs) void {
    const ref_target = common.refTarget(b, ctx.target);
    const modules_pair = modules.componentsWithInterface(b, ctx, ctx.target, ref_target, ctx.optimize);
    const bench_components_module = modules_pair.components;
    const macos_sdk_usr_lib: ?[]const u8 = if (ref_target.result.os.tag.isDarwin())
        macosSdkUsrLib(b, ctx) orelse
            @panic("the benchmark build needs the macOS SDK. Run xcode-select to select an Xcode install.")
    else
        null;
    _ = addBenchmarkApp(b, ctx, refs, "benchmark", ctx.host, "benchmark", "Run the Silesia codec benchmark against reference implementations and write the report", ref_target, bench_components_module, null, macos_sdk_usr_lib, ctx.generated.catalog);
}

fn macosSdkUsrLib(b: *std.Build, ctx: *common.Settings) ?[]const u8 {
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &ctx.target.result) orelse return null;
    defer b.allocator.free(sdk);
    return b.fmt("{s}/usr/lib", .{sdk});
}
