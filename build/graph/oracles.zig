const std = @import("std");

const Translator = @import("translate_c").Translator;

const providers = @import("../providers.zig");
const context = @import("context.zig");
const foreign = @import("foreign.zig");
const modules = @import("modules.zig");
const product = @import("product.zig");
const reference = @import("references.zig");

pub fn expand(b: *std.Build, ctx: *context.Settings) void {
    const refs = reference.add(b);
    addOracles(b, ctx, refs);
    addOraclesUbsan(b, ctx, refs);
}

const AcceptanceApp = struct {
    exe: *std.Build.Step.Compile,
    run: *std.Build.Step.Run,
};

fn addAcceptanceApp(
    b: *std.Build,
    ctx: *context.Settings,
    name: []const u8,
    comptime vendor: modules.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    extra_imports: []const std.Build.Module.Import,
    host: context.HostLibraries,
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
        .c_source_file = b.path("build/suite/c.h"),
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

fn addTrapRun(b: *std.Build, ctx: *const context.Settings, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, exe_name: []const u8) *std.Build.Step.Run {
    const trap_module = modules.createFor(b, modules.trap, target, optimize, ctx);
    const trap_exe = b.addExecutable(.{ .name = exe_name, .root_module = trap_module });
    return b.addRunArtifact(trap_exe);
}

fn addContractCheck(b: *std.Build, interface: *std.Build.Module, components: *std.Build.Module, libstd: *std.Build.Module, ctx: *const context.Settings, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize_c: ?std.zig.SanitizeC, exe_name: []const u8, catalog: std.Build.LazyPath, header: std.Build.LazyPath) *std.Build.Step.Run {
    _ = ctx;
    const contract_module = checkedModule(b, "build/suite/contract.zig", target, optimize, sanitize_c);
    contract_module.addImport("substrate", interface);
    contract_module.addImport("components", components);
    contract_module.addImport("libstd", libstd);
    const contract_exe = b.addExecutable(.{ .name = exe_name, .root_module = contract_module });
    const contract_run = b.addRunArtifact(contract_exe);
    contract_run.addFileArg2(catalog, .{});
    contract_run.addFileArg(header);
    return contract_run;
}

fn addOracleApp(
    b: *std.Build,
    ctx: *context.Settings,
    refs: reference.Refs,
    exe_name: []const u8,
    modules_pair: modules.Components,
    libstd: *std.Build.Module,
    c_module: *std.Build.Module,
    host: context.HostLibraries,
    step_name: []const u8,
    step_description: []const u8,
) AcceptanceApp {
    const digest_module = b.createModule(.{
        .root_source_file = refs.digest,
        .target = ctx.target,
        .optimize = ctx.optimize,
    });
    const app = addAcceptanceApp(b, ctx, exe_name, modules.oracles, ctx.target, ctx.optimize, &.{
        .{ .name = "c", .module = c_module },
        .{ .name = "components", .module = modules_pair.components },
        .{ .name = "substrate", .module = modules_pair.interface },
        .{ .name = "digest", .module = digest_module },
        .{ .name = "libstd", .module = libstd },
    }, host, step_name, step_description, false, false);
    linkOracleRefs(app, refs, ctx.generated.catalog);
    return app;
}

fn createLibstdModule(b: *std.Build, ctx: *const context.Settings, modules_pair: modules.Components) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = ctx.target,
        .optimize = ctx.optimize,
    });
    if (ctx.sanitize_c) |sanitize| module.sanitize_c = sanitize;
    module.addImport("options", ctx.options);
    module.addImport("seam", modules.createShared(b, modules.seam, ctx.target, ctx.optimize, ctx));
    module.addImport("components", modules_pair.components);
    module.addImport("substrate", modules_pair.interface);
    foreign.attachForeign(b, module, ctx.target, ctx.optimize, ctx);
    providers.attach(b, module, ctx.target, ctx.optimize, ctx);
    return module;
}

const OracleApp = struct {
    app: AcceptanceApp,
    trap: *std.Build.Step.Run,
    contract: *std.Build.Step.Run,
    modules_pair: modules.Components,
    c_module: *std.Build.Module,
    run_ctx: context.Settings,
};

fn baselineOracle(
    b: *std.Build,
    ctx: *context.Settings,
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
        run_ctx.host = product.addHostLibrariesFull(b, ctx.target, ctx.optimize, ctx.portable, ctx.options, sanitize_c, ctx.demand, null);
    }

    const modules_pair = modules.componentsWithInterface(b, &run_ctx, ctx.target, ctx.target, ctx.optimize);
    const c_module = translateCModule(b, ctx.target, ctx.optimize);
    const libstd = createLibstdModule(b, ctx, modules_pair);
    const app = addOracleApp(b, &run_ctx, refs, exe_name, modules_pair, libstd, c_module, run_ctx.host, step_name, step_description);

    const trap = addTrapRun(b, &run_ctx, ctx.target, ctx.optimize, trap_name);
    const contract = addContractCheck(b, modules_pair.interface, modules_pair.components, libstd, &run_ctx, ctx.target, ctx.optimize, sanitize_c, contract_name, ctx.generated.catalog, ctx.generated.header);

    return .{ .app = app, .trap = trap, .contract = contract, .modules_pair = modules_pair, .c_module = c_module, .run_ctx = run_ctx };
}

fn addOracles(b: *std.Build, ctx: *context.Settings, refs: reference.Refs) void {
    const oracle = baselineOracle(b, ctx, refs, ctx.sanitize_c, "oracles", "oracles", "Run the oracle suite against the system libraries", "oracles_trap", "contract_check");
    const app = oracle.app;
    const state = b.step("oracles", "Run the oracle suite against the system libraries");
    state.dependOn(&oracle.trap.step);
    state.dependOn(&oracle.contract.step);
    refs.dependOnTools(state);
    refs.dependOnTools(&app.run.step);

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

    const inventory_run = b.addRunArtifact(app.exe);
    inventory_run.addFileArg2(b.path("build/suite/inventory.tsv"), .{ .prefix = "--inventory=" });
    state.dependOn(&inventory_run.step);

    const build_only = b.addInstallArtifact(app.exe, .{ .dest_sub_path = "oracles" });
    b.step("build", "Build the oracle app without running it").dependOn(&build_only.step);
}

fn addOraclesUbsan(b: *std.Build, ctx: *context.Settings, refs: reference.Refs) void {
    const oracle = baselineOracle(b, ctx, refs, .full, "ubsan", "ubsan", "Run the oracle suite with UBSan", "oracles_trap_ubsan", "contract_check_ubsan");
    const state = b.step("ubsan", "Run the oracle suite with UBSan");
    state.dependOn(&oracle.app.run.step);
    state.dependOn(&oracle.trap.step);
    state.dependOn(&oracle.contract.step);
    refs.dependOnTools(state);
    refs.dependOnTools(&oracle.app.run.step);
    if (b.option([]const u8, "suite", "Restrict the ubsan oracle run to one suite")) |suite| {
        oracle.app.run.addArg("--suite");
        oracle.app.run.addArg(suite);
    }
}
