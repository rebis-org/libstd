const std = @import("std");

const symbols = @import("../tool/symbols.zig");
const context = @import("context.zig");
const demand = @import("demand.zig");
const foreign = @import("foreign.zig");
const modules = @import("modules.zig");

const Settings = context.Settings;

pub fn addLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    linkage: std.lang.LinkMode,
    ctx: *const Settings,
) *std.Build.Step.Compile {
    return addLibraryFromModule(b, target, rootModule(b, target, optimize, ctx), linkage);
}

pub fn rootModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) *std.Build.Module {
    const module = modules.createFor(b, modules.library, target, optimize, ctx);
    const pair = modules.componentsWithInterface(b, ctx, target, target, optimize);
    module.addImport("components", pair.components);
    module.addImport("interface", pair.interface);
    addTargetSdk(b, module, target);
    return module;
}

fn addTargetSdk(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    if (!target.result.os.tag.isDarwin()) return;
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result) orelse return;
    const include = b.pathJoin(&.{ sdk, "usr", "include" });
    module.addSystemIncludePath(b.graph.cwdRelativePath(include));
}

pub fn attachPackageImports(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) void {
    module.addImport("options", ctx.options);
    module.addImport("seam", modules.createShared(b, modules.seam, target, optimize, ctx));
    const pair = modules.componentsWithInterface(b, ctx, target, target, optimize);
    module.addImport("components", pair.components);
    module.addImport("interface", pair.interface);
    foreign.attachForeign(b, module, target, optimize, ctx);
}

fn addExportControl(b: *std.Build, target: std.Build.ResolvedTarget, module: *std.Build.Module, compile: *std.Build.Step.Compile) void {
    if ((module.link_libcpp orelse false) == false) return;
    if (compile.linkage != .dynamic) return;
    const os = target.result.os.tag;
    if (os.isDarwin()) {
        var content: std.ArrayList(u8) = .empty;
        for (symbols.exports) |name| content.print(b.allocator, "_{s}\n", .{name}) catch @panic("the export list is out of memory.");
        compile.setLinkerScript(b.addWriteFiles().add("stdk_exports.txt", content.items));
    } else if (os != .windows) {
        var content: std.ArrayList(u8) = .empty;
        content.appendSlice(b.allocator, "{ global:\n") catch @panic("the export map is out of memory.");
        for (symbols.exports) |name| content.print(b.allocator, "  {s};\n", .{name}) catch @panic("the export map is out of memory.");
        content.appendSlice(b.allocator, "local: *;\n};\n") catch @panic("the export map is out of memory.");
        compile.setVersionScript(b.addWriteFiles().add("stdk_exports.map", content.items));
    }
}

fn addLibraryFromModule(b: *std.Build, target: std.Build.ResolvedTarget, module: *std.Build.Module, linkage: std.lang.LinkMode) *std.Build.Step.Compile {
    if (std.zig.target.canBuildLibC(&target.result)) module.linkSystemLibrary("c", .{});
    const compile = b.addLibrary(.{
        .name = "std",
        .root_module = module,
        .linkage = linkage,
    });
    addExportControl(b, target, module, compile);
    return compile;
}

pub fn scanContext(target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, portable: bool, options: *std.Build.Module, sanitize_c: ?std.zig.SanitizeC, demand_value: demand.Demand, foreign_value: ?context.Foreign) Settings {
    return .{
        .target = target,
        .optimize = optimize,
        .version = undefined,
        .generated = undefined,
        .host = undefined,
        .portable = portable,
        .options = options,
        .demand = demand_value,
        .sanitize_c = sanitize_c,
        .foreign = foreign_value,
    };
}

pub fn addHostLibrariesFull(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    portable: bool,
    options: *std.Build.Module,
    sanitize_c: ?std.zig.SanitizeC,
    demand_value: demand.Demand,
    foreign_value: ?context.Foreign,
) context.HostLibraries {
    var ctx = scanContext(target, optimize, portable, options, sanitize_c, demand_value, foreign_value);
    const module = rootModule(b, target, optimize, &ctx);
    const static_library = addLibraryFromModule(b, target, module, .static);
    const dynamic_library = addLibraryFromModule(b, target, module, .dynamic);
    return .{ .static_library = static_library, .dynamic_library = dynamic_library };
}
