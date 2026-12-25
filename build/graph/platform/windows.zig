const std = @import("std");

const manifest = @import("../../plan/manifest.zig");
const context = @import("../context.zig");
const foreign = @import("../foreign.zig");
const product = @import("../product.zig");

pub fn addArchive(
    b: *std.Build,
    ctx: *const context.Settings,
    distribution: manifest.Distribution,
    output_name: []const u8,
    comptime abi: std.Target.Abi,
    comptime arch: ?[]const u8,
) std.Build.LazyPath {
    const stage = context.beginLibstdStage(b, ctx, distribution);
    const import_name = if (abi == .msvc) "std.lib" else "std.dll.a";
    inline for (comptime manifest.pickSlices(.windows, null, arch)) |slice| {
        const target = b.resolveTargetQuery(.{ .cpu_arch = slice.arch, .os_tag = .windows, .abi = abi });
        var slice_ctx = ctx.*;
        slice_ctx.foreign = foreign.targetForeign(b, ctx, target);
        const static_library = product.addLibrary(b, target, ctx.optimize, .static, &slice_ctx);
        _ = stage.addCopyFile(static_library.getEmittedBin(), b.fmt("libstd/lib/{s}/std.lib", .{@tagName(slice.arch)}));
        const dynamic_library = product.addLibrary(b, target, ctx.optimize, .dynamic, &slice_ctx);
        _ = stage.addCopyFile(dynamic_library.getEmittedBin(), b.fmt("libstd/bin/{s}/std.dll", .{@tagName(slice.arch)}));
        _ = stage.addCopyFile(dynamic_library.getEmittedImplib(), b.fmt("libstd/import/{s}/{s}", .{ @tagName(slice.arch), import_name }));
    }
    return context.addTarArchive(b, distribution, stage, output_name);
}
