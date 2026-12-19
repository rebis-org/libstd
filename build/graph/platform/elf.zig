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
    comptime os_tag: std.Target.Os.Tag,
    comptime abi: ?std.Target.Abi,
    comptime arch: ?[]const u8,
) std.Build.LazyPath {
    const stage = context.beginLibstdStage(b, ctx, distribution);
    const arches = comptime manifest.pickSlices(os_tag, abi, arch);
    inline for (arches) |slice| {
        var query = std.Target.Query{ .cpu_arch = slice.arch, .os_tag = os_tag };
        if (comptime abi) |a| {
            query.abi = a;
            switch (a) {
                .android, .androideabi => query.android_api_level = manifest.android_api_level,
                else => {},
            }
        }
        if (comptime os_tag == .macos) query.os_version_min = .{ .semver = .{ .major = 13, .minor = 0, .patch = 0 } };
        const target = b.resolveTargetQuery(query);
        var slice_ctx = ctx.*;
        slice_ctx.foreign = foreign.targetForeign(b, ctx, target);
        inline for (comptime linkages(os_tag)) |linkage| {
            const library = product.addLibrary(b, target, ctx.optimize, linkage, &slice_ctx);
            _ = stage.addCopyFile(library.getEmittedBin(), b.fmt("libstd/lib/{s}/{s}", .{ @tagName(slice.arch), libName(os_tag, linkage) }));
        }
    }
    return context.addZipArchive(b, distribution, stage, output_name);
}

fn libName(comptime os_tag: std.Target.Os.Tag, comptime linkage: std.lang.LinkMode) []const u8 {
    if (linkage == .static) return "libstd.a";
    return switch (os_tag) {
        .macos => "libstd.dylib",
        else => "libstd.so",
    };
}

fn linkages(comptime os_tag: std.Target.Os.Tag) []const std.lang.LinkMode {
    return if (os_tag == .wasi) &.{.static} else &.{ .static, .dynamic };
}
