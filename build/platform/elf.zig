const std = @import("std");

const common = @import("common.zig");
const manifest = @import("manifest.zig");

pub fn addArchive(
    b: *std.Build,
    ctx: *const common.Settings,
    distribution: manifest.Distribution,
    output_name: []const u8,
    comptime os_tag: std.Target.Os.Tag,
    comptime abi: ?std.Target.Abi,
    comptime arch: ?[]const u8,
) std.Build.LazyPath {
    const stage = common.beginLibstdStage(b, ctx, distribution);
    const arches = comptime manifest.pickSlices(os_tag, abi, arch);
    inline for (arches) |slice| {
        var query = std.Target.Query{ .cpu_arch = slice.arch, .os_tag = os_tag };
        if (comptime abi) |a| query.abi = a;
        if (comptime os_tag == .macos) query.os_version_min = .{ .semver = .{ .major = 13, .minor = 0, .patch = 0 } };
        const target = b.resolveTargetQuery(query);
        var slice_ctx = ctx.*;
        slice_ctx.foreign = common.targetForeign(b, ctx, target);
        inline for (comptime linkages(os_tag)) |linkage| {
            const library = common.addLibrary(b, target, ctx.optimize, linkage, &slice_ctx);
            _ = stage.addCopyFile(library.getEmittedBin(), b.fmt("libstd/lib/{s}/{s}", .{ @tagName(slice.arch), libName(os_tag, linkage) }));
        }
    }
    return common.addZipArchive(b, distribution, stage, output_name);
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
