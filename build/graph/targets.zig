const std = @import("std");

const manifest = @import("../plan/manifest.zig");
const context = @import("context.zig");
const product = @import("product.zig");

fn osTag(comptime os: []const u8) std.Target.Os.Tag {
    return std.meta.stringToEnum(std.Target.Os.Tag, os) orelse @compileError("unknown os: " ++ os);
}

fn abiTag(comptime abi: ?[]const u8) ?std.Target.Abi {
    if (abi) |value| return std.meta.stringToEnum(std.Target.Abi, value) orelse @compileError("unknown abi: " ++ value);
    return null;
}

pub const matrix = blk: {
    @setEvalBranchQuota(1_000_000);
    var queries: [81]std.Target.Query = undefined;
    var n: usize = 0;
    for (manifest.form_list) |form| {
        if (form.arches.len == 0) continue;
        if (std.mem.eql(u8, form.os, "darwin")) continue;
        for (form.arches) |arch| {
            var query = std.Target.Query{ .cpu_arch = manifest.sliceFor(arch).arch, .os_tag = osTag(form.os), .abi = abiTag(form.abi) };
            if (abiTag(form.abi)) |abi| {
                switch (abi) {
                    .android, .androideabi => query.android_api_level = manifest.android_api_level,
                    else => {},
                }
            }
            queries[n] = query;
            n += 1;
        }
    }
    for (manifest.apple_slices) |slice| {
        if (manifest.isMacos(slice)) continue;
        for (slice.arches) |arch| {
            queries[n] = .{ .cpu_arch = arch.arch, .os_tag = arch.os, .abi = arch.abi };
            n += 1;
        }
    }
    queries[n] = .{ .cpu_arch = .aarch64, .os_tag = .tvos };
    n += 1;
    queries[n] = .{ .cpu_arch = .aarch64, .os_tag = .visionos };
    n += 1;
    break :blk queries[0..n].*;
};

comptime {
    if (matrix.len != 81) @compileError("targets matrix must cover 81 queries");
}
const Gate = enum { none, static_only, both };

fn gateFor(query: std.Target.Query) Gate {
    const os = query.os_tag orelse return .none;
    switch (os) {
        .ios, .tvos, .visionos, .maccatalyst => return .none,
        .wasi => return .static_only,
        else => return .both,
    }
}

pub fn expand(b: *std.Build, ctx: *const context.Settings) void {
    const step = b.step("targets", "Compile and link the library across the support matrix");
    inline for (matrix) |query| {
        const target = b.resolveTargetQuery(query);
        const gate = comptime gateFor(query);
        const linkages: []const std.lang.LinkMode = switch (gate) {
            .none, .static_only => &.{.static},
            .both => &.{ .static, .dynamic },
        };
        const optimize: std.lang.Optimize = if (ctx.optimize == .debug and query.os_tag == .windows) .safe else ctx.optimize;
        inline for (linkages) |linkage| {
            const library = product.addLibrary(b, target, optimize, linkage, ctx);
            if (comptime gate != .none) _ = library.getEmittedBin();
            step.dependOn(&library.step);
        }
    }
}
