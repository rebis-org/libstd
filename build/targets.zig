const std = @import("std");

const common = @import("platform/common.zig");
const manifest = @import("platform/manifest.zig");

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
            queries[n] = .{ .cpu_arch = manifest.sliceFor(arch).arch, .os_tag = osTag(form.os), .abi = abiTag(form.abi) };
            n += 1;
        }
    }
    for (manifest.android_abis) |entry| {
        queries[n] = .{ .cpu_arch = entry.slice.arch, .os_tag = .linux, .abi = entry.abi };
        n += 1;
    }
    for (manifest.ohos_abis) |entry| {
        queries[n] = .{ .cpu_arch = entry.slice.arch, .os_tag = .linux, .abi = .ohos };
        n += 1;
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
        else => {},
    }
    switch (query.abi orelse .none) {
        .android, .androideabi, .ohos, .ohoseabi => return .none,
        else => return .both,
    }
}

pub fn expand(b: *std.Build, ctx: *const common.Settings) void {
    const step = b.step("targets", "Compile and link the library across the support matrix");
    inline for (matrix) |query| {
        const target = b.resolveTargetQuery(query);
        const gate = comptime gateFor(query);
        const linkages: []const std.lang.LinkMode = switch (gate) {
            .none, .static_only => &.{.static},
            .both => &.{ .static, .dynamic },
        };
        inline for (linkages) |linkage| {
            const library = common.addLibrary(b, target, ctx.optimize, linkage, ctx);
            if (comptime gate != .none) _ = library.getEmittedBin();
            step.dependOn(&library.step);
        }
    }
}
