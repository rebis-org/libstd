const std = @import("std");

const common = @import("platform/common.zig");

pub const Unit = common.SingleUnit;

pub const matrix = [_]std.Target.Query{
    .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .aarch64_be, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .aarch64_be, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .x86, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .x86, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .arm, .os_tag = .linux, .abi = .gnueabi },
    .{ .cpu_arch = .arm, .os_tag = .linux, .abi = .gnueabihf },
    .{ .cpu_arch = .arm, .os_tag = .linux, .abi = .musleabi },
    .{ .cpu_arch = .arm, .os_tag = .linux, .abi = .musleabihf },
    .{ .cpu_arch = .armeb, .os_tag = .linux, .abi = .gnueabi },
    .{ .cpu_arch = .armeb, .os_tag = .linux, .abi = .musleabi },
    .{ .cpu_arch = .thumb, .os_tag = .linux, .abi = .musleabi },
    .{ .cpu_arch = .thumb, .os_tag = .linux, .abi = .musleabihf },
    .{ .cpu_arch = .thumbeb, .os_tag = .linux, .abi = .musleabi },
    .{ .cpu_arch = .riscv64, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .riscv64, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .riscv32, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .riscv32, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .loongarch64, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .loongarch64, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .s390x, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .s390x, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .powerpc64, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .powerpc64le, .os_tag = .linux, .abi = .gnu },
    .{ .cpu_arch = .powerpc64le, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .mips64, .os_tag = .linux, .abi = .gnuabi64 },
    .{ .cpu_arch = .mips64el, .os_tag = .linux, .abi = .gnuabi64 },
    .{ .cpu_arch = .hexagon, .os_tag = .linux, .abi = .musl },
    .{ .cpu_arch = .x86_64, .os_tag = .freebsd },
    .{ .cpu_arch = .x86, .os_tag = .freebsd },
    .{ .cpu_arch = .aarch64, .os_tag = .freebsd },
    .{ .cpu_arch = .arm, .os_tag = .freebsd },
    .{ .cpu_arch = .riscv64, .os_tag = .freebsd },
    .{ .cpu_arch = .powerpc64, .os_tag = .freebsd },
    .{ .cpu_arch = .powerpc64le, .os_tag = .freebsd },
    .{ .cpu_arch = .x86_64, .os_tag = .netbsd },
    .{ .cpu_arch = .x86, .os_tag = .netbsd },
    .{ .cpu_arch = .aarch64, .os_tag = .netbsd },
    .{ .cpu_arch = .arm, .os_tag = .netbsd },
    .{ .cpu_arch = .armeb, .os_tag = .netbsd },
    .{ .cpu_arch = .riscv64, .os_tag = .netbsd },
    .{ .cpu_arch = .riscv32, .os_tag = .netbsd },
    .{ .cpu_arch = .powerpc, .os_tag = .netbsd },
    .{ .cpu_arch = .mips, .os_tag = .netbsd },
    .{ .cpu_arch = .mipsel, .os_tag = .netbsd },
    .{ .cpu_arch = .sparc64, .os_tag = .netbsd },
    .{ .cpu_arch = .x86_64, .os_tag = .openbsd },
    .{ .cpu_arch = .x86, .os_tag = .openbsd },
    .{ .cpu_arch = .aarch64, .os_tag = .openbsd },
    .{ .cpu_arch = .arm, .os_tag = .openbsd },
    .{ .cpu_arch = .riscv64, .os_tag = .openbsd },
    .{ .cpu_arch = .powerpc, .os_tag = .openbsd },
    .{ .cpu_arch = .powerpc64, .os_tag = .openbsd },
    .{ .cpu_arch = .mips64, .os_tag = .openbsd },
    .{ .cpu_arch = .mips64el, .os_tag = .openbsd },
    .{ .cpu_arch = .sparc64, .os_tag = .openbsd },
    .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .msvc },
    .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu },
    .{ .cpu_arch = .x86, .os_tag = .windows, .abi = .msvc },
    .{ .cpu_arch = .x86, .os_tag = .windows, .abi = .gnu },
    .{ .cpu_arch = .aarch64, .os_tag = .windows, .abi = .msvc },
    .{ .cpu_arch = .aarch64, .os_tag = .windows, .abi = .gnu },
    .{ .cpu_arch = .x86_64, .os_tag = .macos },
    .{ .cpu_arch = .aarch64, .os_tag = .macos },
    .{ .cpu_arch = .aarch64, .os_tag = .ios, .abi = .simulator },
    .{ .cpu_arch = .x86_64, .os_tag = .ios, .abi = .simulator },
    .{ .cpu_arch = .aarch64, .os_tag = .ios },
    .{ .cpu_arch = .aarch64, .os_tag = .maccatalyst },
    .{ .cpu_arch = .x86_64, .os_tag = .maccatalyst },
    .{ .cpu_arch = .aarch64, .os_tag = .tvos },
    .{ .cpu_arch = .aarch64, .os_tag = .visionos },
    .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .android },
    .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .android },
    .{ .cpu_arch = .arm, .os_tag = .linux, .abi = .androideabi },
    .{ .cpu_arch = .x86, .os_tag = .linux, .abi = .android },
    .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .ohos },
    .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .ohos },
    .{ .cpu_arch = .wasm32, .os_tag = .wasi },
};

pub const units = [_]Unit{.{ .name = "targets" }};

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
