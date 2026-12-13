const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const impl = b.option([]const u8, "impl", "Provider mode: onprem, offprem, vendor, system, or mergeable") orelse "onprem";
    const dep = if (std.mem.eql(u8, impl, "onprem"))
        b.dependency("libstd", .{ .target = target, .optimize = optimize, .primitives_impl = .onprem, .leaf_impl = .onprem, .grammar_impl = .onprem })
    else if (std.mem.eql(u8, impl, "offprem"))
        b.dependency("libstd", .{ .target = target, .optimize = optimize, .primitives_impl = .offprem, .leaf_impl = .offprem, .grammar_impl = .offprem })
    else if (std.mem.eql(u8, impl, "vendor"))
        b.dependency("libstd", .{ .target = target, .optimize = optimize, .primitives_impl = .vendor, .leaf_impl = .vendor, .grammar_impl = .vendor })
    else if (std.mem.eql(u8, impl, "system"))
        b.dependency("libstd", .{ .target = target, .optimize = optimize, .primitives_impl = .system, .leaf_impl = .system, .grammar_impl = .onprem })
    else if (std.mem.eql(u8, impl, "mergeable"))
        b.dependency("libstd", .{ .target = target, .optimize = optimize, .primitives_impl = .mergeable, .leaf_impl = .mergeable, .grammar_impl = .mergeable })
    else
        @panic("the provider mode is onprem, offprem, vendor, system, or mergeable");

    const provider = b.addOptions();
    provider.addOption([]const u8, "impl", impl);
    const exe = b.addExecutable(.{
        .name = "consumer",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    exe.root_module.addImport("libstd", dep.module("libstd"));
    exe.root_module.addImport("build_options", provider.createModule());
    const run = b.addRunArtifact(exe);
    b.step("run", "Run the gzip provider round trip through @import(\"libstd\")").dependOn(&run.step);
}
