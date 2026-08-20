const std = @import("std");

const package = @import("build.zig.zon");

const entry = @import("build/graph/entry.zig");

const version = std.SemanticVersion.parse(package.version) catch @compileError("version must be semantic");

pub fn build(b: *std.Build) void {
    entry.build(b, .{ .version = version });
}
