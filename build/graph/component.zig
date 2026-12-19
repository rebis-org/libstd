const std = @import("std");

const host_tool = @import("host.zig");

pub fn descriptorPaths(b: *std.Build) [][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    b.dependOnDirectoryContents(b.path("src"));
    var dir = b.root.openDir(b.graph.io, "src", .{ .iterate = true }) catch @panic("the component scan cannot open src.");
    defer dir.close(b.graph.io);
    var walker = dir.walk(b.allocator) catch @panic("the component scan cannot start a walk of src.");
    while (walker.next(b.graph.io) catch @panic("the component scan cannot continue the walk of src.")) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".descriptor.zon")) continue;
        const rel_path = b.allocator.print("src/{s}", .{entry.path}) catch @panic("the component scan is out of memory.");
        list.append(b.allocator, rel_path) catch @panic("the component scan is out of memory.");
        b.dependOnFileContents(b.path(rel_path));
        var slash_at = std.mem.findScalar(u8, rel_path, '/');
        while (slash_at) |at| : (slash_at = std.mem.findScalarPos(u8, rel_path, at + 1, '/')) {
            b.dependOnDirectoryContents(b.path(rel_path[0 .. at + 1]));
        }
    }
    std.mem.sort([]const u8, list.items, {}, struct {
        fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
            return std.mem.order(u8, lhs, rhs) == .lt;
        }
    }.lessThan);
    return list.items;
}

pub fn interfaceModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize_c: ?std.zig.SanitizeC) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path("src/interface/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    if (sanitize_c) |sanitize| module.sanitize_c = sanitize;
    return module;
}

pub fn descriptorScan(b: *std.Build, sanitize_c: ?std.zig.SanitizeC) std.Build.LazyPath {
    _ = sanitize_c;
    const run = host_tool.run(b, "component");
    for (descriptorPaths(b)) |path| run.addFileArg2(b.path(path), .{});
    return run.addOutputFileArg("components.generated.zig");
}

pub const Components = struct {
    interface: *std.Build.Module,
    components: *std.Build.Module,
};

pub fn componentsWithInterface(
    b: *std.Build,
    components_target: std.Build.ResolvedTarget,
    interface_target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    sanitize_c: ?std.zig.SanitizeC,
) Components {
    const generated = descriptorScan(b, sanitize_c);
    const interface = interfaceModule(b, interface_target, optimize, sanitize_c);
    const components = b.createModule(.{
        .root_source_file = generated,
        .target = components_target,
        .optimize = optimize,
    });
    if (sanitize_c) |sanitize| components.sanitize_c = sanitize;
    components.addImport("interface", interface);
    return .{ .interface = interface, .components = components };
}
