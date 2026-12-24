const std = @import("std");

pub fn interfaceModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize_c: ?std.zig.SanitizeC) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path("src/substrate/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    if (sanitize_c) |sanitize| module.sanitize_c = sanitize;
    return module;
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
    const interface = interfaceModule(b, interface_target, optimize, sanitize_c);
    const components = b.createModule(.{
        .root_source_file = b.path("src/representation/registry.zig"),
        .target = components_target,
        .optimize = optimize,
    });
    if (sanitize_c) |sanitize| components.sanitize_c = sanitize;
    components.addImport("substrate", interface);
    return .{ .interface = interface, .components = components };
}
