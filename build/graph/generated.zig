const std = @import("std");

const component = @import("component.zig");
const context = @import("context.zig");

pub fn addGenerated(b: *std.Build) context.Generated {
    const pair = component.componentsWithInterface(b, b.graph.host, b.graph.host, .debug, null);
    const gen_module = b.createModule(.{
        .root_source_file = b.path("src/catalog.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    gen_module.addImport("components", pair.components);
    gen_module.addImport("interface", pair.interface);
    const gen_exe = b.addExecutable(.{ .name = "catalog_gen", .root_module = gen_module });
    const gen_run = b.addRunArtifact(gen_exe);
    const catalog = gen_run.addOutputFileArg("stdk.catalog.json");
    const header = gen_run.addOutputFileArg("stdk.h");
    const module_map = gen_run.addOutputFileArg("module.modulemap");
    const framework_module_map = gen_run.addOutputFileArg("framework.framework.modulemap");
    return .{
        .step = &gen_run.step,
        .header = header,
        .header_dir = header.dirname(),
        .catalog = catalog,
        .module_map = module_map,
        .framework_module_map = framework_module_map,
    };
}

pub fn installGenerated(b: *std.Build, generated: context.Generated) void {
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(generated.header, "stdk.h").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.catalog, "stdk.catalog.json").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.module_map, "module.modulemap").step);
}
