const std = @import("std");

const providers = @import("../providers.zig");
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
    gen_module.addImport("substrate", pair.interface);
    const gen_exe = b.addExecutable(.{ .name = "catalog_gen", .root_module = gen_module });
    const gen_run = b.addRunArtifact(gen_exe);
    const catalog = gen_run.addOutputFileArg("stdk.catalog.json");
    const header = gen_run.addOutputFileArg("stdk.h");
    const module_map = gen_run.addOutputFileArg("module.modulemap");
    const framework_module_map = gen_run.addOutputFileArg("framework.framework.modulemap");
    const probe = gen_run.addOutputFileArg("stdk.probe.c");
    return .{
        .step = &gen_run.step,
        .header = header,
        .header_dir = header.dirname(),
        .catalog = catalog,
        .module_map = module_map,
        .framework_module_map = framework_module_map,
        .probe = probe,
    };
}

const diagnostic_flags = [_][]const u8{ "-Wall", "-Wextra", "-Werror", "-pedantic-errors" };

fn probeFlags(b: *std.Build, standard: []const u8) []const []const u8 {
    var flags: std.ArrayList([]const u8) = .empty;
    flags.append(b.allocator, standard) catch @panic("the probe flags are out of memory.");
    flags.appendSlice(b.allocator, &diagnostic_flags) catch @panic("the probe flags are out of memory.");
    return flags.items;
}

const HeaderProbe = struct {
    name: []const u8,
    language: std.Build.Module.CSourceLanguage,
    standard: []const u8,
    link: bool,
};

const header_probes = [_]HeaderProbe{
    .{ .name = "abi_probe_c11", .language = .c, .standard = "-std=c11", .link = false },
    .{ .name = "abi_probe_c23", .language = .c, .standard = "-std=c23", .link = true },
    .{ .name = "abi_probe_cpp20", .language = .cpp, .standard = "-std=c++20", .link = true },
};

fn addHeaderProbes(b: *std.Build, generated: context.Generated, host: context.HostLibraries, target: std.Build.ResolvedTarget) void {
    const step = b.step("abi_probes", "Compile the rendered stdk.h as C11, C23, and C++20, run the linked legs, and refuse a complete handle");
    const builds_for_host = target.result.cpu.arch == b.graph.host.result.cpu.arch and
        target.result.os.tag == b.graph.host.result.os.tag and
        target.result.abi == b.graph.host.result.abi;
    for (header_probes) |probe| {
        const module = b.createModule(.{ .target = b.graph.host, .optimize = .debug, .link_libc = true });
        module.addCSourceFile(.{
            .file = generated.probe,
            .language = probe.language,
            .flags = probeFlags(b, probe.standard),
        });
        module.addIncludePath(generated.header.dirname());
        if (!probe.link or !builds_for_host) {
            const object = b.addObject(.{ .name = probe.name, .root_module = module });
            step.dependOn(&object.step);
            continue;
        }
        providers.addCxxRuntime(b, module, b.graph.host);
        const executable = b.addExecutable(.{ .name = probe.name, .root_module = module });
        executable.root_module.linkLibrary(host.static_library);
        step.dependOn(&b.addRunArtifact(executable).step);
    }
    const handle_probe = b.createModule(.{ .target = b.graph.host, .optimize = .debug, .link_libc = true });
    handle_probe.addCSourceFile(.{
        .file = b.path("src/abi/probes/opaque.c"),
        .flags = probeFlags(b, "-std=c23"),
    });
    handle_probe.addIncludePath(generated.header.dirname());
    const sealed = b.addObject(.{ .name = "abi_probe_opaque", .root_module = handle_probe });
    step.dependOn(&sealed.step);
    b.getInstallStep().dependOn(step);
}

pub fn installGenerated(b: *std.Build, generated: context.Generated, host: context.HostLibraries, target: std.Build.ResolvedTarget) void {
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(generated.header, "stdk.h").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.catalog, "stdk.catalog.json").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.module_map, "module.modulemap").step);
    addHeaderProbes(b, generated, host, target);
}
