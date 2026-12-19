const std = @import("std");

var compile_cache: ?*std.Build.Step.Compile = null;

fn compile(b: *std.Build) *std.Build.Step.Compile {
    if (compile_cache) |cached| return cached;
    const module = b.createModule(.{
        .root_source_file = b.path("build/host.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    const interface = b.createModule(.{
        .root_source_file = b.path("src/interface/root.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    const symbols = b.createModule(.{
        .root_source_file = b.path("build/tool/symbols.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    const version = b.createModule(.{
        .root_source_file = b.path("src/kernel/version.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    module.addImport("interface", interface);
    module.addImport("symbols", symbols);
    module.addImport("version", version);
    compile_cache = b.addExecutable(.{ .name = "stdk_build", .root_module = module });
    return compile_cache.?;
}

pub fn run(b: *std.Build, command: []const u8) *std.Build.Step.Run {
    const run_step = b.addRunArtifact(compile(b));
    run_step.addArg(command);
    return run_step;
}
