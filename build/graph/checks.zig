const std = @import("std");

const threaded = @import("../../src/compose/threaded.zig");
const context = @import("context.zig");
const generated = @import("generated.zig");

comptime {
    if (!threaded.supported) @compileError("the host build must support the threaded executor.");
}

pub fn expand(b: *std.Build, ctx: *context.Settings) void {
    addRender(b, ctx);
}

fn addRender(b: *std.Build, ctx: *context.Settings) void {
    const render = b.step("render", "Generate the catalog, header, module map, and descriptors and build the host libraries");
    render.dependOn(ctx.generated.step);
    render.dependOn(&ctx.host.static_library.step);
    render.dependOn(&ctx.host.dynamic_library.step);
    b.installArtifact(ctx.host.static_library);
    b.installArtifact(ctx.host.dynamic_library);
    generated.installGenerated(b, ctx.generated);
    if (ctx.foreign) |surface| {
        for (surface.documents) |document| {
            const install = b.addInstallFile(document.source, b.fmt("stdk.foreign/{s}.json", .{document.name}));
            render.dependOn(&install.step);
            b.getInstallStep().dependOn(&install.step);
        }
    }
    addThreadedGate(b, render);
}

fn addThreadedGate(b: *std.Build, step: *std.Build.Step) void {
    inline for (threaded.unsupported_os_tags) |os_tag| {
        const module = b.createModule(.{
            .root_source_file = b.path("src/threaded.zig"),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = os_tag }),
        });
        const probe = b.addObject(.{
            .name = b.fmt("threaded_gate_{s}", .{@tagName(os_tag)}),
            .root_module = module,
        });
        step.dependOn(&probe.step);
    }
}
