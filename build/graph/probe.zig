const std = @import("std");

const providers = @import("../providers.zig");
const system = @import("../providers/system.zig");
const context = @import("context.zig");
const demand = @import("demand.zig");
const options = @import("options.zig");
const product = @import("product.zig");
const sdk = @import("sdk.zig");

pub fn expand(b: *std.Build, ctx: *const context.Settings, step: *std.Build.Step) void {
    addSpecLibraryAudit(b, step, b.graph.host, ctx);
}

fn addSpecLibraryAudit(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, ctx: *const context.Settings) void {
    const vendor_demand = demand.Demand.compute(.{ .leaf = .vendor, .grammar = .vendor });
    if (providers.unavailableLibrary(vendor_demand, host.result.os.tag)) |library| {
        std.debug.print("spec library audit: skipped; the host vendor surface needs {s} and that closure records no source family on {s}.\n", .{ library.snake(), @tagName(host.result.os.tag) });
        return;
    }
    const build_options = b.addOptions();
    options.putLayerOptions(build_options, .onprem, .vendor, .vendor, false);
    options.putSystemLayers(build_options, .{}, false, false, false);
    const options_module = build_options.createModule();
    const host_libraries = product.addHostLibrariesFull(b, host, ctx.optimize, false, options_module, ctx.sanitize_c, vendor_demand, null);
    const contains = providers.auditTool(b);
    contains.addArg("contains");
    contains.addFileArg2(host_libraries.static_library.getEmittedBin(), .{});
    var iterator = vendor_demand.libs.iterator();
    while (iterator.next()) |library| {
        contains.addArg(b.fmt("{s}{s}_", .{ providers.prefix_name, library.snake() }));
    }
    step.dependOn(&contains.step);
    if (host.result.os.tag.isDarwin() and providers.demandsCxx(vendor_demand) and sdk.root(b, host) == null) {
        std.debug.print("spec library audit: export audit skipped; the Darwin C++ provider needs -Dsdk <path> to link libc++ from the SDK.\n", .{});
        return;
    }
    const exports = providers.auditTool(b);
    exports.addArg("exports");
    exports.addArg(providers.hostFormat(host));
    exports.addFileArg2(host_libraries.dynamic_library.getEmittedBin(), .{});
    step.dependOn(&exports.step);
}

pub fn expandSystem(b: *std.Build, ctx: *const context.Settings) void {
    const step = b.step("system", "Check the configured system libraries and record the final link");
    system.addChecks(b, step, ctx.target, ctx.demand.system_inputs);
    if (ctx.demand.system.count() == 0) return;
    const host = b.graph.host;
    const requested = host.result.zigTriple(b.allocator) catch return;
    if (!std.mem.eql(u8, requested, ctx.demand.system_triple)) return;
    const system_forms = product.addHostLibrariesFull(b, host, ctx.optimize, false, ctx.options, ctx.sanitize_c, ctx.demand, null);
    step.dependOn(&system_forms.static_library.step);
    step.dependOn(&system_forms.dynamic_library.step);
}
