const std = @import("std");

const providers = @import("../providers.zig");
const context = @import("context.zig");

const Foreign = context.Foreign;
const Settings = context.Settings;

const ForeignModules = struct {
    generated: *std.Build.Module,
    descriptor: *std.Build.Module,
    tlv: *std.Build.Module,
    adapter: *std.Build.Module,
    adapters: *std.Build.Module,
};

var module_cache: ?std.StringHashMap(ForeignModules) = null;

fn foreignModules(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) ForeignModules {
    if (module_cache == null) module_cache = std.StringHashMap(ForeignModules).init(b.allocator);
    const triple = target.result.zigTriple(b.allocator) catch @panic("the vendor key cannot allocate the target triple.");
    const key = b.fmt("{s}|{s}|{d}", .{ triple, @tagName(optimize), @intFromPtr(ctx.options) });
    if (module_cache.?.get(key)) |pair| return pair;
    const pair = buildForeignModules(b, target, optimize, ctx.foreign);
    module_cache.?.put(key, pair) catch @panic("the module cache is out of memory.");
    return pair;
}

fn attachPair(module: *std.Build.Module, pair: ForeignModules) void {
    module.addImport("foreign_descriptors", pair.generated);
    module.addImport("descriptor", pair.descriptor);
    module.addImport("tlv", pair.tlv);
    module.addImport("adapter", pair.adapter);
    module.addImport("foreign_adapters", pair.adapters);
}

pub fn attachForeignSurface(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, surface: Foreign) void {
    attachPair(module, buildForeignModules(b, target, optimize, surface));
}

fn buildForeignModules(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, foreign: ?Foreign) ForeignModules {
    const descriptor_module = b.createModule(.{
        .root_source_file = b.path("src/foreign/descriptor.zig"),
        .target = target,
        .optimize = optimize,
    });
    const root = if (foreign) |surface| surface.root else b.path("src/foreign/empty/descriptor.zig");
    const generated = b.createModule(.{
        .root_source_file = root,
        .target = target,
        .optimize = optimize,
    });
    generated.addImport("descriptor", descriptor_module);
    const tlv_module = b.createModule(.{
        .root_source_file = b.path("src/foreign/tlv.zig"),
        .target = target,
        .optimize = optimize,
    });
    const adapter_module = b.createModule(.{
        .root_source_file = b.path("src/foreign/adapter.zig"),
        .target = target,
        .optimize = optimize,
    });
    adapter_module.addImport("descriptor", descriptor_module);
    adapter_module.addImport("tlv", tlv_module);
    var adapters_root: std.Build.LazyPath = b.path("src/foreign/empty/adapter.zig");
    if (foreign) |surface| {
        for (surface.fragments) |fragment| {
            const fragment_module = b.createModule(.{
                .root_source_file = fragment.source,
                .target = target,
                .optimize = optimize,
            });
            fragment_module.addImport("descriptor", descriptor_module);
            generated.addImport(fragment.import_name, fragment_module);
        }
        if (surface.adapters_root) |adapter_root| adapters_root = adapter_root;
    }
    const adapters = b.createModule(.{
        .root_source_file = adapters_root,
        .target = target,
        .optimize = optimize,
    });
    adapters.addImport("adapter", adapter_module);
    if (foreign) |surface| {
        for (surface.adapter_fragments) |fragment| {
            const fragment_module = b.createModule(.{
                .root_source_file = fragment.source,
                .target = target,
                .optimize = optimize,
            });
            fragment_module.addImport("adapter", adapter_module);
            for (fragment.imports) |translated| fragment_module.addImport(translated.name, translated.module);
            adapters.addImport(fragment.import_name, fragment_module);
        }
    }
    return .{ .generated = generated, .descriptor = descriptor_module, .tlv = tlv_module, .adapter = adapter_module, .adapters = adapters };
}

pub fn targetForeign(b: *std.Build, ctx: *const Settings, target: std.Build.ResolvedTarget) ?Foreign {
    if (!ctx.dist_row) return ctx.foreign;
    if (ctx.foreign) |surface| return surface;
    const surface = providers.foreign(b, target, ctx.optimize, ctx.demand);
    if (surface == null and ctx.demand.libs.count() != 0) {
        const triple = target.result.zigTriple(b.allocator) catch "the unknown target";
        std.debug.print("invalid configuration: the distribution row links external closures but generated no foreign descriptors for {s}.\n", .{triple});
        std.process.exit(1);
    }
    return surface;
}

pub fn attachForeign(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) void {
    attachPair(module, foreignModules(b, target, optimize, ctx));
}
