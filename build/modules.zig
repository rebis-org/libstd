const std = @import("std");

const common = @import("platform/common.zig");
const providers = @import("providers.zig");

pub const Import = struct {
    name: []const u8,
    module: []const u8,
};

pub const Module = struct {
    name: []const u8,
    root: []const u8,
    imports: []const Import = &.{},
    crc_kernel: bool = false,
    providers: bool = false,
    provider_imports: bool = false,
    schema: bool = false,
};

pub const seam = Module{ .name = "seam", .root = "src/common/primitive/seam.zig" };
pub const checksum = Module{ .name = "checksum", .root = "src/common/primitive/checksum.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .crc_kernel = true, .provider_imports = true };
pub const crypto = Module{ .name = "crypto", .root = "src/common/primitive/crypto.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .provider_imports = true };
pub const bench_shim = Module{ .name = "bench_shim", .root = "src/bench.zig", .imports = &.{ .{ .name = "seam", .module = "seam" }, .{ .name = "interface", .module = "interface" } }, .crc_kernel = true, .providers = true };

pub const library = Module{ .name = "library", .root = "src/root.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .crc_kernel = true, .providers = true, .schema = true };
pub const package_entry = Module{ .name = "libstd", .root = "main.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .crc_kernel = true, .providers = true };
pub const manifest = Module{ .name = "manifest", .root = "build/platform/manifest.zig" };
pub const notice = Module{ .name = "notice", .root = "build/platform/notice.zig" };
pub const warnings = Module{ .name = "warnings", .root = "build/warnings.zig" };
pub const package_check = Module{
    .name = "package",
    .root = "build/acceptance/package.zig",
    .imports = &.{
        .{ .name = "manifest", .module = "manifest" },
        .{ .name = "notice", .module = "notice" },
    },
};
pub const foreign = Module{ .name = "foreign", .root = "build/acceptance/foreign.zig", .schema = true };
pub const recursive = Module{ .name = "recursive", .root = "build/acceptance/recursive.zig" };
pub const system = Module{ .name = "system", .root = "build/providers/system.zig" };
pub const native = Module{
    .name = "native",
    .root = "build/acceptance/native.zig",
    .imports = &.{
        .{ .name = "manifest", .module = "manifest" },
        .{ .name = "system", .module = "system" },
        .{ .name = "warnings", .module = "warnings" },
    },
};
pub const harness = Module{ .name = "harness", .root = "build/acceptance/oracles/harness.zig" };
pub const run = Module{ .name = "run", .root = "build/acceptance/run.zig" };
pub const oracles = Module{
    .name = "oracles",
    .root = "build/acceptance/oracles/oracles.zig",
    .imports = &.{
        .{ .name = "checksum", .module = "checksum" },
        .{ .name = "crypto", .module = "crypto" },
    },
    .providers = true,
};
pub const interface = Module{ .name = "interface", .root = "src/interface/root.zig" };
pub const fuzz = Module{ .name = "fuzz", .root = "src/fuzz.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .crc_kernel = true, .providers = true };
pub const fuzz_campaign = Module{ .name = "fuzz_campaign", .root = "src/campaign.zig", .imports = &.{.{ .name = "seam", .module = "seam" }}, .crc_kernel = true, .providers = true };
pub const trap = Module{
    .name = "trap",
    .root = "build/acceptance/oracles/trap.zig",
    .imports = &.{
        .{ .name = "interface", .module = "interface" },
    },
};
pub const component = Module{
    .name = "component",
    .root = "build/component.zig",
    .imports = &.{
        .{ .name = "interface", .module = "interface" },
    },
};
pub const benchmark = Module{
    .name = "benchmark",
    .root = "build/acceptance/benchmark/benchmark.zig",
    .imports = &.{
        .{ .name = "bench_shim", .module = "bench_shim" },
        .{ .name = "harness", .module = "harness" },
        .{ .name = "run", .module = "run" },
    },
};
pub const micro = Module{
    .name = "micro",
    .root = "build/acceptance/benchmark/micro.zig",
    .imports = &.{
        .{ .name = "bench_shim", .module = "bench_shim" },
    },
    .providers = true,
};

const importable = [_]Module{ seam, checksum, crypto, bench_shim, library, manifest, notice, warnings, system, native, package_check, foreign, recursive, harness, run, oracles, interface, fuzz, trap, component, benchmark, micro };

fn moduleForName(name: []const u8) Module {
    for (importable) |module| {
        if (std.mem.eql(u8, module.name, name)) return module;
    }
    @compileError("unknown module: " ++ name ++ ".");
}

pub fn create(b: *std.Build, comptime definition: Module, ctx: *const common.Settings) *std.Build.Module {
    return createFor(b, definition, b.graph.host, .debug, ctx);
}

pub const Components = struct {
    interface: *std.Build.Module,
    components: *std.Build.Module,
};

pub fn componentsWithInterface(
    b: *std.Build,
    ctx: *const common.Settings,
    components_target: std.Build.ResolvedTarget,
    interface_target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) Components {
    const generated = common.descriptorScan(b, ctx);
    const interface_module = createShared(b, interface, interface_target, optimize, ctx);
    const components_module = b.createModule(.{
        .root_source_file = generated,
        .target = components_target,
        .optimize = optimize,
    });
    if (ctx.sanitize_c) |sc| components_module.sanitize_c = sc;
    components_module.addImport("interface", interface_module);
    return .{ .interface = interface_module, .components = components_module };
}

pub fn withKernelFeatures(target: std.Build.ResolvedTarget, kernel_isa: common.KernelIsa) std.Build.ResolvedTarget {
    if (kernel_isa == .detected) return target;
    var adjusted = target;
    const arch = adjusted.result.cpu.arch;
    const aarch64_features = [_]std.Target.aarch64.Feature{ .crc, .crypto };
    const x86_features = [_]std.Target.x86.Feature{ .sha, .avx2, .aes };
    if (arch == .aarch64) for (aarch64_features) |feature| {
        const bit = @backingInt(feature);
        adjusted.query.cpu_features_add.addFeature(bit);
        adjusted.result.cpu.features.addFeature(bit);
    };
    if (arch == .x86_64) for (x86_features) |feature| {
        const bit = @backingInt(feature);
        adjusted.query.cpu_features_add.addFeature(bit);
        adjusted.result.cpu.features.addFeature(bit);
    };
    return adjusted;
}

pub fn createFor(
    b: *std.Build,
    comptime definition: Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    ctx: *const common.Settings,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path(definition.root),
        .target = kernelAdjustedTarget(definition, target, ctx.portable, ctx.kernel_isa),
        .optimize = optimize,
    });
    if (ctx.sanitize_c) |sanitize| module.sanitize_c = sanitize;
    module.addImport("options", ctx.options);
    inline for (definition.imports) |import| {
        module.addImport(import.name, createShared(b, moduleForName(import.module), target, optimize, ctx));
    }
    if (definition.providers) {
        providers.attach(b, module, target, optimize, ctx);
    } else if (definition.provider_imports) {
        providers.attachImports(b, module, target, optimize, ctx);
    }
    if (comptime definition.schema) common.attachForeign(b, module, target, optimize, ctx);
    return module;
}

pub fn kernelAdjustedTarget(comptime definition: Module, target: std.Build.ResolvedTarget, portable: bool, kernel_isa: common.KernelIsa) std.Build.ResolvedTarget {
    if (!portable and kernel_isa == .extended and definition.crc_kernel and (target.result.cpu.arch == .aarch64 or target.result.cpu.arch == .x86_64)) {
        return withKernelFeatures(target, kernel_isa);
    }
    return target;
}

var shared_modules: ?std.StringHashMap(*std.Build.Module) = null;

pub fn createShared(
    b: *std.Build,
    comptime definition: Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    ctx: *const common.Settings,
) *std.Build.Module {
    if (shared_modules == null) shared_modules = std.StringHashMap(*std.Build.Module).init(b.allocator);
    const key = b.allocator.print("{s}|{s}|{s}|{d}", .{
        definition.name,
        target.result.zigTriple(b.allocator) catch @panic("the shared module key cannot allocate the target triple."),
        @tagName(optimize),
        @intFromPtr(ctx.options),
    }) catch @panic("the shared module key is out of memory.");
    if (shared_modules.?.get(key)) |module| return module;
    const module = createFor(b, definition, target, optimize, ctx);
    shared_modules.?.put(key, module) catch @panic("the shared module registry is out of memory.");
    return module;
}
