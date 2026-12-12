const std = @import("std");

const render = @import("../../src/kernel/render.zig");
const reference = @import("../acceptance/benchmark/refs.zig");
const symbols = @import("../acceptance/symbols.zig");
const modules = @import("../modules.zig");
const providers = @import("../providers.zig");
const manifest = @import("manifest.zig");
const notice = @import("notice.zig");

pub fn refTarget(b: *std.Build, target: std.Build.ResolvedTarget) std.Build.ResolvedTarget {
    return b.resolveTargetQuery(.{
        .cpu_arch = target.result.cpu.arch,
        .os_tag = target.result.os.tag,
    });
}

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

pub fn descriptorScan(b: *std.Build, ctx: *const Settings) std.Build.LazyPath {
    const module = modules.create(b, modules.component, ctx);
    const exe = b.addExecutable(.{ .name = "component", .root_module = module });
    const run = b.addRunArtifact(exe);
    for (descriptorPaths(b)) |path| run.addFileArg2(b.path(path), .{});
    return run.addOutputFileArg("components.generated.zig");
}

pub const Generated = struct {
    step: *std.Build.Step,
    header: std.Build.LazyPath,
    header_dir: std.Build.LazyPath,
    catalog: std.Build.LazyPath,
    module_map: std.Build.LazyPath,
    framework_module_map: std.Build.LazyPath,
};

pub const HostLibraries = struct {
    static_library: *std.Build.Step.Compile,
    dynamic_library: *std.Build.Step.Compile,
};

pub const Implementation = enum { onprem, offprem, mergeable, vendor, system };
pub const capabilities = .{ "sha256", "sha1", "hmac", "pbkdf2", "adler32", "xxh32", "xxh64", "aes", "crc32", "crc64xz", "bzip2crc32" };

pub const KernelIsa = enum { detected, extended };

pub fn KindedUnit(comptime Kind: type) type {
    return struct {
        name: []const u8,
        kind: Kind,
    };
}

pub const SingleUnit = struct {
    name: []const u8,
};

pub fn putCapability(options: *std.Build.Step.Options, comptime capability: []const u8, selected: Implementation, portable_flag: bool) void {
    options.addOption(Implementation, capability ++ "_impl", selected);
    options.addOption(bool, capability ++ "_portable", portable_flag);
}

pub fn putUniformOptions(options: *std.Build.Step.Options, impl: Implementation, portable_flag: bool) void {
    putLayerOptions(options, impl, impl, impl, portable_flag);
}

pub fn putLayerOptions(options: *std.Build.Step.Options, primitives: Implementation, leaf: Implementation, grammar: Implementation, portable_flag: bool) void {
    options.addOption(bool, "portable", portable_flag);
    options.addOption(Implementation, "primitives_impl", primitives);
    options.addOption(Implementation, "leaf_impl", leaf);
    options.addOption(Implementation, "grammar_impl", grammar);
    inline for (capabilities) |capability| putCapability(options, capability, primitives, portable_flag);
}

pub fn putSystemLayers(options: *std.Build.Step.Options, flags: providers.system.Flags, primitives_system: bool, leaf_system: bool, grammar_system: bool) void {
    providers.system.putOptions(options, flags);
    options.addOption(bool, "primitives_system", primitives_system);
    options.addOption(bool, "leaf_system", leaf_system);
    options.addOption(bool, "grammar_system", grammar_system);
}

pub const ForeignFile = struct {
    import_name: []const u8,
    source: std.Build.LazyPath,
    name: []const u8,
};

pub const AdapterImport = struct {
    name: []const u8,
    module: *std.Build.Module,
};

pub const AdapterFragment = struct {
    import_name: []const u8,
    source: std.Build.LazyPath,
    imports: []const AdapterImport,
};

pub const RowCounts = struct {
    libraries: usize = 0,
    functions: usize = 0,
    unsupported: usize = 0,
};

pub const Expectations = struct {
    vendor: ?RowCounts = null,
    system: ?RowCounts = null,
};

pub const Foreign = struct {
    root: std.Build.LazyPath,
    fragments: []const ForeignFile,
    documents: []const ForeignFile,
    adapters_root: ?std.Build.LazyPath = null,
    adapter_fragments: []const AdapterFragment = &.{},
    system_libraries: usize = 0,
    expectations: Expectations = .{},
};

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

pub fn attachForeignSurface(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, surface: Foreign) void {
    const pair = buildForeignModules(b, target, optimize, surface);
    module.addImport("foreign_descriptors", pair.generated);
    module.addImport("descriptor", pair.descriptor);
    module.addImport("tlv", pair.tlv);
    module.addImport("adapter", pair.adapter);
    module.addImport("foreign_adapters", pair.adapters);
}

fn buildForeignModules(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, foreign: ?Foreign) ForeignModules {
    const descriptor_module = b.createModule(.{
        .root_source_file = b.path("src/compose/foreign/descriptor.zig"),
        .target = target,
        .optimize = optimize,
    });
    const root = if (foreign) |surface| surface.root else b.path("src/compose/foreign/empty/descriptor.zig");
    const generated = b.createModule(.{
        .root_source_file = root,
        .target = target,
        .optimize = optimize,
    });
    generated.addImport("descriptor", descriptor_module);
    const tlv_module = b.createModule(.{
        .root_source_file = b.path("src/compose/foreign/tlv.zig"),
        .target = target,
        .optimize = optimize,
    });
    const adapter_module = b.createModule(.{
        .root_source_file = b.path("src/compose/foreign/adapter.zig"),
        .target = target,
        .optimize = optimize,
    });
    adapter_module.addImport("descriptor", descriptor_module);
    adapter_module.addImport("tlv", tlv_module);
    var adapters_root: std.Build.LazyPath = b.path("src/compose/foreign/empty/adapter.zig");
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
    if (target.result.os.tag != ctx.target.result.os.tag or
        target.result.cpu.arch != ctx.target.result.cpu.arch) return null;
    if (ctx.demand.system.count() != 0) return ctx.foreign;
    return providers.foreign(b, target, ctx.optimize, ctx.demand);
}

pub fn attachForeign(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) void {
    const pair = foreignModules(b, target, optimize, ctx);
    module.addImport("foreign_descriptors", pair.generated);
    module.addImport("descriptor", pair.descriptor);
    module.addImport("tlv", pair.tlv);
    module.addImport("adapter", pair.adapter);
    module.addImport("foreign_adapters", pair.adapters);
}

pub const Settings = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    version: std.SemanticVersion,
    generated: Generated,
    host: HostLibraries,
    refs: ?reference.Refs = null,
    portable: bool = false,
    kernel_isa: KernelIsa = .detected,
    options: *std.Build.Module,
    demand: providers.Demand = .{},
    sanitize_c: ?std.zig.SanitizeC = null,
    dist_rows: []const DistRow = &.{},
    dist_forms: []const std.Build.LazyPath = &.{},
    dist_artifacts: []const DistArtifact = &.{},
    dist_tag: []const u8 = "",
    dist_provider: []const u8 = "",
    dist_libs_private: []const []const u8 = &.{},
    dist_closures: []const []const u8 = &.{},
    dist_row_foreign: []const ?Foreign = &.{},
    dist_row: bool = false,
    foreign: ?Foreign = null,
};

pub const DistRow = struct {
    provider: []const u8,
    form: manifest.Distribution,
    options: *std.Build.Module,
    demand: providers.Demand,
    libraries_private: []const []const u8 = &.{},
    system_target: ?std.Build.ResolvedTarget = null,
};

pub const DistArtifact = struct {
    provider: []const u8,
    form: manifest.Distribution,
    archive: std.Build.LazyPath,
};

pub fn addLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    linkage: std.lang.LinkMode,
    ctx: *const Settings,
) *std.Build.Step.Compile {
    return addLibraryFromModule(b, target, rootModule(b, target, optimize, ctx), linkage);
}

pub fn rootModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) *std.Build.Module {
    const module = modules.createFor(b, modules.library, target, optimize, ctx);
    const modules_pair = modules.componentsWithInterface(b, ctx, target, target, optimize);
    module.addImport("components", modules_pair.components);
    module.addImport("interface", modules_pair.interface);
    addTargetSdk(b, module, target);
    return module;
}

fn addTargetSdk(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    if (!target.result.os.tag.isDarwin()) return;
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result) orelse return;
    const include = b.pathJoin(&.{ sdk, "usr", "include" });
    module.addSystemIncludePath(b.graph.cwdRelativePath(include));
}

pub fn attachPackageImports(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const Settings) void {
    module.addImport("options", ctx.options);
    module.addImport("seam", modules.createShared(b, modules.seam, target, optimize, ctx));
    const modules_pair = modules.componentsWithInterface(b, ctx, target, target, optimize);
    module.addImport("components", modules_pair.components);
    module.addImport("interface", modules_pair.interface);
    attachForeign(b, module, target, optimize, ctx);
}

fn addExportControl(b: *std.Build, target: std.Build.ResolvedTarget, module: *std.Build.Module, compile: *std.Build.Step.Compile) void {
    if ((module.link_libcpp orelse false) == false) return;
    if (compile.linkage != .dynamic) return;
    const os = target.result.os.tag;
    if (os.isDarwin()) {
        var content: std.ArrayList(u8) = .empty;
        for (symbols.exports) |name| content.print(b.allocator, "_{s}\n", .{name}) catch @panic("the export list is out of memory.");
        compile.setLinkerScript(b.addWriteFiles().add("stdk_exports.txt", content.items));
    } else if (os != .windows) {
        var content: std.ArrayList(u8) = .empty;
        content.appendSlice(b.allocator, "{ global:\n") catch @panic("the export map is out of memory.");
        for (symbols.exports) |name| content.print(b.allocator, "  {s};\n", .{name}) catch @panic("the export map is out of memory.");
        content.appendSlice(b.allocator, "local: *;\n};\n") catch @panic("the export map is out of memory.");
        compile.setVersionScript(b.addWriteFiles().add("stdk_exports.map", content.items));
    }
}

fn addLibraryFromModule(b: *std.Build, target: std.Build.ResolvedTarget, module: *std.Build.Module, linkage: std.lang.LinkMode) *std.Build.Step.Compile {
    if (std.zig.target.canBuildLibC(&target.result)) module.linkSystemLibrary("c", .{});
    const compile = b.addLibrary(.{
        .name = "std",
        .root_module = module,
        .linkage = linkage,
    });
    addExportControl(b, target, module, compile);
    return compile;
}

fn scanContext(target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, portable: bool, options: *std.Build.Module, sanitize_c: ?std.zig.SanitizeC, demand: providers.Demand, foreign: ?Foreign) Settings {
    return .{
        .target = target,
        .optimize = optimize,
        .version = undefined,
        .generated = undefined,
        .host = undefined,
        .portable = portable,
        .options = options,
        .demand = demand,
        .sanitize_c = sanitize_c,
        .foreign = foreign,
    };
}

pub fn addGenerated(b: *std.Build) Generated {
    const files = b.addWriteFiles();
    var scan_ctx = scanContext(b.graph.host, .debug, false, b.addOptions().createModule(), null, .{}, null);
    const modules_pair = modules.componentsWithInterface(b, &scan_ctx, b.graph.host, b.graph.host, .debug);
    const components_module = modules_pair.components;
    const interface_module = modules_pair.interface;
    const gen_module = b.createModule(.{
        .root_source_file = b.path("src/catalog.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    gen_module.addImport("components", components_module);
    gen_module.addImport("interface", interface_module);
    const gen_exe = b.addExecutable(.{ .name = "catalog_gen", .root_module = gen_module });
    const gen_run = b.addRunArtifact(gen_exe);
    return .{
        .step = &files.step,
        .header = files.add("stdk.h", render.header),
        .header_dir = files.getDirectory(),
        .catalog = gen_run.addOutputFileArg("stdk.catalog.json"),
        .module_map = files.add("module.modulemap", render.module_map),
        .framework_module_map = files.add("module.framework.modulemap", render.framework_module_map),
    };
}

pub fn addHostLibraries(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    portable: bool,
    options: *std.Build.Module,
) HostLibraries {
    return addHostLibrariesWithOptions(b, target, optimize, portable, options, null, .{});
}

pub fn addHostLibrariesWithOptions(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    portable: bool,
    options: *std.Build.Module,
    sanitize_c: ?std.zig.SanitizeC,
    demand: providers.Demand,
) HostLibraries {
    return addHostLibrariesFull(b, target, optimize, portable, options, sanitize_c, demand, null);
}

pub fn addHostLibrariesFull(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    portable: bool,
    options: *std.Build.Module,
    sanitize_c: ?std.zig.SanitizeC,
    demand: providers.Demand,
    foreign: ?Foreign,
) HostLibraries {
    var ctx = scanContext(target, optimize, portable, options, sanitize_c, demand, foreign);
    const module = rootModule(b, target, optimize, &ctx);
    const static_library = addLibraryFromModule(b, target, module, .static);
    const dynamic_library = addLibraryFromModule(b, target, module, .dynamic);
    return .{ .static_library = static_library, .dynamic_library = dynamic_library };
}

pub fn installGenerated(b: *std.Build, generated: Generated) void {
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(generated.header, "stdk.h").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.catalog, "stdk.catalog.json").step);
    b.getInstallStep().dependOn(&b.addInstallFile(generated.module_map, "module.modulemap").step);
}

pub fn libraryDirectory(distribution: manifest.Distribution) []const u8 {
    const marker = "libstd/lib/";
    for (distribution.entries) |entry| {
        if (!std.mem.startsWith(u8, entry, marker)) continue;
        const rest = entry[marker.len..];
        const slash = std.mem.findScalar(u8, rest, '/') orelse continue;
        const directory = rest[0..slash];
        if (std.mem.eql(u8, directory, "pkgconfig")) continue;
        return directory;
    }
    @panic("the libstd form publishes no architecture directory.");
}

pub fn beginLibstdStage(b: *std.Build, ctx: *const Settings, distribution: manifest.Distribution) *std.Build.Step.WriteFile {
    const stage = b.addWriteFiles();
    stageHeaderCatalog(stage, ctx, distribution);
    stagePkgConfig(b, stage, ctx, distribution);
    notice.stage(b, stage, ctx.dist_closures, .libstd);
    _ = stage.addCopyFile(ctx.generated.module_map, "libstd/include/module.modulemap");
    return stage;
}

pub fn stagePkgConfig(b: *std.Build, stage: *std.Build.Step.WriteFile, ctx: *const Settings, distribution: manifest.Distribution) void {
    const directory = libraryDirectory(distribution);
    var content: std.ArrayList(u8) = .empty;
    content.appendSlice(b.allocator, "prefix=${pcfiledir}/../..\n") catch @panic("the pkg-config file is out of memory.");
    content.appendSlice(b.allocator, b.fmt("libdir=${{prefix}}/lib/{s}\n", .{directory})) catch @panic("the pkg-config file is out of memory.");
    content.appendSlice(b.allocator, "includedir=${prefix}/include\n\n") catch @panic("the pkg-config file is out of memory.");
    content.appendSlice(b.allocator, b.fmt(
        \\Name: libstd
        \\Description: Library (for standard) in Zig as a C ABI and platform packages
        \\Version: {d}.{d}.{d}
        \\
    , .{ ctx.version.major, ctx.version.minor, ctx.version.patch })) catch @panic("the pkg-config file is out of memory.");
    content.appendSlice(b.allocator, "Libs: -L${libdir} -lstd\n") catch @panic("the pkg-config file is out of memory.");
    content.appendSlice(b.allocator, "Cflags: -I${includedir}\n") catch @panic("the pkg-config file is out of memory.");
    if (ctx.dist_provider.len != 0) {
        content.appendSlice(b.allocator, b.fmt("X-STDK-Provider: {s}\n", .{ctx.dist_provider})) catch @panic("the pkg-config file is out of memory.");
        if (ctx.dist_libs_private.len != 0) {
            content.appendSlice(b.allocator, "Libs.private:") catch @panic("the pkg-config file is out of memory.");
            for (ctx.dist_libs_private) |library| content.appendSlice(b.allocator, b.fmt(" {s}", .{library})) catch @panic("the pkg-config file is out of memory.");
            content.append(b.allocator, '\n') catch @panic("the pkg-config file is out of memory.");
        }
    }
    _ = stage.add("libstd/lib/pkgconfig/libstd.pc", content.items);
}

pub fn stageHeaderCatalog(stage: *std.Build.Step.WriteFile, ctx: *const Settings, distribution: manifest.Distribution) void {
    _ = stage.addCopyFile(ctx.generated.header, distribution.header);
    _ = stage.addCopyFile(ctx.generated.catalog, distribution.catalog);
}

pub fn addZipArchive(b: *std.Build, distribution: manifest.Distribution, stage: *std.Build.Step.WriteFile, output_name: []const u8) std.Build.LazyPath {
    const zip = b.addSystemCommand(&.{ "zip", "-qry" });
    const archive = zip.addOutputFileArg(output_name);
    zip.addArg(archiveRoot(distribution));
    zip.setCwd(stage.getDirectory());
    return archive;
}

fn archiveRoot(distribution: manifest.Distribution) []const u8 {
    const entries = distribution.entries;
    const first = entries[0];
    const slash = std.mem.findScalar(u8, first, '/') orelse return ".";
    const prefix = first[0 .. slash + 1];
    for (entries[1..]) |entry| {
        if (!std.mem.startsWith(u8, entry, prefix)) return ".";
    }
    return prefix[0 .. prefix.len - 1];
}
