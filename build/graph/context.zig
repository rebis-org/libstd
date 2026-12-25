const std = @import("std");

const manifest = @import("../plan/manifest.zig");
const options = @import("../plan/options.zig");
const demand = @import("demand.zig");
const host_tool = @import("host.zig");
const notice = @import("notice.zig");

pub const Implementation = options.Implementation;
pub const KernelIsa = options.KernelIsa;
pub const capabilities = options.capabilities;

pub const Generated = struct {
    step: *std.Build.Step,
    header: std.Build.LazyPath,
    header_dir: std.Build.LazyPath,
    catalog: std.Build.LazyPath,
    module_map: std.Build.LazyPath,
    framework_module_map: std.Build.LazyPath,
    probe: std.Build.LazyPath,
};

pub const HostLibraries = struct {
    static_library: *std.Build.Step.Compile,
    dynamic_library: *std.Build.Step.Compile,
};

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
    provider_mask: u32 = 0,
    expectations: Expectations = .{},
};

pub const Settings = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    version: std.SemanticVersion,
    generated: Generated,
    host: HostLibraries,
    portable: bool = false,
    kernel_isa: KernelIsa = .detected,
    options: *std.Build.Module,
    demand: demand.Demand = .{},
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
    demand: demand.Demand,
    libraries_private: []const []const u8 = &.{},
    system_target: ?std.Build.ResolvedTarget = null,
};

pub const DistArtifact = struct {
    provider: []const u8,
    form: manifest.Distribution,
    archive: std.Build.LazyPath,
};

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

pub fn addTarArchive(b: *std.Build, distribution: manifest.Distribution, stage: *std.Build.Step.WriteFile, output_name: []const u8) std.Build.LazyPath {
    const run = host_tool.run(b, "pack");
    const archive = run.addOutputFileArg(output_name);
    const root = archiveRoot(distribution);
    run.addArg("--add-dir");
    run.addPrefixedDirectoryArg(b.fmt("{s}=", .{if (std.mem.eql(u8, root, ".")) "" else root}), stage.getDirectory());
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
