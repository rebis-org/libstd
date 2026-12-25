const std = @import("std");

const Translator = @import("translate_c").Translator;

const graph_context = @import("graph/context.zig");
const graph_demand = @import("graph/demand.zig");
const host_tool = @import("graph/host.zig");
const graph_options = @import("graph/options.zig");
const sdk = @import("graph/sdk.zig");
const catalog = @import("plan/library.zig");
const schema = @import("plan/library.zig");
const plan = @import("plan/options.zig");
pub const system = @import("providers/system.zig");

pub const Demand = graph_demand.Demand;
pub const Closure = schema.Closure;
pub const Configure = schema.Configure;
pub const ForeignException = schema.ForeignException;
pub const Generated = schema.Generated;
pub const Group = schema.Group;
pub const GroupTarget = schema.GroupTarget;
pub const Language = schema.Language;
pub const Library = schema.Library;
pub const Prebuilt = schema.Prebuilt;
pub const Unsupported = schema.Unsupported;
pub const libraries = catalog.libraries;

pub const DocCounts = struct {
    functions: usize,
    unsupported: usize,
};

fn pinnedClosureCounts(library: Library) ?DocCounts {
    return switch (library) {
        .zlib => .{ .functions = 88, .unsupported = 3 },
        .zstd => .{ .functions = 78, .unsupported = 10 },
        .lz4 => .{ .functions = 69, .unsupported = 17 },
        .bzip2 => .{ .functions = 24, .unsupported = 2 },
        .fast_lzma2 => .{ .functions = 66, .unsupported = 5 },
        .liblzma => .{ .functions = 114, .unsupported = 10 },
        .sevenzip => .{ .functions = 179, .unsupported = 203 },
        .libarchive => .{ .functions = 454, .unsupported = 4 },
        .libzip => .{ .functions = 122, .unsupported = 8 },
        .openssl => .{ .functions = 4901, .unsupported = 5960 },
        .squashfs => .{ .functions = 16, .unsupported = 0 },
        .squashfs_writer => null,
        .lzo => null,
    };
}

fn pinnedGroupCounts(name: []const u8) ?DocCounts {
    if (std.mem.eql(u8, name, "squashfs")) return .{ .functions = 16, .unsupported = 0 };
    return null;
}

fn pinnedSystemCounts(integration: system.Integration) ?DocCounts {
    if (@import("builtin").os.tag != .macos) return null;
    return switch (integration) {
        .zlib => .{ .functions = 81, .unsupported = 3 },
        .bzip2 => .{ .functions = 24, .unsupported = 1 },
        .liblzma => .{ .functions = 6, .unsupported = 6 },
        .libarchive => .{ .functions = 31, .unsupported = 31 },
        else => null,
    };
}

fn baseFlags(language: Language, sanitize: ?std.zig.SanitizeC) []const []const u8 {
    if (language.isCxx()) {
        if (sanitize == null) return &.{
            "-std=c++17",
            "-fvisibility=hidden",
            "-fno-sanitize=undefined",
            "-fno-stack-protector",
            "-Wno-macro-redefined",
            "-O1",
        };
        return &.{ "-std=c++17", "-fvisibility=hidden", "-Wno-macro-redefined", "-O1" };
    }
    if (sanitize == null) return &.{
        "-std=c11",
        "-fvisibility=hidden",
        "-fno-sanitize=undefined",
        "-fno-stack-protector",
        "-Wno-macro-redefined",
    };
    return &.{ "-std=c11", "-fvisibility=hidden", "-Wno-macro-redefined" };
}

pub const Provider = struct {
    closure: Closure,
    staged: std.Build.LazyPath,
    generated: ?std.Build.LazyPath,
    map_header: std.Build.LazyPath,
    bridge_header: std.Build.LazyPath,
    bridge_dir: std.Build.LazyPath,
    vendor_c: *std.Build.Module,
    dependency_includes: []const std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    sanitize: ?std.zig.SanitizeC,
    archive: *std.Build.Step.Compile,
    prebuilt: bool = false,
    manifest: ?std.Build.LazyPath = null,
    surface: ?std.Build.LazyPath = null,

    pub fn attach(self: Provider, b: *std.Build, module: *std.Build.Module) void {
        if (self.prebuilt) {
            self.addPrebuiltObjects(b, module);
            self.attachImports(b, module);
            return;
        }
        self.addSources(b, module);
        self.attachImports(b, module);
    }

    fn addPrebuiltObjects(self: Provider, b: *std.Build, module: *std.Build.Module) void {
        const prebuilt = self.closure.prebuilt.?;
        const surface = self.surface.?;
        var lines = std.mem.splitScalar(u8, prebuilt.objects, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            module.addObjectFile(surface.path(b, b.fmt("objects/{s}", .{line})));
        }
    }

    pub fn attachImports(self: Provider, b: *std.Build, module: *std.Build.Module) void {
        module.addImport(self.cImportName(b), self.vendor_c);
    }

    pub fn cImportName(self: Provider, b: *std.Build) []const u8 {
        return b.fmt("vendor_c_{s}", .{self.closure.library.snake()});
    }

    pub fn addSources(self: Provider, b: *std.Build, module: *std.Build.Module) void {
        var has_cxx = false;
        for (self.closure.groups) |group| {
            if (!group.target.matches(self.target.result.os.tag)) continue;
            has_cxx = has_cxx or group.language.isCxx();
            var flags: std.ArrayList([]const u8) = .empty;
            flags.appendSlice(b.allocator, baseFlags(group.language, self.sanitize)) catch @panic("provider flags are out of memory.");
            flags.appendSlice(b.allocator, self.closure.defines) catch @panic("provider flags are out of memory.");
            flags.appendSlice(b.allocator, group.flags) catch @panic("provider flags are out of memory.");
            if (self.sanitize != null) flags.appendSlice(b.allocator, self.closure.sanitize_flags) catch @panic("provider flags are out of memory.");
            var vendor_sources: std.ArrayList([]const u8) = .empty;
            for (group.sources) |source| {
                if (!std.mem.startsWith(u8, std.Io.Dir.path.basename(source), staged_first_party_prefix)) {
                    vendor_sources.append(b.allocator, source) catch @panic("provider sources are out of memory.");
                    continue;
                }
                var staged_flags: std.ArrayList([]const u8) = .empty;
                staged_flags.appendSlice(b.allocator, flags.items) catch @panic("provider flags are out of memory.");
                staged_flags.appendSlice(b.allocator, &staged_first_party_warnings) catch @panic("provider flags are out of memory.");
                module.addCSourceFile(.{ .file = self.staged.path(b, source), .flags = staged_flags.items });
            }
            if (vendor_sources.items.len != 0) module.addCSourceFiles(.{ .root = self.staged, .files = vendor_sources.items, .flags = flags.items });
        }
        if (self.closure.configure) |configure| {
            var flags: std.ArrayList([]const u8) = .empty;
            flags.appendSlice(b.allocator, baseFlags(.c, self.sanitize)) catch @panic("provider flags are out of memory.");
            flags.appendSlice(b.allocator, self.closure.defines) catch @panic("provider flags are out of memory.");
            if (self.sanitize != null) flags.appendSlice(b.allocator, self.closure.sanitize_flags) catch @panic("provider flags are out of memory.");
            module.addCSourceFiles(.{ .root = self.generated.?, .files = configure.sources, .flags = flags.items });
        }
        if (has_cxx) addCxxRuntime(b, module, self.target);
        self.addIncludePaths(b, module);
    }

    pub fn addIncludePaths(self: Provider, b: *std.Build, module: *std.Build.Module) void {
        if (self.prebuilt) {
            module.addIncludePath(self.surface.?);
            module.addIncludePath(self.surface.?.path(b, "include"));
            return;
        }
        for (self.closure.include_roots) |root| {
            module.addIncludePath(stagedRoot(b, self.staged, root));
        }
        for (self.dependency_includes) |path| module.addIncludePath(path);
        if (self.closure.configure) |configure| module.addIncludePath(self.generated.?.path(b, configure.include));
        module.addIncludePath(self.bridge_dir);
    }
};

pub const prefix_name = "stdk_vendor_";

const staged_first_party_prefix = "stdk_";

const staged_first_party_warnings = [_][]const u8{
    "-Werror=uninitialized",
    "-Werror=sometimes-uninitialized",
};

fn stagedRoot(b: *std.Build, staged: std.Build.LazyPath, root: []const u8) std.Build.LazyPath {
    return if (root.len == 0) staged else staged.path(b, root);
}

pub fn headerStem(library: Library) []const u8 {
    return schema.identity(library).header_stem;
}

pub fn mapPath(b: *std.Build, library: Library) std.Build.LazyPath {
    return b.path(schema.identity(library).map_path);
}

fn systemSymbolsPath(b: *std.Build) std.Build.LazyPath {
    return b.path("build/providers/data/system/symbols.txt");
}

fn demandAttachSystem(self: Demand, b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) void {
    if (self.system.count() == 0) return;
    if (self.system_per_target) {
        if (system.familyOf(target) != self.system_family) return;
        system.attach(b, module, target, optimize, self.systemInputsForTarget(b, target));
        return;
    }
    if (self.dist_system) {
        if (system.familyOf(target) != self.system_family) return;
    } else {
        const requested = target.result.zigTriple(b.allocator) catch return;
        if (!std.mem.eql(u8, requested, self.system_triple)) return;
    }
    system.attach(b, module, target, optimize, self.system_inputs);
}

fn demandAttach(self: Demand, b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC, required: bool) void {
    demandAttachSystem(self, b, module, target, optimize);
    if (self.isEmpty()) return;
    var iterator = self.libs.iterator();
    while (iterator.next()) |library| {
        const closure = catalog.of(library);
        if (!isSupported(closure, target)) {
            if (!required) continue;
            const provider = create(b, closure, target, optimize, sanitize);
            provider.attach(b, module);
            continue;
        }
        const provider = create(b, closure, target, optimize, sanitize);
        provider.attach(b, module);
    }
}

pub fn attachImports(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const graph_context.Settings) void {
    demandAttachSystem(ctx.demand, b, module, target, optimize);
    if (ctx.demand.isEmpty()) return;
    const requested = target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    const configured = ctx.target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    const required = std.mem.eql(u8, requested, configured);
    var iterator = ctx.demand.libs.iterator();
    while (iterator.next()) |library| {
        const closure = catalog.of(library);
        if (!isSupported(closure, target)) {
            if (!required) continue;
            const provider = create(b, closure, target, optimize, ctx.sanitize_c);
            provider.attachImports(b, module);
            continue;
        }
        const provider = create(b, closure, target, optimize, ctx.sanitize_c);
        provider.attachImports(b, module);
    }
}

pub fn attach(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const graph_context.Settings) void {
    const requested = target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    const configured = ctx.target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    demandAttach(ctx.demand, b, module, target, optimize, ctx.sanitize_c, std.mem.eql(u8, requested, configured));
}

var providers: ?std.StringHashMap(*Provider) = null;
var translate_registry: ?std.StringHashMap(*std.Build.Module) = null;

fn key(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC) []const u8 {
    const triple = target.result.zigTriple(b.allocator) catch @panic("the provider key cannot allocate the target triple.");
    const sanitize_name = if (sanitize == null) "none" else @tagName(sanitize.?);
    return b.fmt("{s}|{s}|{s}|{s}", .{ closure.library.snake(), triple, @tagName(optimize), sanitize_name });
}

fn isSupported(closure: Closure, target: std.Build.ResolvedTarget) bool {
    for (closure.unsupported) |row| if (row.os == target.result.os.tag) return false;
    return true;
}

pub fn availableOn(library: Library, os: std.Target.Os.Tag) bool {
    for (catalog.of(library).unsupported) |row| if (row.os == os) return false;
    return true;
}

pub fn unavailableLibrary(demand: Demand, os: std.Target.Os.Tag) ?Library {
    var iterator = demand.libs.iterator();
    while (iterator.next()) |library| {
        if (!availableOn(library, os)) return library;
    }
    return null;
}

fn prebuiltConfigureTarget(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget) ?[]const u8 {
    const prebuilt = closure.prebuilt orelse return null;
    if (b.graph.host.result.os.tag != .macos) return null;
    if (target.result.os.tag != .macos) return null;
    if (target.result.cpu.arch != b.graph.host.result.cpu.arch) return null;
    return switch (target.result.cpu.arch) {
        .aarch64 => prebuilt.target_aarch64,
        .x86_64 => prebuilt.target_x86_64,
        else => null,
    };
}

fn llvmTool(b: *std.Build, comptime name: []const u8) std.Build.LazyPath {
    return b.findProgramLazy(.{ .names = &.{
        "/opt/homebrew/opt/llvm/bin/" ++ name,
        "/opt/homebrew/opt/llvm@20/bin/" ++ name,
        "/usr/local/opt/llvm/bin/" ++ name,
        "/usr/local/opt/llvm@20/bin/" ++ name,
        "/usr/bin/" ++ name,
        name,
    } });
}

var surface_registry: ?std.StringHashMap(std.Build.LazyPath) = null;

fn opensslSurface(b: *std.Build, closure: Closure, configure_target: []const u8) std.Build.LazyPath {
    if (surface_registry == null) surface_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const registry_key = b.fmt("{s}|{s}", .{ closure.revision, configure_target });
    if (surface_registry.?.get(registry_key)) |path| return path;
    const run = prebuiltTool(b);
    const output = run.addOutputDirectoryArg2(b.fmt("openssl_{s}", .{configure_target}), .{});
    run.addArg(b.graph.zig_exe);
    run.addDirectoryArg2(b.path(closure.path), .{ .make_absolute = true });
    run.addArg(closure.revision);
    run.addArg(configure_target);
    run.addFileArg(llvmTool(b, "llvm-objcopy"));
    run.addFileArg(llvmTool(b, "llvm-nm"));
    run.addFileArg2(b.path("build/providers/data/openssl/objects.txt"), .{ .make_absolute = true });
    for (closure.prebuilt.?.headers) |header| run.addArg(header);
    run.setName(b.fmt("openssl prebuilt surface ({s})", .{configure_target}));
    surface_registry.?.put(registry_key, output) catch @panic("the prebuilt surface registry is out of memory.");
    return output;
}

fn createPrebuilt(b: *std.Build, closure: Closure, configure_target: []const u8, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC) Provider {
    if (providers == null) providers = std.StringHashMap(*Provider).init(b.allocator);
    const registry_key = b.fmt("{s}|prebuilt", .{key(b, closure, target, optimize, sanitize)});
    if (providers.?.get(registry_key)) |provider| return provider.*;
    const surface = opensslSurface(b, closure, configure_target);
    const module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = std.zig.target.canBuildLibC(&target.result),
    });
    if (sanitize) |sanitize_c| module.sanitize_c = sanitize_c;
    var provider: Provider = .{
        .closure = closure,
        .staged = surface.path(b, "include"),
        .generated = null,
        .map_header = surface.path(b, "openssl/map.h"),
        .bridge_header = surface.path(b, "openssl/bridge.h"),
        .bridge_dir = surface,
        .dependency_includes = &.{},
        .target = target,
        .sanitize = sanitize,
        .vendor_c = undefined,
        .archive = undefined,
        .prebuilt = true,
        .manifest = surface.path(b, "symbols.txt"),
        .surface = surface,
    };
    provider.vendor_c = translateBridge(b, closure, target, optimize, surface, &.{surface.path(b, "include")}, null);
    provider.addPrebuiltObjects(b, module);
    provider.archive = b.addLibrary(.{
        .name = b.fmt("{s}{s}", .{ prefix_name, closure.library.snake() }),
        .root_module = module,
        .linkage = .static,
    });
    const stored = b.allocator.create(Provider) catch @panic("the provider registry is out of memory.");
    stored.* = provider;
    providers.?.put(registry_key, stored) catch @panic("the provider registry is out of memory.");
    return provider;
}

pub fn demandsCxx(demand: Demand) bool {
    var iterator = demand.libs.iterator();
    while (iterator.next()) |library| {
        for (catalog.of(library).groups) |group| {
            if (group.language == .cxx) return true;
        }
    }
    return false;
}

pub fn addCxxRuntime(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    if (!target.result.os.tag.isDarwin()) {
        module.link_libcpp = true;
        if (target.result.os.tag == .windows) module.linkSystemLibrary("oleaut32", .{ .use_pkg_config = .no });
        return;
    }
    const sdk_path = sdk.root(b, target) orelse {
        module.link_libcpp = true;
        return;
    };
    module.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ sdk_path, "usr", "include", "c++", "v1" }) });
    module.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ sdk_path, "usr", "lib", "libc++.1.tbd" }) });
    module.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ sdk_path, "usr", "lib", "libc++abi.tbd" }) });
}

pub fn create(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC) Provider {
    if (!isSupported(closure, target)) rejectUnsupported(b, closure, target);
    if (prebuiltConfigureTarget(b, closure, target)) |configure_target| {
        return createPrebuilt(b, closure, configure_target, target, optimize, sanitize);
    }
    if (providers == null) providers = std.StringHashMap(*Provider).init(b.allocator);
    const registry_key = key(b, closure, target, optimize, sanitize);
    if (providers.?.get(registry_key)) |provider| return provider.*;
    const header_dir = prefixHeaders(b, closure.library);
    const staged = stage(b, closure, target, optimize);
    const module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = std.zig.target.canBuildLibC(&target.result),
    });
    if (sanitize) |sanitize_c| module.sanitize_c = sanitize_c;
    var provider: Provider = .{
        .closure = closure,
        .staged = staged,
        .generated = if (closure.configure == null) null else generate(b, closure, target, staged),
        .map_header = headerLazyPath(b, header_dir, closure.library, "map"),
        .bridge_header = headerLazyPath(b, header_dir, closure.library, "bridge"),
        .bridge_dir = header_dir,
        .dependency_includes = &.{},
        .target = target,
        .sanitize = sanitize,
        .vendor_c = undefined,
        .archive = undefined,
    };
    provider.dependency_includes = dependencyIncludes(b, closure, target, optimize, sanitize);
    const generated_include: ?std.Build.LazyPath = if (closure.configure) |configure|
        provider.generated.?.path(b, configure.include)
    else
        null;
    provider.vendor_c = translateBridge(b, closure, target, optimize, header_dir, headerLazyPathIncludePaths(b, closure, staged, provider.dependency_includes), generated_include);
    provider.addSources(b, module);
    provider.archive = b.addLibrary(.{
        .name = b.fmt("{s}{s}", .{ prefix_name, closure.library.snake() }),
        .root_module = module,
        .linkage = .static,
    });
    const stored = b.allocator.create(Provider) catch @panic("the provider registry is out of memory.");
    stored.* = provider;
    providers.?.put(registry_key, stored) catch @panic("the provider registry is out of memory.");
    return provider;
}

fn headerLazyPathIncludePaths(b: *std.Build, closure: Closure, staged: std.Build.LazyPath, dependencies: []const std.Build.LazyPath) []const std.Build.LazyPath {
    var paths: std.ArrayList(std.Build.LazyPath) = .empty;
    for (closure.include_roots) |root| {
        const path = stagedRoot(b, staged, root);
        paths.append(b.allocator, path) catch @panic("provider include paths are out of memory.");
    }
    paths.appendSlice(b.allocator, dependencies) catch @panic("provider include paths are out of memory.");
    return paths.items;
}

fn translateBridge(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, header_dir: std.Build.LazyPath, include_paths: []const std.Build.LazyPath, generated_include: ?std.Build.LazyPath) *std.Build.Module {
    if (translate_registry == null) translate_registry = std.StringHashMap(*std.Build.Module).init(b.allocator);
    const triple = target.result.zigTriple(b.allocator) catch @panic("the translate key cannot allocate the target triple.");
    const translate_key = b.fmt("{s}|{s}|{s}", .{ closure.library.snake(), triple, @tagName(optimize) });
    if (translate_registry.?.get(translate_key)) |module| return module;
    const translate_c = b.dependency("translate_c", .{});
    const files = b.addWriteFiles();
    const source = files.add(
        b.fmt("stdk_vendor_{s}_translate.h", .{closure.library.snake()}),
        b.fmt("#include \"{s}/bridge.h\"\n", .{headerStem(closure.library)}),
    );
    const loongarch_args = [_][]const u8{
        "-D__loongarch__=1",
        "-D__loongarch64=1",
        "-D__loongarch_grlen=64",
        "-D__loongarch_lp64=1",
        "-D__loongarch_frlen=64",
        "-D__loongarch_hard_float=1",
    };
    const extra_args: []const []const u8 = if (target.result.cpu.arch == .loongarch64) &loongarch_args else &.{};
    const translator: Translator = .init(translate_c, .{
        .name = b.fmt("stdk_vendor_{s}_c", .{closure.library.snake()}),
        .c_source_file = source,
        .target = target,
        .optimize = optimize,
        .extra_args = extra_args,
    });
    translator.addIncludePath(header_dir);
    for (include_paths) |path| translator.addIncludePath(path);
    if (generated_include) |path| translator.addIncludePath(path);
    if (target.result.os.tag.isDarwin()) {
        if (sdk.root(b, target)) |sdk_path| {
            const include = b.pathJoin(&.{ sdk_path, "usr", "include" });
            translator.addSystemIncludePath(b.graph.cwdRelativePath(include));
        }
    }
    translate_registry.?.put(translate_key, translator.mod) catch @panic("the translate registry is out of memory.");
    return translator.mod;
}

fn rejectUnsupported(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget) noreturn {
    const triple = target.result.zigTriple(b.allocator) catch "the unknown target";
    for (closure.unsupported) |row| {
        if (row.os != target.result.os.tag) continue;
        std.debug.print("invalid configuration: {s} is not available for {s}: {s}.\n", .{ closure.library.snake(), triple, row.reason });
        std.process.exit(1);
    }
    @panic("the provider is unsupported without a recorded reason.");
}

fn dependencyIncludes(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC) []const std.Build.LazyPath {
    if (closure.dependencies.len == 0) return &.{};
    var paths: std.ArrayList(std.Build.LazyPath) = .empty;
    for (closure.dependencies) |library| {
        const dependency_spec = catalog.of(library);
        const provider = create(b, dependency_spec, target, optimize, sanitize);
        for (dependency_spec.include_roots) |root| {
            const path = stagedRoot(b, provider.staged, root);
            paths.append(b.allocator, path) catch @panic("provider include paths are out of memory.");
        }
    }
    return paths.items;
}

fn headerLazyPath(b: *std.Build, header_dir: std.Build.LazyPath, library: Library, suffix: []const u8) std.Build.LazyPath {
    return header_dir.path(b, b.fmt("{s}/{s}.h", .{ headerStem(library), suffix }));
}

var header_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
var staged_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
var generated_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
pub fn stageTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "stage");
}

pub fn prefixTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "prefix");
}

pub fn genTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "gen");
}

fn prebuiltTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "prebuilt");
}

pub fn schemaTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "schema");
}

fn foreignName(library: Library) []const u8 {
    return schema.identity(library).foreign_name;
}

const foreign_provider_vendor: u32 = 2;
const foreign_provider_system: u32 = 3;

fn addExpected(row: ?graph_context.RowCounts, counts: ?DocCounts) ?graph_context.RowCounts {
    var result = row orelse return null;
    const pinned = counts orelse return null;
    result.libraries += 1;
    result.functions += pinned.functions;
    result.unsupported += pinned.unsupported;
    return result;
}

pub fn foreign(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, demand: Demand) ?graph_context.Foreign {
    const ForeignGroup = struct {
        name: []const u8,
        closures: std.ArrayList(Closure) = .empty,
        pending: bool = false,
    };
    var groups: std.ArrayList(ForeignGroup) = .empty;
    var group_index = std.StringHashMap(usize).init(b.allocator);
    var provider_mask: u32 = 0;
    var iterator = demand.libs.iterator();
    while (iterator.next()) |library| {
        const closure = catalog.of(library);
        if (closure.prebuilt != null and prebuiltConfigureTarget(b, closure, target) == null) continue;
        const has_surface = closure.foreign_headers.len != 0 or closure.foreign_quote_headers.len != 0;
        if (!has_surface) {
            if (closure.foreign_pending.len == 0) continue;
            groups.append(b.allocator, .{ .name = library.snake(), .pending = true }) catch @panic("the vendor group list is out of memory.");
            groups.items[groups.items.len - 1].closures.append(b.allocator, closure) catch @panic("the vendor closure list is out of memory.");
            continue;
        }
        const name = foreignName(library);
        const index = group_index.get(name) orelse blk: {
            const created = groups.items.len;
            groups.append(b.allocator, .{ .name = name }) catch @panic("the vendor group list is out of memory.");
            group_index.put(name, created) catch @panic("the vendor group index is out of memory.");
            break :blk created;
        };
        groups.items[index].closures.append(b.allocator, closure) catch @panic("the vendor closure list is out of memory.");
    }
    var fragments: std.ArrayList(graph_context.ForeignFile) = .empty;
    var documents: std.ArrayList(graph_context.ForeignFile) = .empty;
    var adapter_fragments: std.ArrayList(graph_context.AdapterFragment) = .empty;
    var root_content: std.ArrayList(u8) = .empty;
    root_content.appendSlice(b.allocator, "const descriptor = @import(\"descriptor\");\n\npub const table: descriptor.Table = .{ .libraries = &.{\n") catch @panic("the vendor root file is out of memory.");
    const triple = target.result.zigTriple(b.allocator) catch "unknown";
    var import_index: usize = 0;
    var vendor_expectations: ?graph_context.RowCounts = .{};
    for (groups.items) |group| {
        const run = schemaTool(b);
        const output = run.addOutputDirectoryArg2(b.fmt("schema_{s}", .{group.name}), .{});
        run.addArg("--library");
        run.addArg(group.name);
        run.addArg("--provider");
        run.addArg("vendor");
        run.addArg("--target");
        run.addArg(triple);
        run.addArg("--source");
        run.addArg(group.closures.items[0].path);
        run.addArg("--revision");
        run.addArg(group.closures.items[0].revision);
        run.addArg("--analyzer");
        run.addArg("clang");
        var group_providers: std.ArrayList(Provider) = .empty;
        if (group.pending) {
            for (group.closures.items) |closure| {
                for (closure.foreign_pending) |item| {
                    run.addArg("--unsupported-item");
                    run.addArg(b.fmt("{s}:{s}:{s}", .{ item.kind, item.name, item.reason }));
                }
            }
        } else {
            var seen_headers = std.StringHashMap(void).init(b.allocator);
            for (group.closures.items) |closure| {
                for (closure.foreign_headers) |header| {
                    if (seen_headers.contains(header)) continue;
                    seen_headers.put(header, {}) catch @panic("the vendor header index is out of memory.");
                    run.addArg("--header");
                    run.addArg(header);
                }
                for (closure.foreign_quote_headers) |header| {
                    if (seen_headers.contains(header)) continue;
                    seen_headers.put(header, {}) catch @panic("the vendor header index is out of memory.");
                    run.addArg("--quote-header");
                    run.addArg(header);
                }
            }
            var seen_defines = std.StringHashMap(void).init(b.allocator);
            for (group.closures.items) |closure| {
                const provider = create(b, closure, target, optimize, null);
                group_providers.append(b.allocator, provider) catch @panic("the vendor provider list is out of memory.");
                if (provider.prebuilt) {
                    run.addArg("--include");
                    run.addDirectoryArg2(provider.surface.?.path(b, "include"), .{ .make_absolute = true });
                    run.addArg("--include");
                    run.addDirectoryArg2(provider.surface.?, .{ .make_absolute = true });
                } else {
                    for (closure.include_roots) |root| {
                        run.addArg("--include");
                        const path = stagedRoot(b, provider.staged, root);
                        run.addDirectoryArg2(path, .{ .make_absolute = true });
                    }
                    if (closure.configure) |configure| {
                        run.addArg("--include");
                        run.addDirectoryArg2(provider.generated.?.path(b, configure.include), .{ .make_absolute = true });
                    }
                    run.addArg("--include");
                    run.addDirectoryArg2(provider.bridge_dir, .{ .make_absolute = true });
                    for (provider.dependency_includes) |include| {
                        run.addArg("--include");
                        run.addDirectoryArg2(include, .{ .make_absolute = true });
                    }
                }
                for (closure.defines) |define| {
                    if (seen_defines.contains(define)) continue;
                    seen_defines.put(define, {}) catch @panic("the vendor define index is out of memory.");
                    run.addArg("--define");
                    run.addArg(define);
                }
            }
            var seen_items = std.StringHashMap(void).init(b.allocator);
            for (group.closures.items) |closure| {
                for (closure.foreign_exceptions) |item| {
                    const item_key = b.fmt("{s}:{s}", .{ item.kind, item.name });
                    if (seen_items.contains(item_key)) continue;
                    seen_items.put(item_key, {}) catch @panic("the vendor exception index is out of memory.");
                    run.addArg("--unsupported-item");
                    run.addArg(b.fmt("{s}:{s}:{s}", .{ item.kind, item.name, item.reason }));
                }
            }
            const merged = group.closures.items.len > 1;
            if (merged) {
                var seen_owned = std.StringHashMap(void).init(b.allocator);
                var adapter_imports: std.ArrayList(graph_context.AdapterImport) = .empty;
                for (group.closures.items, group_providers.items) |closure, provider| {
                    const module_name = provider.cImportName(b);
                    const prefix = b.fmt("{s}{s}_", .{ prefix_name, closure.library.snake() });
                    for ([_][]const []const u8{ closure.foreign_headers, closure.foreign_quote_headers }) |headers| {
                        for (headers) |header| {
                            if (seen_owned.contains(header)) continue;
                            seen_owned.put(header, {}) catch @panic("the vendor owned header index is out of memory.");
                            run.addArg("--owned-file");
                            run.addArg(header);
                            run.addArg("--header-import");
                            run.addArg(b.fmt("{s}={s}={s}", .{ header, module_name, prefix }));
                        }
                    }
                    run.addArg("--symbols");
                    run.addFileArg2(provider.manifest orelse mapPath(b, closure.library), .{});
                    adapter_imports.append(b.allocator, .{ .name = module_name, .module = provider.vendor_c }) catch @panic("the foreign adapter import list is out of memory.");
                }
                adapter_fragments.append(b.allocator, .{
                    .import_name = b.fmt("adapter_{d}", .{import_index}),
                    .source = output.path(b, b.fmt("{s}.adapter.zig", .{group.name})),
                    .imports = adapter_imports.items,
                }) catch @panic("the foreign adapter list is out of memory.");
            } else {
                const provider = group_providers.items[0];
                run.addArg("--symbols");
                run.addFileArg2(provider.manifest orelse mapPath(b, provider.closure.library), .{});
                run.addArg("--symbol-prefix");
                run.addArg(b.fmt("{s}{s}_", .{ prefix_name, provider.closure.library.snake() }));
                run.addArg("--translated-import");
                run.addArg(provider.cImportName(b));
                const imports = b.allocator.alloc(graph_context.AdapterImport, 1) catch @panic("the foreign adapter import is out of memory.");
                imports[0] = .{ .name = provider.cImportName(b), .module = provider.vendor_c };
                adapter_fragments.append(b.allocator, .{
                    .import_name = b.fmt("adapter_{d}", .{import_index}),
                    .source = output.path(b, b.fmt("{s}.adapter.zig", .{group.name})),
                    .imports = imports,
                }) catch @panic("the foreign adapter list is out of memory.");
            }
        }
        vendor_expectations = addExpected(vendor_expectations, if (group.pending or group.closures.items.len == 1)
            pinnedClosureCounts(group.closures.items[0].library)
        else
            pinnedGroupCounts(group.name));
        const import_name = b.fmt("fragment_{d}", .{import_index});
        const fragment = output.path(b, b.fmt("{s}.fragment.zig", .{group.name}));
        fragments.append(b.allocator, .{ .import_name = import_name, .source = fragment, .name = group.name }) catch @panic("the vendor fragment list is out of memory.");
        const document = output.path(b, b.fmt("{s}.json", .{group.name}));
        documents.append(b.allocator, .{ .import_name = import_name, .source = document, .name = group.name }) catch @panic("the vendor document list is out of memory.");
        root_content.appendSlice(b.allocator, b.fmt("    @import(\"{s}\").library,\n", .{import_name})) catch @panic("the vendor root file is out of memory.");
        provider_mask |= @as(u32, 1) << foreign_provider_vendor;
        import_index += 1;
    }
    var system_libraries: usize = 0;
    var system_expectations: ?graph_context.RowCounts = .{};
    if (demand.system.count() != 0 and system.hostRow(b, target)) {
        system_libraries = appendSystemSurface(b, target, optimize, demand.systemInputsForTarget(b, target), triple, &fragments, &documents, &adapter_fragments, &root_content, &import_index, &system_expectations);
        if (system_libraries != 0) provider_mask |= @as(u32, 1) << foreign_provider_system;
    }
    if (import_index == 0) return null;
    root_content.appendSlice(b.allocator, "} };\n") catch @panic("the vendor root file is out of memory.");
    const root = b.addWriteFiles().add("foreign_descriptors.zig", root_content.items);
    var adapters_root: ?std.Build.LazyPath = null;
    if (adapter_fragments.items.len != 0) {
        var adapter_root_content: std.ArrayList(u8) = .empty;
        adapter_root_content.appendSlice(b.allocator, "const adapter = @import(\"adapter\");\n\npub const tables: []const adapter.Table = &.{\n") catch @panic("the foreign adapter root is out of memory.");
        for (adapter_fragments.items) |fragment| {
            adapter_root_content.appendSlice(b.allocator, b.fmt("    @import(\"{s}\").table,\n", .{fragment.import_name})) catch @panic("the foreign adapter root is out of memory.");
        }
        adapter_root_content.appendSlice(b.allocator, "};\n") catch @panic("the foreign adapter root is out of memory.");
        adapters_root = b.addWriteFiles().add("foreign_adapters.zig", adapter_root_content.items);
    }
    return .{
        .root = root,
        .fragments = fragments.items,
        .documents = documents.items,
        .adapters_root = adapters_root,
        .adapter_fragments = adapter_fragments.items,
        .system_libraries = system_libraries,
        .provider_mask = provider_mask,
        .expectations = .{ .vendor = vendor_expectations, .system = system_expectations },
    };
}

fn appendSystemSurface(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    inputs_list: []const system.Inputs,
    triple: []const u8,
    fragments: *std.ArrayList(graph_context.ForeignFile),
    documents: *std.ArrayList(graph_context.ForeignFile),
    adapter_fragments: *std.ArrayList(graph_context.AdapterFragment),
    root_content: *std.ArrayList(u8),
    import_index: *usize,
    expectations: *?graph_context.RowCounts,
) usize {
    var count: usize = 0;
    for (inputs_list) |inputs| {
        const api = system.fullApi(b, target, inputs) orelse continue;
        const run = schemaTool(b);
        const output = run.addOutputDirectoryArg2(b.fmt("schema_system_{s}", .{@tagName(inputs.integration)}), .{});
        run.addArg("--library");
        run.addArg(@tagName(inputs.integration));
        run.addArg("--provider");
        run.addArg("system");
        run.addArg("--target");
        run.addArg(triple);
        run.addArg("--source");
        run.addArg("the target SDK");
        run.addArg("--revision");
        run.addArg(api.revision);
        run.addArg("--analyzer");
        run.addArg("clang");
        for (api.headers) |header| {
            run.addArg("--header");
            run.addArg(header);
        }
        for (api.owned_files) |owned| {
            run.addArg("--owned-file");
            run.addArg(owned);
        }
        for (api.include_dirs) |dir| {
            run.addArg("--include");
            run.addArg(dir);
        }
        run.addArg("--symbols");
        run.addFileArg2(api.symbols, .{});
        run.addArg("--symbol-prefix");
        run.addArg("");
        run.addArg("--translated-import");
        run.addArg(system.importName(inputs.integration));
        run.addArg("--link-library");
        run.addArg(api.library);
        const document_name = b.fmt("system-{s}", .{@tagName(inputs.integration)});
        const import_name = b.fmt("fragment_{d}", .{import_index.*});
        fragments.append(b.allocator, .{
            .import_name = import_name,
            .source = output.path(b, b.fmt("{s}.fragment.zig", .{@tagName(inputs.integration)})),
            .name = document_name,
        }) catch @panic("the vendor fragment list is out of memory.");
        documents.append(b.allocator, .{
            .import_name = import_name,
            .source = output.path(b, b.fmt("{s}.json", .{@tagName(inputs.integration)})),
            .name = document_name,
        }) catch @panic("the vendor document list is out of memory.");
        const system_imports = b.allocator.alloc(graph_context.AdapterImport, 1) catch @panic("the system adapter import is out of memory.");
        system_imports[0] = .{ .name = system.importName(inputs.integration), .module = system.moduleFor(b, target, optimize, inputs) };
        adapter_fragments.append(b.allocator, .{
            .import_name = b.fmt("adapter_{d}", .{import_index.*}),
            .source = output.path(b, b.fmt("{s}.adapter.zig", .{@tagName(inputs.integration)})),
            .imports = system_imports,
        }) catch @panic("the foreign adapter list is out of memory.");
        root_content.appendSlice(b.allocator, b.fmt("    @import(\"{s}\").library,\n", .{import_name})) catch @panic("the vendor root file is out of memory.");
        expectations.* = addExpected(expectations.*, pinnedSystemCounts(inputs.integration));
        import_index.* += 1;
        count += 1;
    }
    for (system.exclusions(b, target)) |exclusion| {
        const run = schemaTool(b);
        const output = run.addOutputDirectoryArg2(b.fmt("schema_system_{s}", .{@tagName(exclusion.integration)}), .{});
        run.addArg("--library");
        run.addArg(exclusion.library);
        run.addArg("--provider");
        run.addArg("system");
        run.addArg("--target");
        run.addArg(triple);
        run.addArg("--source");
        run.addArg("the target SDK ships no public development header");
        run.addArg("--revision");
        run.addArg(exclusion.revision);
        run.addArg("--analyzer");
        run.addArg("clang");
        for (exclusion.functions) |function| {
            run.addArg("--excluded-function");
            run.addArg(function);
        }
        run.addArg("--excluded-reason");
        run.addArg(exclusion.reason);
        run.addArg("--link-library");
        run.addArg(system.descriptor(exclusion.integration).library);
        const document_name = b.fmt("system-{s}", .{exclusion.library});
        const import_name = b.fmt("fragment_{d}", .{import_index.*});
        fragments.append(b.allocator, .{
            .import_name = import_name,
            .source = output.path(b, b.fmt("{s}.fragment.zig", .{exclusion.library})),
            .name = document_name,
        }) catch @panic("the vendor fragment list is out of memory.");
        documents.append(b.allocator, .{
            .import_name = import_name,
            .source = output.path(b, b.fmt("{s}.json", .{exclusion.library})),
            .name = document_name,
        }) catch @panic("the vendor document list is out of memory.");
        root_content.appendSlice(b.allocator, b.fmt("    @import(\"{s}\").library,\n", .{import_name})) catch @panic("the vendor root file is out of memory.");
        expectations.* = addExpected(expectations.*, .{ .functions = exclusion.functions.len, .unsupported = exclusion.functions.len });
        import_index.* += 1;
        count += 1;
    }
    return count;
}

pub fn auditTool(b: *std.Build) *std.Build.Step.Run {
    return host_tool.run(b, "audit");
}

pub fn prefixHeaders(b: *std.Build, library: Library) std.Build.LazyPath {
    if (header_registry == null) header_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const registry_key = library.snake();
    if (header_registry.?.get(registry_key)) |dir| return dir;
    const closure = catalog.of(library);
    const identity = schema.identity(library);
    const run = prefixTool(b);
    const output = run.addOutputDirectoryArg2(b.fmt("providers/headers_{s}", .{identity.name}), .{});
    run.addArg("--lib");
    run.addArg(identity.name);
    run.addArg("--map");
    run.addFileArg2(mapPath(b, library), .{ .make_absolute = true });
    for (closure.bridge_headers) |header| {
        run.addArg("--bridge");
        run.addArg(header);
    }
    header_registry.?.put(registry_key, output) catch @panic("the prefix header registry is out of memory.");
    return output;
}

fn stage(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) std.Build.LazyPath {
    if (staged_registry == null) staged_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const triple = target.result.zigTriple(b.allocator) catch @panic("the stage key cannot allocate the target triple.");
    const registry_key = b.fmt("{s}|{s}|{s}", .{ closure.library.snake(), triple, @tagName(optimize) });
    if (staged_registry.?.get(registry_key)) |path| return path;
    const run = stageTool(b);
    const output = run.addOutputDirectoryArg2("stage", .{});
    run.addArg("--lib");
    run.addArg(closure.library.snake());
    run.addArg("--vendor");
    run.addDirectoryArg2(b.path(closure.path), .{ .make_absolute = true });
    run.addArg("--revision");
    run.addArg(closure.revision);
    run.addArg("--target");
    run.addArg(triple);
    run.addArg("--optimize");
    run.addArg(@tagName(optimize));
    run.addArg("--map");
    run.addFileArg2(mapPath(b, closure.library), .{ .make_absolute = true });
    for (closure.patches) |patch| {
        run.addArg("--patch");
        run.addFileArg2(b.path(patch), .{ .make_absolute = true });
    }
    for (closure.generated) |generated| {
        run.addArg("--generated");
        run.addPrefixedFileArg(b.fmt("{s}=", .{generated.destination}), b.path(generated.source));
    }
    for (closure.exclude) |skip| {
        run.addArg("--exclude");
        run.addArg(skip);
    }
    staged_registry.?.put(registry_key, output) catch @panic("the stage registry is out of memory.");
    return output;
}

fn osClass(os: std.Target.Os.Tag) []const u8 {
    return switch (os) {
        .macos, .ios, .tvos, .watchos, .visionos, .maccatalyst, .driverkit => "apple",
        .freebsd, .openbsd, .netbsd, .dragonfly => "bsd",
        .windows => "windows",
        else => "posix",
    };
}

fn generate(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, staged: std.Build.LazyPath) std.Build.LazyPath {
    if (generated_registry == null) generated_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const triple = target.result.zigTriple(b.allocator) catch @panic("the generator key cannot allocate the target triple.");
    const registry_key = b.fmt("{s}|{s}|{s}", .{ closure.library.snake(), triple, closure.revision });
    if (generated_registry.?.get(registry_key)) |path| return path;
    const output = switch (closure.library) {
        .libzip => generateLibzip(b, closure, target, staged),
        .libarchive => generateLibarchive(b, closure, target, staged),
        else => generateHost(b, closure, target, staged),
    };
    generated_registry.?.put(registry_key, output) catch @panic("the generator registry is out of memory.");
    return output;
}

fn generateHost(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, staged: std.Build.LazyPath) std.Build.LazyPath {
    const triple = target.result.zigTriple(b.allocator) catch @panic("the generator key cannot allocate the target triple.");
    const run = genTool(b);
    const output = run.addOutputDirectoryArg2("generated", .{});
    run.addArg("--library");
    run.addArg(closure.library.snake());
    run.addArg("--os");
    run.addArg(osClass(target.result.os.tag));
    run.addArg("--target");
    run.addArg(triple);
    run.addArg("--revision");
    run.addArg(closure.revision);
    const configure = closure.configure.?;
    for (configure.inputs) |input| {
        run.addArg("--input");
        run.addFileArg2(staged.path(b, input), .{ .make_absolute = true });
    }
    return output;
}

fn generateLibzip(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, staged: std.Build.LazyPath) std.Build.LazyPath {
    const version = std.SemanticVersion.parse(closure.version) catch @panic("the libzip closure version is not semantic");
    const config_header = b.addConfigHeader(.{
        .style = .{ .cmake = staged.path(b, "config.h.in") },
        .include_path = "config.h",
    }, .{});
    config_header.addValue("CMAKE_PROJECT_NAME", []const u8, "libzip");
    config_header.addValue("CMAKE_PROJECT_VERSION", []const u8, closure.version);
    config_header.addValue("LZMA_WINDOW_LIMIT", @TypeOf(null), null);
    for (libzip_common_defines) |name| config_header.addValue(name, bool, true);
    if (target.result.os.tag == .windows) {
        for (libzip_windows_defines) |name| config_header.addValue(name, bool, true);
        config_header.addValue("SIZEOF_OFF_T", i64, 4);
    } else {
        for (libzip_posix_defines) |name| config_header.addValue(name, bool, true);
        if (osClass(target.result.os.tag)[0] == 'a') {
            config_header.addValue("HAVE_ARC4RANDOM", bool, true);
        } else {
            config_header.addValue("HAVE_EXPLICIT_BZERO", bool, true);
        }
        config_header.addValue("SIZEOF_OFF_T", i64, 8);
    }
    config_header.addValue("SIZEOF_SIZE_T", i64, 8);
    const zipconf_header = b.addConfigHeader(.{
        .style = .{ .cmake = staged.path(b, "zipconf.h.in") },
        .include_path = "zipconf.h",
    }, .{});
    zipconf_header.addValue("libzip_VERSION", []const u8, closure.version);
    zipconf_header.addValue("libzip_VERSION_MAJOR", i64, @intCast(version.major));
    zipconf_header.addValue("libzip_VERSION_MINOR", i64, @intCast(version.minor));
    zipconf_header.addValue("libzip_VERSION_PATCH", i64, @intCast(version.patch));
    zipconf_header.addValue("LIBZIP_TYPES_INCLUDE", []const u8, "#include <stdint.h>");
    zipconf_header.addIdent("ZIP_INT8_T", "int8_t");
    zipconf_header.addIdent("ZIP_UINT8_T", "uint8_t");
    zipconf_header.addIdent("ZIP_INT16_T", "int16_t");
    zipconf_header.addIdent("ZIP_UINT16_T", "uint16_t");
    zipconf_header.addIdent("ZIP_INT32_T", "int32_t");
    zipconf_header.addIdent("ZIP_UINT32_T", "uint32_t");
    zipconf_header.addIdent("ZIP_INT64_T", "int64_t");
    zipconf_header.addIdent("ZIP_UINT64_T", "uint64_t");
    const generated = generateHost(b, closure, target, staged);
    const files = b.addWriteFiles();
    _ = files.addCopyFile(config_header.getOutputFile(), "libzip/config.h");
    _ = files.addCopyFile(zipconf_header.getOutputFile(), "libzip/zipconf.h");
    _ = files.addCopyFile(generated.path(b, "libzip/zip_err_str.c"), "libzip/zip_err_str.c");
    return files.getDirectory();
}

fn generateLibarchive(b: *std.Build, closure: Closure, target: std.Build.ResolvedTarget, staged: std.Build.LazyPath) std.Build.LazyPath {
    if (target.result.os.tag == .windows) @panic("the libarchive closure is unsupported on Windows.");
    const version = std.SemanticVersion.parse(closure.version) catch @panic("the libarchive closure version is not semantic");
    const cfg = b.addConfigHeader(.{
        .style = .{ .cmake = staged.path(b, "build/cmake/config.h.in") },
        .include_path = "stdk_vendor_libarchive_config.h",
    }, .{});
    for (libarchive_common_defines) |name| cfg.addValue(name, bool, true);
    const os = osClass(target.result.os.tag);
    if (std.mem.eql(u8, os, "apple")) {
        for (libarchive_apple_defines) |name| cfg.addValue(name, bool, true);
    } else if (std.mem.eql(u8, os, "posix")) {
        for (libarchive_posix_defines) |name| cfg.addValue(name, bool, true);
    } else if (std.mem.eql(u8, os, "bsd")) {
        for (libarchive_bsd_defines) |name| cfg.addValue(name, bool, true);
    }
    if (std.mem.eql(u8, os, "apple") or std.mem.eql(u8, os, "bsd")) cfg.addValue("HAVE_EFTYPE", bool, true);
    const triple = target.result.zigTriple(b.allocator) catch @panic("the generator key cannot allocate the target triple.");
    if (std.mem.find(u8, triple, "-openbsd") == null) cfg.addValue("HAVE_LUTIMES", bool, true);
    const version_number = version.major * 1_000_000 + version.minor * 10_000 + version.patch * 100;
    cfg.addValue("LIBARCHIVE_VERSION_NUMBER", []const u8, b.fmt("{d}", .{version_number}));
    cfg.addValue("LIBARCHIVE_VERSION_STRING", []const u8, closure.version);
    cfg.addValue("VERSION", []const u8, closure.version);
    for ([_][]const u8{ "BSDCPIO_VERSION_STRING", "BSDTAR_VERSION_STRING", "BSDCAT_VERSION_STRING", "BSDUNZIP_VERSION_STRING" }) |name| {
        cfg.addValue(name, []const u8, closure.version);
    }
    cfg.addIdent("ICONV_CONST", "");
    const long_size: i64 = if (std.Target.ptrBitWidth(&target.result) == 64) 8 else 4;
    cfg.addIdent("SIZEOF_SHORT_CODE", b.fmt("#define SIZEOF_SHORT 2", .{}));
    cfg.addIdent("SIZEOF_INT_CODE", b.fmt("#define SIZEOF_INT 4", .{}));
    cfg.addIdent("SIZEOF_LONG_CODE", b.fmt("#define SIZEOF_LONG {d}", .{long_size}));
    cfg.addIdent("SIZEOF_LONG_LONG_CODE", b.fmt("#define SIZEOF_LONG_LONG 8", .{}));
    cfg.addIdent("SIZEOF_UNSIGNED_SHORT_CODE", b.fmt("#define SIZEOF_UNSIGNED_SHORT 2", .{}));
    cfg.addIdent("SIZEOF_UNSIGNED_CODE", b.fmt("#define SIZEOF_UNSIGNED 4", .{}));
    cfg.addIdent("SIZEOF_UNSIGNED_LONG_CODE", b.fmt("#define SIZEOF_UNSIGNED_LONG {d}", .{long_size}));
    cfg.addIdent("SIZEOF_UNSIGNED_LONG_LONG_CODE", b.fmt("#define SIZEOF_UNSIGNED_LONG_LONG 8", .{}));
    cfg.addValue("SIZEOF_WCHAR_T", i64, 4);
    for ([_][]const u8{
        "LIBACL_PKGCONFIG_VERSION",
        "LIBATTR_PKGCONFIG_VERSION",
        "LIBRICHACL_PKGCONFIG_VERSION",
        "NTDDI_VERSION",
        "WINVER",
        "_FILE_OFFSET_BITS",
        "_LARGE_FILES",
        "_WIN32_WINNT",
        "const",
        "gid_t",
        "id_t",
        "intptr_t",
        "mode_t",
        "off_t",
        "pid_t",
        "size_t",
        "ssize_t",
        "uid_t",
        "uintptr_t",
    }) |name| cfg.addValue(name, @TypeOf(null), null);
    const files = b.addWriteFiles();
    _ = files.addCopyFile(cfg.getOutputFile(), "libarchive/stdk_vendor_libarchive_config.h");
    return files.getDirectory();
}

const libzip_common_defines = [_][]const u8{
    "ENABLE_FDOPEN",
    "HAVE_STDBOOL_H",
};

const libzip_posix_defines = [_][]const u8{
    "HAVE_DIRENT_H",
    "HAVE_FILENO",
    "HAVE_FSEEKO",
    "HAVE_FTELLO",
    "HAVE_LOCALTIME_R",
    "HAVE_MKSTEMP",
    "HAVE_SNPRINTF",
    "HAVE_STRCASECMP",
    "HAVE_STRDUP",
    "HAVE_STRINGS_H",
    "HAVE_STRTOLL",
    "HAVE_STRTOULL",
    "HAVE_UNISTD_H",
};

const libzip_windows_defines = [_][]const u8{
    "HAVE__CLOSE",
    "HAVE__DUP",
    "HAVE__FDOPEN",
    "HAVE__FILENO",
    "HAVE__FSEEKI64",
    "HAVE__FTELLI64",
    "HAVE_FSEEKO",
    "HAVE_FTELLO",
    "HAVE__SETMODE",
    "HAVE__SNPRINTF",
    "HAVE__SNPRINTF_S",
    "HAVE__SNWPRINTF_S",
    "HAVE_SNPRINTF",
    "HAVE__STAT64",
    "HAVE__STRDUP",
    "HAVE__STRICMP",
    "HAVE__STRTOI64",
    "HAVE__STRTOUI64",
    "HAVE__UNLINK",
};

const libarchive_common_defines = [_][]const u8{
    "HAVE_INT16_T",         "HAVE_INT32_T",                "HAVE_INT64_T",
    "HAVE_INTMAX_T",        "HAVE_UINT8_T",                "HAVE_UINT16_T",
    "HAVE_UINT32_T",        "HAVE_UINT64_T",               "HAVE_UINTMAX_T",
    "HAVE_DECL_INT32_MAX",  "HAVE_DECL_INT32_MIN",         "HAVE_DECL_INT64_MAX",
    "HAVE_DECL_INT64_MIN",  "HAVE_DECL_INTMAX_MAX",        "HAVE_DECL_INTMAX_MIN",
    "HAVE_DECL_SIZE_MAX",   "HAVE_DECL_SSIZE_MAX",         "HAVE_DECL_STRERROR_R",
    "HAVE_DECL_UINT32_MAX", "HAVE_DECL_UINT64_MAX",        "HAVE_DECL_UINTMAX_MAX",
    "HAVE_INTTYPES_H",      "HAVE_STDINT_H",               "HAVE_STDARG_H",
    "HAVE_STDIO_H",         "HAVE_STDLIB_H",               "HAVE_STRING_H",
    "HAVE_STRINGS_H",       "HAVE_ERRNO_H",                "HAVE_LIMITS_H",
    "HAVE_CTYPE_H",         "HAVE_UNISTD_H",               "HAVE_FCNTL_H",
    "HAVE_TIME_H",          "HAVE_SIGNAL_H",               "HAVE_DIRENT_H",
    "HAVE_SYS_TYPES_H",     "HAVE_SYS_STAT_H",             "HAVE_SYS_TIME_H",
    "HAVE_SYS_PARAM_H",     "HAVE_SYS_WAIT_H",             "HAVE_SYS_SELECT_H",
    "HAVE_SYS_POLL_H",      "HAVE_POLL_H",                 "HAVE_SYS_IOCTL_H",
    "HAVE_SYS_MOUNT_H",     "HAVE_SYS_STATVFS_H",          "HAVE_SYS_UTSNAME_H",
    "HAVE_SYS_CDEFS_H",     "HAVE_PWD_H",                  "HAVE_GRP_H",
    "HAVE_REGEX_H",         "HAVE_FNMATCH_H",              "HAVE_LOCALE_H",
    "HAVE_LANGINFO_H",      "HAVE_WCHAR_H",                "HAVE_WCTYPE_H",
    "HAVE_PATHS_H",         "HAVE_DLFCN_H",                "HAVE_SPAWN_H",
    "HAVE_PTHREAD_H",       "HAVE_GETTIMEOFDAY",           "HAVE_MEMMOVE",
    "HAVE_STRCHR",          "HAVE_STRRCHR",                "HAVE_STRDUP",
    "HAVE_STRERROR",        "HAVE_STRERROR_R",             "HAVE_STRFTIME",
    "HAVE_STRNLEN",         "HAVE_FSEEKO",                 "HAVE_MKDIR",
    "HAVE_MKFIFO",          "HAVE_MKNOD",                  "HAVE_FCHDIR",
    "HAVE_FCHMOD",          "HAVE_FCHOWN",                 "HAVE_FTRUNCATE",
    "HAVE_LINK",            "HAVE_LSTAT",                  "HAVE_READLINK",
    "HAVE_SYMLINK",         "HAVE_UNLINKAT",               "HAVE_UTIMES",
    "HAVE_UTIMENSAT",       "HAVE_FUTIMES",                "HAVE_FUTIMENS",
    "HAVE_GETEUID",         "HAVE_GETEGID",                "HAVE_GETPID",
    "HAVE_GETPWNAM_R",      "HAVE_GETPWUID_R",             "HAVE_GETGRGID_R",
    "HAVE_GETGRNAM_R",      "HAVE_GMTIME_R",               "HAVE_LOCALTIME_R",
    "HAVE_CTIME_R",         "HAVE_VPRINTF",                "HAVE_FORK",
    "HAVE_VFORK",           "HAVE_PIPE",                   "HAVE_POLL",
    "HAVE_SELECT",          "HAVE_SETENV",                 "HAVE_UNSETENV",
    "HAVE_SIGACTION",       "HAVE_WAITPID",                "HAVE_FSTAT",
    "HAVE_FSTATAT",         "HAVE_FSTATFS",                "HAVE_STATVFS",
    "HAVE_SYSCONF",         "HAVE_TIMEGM",                 "HAVE_TZSET",
    "HAVE_MBRTOWC",         "HAVE_WCRTOMB",                "HAVE_WCTOMB",
    "HAVE_WCSCMP",          "HAVE_WCSCPY",                 "HAVE_WCSLEN",
    "HAVE_WMEMCMP",         "HAVE_WMEMCPY",                "HAVE_WMEMMOVE",
    "HAVE_WCHAR_T",         "HAVE_OPENAT",                 "HAVE_DIRFD",
    "HAVE_FDOPENDIR",       "HAVE_GETLINE",                "HAVE_EILSEQ",
    "HAVE_SETLOCALE",       "HAVE_STRUCT_STAT_ST_BLKSIZE", "HAVE_STRUCT_TM_TM_GMTOFF",
    "HAVE_LIBZ",            "HAVE_ZLIB_H",                 "SAFE_TO_DEFINE_EXTENSIONS",
};

const libarchive_apple_defines = [_][]const u8{
    "HAVE_DECL_XATTR_NOFOLLOW",              "HAVE_SYS_XATTR_H",              "HAVE_COPYFILE_H",
    "HAVE_MEMBERSHIP_H",                     "HAVE_UTIME",                    "HAVE_UTIME_H",
    "HAVE_ARC4RANDOM_BUF",                   "HAVE_CHFLAGS",                  "HAVE_CHOWN",
    "HAVE_CHROOT",                           "HAVE_CLOSEFROM",                "HAVE_D_MD_ORDER",
    "HAVE_FCHFLAGS",                         "HAVE_GETVFSBYNAME",             "HAVE_LCHFLAGS",
    "HAVE_LCHMOD",                           "HAVE_LCHOWN",                   "HAVE_NL_LANGINFO",
    "HAVE_STRUCT_STATFS_F_IOSIZE",           "HAVE_STRUCT_STAT_ST_BIRTHTIME", "HAVE_STRUCT_STAT_ST_FLAGS",
    "HAVE_STRUCT_STAT_ST_MTIMESPEC_TV_NSEC", "HAVE_STRUCT_VFSCONF",           "HAVE_TCGETATTR",
    "HAVE_TCSETATTR",
};

const libarchive_posix_defines = [_][]const u8{
    "HAVE_FCNTL",                   "HAVE_SYS_STATFS_H",
    "HAVE_SYS_VFS_H",               "HAVE_SYS_SYSMACROS_H",
    "HAVE_STATFS",                  "HAVE_STRUCT_STATFS",
    "HAVE_STRUCT_STATFS_F_NAMEMAX", "HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC",
};

const libarchive_bsd_defines = [_][]const u8{
    "HAVE_FCNTL",                       "HAVE_SYS_STATVFS_H",
    "HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC",
};

pub fn hostFormat(host: std.Build.ResolvedTarget) []const u8 {
    return switch (host.result.os.tag) {
        .windows => "coff",
        .macos, .ios, .tvos, .watchos, .visionos => "macho",
        else => "elf",
    };
}

fn addArchiveAudit(b: *std.Build, step: *std.Build.Step, provider: Provider, format: []const u8, cxx_exact: bool) void {
    const run = auditTool(b);
    run.addArg("archive");
    run.addArg(format);
    run.addArg(provider.closure.library.snake());
    run.addFileArg2(mapPath(b, provider.closure.library), .{ .make_absolute = true });
    run.addFileArg2(systemSymbolsPath(b), .{ .make_absolute = true });
    run.addFileArg2(provider.archive.getEmittedBin(), .{});
    for (provider.closure.dependencies) |library| {
        run.addArg("--dep");
        run.addPrefixedFileArg(b.fmt("{s}=", .{library.snake()}), mapPath(b, library));
    }
    if (provider.closure.cxx) |cxx| {
        run.addArg("--cxx-manifest");
        run.addFileArg2(b.path(cxx.manifest), .{});
        if (cxx_exact) run.addArg("--cxx-exact");
        run.addArg("--cxx-externals");
        run.addFileArg2(b.path(cxx.externals), .{});
    }
    step.dependOn(&run.step);
}

const BridgeProbe = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    sanitize: ?std.zig.SanitizeC,
    suffix: []const u8,
};

fn addBridgeProbe(b: *std.Build, step: *std.Build.Step, probe: BridgeProbe) void {
    for (libraries) |library| {
        const closure = catalog.of(library);
        if (!isSupported(closure, probe.target)) continue;
        const provider = create(b, closure, probe.target, probe.optimize, probe.sanitize);
        const module = b.createModule(.{
            .target = probe.target,
            .optimize = probe.optimize,
            .link_libc = std.zig.target.canBuildLibC(&probe.target.result),
        });
        if (probe.sanitize) |sanitize| module.sanitize_c = sanitize;
        const probe_files = b.addWriteFiles();
        const probe_source = probe_files.add(
            b.fmt("bridge_probe_{s}.c", .{library.snake()}),
            b.fmt("#include \"{s}/bridge.h\"\n\nint stdk_provider_bridge_probe(void) {{ return 0; }}\n", .{headerStem(library)}),
        );
        module.addCSourceFile(.{ .file = probe_source, .flags = &.{"-std=c11"} });
        provider.addIncludePaths(b, module);
        const object = b.addObject(.{
            .name = b.fmt("providers_bridge_probe_{s}_{s}", .{ library.snake(), probe.suffix }),
            .root_module = module,
        });
        step.dependOn(&object.step);
    }
}

fn addIdentityFixture(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC) void {
    if (host.result.os.tag == .windows) return;
    const provider = create(b, catalog.of(.zlib), host, optimize, sanitize);
    const module = b.createModule(.{
        .root_source_file = b.path("build/providers/link/identity/identity.zig"),
        .target = host,
        .optimize = optimize,
        .link_libc = true,
    });
    module.addCSourceFile(.{ .file = b.path("build/providers/link/identity/identity.c"), .flags = &.{ "-std=c11", "-D_POSIX_C_SOURCE=200809L" } });
    module.addIncludePath(provider.bridge_dir);
    module.addIncludePath(provider.staged);
    module.linkLibrary(provider.archive);
    if (host.result.os.tag != .macos) module.linkSystemLibrary("dl", .{});
    const exe = b.addExecutable(.{ .name = "providers_link_identity", .root_module = module });
    const run = b.addRunArtifact(exe);
    step.dependOn(&run.step);
}

const DependencyProbe = struct {
    binary: *std.Build.Step.Compile,
    library: []const u8,
};

fn addDependencyProbe(b: *std.Build, step: *std.Build.Step, probe: DependencyProbe) void {
    const run = system.checkTool(b);
    run.addArg("deps");
    run.addArg("--binary");
    run.addFileArg(probe.binary.getEmittedBin());
    run.addArg("--required");
    run.addArg(probe.library);
    run.addArg("--forbid");
    run.addArg("/opt/homebrew");
    run.addArg("--forbid");
    run.addArg("/usr/local/opt");
    step.dependOn(&run.step);
}

fn addSystemPrimitiveProbe(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize) void {
    const provider = create(b, catalog.of(.openssl), host, optimize, null);
    const files = b.addWriteFiles();
    const wrapper = files.add("stdk_probe_system_openssl.h", "#include <openssl/sha.h>\n#include <openssl/aes.h>\n");
    const translated = b.addTranslateC(.{
        .root_source_file = wrapper,
        .target = host,
        .optimize = optimize,
    });
    translated.addSystemIncludePath(if (provider.prebuilt) provider.staged else provider.staged.path(b, "include"));
    if (provider.generated) |generated| translated.addSystemIncludePath(generated.path(b, "openssl/include"));
    const probe_source = files.add("probe_system_openssl.zig",
        \\const digest = @import("digest");
        \\const aes = @import("aes");
        \\const c = @import("probe_c_openssl");
        \\
        \\
        \\
        \\pub fn main() void {
        \\    const Sha1 = digest.Sha1(c);
        \\    const Sha256 = digest.Sha256(c);
        \\    const Suite = aes.Suite(c);
        \\    var sha = Sha1.init(.{});
        \\    sha.update("abc");
        \\    var digest_out: [20]u8 = undefined;
        \\    sha.final(&digest_out);
        \\    var sha2 = Sha256.init(.{});
        \\    sha2.update("abc");
        \\    var digest2_out: [32]u8 = undefined;
        \\    sha2.final(&digest2_out);
        \\
        \\    var block: [16]u8 = @splat(0);
        \\    var cipher: [16]u8 = undefined;
        \\    const key128: [16]u8 = @splat(0);
        \\    Suite.Enc128.init(key128).encrypt(&cipher, &block);
        \\    const key192: [24]u8 = @splat(0);
        \\    const ctx192 = Suite.Enc192.init(key192);
        \\    ctx192.encrypt(&cipher, &block);
        \\    _ = .{ digest_out, digest2_out, cipher };
        \\}
        \\
    );
    const module = b.createModule(.{
        .root_source_file = probe_source,
        .target = host,
        .optimize = optimize,
    });
    module.addImport("probe_c_openssl", translated.createModule());
    inline for ([_]struct { name: []const u8, root: []const u8 }{
        .{ .name = "digest", .root = "src/substrate/primitive/hash/openssl.zig" },
        .{ .name = "aes", .root = "src/substrate/primitive/cipher/aes/openssl.zig" },
    }) |entry| {
        module.addImport(entry.name, b.createModule(.{
            .root_source_file = b.path(entry.root),
            .target = host,
            .optimize = optimize,
        }));
    }
    const object = b.addObject(.{ .name = "providers_system_openssl_probe", .root_module = module });
    step.dependOn(&object.step);
}

fn systemLinkFixture(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize, inputs: system.Inputs, root: []const u8, name: []const u8, library: []const u8) void {
    const module = b.createModule(.{
        .root_source_file = b.path(root),
        .target = host,
        .optimize = optimize,
        .link_libc = true,
    });
    module.addImport(system.importName(inputs.integration), system.moduleFor(b, host, optimize, inputs));
    const exe = b.addExecutable(.{ .name = name, .root_module = module });
    step.dependOn(&b.addRunArtifact(exe).step);
    addDependencyProbe(b, step, .{ .binary = exe, .library = library });
}

fn systemBzip2Fixture(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize, inputs: system.Inputs) void {
    systemLinkFixture(b, step, host, optimize, inputs, "build/providers/link/bzip2.zig", "providers_link_bzip2", "bz2");
}

fn addSystemIdentityFixture(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const graph_context.Settings) void {
    if (host.result.os.tag == .windows) return;
    const requested = host.result.zigTriple(b.allocator) catch return;
    if (!std.mem.eql(u8, requested, ctx.demand.system_triple)) return;
    if (system.named(ctx.demand.system_inputs, .zlib)) |inputs| {
        const provider = create(b, catalog.of(.zlib), host, optimize, null);
        const module = b.createModule(.{
            .root_source_file = b.path("build/providers/link/identity/system.zig"),
            .target = host,
            .optimize = optimize,
            .link_libc = true,
        });
        module.addImport(system.importName(.zlib), system.moduleFor(b, host, optimize, inputs));
        module.addCSourceFile(.{ .file = b.path("build/providers/link/identity/identity.c"), .flags = &.{ "-std=c11", "-D_POSIX_C_SOURCE=200809L" } });
        module.addIncludePath(provider.bridge_dir);
        module.addIncludePath(provider.staged);
        module.linkLibrary(provider.archive);
        if (host.result.os.tag != .macos) module.linkSystemLibrary("dl", .{});
        const exe = b.addExecutable(.{ .name = "providers_link_identity_system", .root_module = module });
        const run = b.addRunArtifact(exe);
        step.dependOn(&run.step);
        addDependencyProbe(b, step, .{ .binary = exe, .library = "z" });
    }
    if (system.named(ctx.demand.system_inputs, .bzip2)) |bzip2_inputs| systemBzip2Fixture(b, step, host, optimize, bzip2_inputs);
    if (system.named(ctx.demand.system_inputs, .liblzma)) |lzma_inputs| systemLinkFixture(b, step, host, optimize, lzma_inputs, "build/providers/link/liblzma.zig", "providers_link_liblzma", "lzma");
    if (system.named(ctx.demand.system_inputs, .zstd)) |zstd_inputs| systemLinkFixture(b, step, host, optimize, zstd_inputs, "build/providers/link/zstd.zig", "providers_link_zstd", "zstd");
    if (system.named(ctx.demand.system_inputs, .lz4)) |lz4_inputs| systemLinkFixture(b, step, host, optimize, lz4_inputs, "build/providers/link/lz4.zig", "providers_link_lz4", "lz4");
    if (system.named(ctx.demand.system_inputs, .libarchive)) |archive_inputs| systemLinkFixture(b, step, host, optimize, archive_inputs, "build/providers/link/libarchive.zig", "providers_link_libarchive", "archive");
    if (system.named(ctx.demand.system_inputs, .libzip)) |zip_inputs| systemLinkFixture(b, step, host, optimize, zip_inputs, "build/providers/link/libzip.zig", "providers_link_libzip", "zip");
}

pub fn expand(b: *std.Build, ctx: *const graph_context.Settings, step: *std.Build.Step) void {
    b.dependOnDirectoryContents(b.path("build/providers/patches"));
    for (libraries) |library| {
        for (catalog.of(library).patches) |patch_path| b.dependOnFileContents(b.path(patch_path));
    }
    const host = b.graph.host;
    system.addChecks(b, step, ctx.target, ctx.demand.system_inputs);
    addBridgeProbe(b, step, .{ .target = host, .optimize = ctx.optimize, .sanitize = ctx.sanitize_c, .suffix = "host" });
    for (libraries) |library| {
        const closure = catalog.of(library);
        if (!isSupported(closure, host)) continue;
        const provider = create(b, closure, host, ctx.optimize, ctx.sanitize_c);
        if (provider.prebuilt) continue;
        addArchiveAudit(b, step, provider, hostFormat(host), true);
    }

    if (host.result.os.tag.isDarwin()) {
        const cross = [_]struct { target: std.Build.ResolvedTarget, format: []const u8, suffix: []const u8 }{
            .{ .target = b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu }), .format = "elf", .suffix = "aarch64_linux" },
            .{ .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu }), .format = "elf", .suffix = "x86_64_linux" },
            .{ .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu }), .format = "coff", .suffix = "x86_64_windows" },
        };
        for (cross) |row| {
            addBridgeProbe(b, step, .{ .target = row.target, .optimize = ctx.optimize, .sanitize = ctx.sanitize_c, .suffix = row.suffix });
            for (libraries) |library| {
                const closure = catalog.of(library);
                if (!isSupported(closure, row.target)) continue;
                const provider = create(b, closure, row.target, ctx.optimize, ctx.sanitize_c);
                addArchiveAudit(b, step, provider, row.format, false);
            }
        }
    }

    addIdentityFixture(b, step, host, ctx.optimize, ctx.sanitize_c);
    addSystemPrimitiveProbe(b, step, host, ctx.optimize);
    addSystemIdentityFixture(b, step, host, ctx.optimize, ctx);
}
