const std = @import("std");

const Translator = @import("translate_c").Translator;

const common = @import("platform/common.zig");
const catalog = @import("providers/catalog.zig");
const schema = @import("providers/model.zig");
pub const system = @import("providers/system.zig");

pub const libraries = catalog.libraries;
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
            module.addCSourceFiles(.{ .root = self.staged, .files = group.sources, .flags = flags.items });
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

const prefix_name = "stdk_vendor_";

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

pub const Demand = struct {
    libs: std.EnumSet(Library) = .empty,
    system: std.EnumSet(system.Integration) = .empty,
    system_inputs: []const system.Inputs = &.{},
    system_triple: []const u8 = "",
    system_family: system.Family = .unknown,
    dist_system: bool = false,
    system_per_target: bool = false,

    pub const Selection = struct {
        primitives: common.Implementation = .onprem,
        leaf: common.Implementation = .onprem,
        grammar: common.Implementation = .onprem,
        capabilities: []const common.Implementation = &.{},
    };

    const leaf_libraries = [_]Library{ .bzip2, .fast_lzma2, .liblzma, .lz4, .sevenzip, .zlib, .zstd };
    const grammar_libraries = [_]Library{ .libarchive, .sevenzip, .libzip, .squashfs, .squashfs_writer };

    pub fn leafLibraries() []const Library {
        return &leaf_libraries;
    }

    pub fn grammarLibraries() []const Library {
        return &grammar_libraries;
    }

    pub fn capabilityLibrary(comptime name: []const u8) ?Library {
        return comptime blk: {
            if (std.mem.eql(u8, name, "adler32") or std.mem.eql(u8, name, "crc32")) break :blk .zlib;
            if (std.mem.eql(u8, name, "xxh32") or std.mem.eql(u8, name, "xxh64")) break :blk .zstd;
            if (std.mem.eql(u8, name, "crc64xz")) break :blk .sevenzip;
            if (std.mem.eql(u8, name, "bzip2crc32")) break :blk .bzip2;
            if (std.mem.eql(u8, name, "sha1") or
                std.mem.eql(u8, name, "sha256") or
                std.mem.eql(u8, name, "hmac") or
                std.mem.eql(u8, name, "pbkdf2") or
                std.mem.eql(u8, name, "aes"))
                break :blk .openssl;
            break :blk null;
        };
    }

    pub fn compute(selection: Selection) Demand {
        var demand = Demand{};
        if (selection.leaf == .vendor or selection.leaf == .mergeable) for (leaf_libraries) |library| demand.include(library);
        if (selection.grammar == .vendor or selection.grammar == .mergeable) for (grammar_libraries) |library| demand.include(library);
        {
            const capability_names = common.capabilities;
            inline for (capability_names, 0..) |name, index| {
                if (index < selection.capabilities.len and
                    (selection.capabilities[index] == .vendor or selection.capabilities[index] == .mergeable))
                {
                    if (capabilityLibrary(name)) |library| demand.include(library);
                }
            }
        }
        return demand;
    }

    fn include(self: *Demand, library: Library) void {
        const set = catalog.dependencyClosure(library);
        for (set.items[0..set.len]) |dependency| self.libs.insert(dependency);
    }

    pub fn systemVariantDemand(b: *std.Build, target: std.Build.ResolvedTarget) Demand {
        const family = system.familyOf(target);
        var required: std.EnumSet(system.Integration) = .empty;
        inline for (common.capabilities) |name| {
            if (system.profileForCapability(name)) |profile| {
                if (system.row(profile, family)) |row| required.insert(row.integration);
            }
        }
        for (system.leaf_profiles) |profile| {
            if (system.row(profile, family)) |row| required.insert(row.integration);
        }
        for (system.grammar_profiles) |profile| {
            if (system.row(profile, family)) |row| required.insert(row.integration);
        }
        const plan_inputs = system.plan(b, target, required, null, null) catch {
            std.debug.print("invalid configuration: the system foreign variant has no provisioned target plan.\n", .{});
            std.process.exit(1);
        };
        return .{
            .system = required,
            .system_inputs = plan_inputs,
            .system_triple = target.result.zigTriple(b.allocator) catch "",
            .system_family = family,
        };
    }

    pub fn isEmpty(self: Demand) bool {
        return self.libs.count() == 0;
    }

    fn systemInputsForTarget(self: Demand, b: *std.Build, target: std.Build.ResolvedTarget) []const system.Inputs {
        if (!self.system_per_target) return self.system_inputs;
        return system.plan(b, target, self.system, null, null) catch |err| {
            std.debug.print("invalid configuration: the system provider plan failed for {s}: {s}.\n", .{
                target.result.zigTriple(b.allocator) catch "the unknown target",
                @errorName(err),
            });
            std.process.exit(1);
        };
    }

    pub fn attach(self: Demand, b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, sanitize: ?std.zig.SanitizeC, required: bool) void {
        self.attachSystem(b, module, target, optimize);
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

    fn attachSystem(self: Demand, b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) void {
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
};

pub fn attachImports(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const common.Settings) void {
    ctx.demand.attachSystem(b, module, target, optimize);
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

pub fn attach(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const common.Settings) void {
    const requested = target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    const configured = ctx.target.result.zigTriple(b.allocator) catch @panic("the provider target cannot allocate the target triple.");
    ctx.demand.attach(b, module, target, optimize, ctx.sanitize_c, std.mem.eql(u8, requested, configured));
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

fn llvmToolPath(b: *std.Build, name: []const u8) []const u8 {
    const prefixes = [_][]const u8{
        "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/opt/llvm@20/bin",
        "/usr/local/opt/llvm/bin",
        "/usr/local/opt/llvm@20/bin",
        "/usr/bin",
    };
    for (prefixes) |prefix| {
        const path = b.pathJoin(&.{ prefix, name });
        std.Io.Dir.cwd().access(b.graph.io, path, .{}) catch continue;
        return path;
    }
    return name;
}

var surface_registry: ?std.StringHashMap(std.Build.LazyPath) = null;

fn opensslSurface(b: *std.Build, closure: Closure, configure_target: []const u8) std.Build.LazyPath {
    if (surface_registry == null) surface_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const registry_key = b.fmt("{s}|{s}", .{ closure.revision, configure_target });
    if (surface_registry.?.get(registry_key)) |path| return path;
    const run = b.addRunArtifact(prebuiltTool(b));
    const output = run.addOutputDirectoryArg2(b.fmt("openssl_{s}", .{configure_target}), .{});
    run.addArg(b.graph.zig_exe);
    run.addDirectoryArg2(b.path(closure.path), .{ .make_absolute = true });
    run.addArg(closure.revision);
    run.addArg(configure_target);
    run.addArg(llvmToolPath(b, "llvm-objcopy"));
    run.addArg(llvmToolPath(b, "llvm-nm"));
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

fn addCxxRuntime(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    if (!target.result.os.tag.isDarwin()) {
        module.link_libcpp = true;
        if (target.result.os.tag == .windows) module.linkSystemLibrary("oleaut32", .{ .use_pkg_config = .no });
        return;
    }
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result) orelse {
        module.link_libcpp = true;
        return;
    };
    module.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ sdk, "usr", "include", "c++", "v1" }) });
    module.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ sdk, "usr", "lib", "libc++.1.tbd" }) });
    module.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ sdk, "usr", "lib", "libc++abi.tbd" }) });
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
        if (std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result)) |sdk| {
            const include = b.pathJoin(&.{ sdk, "usr", "include" });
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
        std.debug.print("invalid configuration: {s} is not available for {s}: {s}\n", .{ closure.library.snake(), triple, row.reason });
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

var audit_tool: ?*std.Build.Step.Compile = null;
var header_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
var staged_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
var generated_registry: ?std.StringHashMap(std.Build.LazyPath) = null;
var host_tools: ?std.StringHashMap(*std.Build.Step.Compile) = null;

fn hostTool(b: *std.Build, name: []const u8, root: []const u8) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(root),
            .target = b.graph.host,
            .optimize = .debug,
        }),
    });
}

fn cachedHostTool(b: *std.Build, name: []const u8, root: []const u8) *std.Build.Step.Compile {
    if (host_tools == null) host_tools = std.StringHashMap(*std.Build.Step.Compile).init(b.allocator);
    if (host_tools.?.get(name)) |tool| return tool;
    const tool = hostTool(b, name, root);
    host_tools.?.put(name, tool) catch @panic("the host tool registry is out of memory.");
    return tool;
}

pub fn stageTool(b: *std.Build) *std.Build.Step.Compile {
    return cachedHostTool(b, "providers_stage", "build/providers/stage.zig");
}

pub fn prefixTool(b: *std.Build) *std.Build.Step.Compile {
    return cachedHostTool(b, "providers_prefix", "build/providers/prefix.zig");
}

pub fn genTool(b: *std.Build) *std.Build.Step.Compile {
    return cachedHostTool(b, "providers_gen", "build/providers/gen.zig");
}

fn prebuiltTool(b: *std.Build) *std.Build.Step.Compile {
    return cachedHostTool(b, "providers_openssl_prebuilt", "build/providers/prebuilt.zig");
}

pub fn schemaTool(b: *std.Build) *std.Build.Step.Compile {
    if (host_tools != null and host_tools.?.get("providers_schema") != null) return cachedHostTool(b, "providers_schema", "build/providers/schema.zig");
    const tool = cachedHostTool(b, "providers_schema", "build/providers/schema.zig");
    const versions = b.createModule(.{
        .root_source_file = b.path("src/kernel/version.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    tool.root_module.addImport("version", versions);
    return tool;
}

fn foreignName(library: Library) []const u8 {
    return schema.identity(library).foreign_name;
}

const foreign_provider_vendor: u32 = 2;
const foreign_provider_system: u32 = 3;

fn addExpected(row: ?common.RowCounts, counts: ?DocCounts) ?common.RowCounts {
    var result = row orelse return null;
    const pinned = counts orelse return null;
    result.libraries += 1;
    result.functions += pinned.functions;
    result.unsupported += pinned.unsupported;
    return result;
}

pub fn foreign(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, demand: Demand) ?common.Foreign {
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
    var fragments: std.ArrayList(common.ForeignFile) = .empty;
    var documents: std.ArrayList(common.ForeignFile) = .empty;
    var adapter_fragments: std.ArrayList(common.AdapterFragment) = .empty;
    var root_content: std.ArrayList(u8) = .empty;
    root_content.appendSlice(b.allocator, "const descriptor = @import(\"descriptor\");\n\npub const table: descriptor.Table = .{ .libraries = &.{\n") catch @panic("the vendor root file is out of memory.");
    const triple = target.result.zigTriple(b.allocator) catch "unknown";
    var import_index: usize = 0;
    var vendor_expectations: ?common.RowCounts = .{};
    for (groups.items) |group| {
        const run = b.addRunArtifact(schemaTool(b));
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
                var adapter_imports: std.ArrayList(common.AdapterImport) = .empty;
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
                const imports = b.allocator.alloc(common.AdapterImport, 1) catch @panic("the foreign adapter import is out of memory.");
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
    var system_expectations: ?common.RowCounts = .{};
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
    fragments: *std.ArrayList(common.ForeignFile),
    documents: *std.ArrayList(common.ForeignFile),
    adapter_fragments: *std.ArrayList(common.AdapterFragment),
    root_content: *std.ArrayList(u8),
    import_index: *usize,
    expectations: *?common.RowCounts,
) usize {
    var count: usize = 0;
    for (inputs_list) |inputs| {
        const api = system.fullApi(b, target, inputs) orelse continue;
        const run = b.addRunArtifact(schemaTool(b));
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
        const system_imports = b.allocator.alloc(common.AdapterImport, 1) catch @panic("the system adapter import is out of memory.");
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
        const run = b.addRunArtifact(schemaTool(b));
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

pub fn auditTool(b: *std.Build) *std.Build.Step.Compile {
    if (audit_tool == null) {
        const module = b.createModule(.{
            .root_source_file = b.path("build/providers/audit.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        });
        const symbols_module = b.createModule(.{
            .root_source_file = b.path("build/acceptance/symbols.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        });
        module.addImport("symbols", symbols_module);
        audit_tool = b.addExecutable(.{ .name = "providers_audit", .root_module = module });
    }
    return audit_tool.?;
}

pub fn prefixHeaders(b: *std.Build, library: Library) std.Build.LazyPath {
    if (header_registry == null) header_registry = std.StringHashMap(std.Build.LazyPath).init(b.allocator);
    const registry_key = library.snake();
    if (header_registry.?.get(registry_key)) |dir| return dir;
    const closure = catalog.of(library);
    const identity = schema.identity(library);
    const run = b.addRunArtifact(prefixTool(b));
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
    const run = b.addRunArtifact(stageTool(b));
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
    const run = b.addRunArtifact(genTool(b));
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
    generated_registry.?.put(registry_key, output) catch @panic("the generator registry is out of memory.");
    return output;
}

fn hostFormat(host: std.Build.ResolvedTarget) []const u8 {
    return switch (host.result.os.tag) {
        .windows => "coff",
        .macos, .ios, .tvos, .watchos, .visionos => "macho",
        else => "elf",
    };
}

fn addArchiveAudit(b: *std.Build, step: *std.Build.Step, provider: Provider, format: []const u8, cxx_exact: bool) void {
    const run = b.addRunArtifact(auditTool(b));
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
    const run = b.addRunArtifact(system.checkTool(b));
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
        .{ .name = "digest", .root = "src/common/primitive/hash/openssl.zig" },
        .{ .name = "aes", .root = "src/common/primitive/cipher/aes/openssl.zig" },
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

fn addSystemIdentityFixture(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, optimize: std.lang.Optimize, ctx: *const common.Settings) void {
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

pub fn expand(b: *std.Build, ctx: *const common.Settings) void {
    const step = b.step("providers", "Compile-check the vendor closures and audit their symbol identities");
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

    addSpecLibraryAudit(b, step, host, ctx);
    addIdentityFixture(b, step, host, ctx.optimize, ctx.sanitize_c);
    addSystemPrimitiveProbe(b, step, host, ctx.optimize);
    addSystemIdentityFixture(b, step, host, ctx.optimize, ctx);
}

fn addSpecLibraryAudit(b: *std.Build, step: *std.Build.Step, host: std.Build.ResolvedTarget, ctx: *const common.Settings) void {
    const demand = Demand.compute(.{ .leaf = .vendor, .grammar = .vendor });
    if (unavailableLibrary(demand, host.result.os.tag)) |library| {
        std.debug.print("spec library audit: skipped; the host vendor surface needs {s} and that closure records no source family on {s}.\n", .{ library.snake(), @tagName(host.result.os.tag) });
        return;
    }
    const options = b.addOptions();
    common.putLayerOptions(options, .onprem, .vendor, .vendor, false);
    common.putSystemLayers(options, .{}, false, false, false);
    const options_module = options.createModule();
    const host_libraries = common.addHostLibrariesFull(b, host, ctx.optimize, false, options_module, ctx.sanitize_c, demand, null);
    const contains = b.addRunArtifact(auditTool(b));
    contains.addArg("contains");
    contains.addFileArg2(host_libraries.static_library.getEmittedBin(), .{});
    var iterator = demand.libs.iterator();
    while (iterator.next()) |library| {
        contains.addArg(b.fmt("{s}{s}_", .{ prefix_name, library.snake() }));
    }
    step.dependOn(&contains.step);
    const exports = b.addRunArtifact(auditTool(b));
    exports.addArg("exports");
    exports.addArg(hostFormat(host));
    exports.addFileArg2(host_libraries.dynamic_library.getEmittedBin(), .{});
    step.dependOn(&exports.step);
}

pub fn expandSystem(b: *std.Build, ctx: *const common.Settings) void {
    const step = b.step("system", "Check the configured system libraries and record the final link");
    system.addChecks(b, step, ctx.target, ctx.demand.system_inputs);
    if (ctx.demand.system.count() == 0) return;
    const host = b.graph.host;
    const requested = host.result.zigTriple(b.allocator) catch return;
    if (!std.mem.eql(u8, requested, ctx.demand.system_triple)) return;
    const system_forms = common.addHostLibrariesFull(b, host, ctx.optimize, false, ctx.options, ctx.sanitize_c, ctx.demand, null);
    step.dependOn(&system_forms.static_library.step);
    step.dependOn(&system_forms.dynamic_library.step);
}
