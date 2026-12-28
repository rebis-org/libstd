const std = @import("std");

const manifest = @import("../plan/manifest.zig");
const plan_options = @import("../plan/options.zig");
const providers = @import("../providers.zig");
const context = @import("context.zig");
const graph_demand = @import("demand.zig");
const generated_module = @import("generated.zig");
const host_tool = @import("host.zig");
const graph_modules = @import("modules.zig");
const graph_options = @import("options.zig");
const probe = @import("probe.zig");
const product = @import("product.zig");
const sdk = @import("sdk.zig");
const units = @import("steps.zig");

const Implementation = plan_options.Implementation;
const capabilities = plan_options.capabilities;
const system = providers.system;

pub const Invocation = struct {
    version: std.SemanticVersion,
};

fn rejectOffpremPortable(comptime subject: []const u8, comptime flag: []const u8) void {
    std.debug.print("invalid configuration: " ++ subject ++ " is offprem while " ++ flag ++ " is set.\n", .{});
    std.process.exit(1);
}

fn rejectExternalPortable(comptime subject: []const u8, provider: Implementation, comptime flag: []const u8) void {
    const name = if (provider == .vendor) "vendor" else "system";
    std.debug.print("invalid configuration: {s} is {s} while {s} is set.\n", .{ subject, name, flag });
    std.process.exit(1);
}

fn systemTriple(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    return target.result.zigTriple(b.allocator) catch "the unknown target";
}

fn lazyPath(b: *std.Build, path: []const u8) std.Build.LazyPath {
    if (std.Io.Dir.path.isAbsolute(path)) return b.graph.cwdRelativePath(path);
    return b.path(path);
}

fn resolvePrimitive(b: *std.Build, target: std.Build.ResolvedTarget, comptime capability: []const u8, selected: Implementation, explicit: bool, required: *std.EnumSet(system.Integration)) Implementation {
    if (selected != .system) return selected;
    const profile = system.profileForCapability(capability) orelse {
        if (explicit) {
            std.debug.print("invalid configuration: the " ++ capability ++ " capability has no system library mapping.\n", .{});
            std.process.exit(1);
        }
        return .onprem;
    };
    const family = system.familyOf(target);
    if (system.row(profile, family)) |row| {
        required.insert(row.integration);
        return .system;
    }
    if (explicit) {
        const reason = system.profileReason(profile, family) orelse "the target has no recorded system mapping for this capability";
        std.debug.print("invalid configuration: the " ++ capability ++ " capability selects system for {s}; {s}.\n", .{ systemTriple(b, target), reason });
        std.process.exit(1);
    }
    return .onprem;
}

fn requireLeafSystem(b: *std.Build, target: std.Build.ResolvedTarget, required: *std.EnumSet(system.Integration)) void {
    const family = system.familyOf(target);
    for (system.leaf_profiles) |profile| {
        if (system.row(profile, family)) |mapped| required.insert(mapped.integration);
    }
    if (required.count() == 0) {
        const reason = system.familyReason(family) orelse "the target has no recorded system codec mapping";
        std.debug.print("invalid configuration: the leaf layer selects system for {s}; {s}.\n", .{ systemTriple(b, target), reason });
        std.process.exit(1);
    }
}

fn requireGrammarSystem(b: *std.Build, target: std.Build.ResolvedTarget, required: *std.EnumSet(system.Integration)) void {
    const family = system.familyOf(target);
    for (system.grammar_profiles) |profile| {
        if (system.row(profile, family)) |mapped| {
            required.insert(mapped.integration);
            continue;
        }
        const reason = system.profileReason(profile, family) orelse "the target has no recorded system mapping for this grammar profile";
        std.debug.print("invalid configuration: the grammar layer selects system for {s}; {s}.\n", .{ systemTriple(b, target), reason });
        std.process.exit(1);
    }
}

const DistPlan = struct {
    options: *std.Build.Module,
    demand: providers.Demand,
    libraries_private: []const []const u8 = &.{},
    system_target: ?std.Build.ResolvedTarget = null,
};

fn uniformCapabilities(comptime impl: Implementation) [capabilities.len]Implementation {
    var choices: [capabilities.len]Implementation = undefined;
    for (&choices) |*choice| choice.* = impl;
    return choices;
}

fn publicSystemIntegrations(comptime family: system.Family) std.EnumSet(system.Integration) {
    var set: std.EnumSet(system.Integration) = .empty;
    for (system.system_table) |row| {
        if (row.family == family and row.public_api) set.insert(row.integration);
    }
    return set;
}

fn distUniformRow(b: *std.Build, comptime provider: []const u8) DistPlan {
    const impl: Implementation = comptime if (std.mem.eql(u8, provider, "onprem"))
        .onprem
    else if (std.mem.eql(u8, provider, "offprem"))
        .offprem
    else if (std.mem.eql(u8, provider, "mergeable"))
        .mergeable
    else
        .vendor;
    const provider_options = b.addOptions();
    graph_options.putUniformOptions(provider_options, impl, false);
    graph_options.putSystemLayers(provider_options, .{}, false, false, false);
    const choices = uniformCapabilities(impl);
    const demand = providers.Demand.compute(.{ .primitives = impl, .leaf = impl, .grammar = impl, .capabilities = &choices });
    return .{ .options = provider_options.createModule(), .demand = demand };
}

const FormTarget = enum { macos, apple_embedded, linux, windows, bsd, wasi, android, ohos };

fn formTarget(comptime form: manifest.Distribution) FormTarget {
    if (comptime std.mem.startsWith(u8, form.id, "macos.")) return .macos;
    if (comptime std.mem.startsWith(u8, form.id, "darwin.")) return .apple_embedded;
    if (comptime std.mem.startsWith(u8, form.id, "linux.gnu")) return .linux;
    if (comptime std.mem.startsWith(u8, form.id, "linux.musl")) return .linux;
    if (comptime std.mem.startsWith(u8, form.id, "windows.")) return .windows;
    if (comptime std.mem.startsWith(u8, form.id, "freebsd.")) return .bsd;
    if (comptime std.mem.startsWith(u8, form.id, "openbsd.")) return .bsd;
    if (comptime std.mem.startsWith(u8, form.id, "netbsd.")) return .bsd;
    if (comptime std.mem.startsWith(u8, form.id, "wasi.")) return .wasi;
    if (comptime std.mem.startsWith(u8, form.id, "linux.android")) return .android;
    if (comptime std.mem.startsWith(u8, form.id, "linux.ohos")) return .ohos;
    @compileError("the distribution form has no target family: " ++ form.id);
}

fn vendorClosureBuildable(comptime form: manifest.Distribution, library: providers.Library) bool {
    if (comptime std.mem.startsWith(u8, form.id, "windows.msvc")) return false;
    return switch (comptime formTarget(form)) {
        .android, .ohos, .wasi => false,
        .apple_embedded => true,
        .windows => providers.availableOn(library, .windows),
        else => true,
    };
}

fn mergeableRow(b: *std.Build, comptime form: manifest.Distribution) DistPlan {
    const leaf_available = comptime blk: {
        @setEvalBranchQuota(100_000);
        for (providers.Demand.leafLibraries()) |library| {
            if (!vendorClosureBuildable(form, library)) break :blk false;
        }
        break :blk true;
    };
    const grammar_available = comptime blk: {
        @setEvalBranchQuota(100_000);
        for (providers.Demand.grammarLibraries()) |library| {
            if (!vendorClosureBuildable(form, library)) break :blk false;
        }
        break :blk true;
    };
    var choices: [capabilities.len]Implementation = undefined;
    var primitives_available = true;
    inline for (capabilities, 0..) |capability, index| {
        const library = comptime providers.Demand.capabilityLibrary(capability);
        const available = if (library) |value| comptime vendorClosureBuildable(form, value) else false;
        if (available) {
            choices[index] = .mergeable;
        } else {
            choices[index] = .onprem;
            primitives_available = false;
        }
    }
    const primitives_impl: Implementation = if (primitives_available) .mergeable else .onprem;
    const leaf_impl: Implementation = if (leaf_available) .mergeable else .onprem;
    const grammar_impl: Implementation = if (grammar_available) .mergeable else .onprem;
    const provider_options = b.addOptions();
    provider_options.addOption(bool, "portable", false);
    provider_options.addOption(Implementation, "primitives_impl", primitives_impl);
    inline for (capabilities, 0..) |capability, index| graph_options.putCapability(provider_options, capability, choices[index], false);
    provider_options.addOption(Implementation, "leaf_impl", leaf_impl);
    provider_options.addOption(Implementation, "grammar_impl", grammar_impl);
    const darwin_system: std.EnumSet(system.Integration) = if (comptime std.mem.startsWith(u8, form.id, "darwin."))
        publicSystemIntegrations(.apple)
    else
        .empty;
    graph_options.putSystemLayers(provider_options, darwin_system, false, false, false);
    const base_demand = providers.Demand.compute(.{
        .primitives = primitives_impl,
        .leaf = leaf_impl,
        .grammar = grammar_impl,
        .capabilities = &choices,
    });
    const demand = if (comptime std.mem.startsWith(u8, form.id, "darwin.")) blk: {
        var with_system = base_demand;
        with_system.system = darwin_system;
        with_system.system_family = .apple;
        with_system.system_per_target = true;
        break :blk with_system;
    } else base_demand;
    return .{ .options = provider_options.createModule(), .demand = demand };
}

fn mergeableOnTarget(target: std.Build.ResolvedTarget, impl: Implementation, libraries: []const providers.Library) Implementation {
    if (impl != .mergeable) return impl;
    for (libraries) |library| {
        if (!providers.availableOn(library, target.result.os.tag)) return .onprem;
    }
    return .mergeable;
}

fn systemFamilyOfForm(comptime form: manifest.Distribution) system.Family {
    if (comptime std.mem.startsWith(u8, form.id, "macos.")) return .apple;
    if (comptime std.mem.startsWith(u8, form.id, "darwin.")) return .apple;
    if (comptime std.mem.startsWith(u8, form.id, "linux.gnu.")) return .linux_gnu;
    @compileError("the support table publishes a system row with no target family: " ++ form.id);
}

fn systemRowTarget(b: *std.Build, comptime form: manifest.Distribution) std.Build.ResolvedTarget {
    const macos = comptime std.mem.startsWith(u8, form.id, "macos.");
    if (comptime !macos and !std.mem.startsWith(u8, form.id, "linux.gnu.")) @compileError("the single-target system row names no target: " ++ form.id);
    const arch_name: []const u8 = comptime if (form.arch) |arch| arch else if (macos) manifest.apple_arches[0] else manifest.linux_gnu_arches[0];
    const slice = comptime manifest.sliceFor(arch_name);
    var query = std.Target.Query{ .cpu_arch = slice.arch, .os_tag = if (macos) .macos else .linux };
    if (!macos) query.abi = .gnu;
    if (macos) query.os_version_min = .{ .semver = .{ .major = 13, .minor = 0, .patch = 0 } };
    return b.resolveTargetQuery(query);
}

fn systemDistRow(b: *std.Build, comptime form: manifest.Distribution) DistPlan {
    const family = comptime systemFamilyOfForm(form);
    var resolved: [capabilities.len]Implementation = undefined;
    var required: std.EnumSet(system.Integration) = .empty;
    inline for (capabilities, 0..) |capability, index| {
        const profile = comptime system.profileForCapability(capability);
        if (profile) |mapped_profile| {
            if (comptime system.row(mapped_profile, family)) |mapped| {
                resolved[index] = .system;
                required.insert(mapped.integration);
            } else {
                resolved[index] = .onprem;
            }
        } else {
            resolved[index] = .onprem;
        }
    }
    var leaf_system = false;
    inline for (system.leaf_profiles) |profile| {
        if (comptime system.row(profile, family)) |mapped| {
            required.insert(mapped.integration);
            leaf_system = true;
        }
    }
    if (!leaf_system) {
        std.debug.print("invalid configuration: the system distribution row {s} has no mapped leaf arm.\n", .{form.id});
        std.process.exit(1);
    }
    const provider_options = b.addOptions();
    provider_options.addOption(bool, "portable", false);
    provider_options.addOption(Implementation, "primitives_impl", .onprem);
    inline for (capabilities, 0..) |capability, index| graph_options.putCapability(provider_options, capability, resolved[index], false);
    provider_options.addOption(Implementation, "leaf_impl", .onprem);
    provider_options.addOption(Implementation, "grammar_impl", .onprem);
    graph_options.putSystemLayers(provider_options, required, true, true, false);
    var libraries: std.ArrayList([]const u8) = .empty;
    var iterator = required.iterator();
    while (iterator.next()) |integration| {
        libraries.append(b.allocator, b.fmt("-l{s}", .{system.descriptor(integration).library})) catch @panic("the distribution library list is out of memory.");
    }
    if (comptime std.mem.startsWith(u8, form.id, "darwin.")) {
        return .{
            .options = provider_options.createModule(),
            .demand = .{
                .system = required,
                .system_family = family,
                .system_per_target = true,
            },
            .libraries_private = libraries.items,
        };
    }
    const target = systemRowTarget(b, form);
    const plan = system.plan(b, target, required, null, null) catch |err| {
        std.debug.print("invalid configuration: the system distribution row {s} has no provisioned target plan: {s}.\n", .{ form.id, @errorName(err) });
        std.process.exit(1);
    };
    const triple = target.result.zigTriple(b.allocator) catch @panic("the distribution target cannot allocate the target triple.");
    return .{
        .options = provider_options.createModule(),
        .demand = .{
            .system = required,
            .system_inputs = plan,
            .system_triple = triple,
            .system_family = family,
            .dist_system = true,
        },
        .libraries_private = libraries.items,
        .system_target = target,
    };
}

pub fn build(b: *std.Build, invocation: Invocation) void {
    const version = invocation.version;
    const dist_sha = b.graph.environ_map.get("STDK_GIT_SHA") orelse "nogit";
    const target = blk: {
        var resolved = b.standardTargetOptions(.{});
        if (resolved.query.isNative() and resolved.result.cpu.arch == .x86_64 and resolved.result.os.tag == .macos) {
            const sha_bit = @backingInt(std.Target.x86.Feature.sha);
            resolved.query.cpu_features_sub.addFeature(sha_bit);
            resolved.result.cpu.features.removeFeature(sha_bit);
        }
        break :blk resolved;
    };
    const optimize = b.standardOptimizeOption(.{});
    const declared_sdk = b.option([]const u8, "sdk", "Darwin SDK root; supplies the C++ headers, libc++ stubs, and system headers without an SDK probe");
    if (declared_sdk) |declared| {
        const declared_path = lazyPath(b, declared);
        b.dependOnDirectoryMetadata(declared_path);
        sdk.configure(declared);
        if (sdk.root(b, b.graph.host)) |resolved| {
            const resolved_path = lazyPath(b, resolved);
            b.dependOnDirectoryMetadata(resolved_path);
            b.dependOnFileContents(resolved_path.path(b, "usr/include/c++/v1/__config"));
            for ([_][]const u8{ "usr/lib/libc++.1.tbd", "usr/lib/libc++abi.tbd" }) |file| {
                const stub = resolved_path.path(b, file);
                b.dependOnFileMetadata(stub);
                b.dependOnFileContents(stub);
            }
        }
    }
    const portable = b.option(bool, "portable", "Compatible implementation for primitive seam") orelse false;
    const kernel_isa = b.option(plan_options.KernelIsa, "kernel_isa", "Hardware ISA the crc kernels may assume; 'extended' hard-requires sha/avx2/aes on x86_64 and crc/crypto on aarch64 at runtime") orelse .detected;
    const primitives_impl = b.option(Implementation, "primitives_impl", "Default implementation for primitive seam") orelse .onprem;
    if (primitives_impl == .vendor and portable) rejectExternalPortable("primitive layer", primitives_impl, "portable");
    const system_include = b.option([]const u8, "system_include", "Directory with the target system headers; replaces the default search");
    const system_library = b.option([]const u8, "system_library", "Directory with the target system libraries; replaces the default search");
    var system_required: std.EnumSet(system.Integration) = .empty;
    var capability_impls: [capabilities.len]Implementation = undefined;
    inline for (capabilities, 0..) |capability, capability_index| {
        const chosen = b.option(Implementation, capability ++ "_impl", "Implementation for the " ++ capability ++ " capability");
        const selected = chosen orelse primitives_impl;
        const resolved = resolvePrimitive(b, target, capability, selected, chosen != null, &system_required);
        capability_impls[capability_index] = resolved;
    }
    const leaf_impl = mergeableOnTarget(target, b.option(Implementation, "leaf_impl", "Implementation for the leaf codec layer") orelse primitives_impl, providers.Demand.leafLibraries());
    const grammar_impl = mergeableOnTarget(target, b.option(Implementation, "grammar_impl", "Implementation for the grammar container layer") orelse
        (if (primitives_impl == .system) .onprem else primitives_impl), providers.Demand.grammarLibraries());
    const primitives_system = primitives_impl == .system;
    const leaf_system = leaf_impl == .system;
    const grammar_system = grammar_impl == .system;
    if (leaf_system) requireLeafSystem(b, target, &system_required);
    if (grammar_system) requireGrammarSystem(b, target, &system_required);
    const options = b.addOptions();
    options.addOption(bool, "portable", portable);
    options.addOption(Implementation, "primitives_impl", if (primitives_system) .onprem else primitives_impl);
    inline for (capabilities, 0..) |capability, capability_index| {
        const selected = capability_impls[capability_index];
        const capability_portable = b.option(bool, capability ++ "_portable", "Portable-only paths for the " ++ capability ++ " capability") orelse portable;
        if (selected == .vendor and capability_portable) rejectExternalPortable(capability ++ " capability", selected, capability ++ "_portable");
        if (selected == .system and capability_portable) rejectExternalPortable(capability ++ " capability", selected, capability ++ "_portable");
        if (selected == .offprem and capability_portable) rejectOffpremPortable(capability ++ " capability", capability ++ "_portable");
        graph_options.putCapability(options, capability, selected, capability_portable);
    }
    options.addOption(Implementation, "leaf_impl", if (leaf_system) .onprem else leaf_impl);
    options.addOption(Implementation, "grammar_impl", if (grammar_system) .onprem else grammar_impl);
    if ((leaf_impl == .vendor or leaf_impl == .system) and portable) rejectExternalPortable("leaf layer", leaf_impl, "portable");
    if ((grammar_impl == .vendor or grammar_impl == .system) and portable) rejectExternalPortable("grammar layer", grammar_impl, "portable");
    if (leaf_impl == .offprem and portable) rejectOffpremPortable("leaf layer", "portable");
    if (grammar_impl == .offprem and portable) rejectOffpremPortable("grammar layer", "portable");
    var system_used: std.EnumSet(system.Integration) = system_required;
    var system_enabled: std.EnumSet(system.Integration) = .empty;
    inline for (system.integrations) |integration| {
        const is_required = system_required.contains(integration);
        const enabled = b.systemIntegrationOption(@tagName(integration), .{ .default = is_required });
        if (is_required and !enabled) {
            std.debug.print("invalid configuration: the {s} system integration is required by the selected provider but -fno-sys={s} disabled it.\n", .{ @tagName(integration), @tagName(integration) });
            std.process.exit(1);
        }
        if (enabled) system_enabled.insert(integration);
    }
    const mergeable_layer = primitives_impl == .mergeable or leaf_impl == .mergeable or grammar_impl == .mergeable;
    if (mergeable_layer) {
        var iterator = system_enabled.iterator();
        while (iterator.next()) |integration| system_used.insert(integration);
    }
    const system_flags = system_used;
    graph_options.putSystemLayers(options, system_flags, primitives_system, leaf_system, grammar_system);
    const system_plan = system.plan(b, target, system_used, system_include, system_library) catch |err| {
        std.debug.print("invalid configuration: the system provider plan failed: {s}.\n", .{@errorName(err)});
        std.process.exit(1);
    };
    var demand = providers.Demand.compute(.{
        .primitives = primitives_impl,
        .leaf = leaf_impl,
        .grammar = grammar_impl,
        .capabilities = &capability_impls,
    });
    demand.system = system_used;
    demand.system_inputs = system_plan;
    demand.system_triple = systemTriple(b, target);
    const foreign = providers.foreign(b, target, optimize, demand);
    const options_module = options.createModule();
    const dist_filter = b.option([]const u8, "dist_provider", "Comma-separated distribution providers to build; absent selects every row supported on this host");
    var dist_requested: [manifest.providers.len]bool = @splat(false);
    var dist_has_filter = false;
    if (dist_filter) |filter| {
        var tokens = std.mem.splitScalar(u8, filter, ',');
        while (tokens.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            var known = false;
            inline for (manifest.providers, 0..) |provider, index| {
                if (std.mem.eql(u8, provider, name)) {
                    dist_requested[index] = true;
                    known = true;
                }
            }
            if (!known) {
                std.debug.print("invalid configuration: -Ddist_provider names an unknown provider: {s}.\n", .{name});
                std.process.exit(1);
            }
            dist_has_filter = true;
        }
        if (!dist_has_filter) {
            std.debug.print("invalid configuration: -Ddist_provider names no provider.\n", .{});
            std.process.exit(1);
        }
    }
    var dist_rows: std.ArrayList(context.DistRow) = .empty;
    inline for (manifest.providers, 0..) |provider, provider_index| {
        const requested = if (dist_has_filter) dist_requested[provider_index] else true;
        if (requested) {
            var row_count: usize = 0;
            var first_reason: []const u8 = "the provider has no supported row on this host";
            const per_form = comptime std.mem.eql(u8, provider, "mergeable") or std.mem.eql(u8, provider, "system");
            const shared_plan: ?DistPlan = if (per_form) null else distUniformRow(b, provider);
            inline for (comptime manifest.forms(provider)) |form| {
                const status = comptime blk: {
                    @setEvalBranchQuota(1_000_000);
                    break :blk manifest.support(provider, form);
                };
                switch (status) {
                    .supported => {
                        const plan = if (comptime std.mem.eql(u8, provider, "system"))
                            systemDistRow(b, form)
                        else if (comptime std.mem.eql(u8, provider, "mergeable"))
                            mergeableRow(b, form)
                        else
                            shared_plan.?;
                        dist_rows.append(b.allocator, .{
                            .provider = provider,
                            .form = form,
                            .options = plan.options,
                            .demand = plan.demand,
                            .libraries_private = plan.libraries_private,
                            .system_target = plan.system_target,
                        }) catch @panic("the distribution row list is out of memory.");
                        row_count += 1;
                    },
                    .unsupported => |reason| {
                        if (row_count == 0) first_reason = reason;
                    },
                }
            }
            if (dist_has_filter and row_count == 0) {
                std.debug.print("invalid configuration: the {s} distribution provider has no buildable row on this host; {s}.\n", .{ provider, first_reason });
                std.process.exit(1);
            }
        }
    }
    const generated = generated_module.addGenerated(b);
    const host = product.addHostLibrariesFull(b, target, optimize, portable, options_module, null, demand, foreign);
    var ctx = context.Settings{
        .target = target,
        .optimize = optimize,
        .version = version,
        .generated = generated,
        .host = host,
        .portable = portable,
        .kernel_isa = kernel_isa,
        .options = options_module,
        .demand = demand,
        .dist_rows = dist_rows.items,
        .dist_tag = b.fmt("{d}.{d}.{d}-{s}", .{ version.major, version.minor, version.patch, dist_sha }),
        .foreign = foreign,
    };
    const package_module = b.addModule("libstd", .{
        .root_source_file = b.path("main.zig"),
        .target = graph_modules.kernelAdjustedTarget(graph_modules.package_entry, target, portable, kernel_isa),
        .optimize = optimize,
    });
    product.attachPackageImports(b, package_module, target, optimize, &ctx);
    providers.attach(b, package_module, target, optimize, &ctx);
    const facade_step = b.step("facade", "Compile the public Zig facade");
    const facade_object = b.addObject(.{ .name = "stdk_facade", .root_module = package_module });
    facade_step.dependOn(&facade_object.step);
    units.expand(b, &ctx);
    const providers_step = b.step("providers", "Compile-check the vendor closures and audit their symbol identities");
    providers.expand(b, &ctx, providers_step);
    probe.expand(b, &ctx, providers_step);
    probe.expandSystem(b, &ctx);

    {
        const dudect_module = b.createModule(.{
            .root_source_file = b.path("src/dudect.zig"),
            .target = graph_modules.kernelAdjustedTarget(graph_modules.package_entry, ctx.target, portable, ctx.kernel_isa),
            .optimize = optimize,
        });
        dudect_module.addImport("options", ctx.options);
        dudect_module.addImport("seam", graph_modules.createShared(b, graph_modules.seam, ctx.target, optimize, &ctx));
        const dudect_exe = b.addExecutable(.{ .name = "dudect", .root_module = dudect_module });
        const dudect_step = b.step("dudect", "Run the constant-time timing evidence session");
        dudect_step.dependOn(&b.addRunArtifact(dudect_exe).step);
    }

    {
        const select_step = b.step("select", "Classify changed paths into oracle suites and build surfaces");
        const select_run = host_tool.run(b, "select");
        select_run.setCwd(b.path("."));
        select_run.addPassthruArgs();
        select_step.dependOn(&select_run.step);
    }

    const fuzz_module = graph_modules.createFor(b, graph_modules.fuzz, ctx.target, ctx.optimize, &ctx);
    const fuzz_components = b.createModule(.{ .root_source_file = b.path("src/representation/registry.zig"), .target = ctx.target, .optimize = ctx.optimize });
    fuzz_components.addImport("substrate", graph_modules.createShared(b, graph_modules.substrate, ctx.target, ctx.optimize, &ctx));
    fuzz_module.addImport("components", fuzz_components);
    const fuzz_tests = b.addTest(.{ .root_module = fuzz_module });
    const fuzz_step = b.step("fuzz", "Build the decode-surface fuzz harness and run its non-campaign pass");
    fuzz_step.dependOn(&b.addRunArtifact(fuzz_tests).step);

    const campaign_module = graph_modules.createFor(b, graph_modules.fuzz_campaign, ctx.target, ctx.optimize, &ctx);
    const campaign_components = b.createModule(.{ .root_source_file = b.path("src/representation/registry.zig"), .target = ctx.target, .optimize = ctx.optimize });
    campaign_components.addImport("substrate", graph_modules.createShared(b, graph_modules.substrate, ctx.target, ctx.optimize, &ctx));
    campaign_module.addImport("components", campaign_components);
    const campaign_exe = b.addExecutable(.{ .name = "campaign", .root_module = campaign_module });
    const run_campaign = b.addRunArtifact(campaign_exe);
    run_campaign.addPassthruArgs();
    b.step("campaign", "Run mutation campaigns (--iterations N, --format name)").dependOn(&run_campaign.step);
}
