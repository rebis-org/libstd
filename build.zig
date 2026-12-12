const std = @import("std");

const package = @import("build.zig.zon");

const modules = @import("build/modules.zig");
const common = @import("build/platform/common.zig");
const manifest = @import("build/platform/manifest.zig");
const providers = @import("build/providers.zig");
const units = @import("build/units.zig");

const Implementation = common.Implementation;
const capabilities = common.capabilities;
const system = providers.system;

const version = std.SemanticVersion.parse(package.version) catch @compileError("version must be semantic");

fn rejectOffpremPortable(comptime subject: []const u8, comptime flag: []const u8) void {
    std.debug.print("invalid configuration: " ++ subject ++ " is offprem while " ++ flag ++ " is set.\n", .{});
    std.process.exit(1);
}

// An external fixed provider has no project-controlled path, so portable mode
// rejects it the way it rejects offprem.
fn rejectExternalPortable(comptime subject: []const u8, provider: Implementation, comptime flag: []const u8) void {
    // The caller only rejects an external provider, so the two arms are the set.
    const name = if (provider == .vendor) "vendor" else "system";
    std.debug.print("invalid configuration: {s} is {s} while {s} is set.\n", .{ subject, name, flag });
    std.process.exit(1);
}

fn systemTriple(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    return target.result.zigTriple(b.allocator) catch "the unknown target";
}

// An explicit system request for a profile the target does not map fails
// configure; a layer default keeps the first-party arm for that profile.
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

// A fixed system leaf layer serves every profile the target maps and records
// the integrations it links. A target with no system codec family at all is
// rejected; a single profile a serving family does not ship (Apple zstd/lz4)
// stays a recorded runtime gap, not a silent first-party fallback.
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

// The fixed system grammar serves exactly the profiles the target maps. A
// target that cannot serve one of them has no fallback, so configure fails
// with the recorded profile reason instead of leaving the profile first-party.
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
    common.putUniformOptions(provider_options, impl, false);
    common.putSystemLayers(provider_options, .{}, false, false, false);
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

// The pinned C closures need target libc headers; the toolchain ships none for
// Android, OHOS, or WASI, and each closure may record a Windows rejection. A
// mergeable row therefore links only the external arms its target can build.
fn vendorClosureBuildable(comptime form: manifest.Distribution, library: providers.Library) bool {
    // The pinned toolchain ships no MSVC headers, so a windows-msvc row cannot
    // translate or compile an vendor closure; the MinGW headers cover gnu.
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
    inline for (capabilities, 0..) |capability, index| common.putCapability(provider_options, capability, choices[index], false);
    provider_options.addOption(Implementation, "leaf_impl", leaf_impl);
    provider_options.addOption(Implementation, "grammar_impl", grammar_impl);
    common.putSystemLayers(provider_options, .{}, false, false, false);
    const demand = providers.Demand.compute(.{
        .primitives = primitives_impl,
        .leaf = leaf_impl,
        .grammar = grammar_impl,
        .capabilities = &choices,
    });
    return .{ .options = provider_options.createModule(), .demand = demand };
}

fn systemFamilyOfForm(comptime form: manifest.Distribution) system.Family {
    if (comptime std.mem.startsWith(u8, form.id, "macos.")) return .apple;
    if (comptime std.mem.startsWith(u8, form.id, "linux.gnu.")) return .linux_gnu;
    @compileError("the support table publishes a system row with no target family: " ++ form.id);
}

fn systemRowTarget(b: *std.Build, comptime form: manifest.Distribution) std.Build.ResolvedTarget {
    const macos = comptime std.mem.startsWith(u8, form.id, "macos.");
    const arch_name: []const u8 = comptime if (form.arch) |arch| arch else if (macos) manifest.apple_arches[0] else manifest.linux_gnu_arches[0];
    const slice = comptime manifest.sliceFor(arch_name);
    var query = std.Target.Query{ .cpu_arch = slice.arch, .os_tag = if (macos) .macos else .linux };
    if (!macos) query.abi = .gnu;
    if (macos) query.os_version_min = .{ .semver = .{ .major = 13, .minor = 0, .patch = 0 } };
    return b.resolveTargetQuery(query);
}

// A system row compiles the mapped capability and leaf arms against the target
// libraries; the grammar layer stays first-party, matching the default system
// build. The row records the integrations it links for its pkg-config metadata
// and its own target-family plan instead of borrowing the root configuration.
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
    inline for (capabilities, 0..) |capability, index| common.putCapability(provider_options, capability, resolved[index], false);
    provider_options.addOption(Implementation, "leaf_impl", .onprem);
    provider_options.addOption(Implementation, "grammar_impl", .onprem);
    common.putSystemLayers(provider_options, required, true, true, false);
    const target = systemRowTarget(b, form);
    const plan = system.plan(b, target, required, null, null) catch |err| {
        std.debug.print("invalid configuration: the system distribution row {s} has no provisioned target plan: {s}.\n", .{ form.id, @errorName(err) });
        std.process.exit(1);
    };
    var libraries: std.ArrayList([]const u8) = .empty;
    var iterator = required.iterator();
    while (iterator.next()) |integration| {
        libraries.append(b.allocator, b.fmt("-l{s}", .{system.descriptor(integration).library})) catch @panic("the distribution library list is out of memory.");
    }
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

pub fn build(b: *std.Build) void {
    const dist_sha = b.graph.environ_map.get("STDK_GIT_SHA") orelse blk: {
        const result = std.process.run(b.allocator, b.graph.io, .{ .argv = &.{ "git", "rev-parse", "--short=8", "HEAD" } }) catch break :blk "nogit";
        if (result.term == .exited and result.term.exited == 0) break :blk std.mem.trim(u8, result.stdout, "\n");
        break :blk "nogit";
    };
    const target = blk: {
        var resolved = b.standardTargetOptions(.{});
        // Rosetta CPUID reports SHA-NI but the instructions fault; strip
        // 'sha' so std's Sha256 skips its SHA-NI arm.
        if (resolved.query.isNative() and resolved.result.cpu.arch == .x86_64 and resolved.result.os.tag == .macos) {
            const sha_bit = @backingInt(std.Target.x86.Feature.sha);
            resolved.query.cpu_features_sub.addFeature(sha_bit);
            resolved.result.cpu.features.removeFeature(sha_bit);
        }
        break :blk resolved;
    };
    const optimize = b.standardOptimizeOption(.{});
    const portable = b.option(bool, "portable", "Compatible implementation for primitive seam") orelse false;
    const kernel_isa = b.option(common.KernelIsa, "kernel_isa", "Hardware ISA the crc kernels may assume; 'extended' hard-requires sha/avx2/aes on x86_64 and crc/crypto on aarch64 at runtime") orelse .detected;
    const primitives_impl = b.option(Implementation, "primitives_impl", "Default implementation for primitive seam") orelse .onprem;
    // An external fixed provider has no project-controlled path, so portable
    // mode rejects it the way it rejects offprem.
    if (primitives_impl == .vendor and portable) rejectExternalPortable("primitive layer", primitives_impl, "portable");
    // Family 0 ordinal 6 provider=system needs target headers and libraries;
    // the check step proves them before translation. A caller-supplied
    // directory replaces the default search so a negative build is exact.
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
    const leaf_impl = b.option(Implementation, "leaf_impl", "Implementation for the leaf codec layer") orelse primitives_impl;
    // The grammar system layer is a separate provider family with its own target
    // support, so a blanket primitive system selection keeps the grammar layer
    // first-party; the system grammar arm is requested by name.
    const grammar_impl = b.option(Implementation, "grammar_impl", "Implementation for the grammar container layer") orelse
        (if (primitives_impl == .system) .onprem else primitives_impl);
    const primitives_system = primitives_impl == .system;
    const leaf_system = leaf_impl == .system;
    const grammar_system = grammar_impl == .system;
    if (leaf_system) requireLeafSystem(b, target, &system_required);
    if (grammar_system) requireGrammarSystem(b, target, &system_required);
    const options = b.addOptions();
    options.addOption(bool, "portable", portable);
    // A system layer records the first-party default so the seam default stays
    // honest; the layer flag names the requested mode.
    options.addOption(Implementation, "primitives_impl", if (primitives_system) .onprem else primitives_impl);
    inline for (capabilities, 0..) |capability, capability_index| {
        const selected = capability_impls[capability_index];
        const capability_portable = b.option(bool, capability ++ "_portable", "Portable-only paths for the " ++ capability ++ " capability") orelse portable;
        if (selected == .vendor and capability_portable) rejectExternalPortable(capability ++ " capability", selected, capability ++ "_portable");
        if (selected == .system and capability_portable) rejectExternalPortable(capability ++ " capability", selected, capability ++ "_portable");
        if (selected == .offprem and capability_portable) rejectOffpremPortable(capability ++ " capability", capability ++ "_portable");
        common.putCapability(options, capability, selected, capability_portable);
    }
    options.addOption(Implementation, "leaf_impl", if (leaf_system) .onprem else leaf_impl);
    // A fixed system grammar records the first-party default so the seam
    // default stays honest; the layer flag names the requested mode.
    options.addOption(Implementation, "grammar_impl", if (grammar_system) .onprem else grammar_impl);
    // mergeable + portable stays accepted: portable governs its onprem arm.
    if ((leaf_impl == .vendor or leaf_impl == .system) and portable) rejectExternalPortable("leaf layer", leaf_impl, "portable");
    if ((grammar_impl == .vendor or grammar_impl == .system) and portable) rejectExternalPortable("grammar layer", grammar_impl, "portable");
    if (leaf_impl == .offprem and portable) rejectOffpremPortable("leaf layer", "portable");
    if (grammar_impl == .offprem and portable) rejectOffpremPortable("grammar layer", "portable");
    // A fixed system layer requires its integrations; mergeable advertises the
    // integrations the caller declares with -fsys and stays system-free else.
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
    common.putSystemLayers(options, system_flags, primitives_system, leaf_system, grammar_system);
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
    // The generated descriptor set follows the demanded closures, so an
    // onprem build pays no analyzer run and keeps the empty table.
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
    var dist_rows: std.ArrayList(common.DistRow) = .empty;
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
    const generated = common.addGenerated(b);
    const host = common.addHostLibrariesFull(b, target, optimize, portable, options_module, null, demand, foreign);
    var ctx = common.Settings{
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
    // Exposes the boundary to package-manager consumers.
    // Stays inert here because nothing imports it.
    const package_module = b.addModule("libstd", .{
        .root_source_file = b.path("main.zig"),
        .target = modules.kernelAdjustedTarget(modules.package_entry, target, portable, kernel_isa),
        .optimize = optimize,
    });
    common.attachPackageImports(b, package_module, target, optimize, &ctx);
    // The package surface compiles as its own module for consumers, so it
    // carries the demanded closures itself.
    providers.attach(b, package_module, target, optimize, &ctx);
    units.expand(b, &ctx);
    providers.expand(b, &ctx);
    providers.expandSystem(b, &ctx);

    {
        const dudect_module = b.createModule(.{
            .root_source_file = b.path("src/dudect.zig"),
            .target = modules.kernelAdjustedTarget(modules.package_entry, ctx.target, portable, ctx.kernel_isa),
            .optimize = optimize,
        });
        dudect_module.addImport("options", ctx.options);
        dudect_module.addImport("seam", modules.createShared(b, modules.seam, ctx.target, optimize, &ctx));
        const dudect_exe = b.addExecutable(.{ .name = "dudect", .root_module = dudect_module });
        const dudect_step = b.step("dudect", "Run the constant-time timing evidence session");
        dudect_step.dependOn(&b.addRunArtifact(dudect_exe).step);
    }

    // The module roots at src/fuzz.zig so cross-directory imports stay
    // legal; the step is a smoke gate, not a campaign.
    const fuzz_module = modules.createFor(b, modules.fuzz, ctx.target, ctx.optimize, &ctx);
    const fuzz_tests = b.addTest(.{ .root_module = fuzz_module });
    const fuzz_step = b.step("fuzz", "Build the decode-surface fuzz harness and run its non-campaign pass");
    fuzz_step.dependOn(&b.addRunArtifact(fuzz_tests).step);

    // Campaigns are evidence sessions with an operator-set budget; keeping
    // them out of `unit` stops an unbudgeted run from reading as a pass.
    const campaign_module = modules.createFor(b, modules.fuzz_campaign, ctx.target, ctx.optimize, &ctx);
    const campaign_exe = b.addExecutable(.{ .name = "campaign", .root_module = campaign_module });
    const run_campaign = b.addRunArtifact(campaign_exe);
    run_campaign.addPassthruArgs();
    b.step("campaign", "Run mutation campaigns (--iterations N, --format name)").dependOn(&run_campaign.step);

    // The descriptor gate proves one generated table per provider demand in
    // a single invocation: each layer's vendor demand and, on an Apple host,
    // the system row. A variant whose documents are not all pinned fails
    // configure instead of printing unasserted counts.
    {
        const foreign_step = b.step("foreign", "Check the generated descriptor tables for every provider demand");
        const vendor_caps = [_]Implementation{ .vendor, .vendor, .vendor, .vendor, .vendor, .vendor, .vendor, .vendor, .vendor, .vendor, .vendor };
        comptime if (vendor_caps.len != capabilities.len) @compileError("vendor_caps must cover every capability");
        const variants = [_]struct { name: []const u8, demand: providers.Demand }{
            .{ .name = "leaf-vendor", .demand = providers.Demand.compute(.{ .leaf = .vendor }) },
            .{ .name = "grammar-vendor", .demand = providers.Demand.compute(.{ .grammar = .vendor }) },
            .{ .name = "primitives-vendor", .demand = providers.Demand.compute(.{ .capabilities = &vendor_caps }) },
        };
        inline for (variants) |variant| {
            const surface = providers.foreign(b, target, optimize, variant.demand) orelse {
                std.debug.print("invalid configuration: the foreign {s} variant generated no descriptor set.\n", .{variant.name});
                std.process.exit(1);
            };
            const counts = surface.expectations.vendor orelse {
                std.debug.print("invalid configuration: the foreign {s} variant has unpinned vendor documents.\n", .{variant.name});
                std.process.exit(1);
            };
            const module = b.createModule(.{
                .root_source_file = b.path("build/acceptance/foreign.zig"),
                .target = target,
                .optimize = optimize,
            });
            common.attachForeignSurface(b, module, target, optimize, surface);
            const exe = b.addExecutable(.{ .name = b.fmt("foreign_{s}", .{variant.name}), .root_module = module });
            const run = b.addRunArtifact(exe);
            run.addArg("--registry");
            run.addFileArg(b.path("build/acceptance/foreign.txt"));
            run.addArg("--expect-leaf-vendor");
            run.addArg(b.fmt("{d}", .{counts.libraries}));
            run.addArg(b.fmt("{d}", .{counts.functions}));
            run.addArg(b.fmt("{d}", .{counts.unsupported}));
            foreign_step.dependOn(&run.step);
        }
        if (system.hostRow(b, target)) {
            const variant_demand = providers.Demand.systemVariantDemand(b, target);
            const surface = providers.foreign(b, target, optimize, variant_demand) orelse {
                std.debug.print("invalid configuration: the foreign system variant generated no descriptor set.\n", .{});
                std.process.exit(1);
            };
            const counts = surface.expectations.system orelse {
                std.debug.print("invalid configuration: the foreign system variant has unpinned system documents.\n", .{});
                std.process.exit(1);
            };
            const module = b.createModule(.{
                .root_source_file = b.path("build/acceptance/foreign.zig"),
                .target = target,
                .optimize = optimize,
            });
            common.attachForeignSurface(b, module, target, optimize, surface);
            const exe = b.addExecutable(.{ .name = "foreign_system", .root_module = module });
            const run = b.addRunArtifact(exe);
            run.addArg("--registry");
            run.addFileArg(b.path("build/acceptance/foreign.txt"));
            run.addArg("--expect-system");
            run.addArg(b.fmt("{d}", .{counts.libraries}));
            run.addArg(b.fmt("{d}", .{counts.functions}));
            run.addArg(b.fmt("{d}", .{counts.unsupported}));
            foreign_step.dependOn(&run.step);
        } else {
            std.debug.print("foreign: system variant skipped (the descriptor generator serves the Apple host row only).\n", .{});
        }
    }
}
