const builtin = @import("builtin");
const std = @import("std");

const modules = @import("modules.zig");
const common = @import("platform/common.zig");
const manifest = @import("platform/manifest.zig");
const notice = @import("platform/notice.zig");
const providers = @import("providers.zig");
const warnings = @import("warnings.zig");

pub const Kind = enum { abi, render, package, native, recursive };

pub const Unit = common.KindedUnit(Kind);

pub const units = [_]Unit{
    .{ .name = "abi", .kind = .abi },
    .{ .name = "render", .kind = .render },
    .{ .name = "package", .kind = .package },
    .{ .name = "native", .kind = .native },
    .{ .name = "recursive", .kind = .recursive },
};

pub fn expand(b: *std.Build, ctx: *common.Settings) void {
    inline for (units) |unit| switch (unit.kind) {
        .abi => addAbi(b, ctx),
        .render => addRender(b, ctx),
        .package => addPackage(b, ctx),
        .native => addNative(b, ctx),
        .recursive => addRecursive(b, ctx),
    };
}

fn addHeaderProbe(
    b: *std.Build,
    abi: *std.Build.Step,
    probe_tool: *std.Build.Step.Compile,
    command: []const []const u8,
    warn_flags: []const []const u8,
    language_flag: []const u8,
    source: std.Build.LazyPath,
    header_dir: std.Build.LazyPath,
) void {
    const probe = std.Build.Step.Run.create(b, b.fmt("abi {s} {s}", .{ command[command.len - 1], language_flag }));
    probe.addArtifactArg(probe_tool);
    probe.addArgs(command);
    probe.addArg("--");
    probe.addArg(language_flag);
    probe.addArgs(warn_flags);
    probe.addArg("-Werror");
    probe.addDirectoryArg2(header_dir, .{ .prefix = "-I" });
    probe.addFileArg2(source, .{});
    probe.addArgs(&.{ "-o", if (builtin.target.os.tag == .windows) "NUL" else "/dev/null" });
    probe.step.dependOn(b.getInstallStep());
    abi.dependOn(&probe.step);
}

fn addAbi(b: *std.Build, ctx: *common.Settings) void {
    const zig = b.graph.zig_exe;
    const abi = b.step("abi", "Check the ABI contract of the generated header and library");
    const probe_tool = b.addExecutable(.{
        .name = "abi_probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("build/platform/probe.zig"),
            .target = b.graph.host,
        }),
    });
    const header_c = b.path("build/acceptance/header.c");
    const header_cpp = b.path("build/acceptance/header.cpp");
    const probes = .{
        .{ &.{ zig, "cc" }, &warnings.c, &.{ "-std=c11", "-std=c17", "-std=c23" }, header_c },
        .{ &.{ zig, "c++" }, &warnings.cxx, &.{ "-std=c++20", "-std=c++23", "-std=c++2c" }, header_cpp },
    };
    inline for (probes) |probe| {
        inline for (probe[2]) |language_flag| {
            addHeaderProbe(b, abi, probe_tool, probe[0], probe[1], language_flag, probe[3], ctx.generated.header_dir);
        }
    }
    abi.dependOn(&ctx.host.static_library.step);
    abi.dependOn(&ctx.host.dynamic_library.step);
    b.installArtifact(ctx.host.static_library);
    b.installArtifact(ctx.host.dynamic_library);
    addThreadedGate(b, abi);
}

fn addThreadedGate(b: *std.Build, abi: *std.Build.Step) void {
    const os_tags = [_]std.Target.Os.Tag{ .ios, .tvos, .visionos, .watchos };
    inline for (os_tags) |os_tag| {
        const module = b.createModule(.{
            .root_source_file = b.path("src/threaded.zig"),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = os_tag }),
        });
        const probe = b.addObject(.{
            .name = b.fmt("threaded_gate_{s}", .{@tagName(os_tag)}),
            .root_module = module,
        });
        abi.dependOn(&probe.step);
    }
}

fn addRender(b: *std.Build, ctx: *common.Settings) void {
    const render = b.step("render", "Generate the catalog, header, module map, and descriptors");
    render.dependOn(ctx.generated.step);
    common.installGenerated(b, ctx.generated);
    if (ctx.foreign) |surface| {
        for (surface.documents) |document| {
            const install = b.addInstallFile(document.source, b.fmt("stdk.foreign/{s}.json", .{document.name}));
            render.dependOn(&install.step);
            b.getInstallStep().dependOn(&install.step);
        }
    }
}

fn addPackage(b: *std.Build, ctx: *common.Settings) void {
    const package_exe = b.addExecutable(.{ .name = "package", .root_module = modules.create(b, modules.package_check, ctx) });
    const package_run = b.addRunArtifact(package_exe);
    var providers_text: std.ArrayList(u8) = .empty;
    inline for (manifest.providers) |provider| {
        for (ctx.dist_rows) |row| {
            if (!std.mem.eql(u8, row.provider, provider)) continue;
            if (providers_text.items.len != 0) providers_text.append(b.allocator, ',') catch @panic("the package provider list is out of memory.");
            providers_text.appendSlice(b.allocator, provider) catch @panic("the package provider list is out of memory.");
            break;
        }
    }
    package_run.addArg("--providers");
    package_run.addArg(providers_text.items);
    for (ctx.dist_rows, 0..) |row, index| {
        var closures: std.ArrayList(u8) = .empty;
        var iterator = row.demand.libs.iterator();
        while (iterator.next()) |library| {
            if (closures.items.len != 0) closures.append(b.allocator, ',') catch @panic("the package closure list is out of memory.");
            closures.appendSlice(b.allocator, @tagName(library)) catch @panic("the package closure list is out of memory.");
        }
        package_run.addArg("--closures");
        package_run.addArg(if (closures.items.len == 0) "-" else closures.items);
        var map_count: usize = 0;
        var map_counter = row.demand.libs.iterator();
        while (map_counter.next()) |_| map_count += 1;
        package_run.addArg("--maps");
        package_run.addArg(b.fmt("{d}", .{map_count}));
        var map_iterator = row.demand.libs.iterator();
        while (map_iterator.next()) |library| package_run.addFileArg2(providers.mapPath(b, library), .{});
        const surface: ?common.Foreign = if (index < ctx.dist_row_foreign.len) ctx.dist_row_foreign[index] else null;
        const documents: []const common.ForeignFile = if (surface) |set| set.documents else &.{};
        package_run.addArg("--descriptors");
        package_run.addArg(b.fmt("{d}", .{documents.len}));
        for (documents) |document| package_run.addFileArg2(document.source, .{});
        package_run.addArg("--cxx-manifest");
        package_run.addFileArg2(b.path("build/providers/data/sevenzip/symbols.txt"), .{});
    }
    for (ctx.dist_forms) |archive| {
        package_run.addFileArg2(archive, .{});
    }
    package_run.addFileArg2(ctx.generated.header, .{});
    package_run.addFileArg2(ctx.generated.catalog, .{});
    package_run.addFileArg(b.path("build/templates/android/dev/stdk/StdK.java"));
    package_run.addFileArg(b.path("build/templates/cjpm/stdk.cj"));
    package_run.addFileArg2(ctx.host.dynamic_library.getEmittedBin(), .{});
    package_run.addArg("--notices");
    package_run.addArg(notice.directory);
    package_run.addArg("--notice");
    package_run.addArg("NOTICE");
    b.step("package", "Check the distribution archives").dependOn(&package_run.step);
}

const native_providers = [_][]const u8{ "onprem", "offprem", "mergeable", "vendor", "system" };

fn hostFormId(b: *std.Build) ?[]const u8 {
    return switch (builtin.os.tag) {
        .macos => b.fmt("macos.{s}", .{@tagName(builtin.cpu.arch)}),
        .linux => b.fmt("linux.{s}.{s}", .{
            if (builtin.abi.isMusl()) "musl" else "gnu",
            @tagName(builtin.cpu.arch),
        }),
        else => null,
    };
}

fn darwinFormId(b: *std.Build) ?[]const u8 {
    if (builtin.os.tag != .macos) return null;
    return b.fmt("darwin.{s}", .{@tagName(builtin.cpu.arch)});
}

fn findArtifact(ctx: *const common.Settings, provider: []const u8, form_id: []const u8) ?std.Build.LazyPath {
    for (ctx.dist_artifacts) |artifact| {
        if (std.mem.eql(u8, artifact.provider, provider) and std.mem.eql(u8, artifact.form.id, form_id)) return artifact.archive;
    }
    return null;
}

fn addRowArgs(
    run: *std.Build.Step.Run,
    ctx: *const common.Settings,
    flag: []const u8,
    provider: []const u8,
    form_id: ?[]const u8,
) void {
    run.addArg(flag);
    run.addArg(provider);
    run.addArg(form_id orelse "-");
    const archive = if (form_id) |id| findArtifact(ctx, provider, id) else null;
    if (archive) |path| {
        run.addFileArg(path);
    } else {
        run.addArg("-");
    }
}

fn addNative(b: *std.Build, ctx: *common.Settings) void {
    const native_exe = b.addExecutable(.{ .name = "native", .root_module = modules.create(b, modules.native, ctx) });
    const run = b.addRunArtifact(native_exe);
    run.addArg("--scratch");
    run.addArg("zig-out/native");
    run.addArg("--catalog");
    run.addFileArg(ctx.generated.catalog);
    run.addArg("--header");
    run.addFileArg(ctx.generated.header);
    run.addArg("--zig");
    run.addArg(b.graph.zig_exe);
    run.addArg("--version");
    run.addArg(b.fmt("{d}.{d}.{d}", .{ ctx.version.major, ctx.version.minor, ctx.version.patch }));
    run.addArg("--java-home");
    run.addArg(b.graph.environ_map.get("JAVA_HOME") orelse "-");
    const host_form = hostFormId(b);
    run.addArg("--host-form");
    run.addArg(host_form orelse "-");
    run.addArg("--c-fixture");
    run.addFileArg(b.path("build/acceptance/native/consumer.c"));
    run.addArg("--swift-fixture");
    run.addFileArg(b.path("build/acceptance/native/Consumer.swift"));
    run.addArg("--java-fixture");
    run.addFileArg(b.path("build/acceptance/native/Consumer.java"));
    run.addArg("--java-template");
    run.addFileArg(b.path("build/templates/android/dev/stdk/StdK.java"));
    run.addArg("--jni-template");
    run.addFileArg(b.path("build/templates/android/jni/stdk.c"));

    for (native_providers) |provider| {
        run.addArg("--c-row");
        run.addArg(provider);
        run.addArg(host_form orelse "-");
        const archive = if (host_form) |id| findArtifact(ctx, provider, id) else null;
        if (archive) |path| {
            run.addFileArg(path);
        } else {
            run.addArg("-");
        }
    }
    addRowArgs(run, ctx, "--swift-row", "vendor", darwinFormId(b));
    const jni_form = host_form;
    var jni_provider: ?[]const u8 = null;
    if (jni_form) |id| for (native_providers) |provider| {
        if (findArtifact(ctx, provider, id) != null) {
            jni_provider = provider;
            break;
        }
    };
    if (jni_provider) |provider| {
        addRowArgs(run, ctx, "--jni-row", provider, jni_form);
    } else {
        addRowArgs(run, ctx, "--jni-row", "-", null);
    }
    addRowArgs(run, ctx, "--aar-row", "onprem", "linux.android");
    addRowArgs(run, ctx, "--cjpm-row", "onprem", "linux.ohos");
    b.step("native", "Run host-native consumer flows against the distribution archives").dependOn(&run.step);
}

fn addRecursive(b: *std.Build, ctx: *common.Settings) void {
    const recursive_exe = b.addExecutable(.{ .name = "recursive", .root_module = modules.create(b, modules.recursive, ctx) });
    const run = b.addRunArtifact(recursive_exe);
    run.addArg("--repo");
    run.addArg(".");
    run.addArg("--scratch");
    run.addArg("zig-out/recursive");
    run.addArg("--fixture");
    run.addDirectoryArg2(b.path("build/acceptance/recursive"), .{ .make_absolute = true });
    run.addArg("--zig");
    run.addArg(b.graph.zig_exe);
    run.addArg("--mirror");
    run.addArg("zig-pkg");
    run.addPassthruArgs();
    b.step("recursive", "Run the fresh recursive-checkout source consumer acceptance").dependOn(&run.step);
}
