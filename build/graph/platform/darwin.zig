const std = @import("std");

const manifest = @import("../../plan/manifest.zig");
const providers = @import("../../providers.zig");
const context = @import("../context.zig");
const foreign = @import("../foreign.zig");
const host_tool = @import("../host.zig");
const notice = @import("../notice.zig");
const product = @import("../product.zig");

pub fn addArchive(
    b: *std.Build,
    ctx: *const context.Settings,
    distribution: manifest.Distribution,
    output_name: []const u8,
    comptime arch: ?[]const u8,
) std.Build.LazyPath {
    _ = distribution;
    const headers = b.addWriteFiles();
    _ = headers.addCopyFile(ctx.generated.header, "stdk.h");
    _ = headers.addCopyFile(ctx.generated.framework_module_map, "module.modulemap");
    const plist = b.addWriteFiles();
    const xcframework = b.addSystemCommand(&.{ "xcodebuild", "-create-xcframework" });
    const slices = comptime if (arch) |a| manifest.archSlices(a) else &manifest.apple_slices;
    for (slices) |slice| {
        const plist_file = plist.add(b.fmt("Info-{s}.plist", .{slice.id}), b.fmt(framework_plist, .{ manifest.framework_binary, ctx.version.major, ctx.version.minor, ctx.version.patch, ctx.version.major, ctx.version.minor, ctx.version.patch, slice.minimum }));
        xcframework.addArg("-framework");
        xcframework.addDirectoryArg(wrapFramework(b, buildSlice(b, ctx, slice), headers.getDirectory(), plist_file, manifest.isMacos(slice)));
    }
    xcframework.addArg("-output");
    const framework = xcframework.addOutputDirectoryArg("stdk.xcframework");
    const notices = b.addWriteFiles();
    notice.stageInto(b, notices, ctx.dist_closures, "");
    const run = host_tool.run(b, "pack");
    const archive = run.addOutputFileArg(output_name);
    run.addArg("--add-dir");
    run.addPrefixedDirectoryArg("stdk.xcframework=", framework);
    run.addArg("--add-file");
    run.addPrefixedFileArg("stdk.xcframework/stdk.catalog.json=", ctx.generated.catalog);
    run.addArg("--add-dir");
    run.addPrefixedDirectoryArg("stdk.xcframework=", notices.getDirectory());
    return archive;
}

fn buildSlice(b: *std.Build, ctx: *const context.Settings, slice: manifest.AppleSlice) std.Build.LazyPath {
    if (slice.arches.len > 4) @panic("an Apple slice carries at most four architectures.");
    const base = slice.library[0 .. slice.library.len - ".dylib".len];
    const install_name = manifest.framework_install_name;
    if (slice.arches.len == 1) return buildArch(b, ctx, base, install_name, slice.arches[0]);
    var libraries: [4]std.Build.LazyPath = undefined;
    for (slice.arches, 0..) |arch, index| libraries[index] = buildArch(b, ctx, b.fmt("{s}_{s}", .{ base, archName(arch.arch) }), install_name, arch);
    return lipoCombine(b, base, libraries[0..slice.arches.len]);
}

fn buildArch(b: *std.Build, ctx: *const context.Settings, name: []const u8, install_name: []const u8, arch: manifest.AppleArch) std.Build.LazyPath {
    const target = sliceTarget(b, arch);
    var slice_ctx = ctx.*;
    slice_ctx.foreign = foreign.targetForeign(b, ctx, target);
    if (arch.zig) {
        const lib = product.addLibrary(b, target, ctx.optimize, .dynamic, &slice_ctx);
        lib.install_name = install_name;
        return lib.getEmittedBin();
    }
    const object = b.addObject(.{
        .name = b.fmt("std-{s}", .{name}),
        .root_module = product.rootModule(b, target, ctx.optimize, &slice_ctx),
    });
    object.bundle_compiler_rt = true;
    const link_dylib = b.addSystemCommand(&.{ "xcrun", "--sdk", arch.sdk, "clang", "-target", arch.triple, "-dynamiclib" });
    if (providers.demandsCxx(slice_ctx.demand)) link_dylib.addArgs(&.{ "-lc++", "-lc++abi" });
    var system_iterator = slice_ctx.demand.system.iterator();
    while (system_iterator.next()) |integration| {
        link_dylib.addArg(b.fmt("-l{s}", .{providers.system.descriptor(integration).library}));
    }
    link_dylib.addFileArg2(object.getEmittedBin(), .{});
    link_dylib.addArgs(&.{ "-install_name", install_name, "-o" });
    return link_dylib.addOutputFileArg(b.fmt("{s}.dylib", .{name}));
}

fn lipoCombine(b: *std.Build, output_name: []const u8, libraries: []const std.Build.LazyPath) std.Build.LazyPath {
    const lipo = b.addSystemCommand(&.{ "lipo", "-create" });
    for (libraries) |library| lipo.addFileArg2(library, .{});
    lipo.addArg("-output");
    return lipo.addOutputFileArg(b.fmt("{s}.dylib", .{output_name}));
}

fn targetQuery(arch: manifest.AppleArch) std.Target.Query {
    var query = std.Target.Query{ .cpu_arch = arch.arch, .os_tag = arch.os };
    if (arch.abi) |abi| query.abi = abi;
    if (arch.os_version_min) |version| query.os_version_min = .{ .semver = version };
    return query;
}

pub fn sliceTarget(b: *std.Build, arch: manifest.AppleArch) std.Build.ResolvedTarget {
    return b.resolveTargetQuery(targetQuery(arch));
}

fn archName(arch: std.Target.Cpu.Arch) []const u8 {
    return switch (arch) {
        .aarch64 => "arm64",
        .x86_64 => "x86_64",
        else => @tagName(arch),
    };
}

fn wrapFramework(b: *std.Build, library: std.Build.LazyPath, headers: std.Build.LazyPath, plist: std.Build.LazyPath, versioned: bool) std.Build.LazyPath {
    const command = host_tool.run(b, "wrap");
    const wrapped = command.addOutputDirectoryArg(manifest.framework_bundle);
    command.addArg("--library");
    command.addFileArg2(library, .{});
    command.addArg("--headers");
    command.addDirectoryArg2(headers, .{});
    command.addArg("--plist");
    command.addFileArg2(plist, .{});
    command.addArg("--binary");
    command.addArg(manifest.framework_binary);
    if (versioned) command.addArg("--versioned");
    return wrapped;
}

const framework_plist =
    \\<?xml version="1.0" encoding="UTF-8"?>
    \\<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    \\<plist version="1.0">
    \\<dict>
    \\    <key>CFBundleDevelopmentRegion</key>
    \\    <string>en</string>
    \\    <key>CFBundleExecutable</key>
    \\    <string>{s}</string>
    \\    <key>CFBundleIdentifier</key>
    \\    <string>org.rebis.stdk</string>
    \\    <key>CFBundleInfoDictionaryVersion</key>
    \\    <string>6.0</string>
    \\    <key>CFBundlePackageType</key>
    \\    <string>FMWK</string>
    \\    <key>CFBundleShortVersionString</key>
    \\    <string>{d}.{d}.{d}</string>
    \\    <key>CFBundleVersion</key>
    \\    <string>{d}.{d}.{d}</string>
    \\    <key>MinimumOSVersion</key>
    \\    <string>{s}</string>
    \\</dict>
    \\</plist>
    \\
;
