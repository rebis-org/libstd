const builtin = @import("builtin");
const std = @import("std");

const manifest = @import("manifest");
const notice = @import("notice");

const run = @import("run.zig");
const symbols = @import("symbols.zig");

const Row = struct {
    provider: []const u8,
    form: manifest.Distribution,
    closures: []const []const u8 = &.{},
    vendor: []const []const u8 = &.{},
    descriptor_markers: []const []const u8 = &.{},
    cxx_manifest: ?[]const u8 = null,
};

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var args = run.CliArgs.init(init.minimal.args);
    const providers_flag = try args.next(error.missing_providers);
    if (!std.mem.eql(u8, providers_flag, "--providers")) return error.unknown_argument;
    const provider_text = try args.next(error.missing_providers);
    var selected: [manifest.providers.len]bool = @splat(false);
    var selected_count: usize = 0;
    var tokens = std.mem.splitScalar(u8, provider_text, ',');
    while (tokens.next()) |token| {
        const name = std.mem.trim(u8, token, " \t");
        var known = false;
        for (manifest.providers, 0..) |provider, index| {
            if (std.mem.eql(u8, provider, name)) {
                selected[index] = true;
                known = true;
            }
        }
        if (!known) return error.unknown_provider;
        selected_count += 1;
    }
    if (selected_count == 0) return error.missing_providers;
    var rows: std.ArrayList(Row) = .empty;
    inline for (manifest.providers, 0..) |provider, index| {
        if (selected[index]) {
            inline for (comptime manifest.forms(provider)) |form| {
                switch (manifest.support(provider, form)) {
                    .supported => try rows.append(allocator, .{ .provider = provider, .form = form }),
                    .unsupported => {},
                }
            }
        }
    }
    for (rows.items) |*row| {
        const flag = try args.next(error.missing_closures);
        if (!std.mem.eql(u8, flag, "--closures")) return error.unknown_argument;
        const text = try args.next(error.missing_closures);
        var list: std.ArrayList([]const u8) = .empty;
        if (!std.mem.eql(u8, text, "-")) {
            var names = std.mem.splitScalar(u8, text, ',');
            while (names.next()) |name| {
                const trimmed = std.mem.trim(u8, name, " \t");
                if (trimmed.len == 0) continue;
                try list.append(allocator, trimmed);
            }
        }
        row.closures = try list.toOwnedSlice(allocator);
        const maps_flag = try args.next(error.missing_maps);
        if (!std.mem.eql(u8, maps_flag, "--maps")) return error.unknown_argument;
        const maps_text = try args.next(error.missing_maps);
        const maps_count = std.fmt.parseInt(usize, maps_text, 10) catch return error.invalid_maps;
        var maps: std.ArrayList([]const u8) = .empty;
        for (0..maps_count) |_| {
            const path = try args.next(error.missing_maps);
            try appendForeignMap(init, allocator, path, &maps);
        }
        row.vendor = try maps.toOwnedSlice(allocator);
        const descriptors_flag = try args.next(error.missing_descriptors);
        if (!std.mem.eql(u8, descriptors_flag, "--descriptors")) return error.unknown_argument;
        const descriptors_text = try args.next(error.missing_descriptors);
        const descriptors_count = std.fmt.parseInt(usize, descriptors_text, 10) catch return error.invalid_descriptors;
        var markers: std.ArrayList([]const u8) = .empty;
        for (0..descriptors_count) |_| {
            const path = try args.next(error.missing_descriptors);
            const document = try readPath(init, allocator, path);
            try appendDescriptorMarkers(allocator, document, &markers);
        }
        row.descriptor_markers = try markers.toOwnedSlice(allocator);
        const cxx_flag = try args.next(error.missing_cxx);
        if (!std.mem.eql(u8, cxx_flag, "--cxx-manifest")) return error.unknown_argument;
        const cxx_path = try args.next(error.missing_cxx);
        row.cxx_manifest = if (std.mem.eql(u8, cxx_path, "-")) null else cxx_path;
    }
    var archives: std.ArrayList([]const u8) = .empty;
    for (0..rows.items.len) |_| try archives.append(allocator, try args.next(error.missing_archive));
    const reference_header = try readPath(init, allocator, try args.next(error.missing_reference));
    const reference_catalog = try readPath(init, allocator, try args.next(error.missing_reference));
    const java_template = try readPath(init, allocator, try args.next(error.missing_reference));
    const cj_template = try readPath(init, allocator, try args.next(error.missing_reference));
    const library_path = try args.next(error.missing_library);
    const notices_flag = try args.next(error.missing_notice);
    if (!std.mem.eql(u8, notices_flag, "--notices")) return error.unknown_argument;
    const notices_dir = try args.next(error.missing_notice);
    const notice_flag = try args.next(error.missing_notice);
    if (!std.mem.eql(u8, notice_flag, "--notice")) return error.unknown_argument;
    const project_notice = try args.next(error.missing_notice);
    try args.done(error.unexpected_argument);

    try requireEpochConstants(java_template, cj_template);
    var checked: usize = 0;
    var skipped: usize = 0;
    var pc_checked: usize = 0;
    var pc_skipped: usize = 0;
    var notices_checked: usize = 0;
    for (rows.items, 0..) |row, index| {
        const archive = archives.items[index];
        try requireProviderInName(archive, row.provider);
        try run.silent(init, &.{ "unzip", "-tq", archive });
        const entries = try run.output(init, &.{ "unzip", "-Z1", archive });
        defer std.heap.page_allocator.free(entries);
        try requireExactEntries(allocator, entries, row);
        try requireNoticeContent(init, allocator, archive, row, notices_dir, project_notice, &notices_checked);
        const header = try extractEntry(init, archive, row.form.header);
        defer std.heap.page_allocator.free(header);
        if (std.mem.find(u8, header, "#define STDK_ABI_EPOCH UINT32_C(13)") == null) return error.header_epoch_mismatch;
        try requireBytes(header, reference_header, error.header_mismatch);
        const catalog = try extractEntry(init, archive, row.form.catalog);
        defer std.heap.page_allocator.free(catalog);
        if (std.mem.find(u8, catalog, "\"epoch\": 13") == null) return error.catalog_epoch_mismatch;
        try requireBytes(catalog, reference_catalog, error.catalog_mismatch);
        try checkPkgConfig(init, archive, row, allocator, entries, &pc_checked, &pc_skipped);
        const markers_seen = try allocator.alloc(bool, row.descriptor_markers.len);
        @memset(markers_seen, false);
        try checkLibraries(init, allocator, archive, row, &skipped, markers_seen);
        try requireDescriptorTables(row, markers_seen);
        checked += 1;
    }
    try requireNoticeMechanism(rows.items);
    try checkHostLibrary(init, allocator, library_path);
    std.debug.print("package: {d} archives checked, {d} pkg-config resolutions checked, {d} pkg-config resolutions skipped, {d} wasm symbol audits skipped, {d} notice files checked.\n", .{ checked, pc_checked, pc_skipped, skipped, notices_checked });
}

fn requireProviderInName(archive: []const u8, provider: []const u8) !void {
    const base = std.Io.Dir.path.basename(archive);
    var segments = std.mem.splitScalar(u8, base, '-');
    _ = segments.next() orelse return error.missing_provider_name;
    const declared = segments.next() orelse return error.missing_provider_name;
    if (!std.mem.eql(u8, declared, provider)) {
        std.debug.print("archive {s} does not declare provider {s}.\n", .{ base, provider });
        return error.provider_name_mismatch;
    }
}

fn readPath(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(init.io, path, allocator, .limited(1 << 24));
}

fn appendForeignMap(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8, list: *std.ArrayList([]const u8)) !void {
    const text = try readPath(init, allocator, path);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const name = std.mem.trim(u8, raw, " \t\r");
        if (name.len == 0 or name[0] == '#') continue;
        try list.append(allocator, name);
    }
}

fn jsonStringValue(document: []const u8, key: []const u8) ?[]const u8 {
    const found = std.mem.find(u8, document, key) orelse return null;
    const start = found + key.len;
    if (start >= document.len or document[start] != '"') return null;
    const end = std.mem.findScalarPos(u8, document, start + 1, '"') orelse return null;
    return document[start + 1 .. end];
}

fn appendDescriptorMarkers(allocator: std.mem.Allocator, document: []const u8, markers: *std.ArrayList([]const u8)) !void {
    const name = jsonStringValue(document, "\"name\":") orelse return error.invalid_descriptor;
    const provider = jsonStringValue(document, "\"provider\":") orelse return error.invalid_descriptor;
    try markers.append(allocator, try allocator.print("\"name\":\"{s}\",\"provider\":\"{s}\"", .{ name, provider }));
}

fn markDescriptorMarkers(bytes: []const u8, row: Row, seen: []bool) void {
    for (row.descriptor_markers, 0..) |marker, index| {
        if (std.mem.find(u8, bytes, marker) != null) seen[index] = true;
    }
}

fn requireDescriptorTables(row: Row, seen: []const bool) !void {
    for (row.descriptor_markers, 0..) |_, index| {
        if (seen[index]) continue;
        std.debug.print("package: {s} carries no generated foreign descriptor table.\n", .{row.form.id});
        return error.missing_descriptor_table;
    }
}

fn extractEntry(init: std.process.Init, archive: []const u8, entry: []const u8) ![]u8 {
    return run.output(init, &.{ "unzip", "-p", archive, entry });
}

fn requireBytes(actual: []const u8, expected: []const u8, err: anyerror) !void {
    if (!std.mem.eql(u8, actual, expected)) return err;
}

fn requireEpochConstants(java_template: []const u8, cj_template: []const u8) !void {
    if (std.mem.find(u8, java_template, "public static final int ABI_EPOCH = 13;") == null) return error.java_epoch_mismatch;
    if (std.mem.find(u8, cj_template, "public let STDK_ABI_EPOCH: UInt32 = 13") == null) return error.cj_epoch_mismatch;
}

fn requireExactEntries(allocator: std.mem.Allocator, entries_text: []const u8, row: Row) !void {
    var actual: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, entries_text, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or std.mem.endsWith(u8, trimmed, "/")) continue;
        try actual.append(allocator, trimmed);
    }
    var expected: std.ArrayList([]const u8) = .empty;
    for (row.form.entries) |entry| try expected.append(allocator, entry);
    try appendAppleExtras(allocator, &expected, row.form);
    try appendNoticeEntries(allocator, &expected, row);
    for (actual.items) |entry| {
        if (!contains(expected.items, entry)) {
            std.debug.print("unexpected archive entry in {s}: {s}.\n", .{ row.form.id, entry });
            return error.unexpected_archive_entry;
        }
    }
    for (expected.items) |entry| {
        if (!contains(actual.items, entry)) {
            std.debug.print("missing archive entry in {s}: {s}.\n", .{ row.form.id, entry });
            return error.missing_archive_entry;
        }
    }
}

fn appendAppleExtras(allocator: std.mem.Allocator, expected: *std.ArrayList([]const u8), form: manifest.Distribution) !void {
    const slices = form.apple orelse return;
    for (slices) |slice| {
        const root = try allocator.print("stdk.xcframework/{s}/{s}", .{ slice.id, manifest.framework_bundle });
        const versioned = manifest.isMacos(slice);
        const seal = if (versioned) "Versions/A/_CodeSignature/CodeResources" else "_CodeSignature/CodeResources";
        try expected.append(allocator, try allocator.print("{s}/{s}", .{ root, seal }));
        if (!versioned) continue;
        const names = [_][]const u8{ "Versions/Current", manifest.framework_binary, "Headers", "Modules", "Resources" };
        for (names) |name| try expected.append(allocator, try allocator.print("{s}/{s}", .{ root, name }));
    }
}

fn contains(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}

fn artifactFor(form_id: []const u8) notice.Artifact {
    if (std.mem.startsWith(u8, form_id, "darwin.")) return .xcframework;
    if (std.mem.eql(u8, form_id, "linux.android")) return .aar;
    if (std.mem.eql(u8, form_id, "linux.ohos")) return .cjpm;
    return .libstd;
}

fn isLibstdLayout(form_id: []const u8) bool {
    if (std.mem.startsWith(u8, form_id, "darwin.")) return false;
    if (std.mem.startsWith(u8, form_id, "linux.android")) return false;
    if (std.mem.startsWith(u8, form_id, "linux.ohos")) return false;
    return true;
}

fn checkPkgConfig(
    init: std.process.Init,
    archive: []const u8,
    row: Row,
    allocator: std.mem.Allocator,
    entries_text: []const u8,
    pc_checked: *usize,
    pc_skipped: *usize,
) !void {
    if (!isLibstdLayout(row.form.id)) return;
    const content = try extractEntry(init, archive, "libstd/lib/pkgconfig/libstd.pc");
    defer std.heap.page_allocator.free(content);
    const directories = try pkgConfigDirectories(allocator, row.form);
    if (std.mem.find(u8, content, "prefix=${pcfiledir}/../..") == null) return error.invalid_pkg_config;
    if (std.mem.find(u8, content, "includedir=${prefix}/include") == null) return error.invalid_pkg_config;
    if (directories.len == 1) {
        const libdir = try allocator.print("libdir=${{prefix}}/lib/{s}\n", .{directories[0]});
        if (std.mem.find(u8, content, libdir) == null) return error.invalid_pkg_config;
        if (std.mem.find(u8, content, "Libs: -L${libdir} -lstd\n") == null) return error.invalid_pkg_config;
    } else {
        if (std.mem.find(u8, content, "libdir=${prefix}/lib\n") == null) return error.invalid_pkg_config;
        var libs: std.ArrayList(u8) = .empty;
        try libs.appendSlice(allocator, "Libs:");
        for (directories) |directory| try libs.appendSlice(allocator, try allocator.print(" -L${{libdir}}/{s}", .{directory}));
        try libs.appendSlice(allocator, " -lstd\n");
        if (std.mem.find(u8, content, libs.items) == null) return error.invalid_pkg_config;
    }
    if (std.mem.find(u8, content, "Cflags: -I${includedir}") == null) return error.invalid_pkg_config;
    const external = std.mem.eql(u8, row.provider, "vendor") or std.mem.eql(u8, row.provider, "system");
    if (!external) {
        if (std.mem.find(u8, content, "X-STDK-Provider") != null) return error.invalid_pkg_config;
        if (std.mem.find(u8, content, "Libs.private") != null) return error.invalid_pkg_config;
    } else {
        const declaration = try allocator.print("X-STDK-Provider: {s}", .{row.provider});
        if (std.mem.find(u8, content, declaration) == null) return error.missing_provider_declaration;
        if (std.mem.eql(u8, row.provider, "system")) {
            if (std.mem.find(u8, content, "Libs.private:") == null) return error.missing_libs_private;
            for (expectedSystemLibraries(row.form)) |library| {
                const flag = try allocator.print("-l{s}", .{library});
                if (std.mem.find(u8, content, flag) == null) return error.missing_libs_private;
            }
        } else if (std.mem.find(u8, content, "Libs.private") != null) {
            return error.unexpected_libs_private;
        }
    }
    for (directories) |directory| {
        for (expectedLibraries(row.form)) |library| {
            const entry = try allocator.print("libstd/lib/{s}/{s}", .{ directory, library });
            if (!hasArchiveEntry(entries_text, entry)) {
                std.debug.print("package: {s} lacks {s} for internal pkg-config flags.\n", .{ row.form.id, entry });
                return error.missing_library_entry;
            }
        }
    }
    try checkPkgConfigResolves(init, allocator, content, directories, row, pc_checked, pc_skipped);
}

fn checkPkgConfigResolves(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    content: []const u8,
    directories: []const []const u8,
    row: Row,
    pc_checked: *usize,
    pc_skipped: *usize,
) !void {
    const pkg_config = findProgram(init, allocator, "pkg-config") orelse {
        pc_skipped.* += 1;
        std.debug.print("package: pkg-config is not on PATH; the resolved pkg-config check is skipped for {s}.\n", .{row.form.id});
        return;
    };
    const scratch = try std.Io.Dir.path.resolveAlloc(allocator, &.{ try std.process.currentPathAlloc(init.io, allocator), "zig-out/.package-pc" });
    const pc_relative = "zig-out/.package-pc/libstd/lib/pkgconfig/libstd.pc";
    std.Io.Dir.cwd().createDirPath(init.io, "zig-out/.package-pc/libstd/lib/pkgconfig") catch |err| {
        std.debug.print("package: cannot create the pkg-config scratch directory: {s}.\n", .{@errorName(err)});
        return err;
    };
    defer std.Io.Dir.cwd().deleteTree(init.io, "zig-out/.package-pc") catch {};
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = pc_relative, .data = content });
    var env = try init.environ_map.clone(allocator);
    try env.put("PKG_CONFIG_PATH", try std.Io.Dir.path.join(allocator, &.{ scratch, "libstd", "lib", "pkgconfig" }));
    const include_dir = try std.Io.Dir.path.join(allocator, &.{ scratch, "libstd", "include" });
    const cflags = try runWithEnv(init, allocator, &.{ pkg_config, "--cflags", "libstd" }, &env);
    defer std.heap.page_allocator.free(cflags);
    try requireResolvedInclude(allocator, cflags, include_dir);
    const dynamic = try runWithEnv(init, allocator, &.{ pkg_config, "--libs", "libstd" }, &env);
    defer std.heap.page_allocator.free(dynamic);
    try requireResolvedLibraries(allocator, dynamic, scratch, directories, &.{});
    const static = try runWithEnv(init, allocator, &.{ pkg_config, "--static", "--libs", "libstd" }, &env);
    defer std.heap.page_allocator.free(static);
    if (std.mem.eql(u8, row.provider, "system")) {
        var private: std.ArrayList([]const u8) = .empty;
        for (expectedSystemLibraries(row.form)) |library| try private.append(allocator, try allocator.print("-l{s}", .{library}));
        try requireResolvedLibraries(allocator, static, scratch, directories, private.items);
    } else {
        try requireResolvedLibraries(allocator, static, scratch, directories, &.{});
    }
    pc_checked.* += 1;
}

fn requireResolvedInclude(allocator: std.mem.Allocator, text: []const u8, expected: []const u8) !void {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (!std.mem.startsWith(u8, trimmed, "-I")) return error.invalid_pkg_config;
    const path = trimmed[2..];
    if (std.mem.findScalar(u8, path, ' ') != null) return error.invalid_pkg_config;
    if (!try resolveEqual(allocator, path, expected)) return error.invalid_pkg_config;
}

fn requireResolvedLibraries(
    allocator: std.mem.Allocator,
    text: []const u8,
    scratch: []const u8,
    directories: []const []const u8,
    private: []const []const u8,
) !void {
    var tokens: std.ArrayList([]const u8) = .empty;
    var iterator = std.mem.tokenizeAny(u8, text, " \t\r\n");
    while (iterator.next()) |token| try tokens.append(allocator, token);
    if (tokens.items.len != directories.len + 1 + private.len) return error.invalid_pkg_config;
    for (directories, 0..) |directory, index| {
        const token = tokens.items[index];
        if (!std.mem.startsWith(u8, token, "-L")) return error.invalid_pkg_config;
        const expected = try std.Io.Dir.path.join(allocator, &.{ scratch, "libstd", "lib", directory });
        if (!try resolveEqual(allocator, token[2..], expected)) {
            std.debug.print("package: pkg-config resolves -L to {s}, expected {s}.\n", .{ token[2..], expected });
            return error.invalid_pkg_config;
        }
    }
    if (!std.mem.eql(u8, tokens.items[directories.len], "-lstd")) return error.invalid_pkg_config;
    for (private, 0..) |flag, index| {
        if (!std.mem.eql(u8, tokens.items[directories.len + 1 + index], flag)) return error.invalid_pkg_config;
    }
}

fn resolveEqual(allocator: std.mem.Allocator, lhs: []const u8, rhs: []const u8) !bool {
    const resolved_lhs = try std.Io.Dir.path.resolveAlloc(allocator, &.{lhs});
    const resolved_rhs = try std.Io.Dir.path.resolveAlloc(allocator, &.{rhs});
    return std.mem.eql(u8, resolved_lhs, resolved_rhs);
}

fn pkgConfigDirectories(allocator: std.mem.Allocator, form: manifest.Distribution) ![]const []const u8 {
    var directories: std.ArrayList([]const u8) = .empty;
    const marker = "libstd/lib/";
    for (form.entries) |entry| {
        if (!std.mem.startsWith(u8, entry, marker)) continue;
        const rest = entry[marker.len..];
        const slash = std.mem.findScalar(u8, rest, '/') orelse continue;
        const directory = rest[0..slash];
        if (std.mem.eql(u8, directory, "pkgconfig")) continue;
        var known = false;
        for (directories.items) |existing| {
            if (std.mem.eql(u8, existing, directory)) known = true;
        }
        if (!known) try directories.append(allocator, directory);
    }
    std.mem.sort([]const u8, directories.items, {}, struct {
        fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
            return std.mem.order(u8, lhs, rhs) == .lt;
        }
    }.lessThan);
    return directories.toOwnedSlice(allocator);
}

fn expectedLibraries(form: manifest.Distribution) []const []const u8 {
    if (std.mem.startsWith(u8, form.id, "windows.")) return &.{"std.lib"};
    if (std.mem.startsWith(u8, form.id, "wasi.")) return &.{"libstd.a"};
    if (std.mem.startsWith(u8, form.id, "macos.")) return &.{ "libstd.a", "libstd.dylib" };
    return &.{ "libstd.a", "libstd.so" };
}

fn hasArchiveEntry(entries_text: []const u8, needle: []const u8) bool {
    var lines = std.mem.splitScalar(u8, entries_text, '\n');
    while (lines.next()) |line| {
        if (std.mem.eql(u8, std.mem.trim(u8, line, " \t\r"), needle)) return true;
    }
    return false;
}

fn findProgram(init: std.process.Init, allocator: std.mem.Allocator, name: []const u8) ?[]const u8 {
    const path_env = std.process.Environ.getPosix(init.minimal.environ, "PATH") orelse return null;
    var entries = std.mem.splitScalar(u8, path_env, ':');
    while (entries.next()) |directory| {
        const joined = std.Io.Dir.path.join(allocator, &.{ directory, name }) catch return null;
        std.Io.Dir.cwd().access(init.io, joined, .{}) catch continue;
        return joined;
    }
    return null;
}

fn runWithEnv(init: std.process.Init, allocator: std.mem.Allocator, argv: []const []const u8, env: *const std.process.Environ.Map) ![]u8 {
    _ = allocator;
    const result = std.process.run(std.heap.page_allocator, init.io, .{ .argv = argv, .environ_map = env }) catch |err| {
        std.debug.print("package: cannot spawn {s}: {s}.\n", .{ argv[0], @errorName(err) });
        return error.spawn_failed;
    };
    const success = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!success) {
        std.debug.print("package: {s} failed: {s}\n", .{ argv[0], result.stderr });
        return error.command_failed;
    }
    return result.stdout;
}

fn expectedSystemLibraries(form: manifest.Distribution) []const []const u8 {
    if (std.mem.startsWith(u8, form.id, "macos.")) return &.{ "z", "bz2", "lzma" };
    return &.{ "z", "bz2", "lzma", "zstd", "lz4", "crypto" };
}

fn expectedSystemDependencies(form: manifest.Distribution) []const []const u8 {
    if (std.mem.startsWith(u8, form.id, "macos.") or std.mem.startsWith(u8, form.id, "darwin.")) return &.{ "libz.", "libbz2", "liblzma" };
    return &.{ "libz.so", "libbz2.so", "liblzma.so", "libzstd.so", "liblz4.so", "libcrypto.so" };
}

fn closurePrefixes(allocator: std.mem.Allocator, closures: []const []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    for (closures) |library| try list.append(allocator, try allocator.print("stdk_vendor_{s}_", .{library}));
    return list.toOwnedSlice(allocator);
}

fn cxxNames(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8, format: symbols.Format) ![][]const u8 {
    const text = try readPath(init, allocator, path);
    var list: std.ArrayList([]const u8) = .empty;
    var in_section = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') {
            in_section = std.mem.eql(u8, line, "[common]") or std.mem.eql(u8, line, switch (format) {
                .macho => "[macho]",
                .elf => "[elf]",
                .coff => "[coff]",
            });
            continue;
        }
        if (in_section) try list.append(allocator, line);
    }
    return list.toOwnedSlice(allocator);
}

fn checkLibraries(init: std.process.Init, allocator: std.mem.Allocator, archive: []const u8, row: Row, skipped: *usize, markers_seen: []bool) !void {
    const format = symbols.formatFor(row.form.id);
    const prefixes = try closurePrefixes(allocator, row.closures);
    const cxx: []const []const u8 = if (row.cxx_manifest) |path| try cxxNames(init, allocator, path, format) else &.{};
    if (row.form.apple) |slices| {
        for (slices) |slice| try checkAppleSlice(init, allocator, archive, slice, format, prefixes, row, markers_seen);
        return;
    }
    for (row.form.entries) |entry| {
        const kind = libraryKind(entry) orelse continue;
        const arch = archOfEntry(row.form, entry);
        const bytes = try extractEntry(init, archive, entry);
        defer std.heap.page_allocator.free(bytes);
        const is_import = std.mem.find(u8, entry, "/import/") != null;
        const wasm = if (arch) |name| std.mem.eql(u8, name, "wasm32") else false;
        if (!is_import and !wasm) try requireMachine(allocator, format, kind, bytes, arch);
        if (wasm) {
            skipped.* += 1;
            continue;
        }
        if (is_import) continue;
        const temporary = try writeTemporary(init, allocator, entry, bytes);
        defer {
            allocator.free(temporary);
            std.Io.Dir.cwd().deleteFile(init.io, temporary) catch {};
        }
        switch (kind) {
            .shared => {
                const names = try symbols.sharedNames(init, allocator, format, temporary);
                var extra: std.ArrayList([]const u8) = .empty;
                if (std.mem.startsWith(u8, entry, "jni/")) try extra.append(allocator, "Java_");
                try extra.appendSlice(allocator, symbols.toolchainExports(format));
                try symbols.assertSharedNamesAllowing(format, names, entry, extra.items);
                try symbols.assertNoForeignNames(format, names, row.vendor, entry);
                markDescriptorMarkers(bytes, row, markers_seen);
                const dependencies = symbols.dependencies(init, allocator, format, temporary) catch |err| {
                    std.debug.print("dependency read failed for {s} in {s}: {s}.\n", .{ entry, row.form.id, @errorName(err) });
                    return err;
                };
                try checkDependencies(row, dependencies);
            },
            .static => {
                const names = try symbols.staticNames(init, allocator, format, temporary);
                try symbols.assertStaticNames(format, names, prefixes, entry, cxx);
                try symbols.requirePrefixes(format, names, prefixes, entry);
                markDescriptorMarkers(bytes, row, markers_seen);
            },
        }
    }
}

fn checkAppleSlice(init: std.process.Init, allocator: std.mem.Allocator, archive: []const u8, slice: manifest.AppleSlice, format: symbols.Format, prefixes: []const []const u8, row: Row, markers_seen: []bool) !void {
    _ = prefixes;
    const entry = try std.heap.page_allocator.print("stdk.xcframework/{s}/{s}", .{ slice.id, manifest.libraryEntry(slice) });
    defer std.heap.page_allocator.free(entry);
    const bytes = try extractEntry(init, archive, entry);
    defer std.heap.page_allocator.free(bytes);
    const archs = try symbols.machoArchs(allocator, bytes);
    if (archs.len != slice.arches.len) return error.wrong_apple_arch_count;
    for (slice.arches) |arch| {
        const expected = (manifest.sliceOf(@tagName(arch.arch)) orelse return error.unknown_arch).macho_cputype;
        var found = false;
        for (archs) |actual| if (actual == expected) {
            found = true;
        };
        if (!found) return error.wrong_apple_machine;
    }
    const temporary = try writeTemporary(init, allocator, entry, bytes);
    defer {
        allocator.free(temporary);
        std.Io.Dir.cwd().deleteFile(init.io, temporary) catch {};
    }
    const names = try symbols.sharedNames(init, allocator, format, temporary);
    try symbols.assertSharedNames(format, names, entry);
    try symbols.assertNoForeignNames(format, names, row.vendor, entry);
    markDescriptorMarkers(bytes, row, markers_seen);
    const dependencies = try symbols.dependencies(init, allocator, format, temporary);
    try checkDependencies(row, dependencies);
    try requireAppleBuildMetadata(init, entry, bytes, slice);
}

fn requireAppleBuildMetadata(init: std.process.Init, entry: []const u8, bytes: []const u8, slice: manifest.AppleSlice) !void {
    _ = entry;
    const temporary = try std.heap.page_allocator.print("zig-out/.package-{s}.dylib", .{slice.id});
    defer std.heap.page_allocator.free(temporary);
    defer std.Io.Dir.cwd().createDirPath(init.io, "zig-out") catch {};
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = temporary, .data = bytes });
    defer std.Io.Dir.cwd().deleteFile(init.io, temporary) catch {};
    const stdout = try run.output(init, &.{ "vtool", "-show-build", temporary });
    defer std.heap.page_allocator.free(stdout);
    const platform_text = try std.heap.page_allocator.print("platform {s}", .{slice.platform});
    defer std.heap.page_allocator.free(platform_text);
    const minimum_text = try std.heap.page_allocator.print("minos {s}", .{slice.minimum});
    defer std.heap.page_allocator.free(minimum_text);
    if (std.mem.find(u8, stdout, platform_text) == null or std.mem.find(u8, stdout, minimum_text) == null) return error.invalid_apple_library;
}

fn libraryKind(entry: []const u8) ?symbols.Kind {
    if (std.mem.endsWith(u8, entry, ".a") or std.mem.endsWith(u8, entry, ".lib")) return .static;
    if (std.mem.endsWith(u8, entry, ".so") or std.mem.endsWith(u8, entry, ".dylib") or std.mem.endsWith(u8, entry, ".dll")) return .shared;
    return null;
}

fn archOfEntry(form: manifest.Distribution, entry: []const u8) ?[]const u8 {
    _ = form;
    const roots = [_][]const u8{ "libstd/lib/", "libstd/bin/", "libstd/import/" };
    for (roots) |root| {
        if (!std.mem.startsWith(u8, entry, root)) continue;
        const rest = entry[root.len..];
        const slash = std.mem.findScalar(u8, rest, '/') orelse return null;
        return rest[0..slash];
    }
    for (manifest.android_abis) |abi| {
        if (std.mem.eql(u8, abi.zip_path, entry)) return @tagName(abi.slice.arch);
    }
    for (manifest.ohos_abis) |abi| {
        if (std.mem.find(u8, entry, abi.triple) != null) return @tagName(abi.slice.arch);
    }
    return null;
}

fn requireMachine(allocator: std.mem.Allocator, format: symbols.Format, kind: symbols.Kind, bytes: []const u8, arch: ?[]const u8) !void {
    const name = arch orelse return;
    const slice = manifest.sliceOf(name) orelse return error.unknown_arch;
    switch (format) {
        .elf => {
            const expected: u32 = slice.elf_machine;
            if (expected == 0) return;
            const machine = switch (kind) {
                .static => symbols.staticMachine(.elf, bytes) catch return error.invalid_static_machine,
                .shared => symbols.elfMachineOf(bytes) orelse return error.invalid_shared_machine,
            };
            if (machine != expected) return error.wrong_machine_type;
        },
        .macho => {
            const expected = slice.macho_cputype;
            if (expected == 0) return;
            switch (kind) {
                .static => {
                    const machine = symbols.staticMachine(.macho, bytes) catch return error.invalid_static_machine;
                    if (machine != expected) return error.wrong_machine_type;
                },
                .shared => {
                    const archs = symbols.machoArchs(allocator, bytes) catch return error.invalid_shared_machine;
                    for (archs) |actual| if (actual == expected) return;
                    return error.wrong_machine_type;
                },
            }
        },
        .coff => {
            const expected: u32 = slice.pe_machine;
            if (expected == 0) return;
            const machine = switch (kind) {
                .static => symbols.staticMachine(.coff, bytes) catch return error.invalid_static_machine,
                .shared => peMachine(bytes) orelse return error.invalid_shared_machine,
            };
            if (machine != expected) return error.wrong_machine_type;
        },
    }
}

fn peMachine(bytes: []const u8) ?u16 {
    if (bytes.len < 0x40 or !std.mem.eql(u8, bytes[0..2], "MZ")) return null;
    const header_at = std.mem.readInt(u32, bytes[0x3c..][0..4], .little);
    if (header_at + 6 > bytes.len or !std.mem.eql(u8, bytes[header_at..][0..4], "PE\x00\x00")) return null;
    return std.mem.readInt(u16, bytes[header_at + 4 ..][0..2], .little);
}

fn checkDependencies(row: Row, dependencies: []const []const u8) !void {
    const forbidden = [_][]const u8{ "homebrew", "/usr/local/opt", "/.zig-cache/", ".cache/zig", "zig-out/" };
    for (dependencies) |dependency| {
        for (forbidden) |needle| if (std.mem.find(u8, dependency, needle) != null) {
            std.debug.print("forbidden build path in {s}: {s}.\n", .{ row.form.id, dependency });
            return error.forbidden_dependency;
        };
    }
    if (std.mem.eql(u8, row.provider, "system")) {
        for (expectedSystemDependencies(row.form)) |expected| {
            var found = false;
            for (dependencies) |dependency| if (std.mem.find(u8, dependency, expected) != null) {
                found = true;
            };
            if (!found) {
                std.debug.print("system row {s} lacks dependency {s}.\n", .{ row.form.id, expected });
                return error.missing_system_dependency;
            }
        }
        return;
    }
    for (dependencies) |dependency| {
        const allowed = std.mem.startsWith(u8, dependency, "/usr/lib/") or
            std.mem.findScalar(u8, dependency, '/') == null or
            (dependency.len != 0 and dependency[0] == '@');
        if (!allowed) {
            std.debug.print("unexpected dependency in {s}: {s}.\n", .{ row.form.id, dependency });
            return error.unexpected_dependency;
        }
    }
}

fn writeTemporary(init: std.process.Init, allocator: std.mem.Allocator, tag: []const u8, bytes: []const u8) ![]u8 {
    const digest = std.hash.Wyhash.hash(0, tag);
    const path = try allocator.print("zig-out/.package-{x}.tmp", .{digest});
    try std.Io.Dir.cwd().createDirPath(init.io, "zig-out");
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = path, .data = bytes });
    return path;
}

fn requireNoticeMechanism(rows: []const Row) !void {
    for (rows) |row| {
        var groups: notice.Groups = .{};
        try noticeGroups(row, &groups);
        for (groups.slice()) |entry| {
            if (entry.notice.len == 0) return error.missing_notice_requirement;
        }
    }
}

fn noticeGroups(row: Row, groups: *notice.Groups) !void {
    for (row.closures) |library| {
        if (!groups.add(library)) return error.missing_notice_requirement;
    }
}

fn appendNoticeEntries(allocator: std.mem.Allocator, expected: *std.ArrayList([]const u8), row: Row) !void {
    if (row.closures.len == 0) return;
    const root = notice.artifactRoot(artifactFor(row.form.id));
    try expected.append(allocator, try allocator.print("{s}NOTICE", .{root}));
    var groups: notice.Groups = .{};
    try noticeGroups(row, &groups);
    for (groups.slice()) |entry| {
        try expected.append(allocator, try allocator.print("{s}NOTICE.{s}", .{ root, entry.group }));
    }
}

fn requireNoticeContent(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    archive: []const u8,
    row: Row,
    notices_dir: []const u8,
    project_notice: []const u8,
    checked: *usize,
) !void {
    if (row.closures.len == 0) return;
    const root = notice.artifactRoot(artifactFor(row.form.id));
    const expected_project = try readPath(init, allocator, project_notice);
    try requireArchiveFileEquals(init, archive, try allocator.print("{s}NOTICE", .{root}), expected_project, error.project_notice_mismatch);
    checked.* += 1;
    var groups: notice.Groups = .{};
    try noticeGroups(row, &groups);
    for (groups.slice()) |entry| {
        const notice_path = try std.Io.Dir.path.join(allocator, &.{ notices_dir, entry.notice });
        const expected_notice = try readPath(init, allocator, notice_path);
        try requireArchiveFileEquals(init, archive, try allocator.print("{s}NOTICE.{s}", .{ root, entry.group }), expected_notice, error.notice_mismatch);
        checked.* += 1;
    }
}

fn requireArchiveFileEquals(init: std.process.Init, archive: []const u8, name: []const u8, expected: []const u8, mismatch: anyerror) !void {
    const actual = extractEntry(init, archive, name) catch {
        std.debug.print("missing notice entry in {s}: {s}.\n", .{ archive, name });
        return error.missing_notice_entry;
    };
    defer std.heap.page_allocator.free(actual);
    if (!std.mem.eql(u8, actual, expected)) {
        std.debug.print("notice entry differs from the reviewed material in {s}: {s}.\n", .{ archive, name });
        return mismatch;
    }
}

fn checkHostLibrary(init: std.process.Init, allocator: std.mem.Allocator, path: []const u8) !void {
    const format: symbols.Format = switch (builtin.os.tag) {
        .macos => .macho,
        .windows => .coff,
        else => .elf,
    };
    const names = try symbols.sharedNames(init, allocator, format, path);
    try symbols.assertSharedNames(format, names, path);
}
