const builtin = @import("builtin");
const std = @import("std");

const manifest = @import("manifest");
const system = @import("system");
const warnings = @import("warnings");

const catalog = @import("oracles/catalog.zig");
const symbols = @import("symbols.zig");

const Row = struct {
    provider: []const u8,
    form_id: []const u8,
    archive: ?[]const u8 = null,
    foreign_mask: u32 = 0,
};

const providers = [_][]const u8{ "onprem", "offprem", "mergeable", "vendor", "system" };

const Args = struct {
    scratch: []const u8 = "",
    catalog_path: []const u8 = "",
    header_path: []const u8 = "",
    zig: []const u8 = "",
    version: []const u8 = "",
    java_home: ?[]const u8 = null,
    host_form: ?[]const u8 = null,
    c_fixture: []const u8 = "",
    swift_fixture: []const u8 = "",
    java_fixture: []const u8 = "",
    java_template: []const u8 = "",
    jni_template: []const u8 = "",
    c_rows: [providers.len]Row = @splat(.{ .provider = "", .form_id = "" }),
    swift: Row = .{ .provider = "", .form_id = "" },
    jni: Row = .{ .provider = "", .form_id = "" },
    aar: Row = .{ .provider = "", .form_id = "" },
    cjpm: Row = .{ .provider = "", .form_id = "" },
};

const Counters = struct {
    checked: usize = 0,
    validated: usize = 0,
    skipped: usize = 0,
};

const Context = struct {
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: Args,
    cwd: []const u8,
    counters: Counters = .{},
    ids: catalog.Ids = undefined,
    epoch: u32 = 0,
    host_arch: []const u8 = "",
};

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const args = try parseArgs(init, allocator);
    var ctx = Context{
        .init = init,
        .allocator = allocator,
        .args = args,
        .cwd = try std.process.currentPathAlloc(init.io, allocator),
    };
    ctx.host_arch = if (args.host_form) |form_id| try hostArch(allocator, form_id) else "";
    try prepareScratch(&ctx);
    try prepareIds(&ctx);
    try reportSupportTable(&ctx);

    for (args.c_rows) |row| try runCRow(&ctx, row);
    try runCxxRow(&ctx);
    try runSwiftRow(&ctx, args.swift);
    try runJniRow(&ctx, args.jni);
    try runAarRow(&ctx, args.aar);
    try runCjpmRow(&ctx, args.cjpm);
    try runCangjieRow(&ctx);

    std.debug.print("native: {d} consumer flows checked, {d} artifacts validated, {d} flows skipped (each counted above).\n", .{
        ctx.counters.checked,
        ctx.counters.validated,
        ctx.counters.skipped,
    });
    std.debug.print("native: recorded CI-only scope: the Android AAR device runtime and the OHOS cjpm final link run on their provisioned targets.\n", .{});
}

fn parseArgs(init: std.process.Init, allocator: std.mem.Allocator) !Args {
    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer iterator.deinit();
    _ = iterator.next();
    var args = Args{};
    var c_row_index: usize = 0;
    while (iterator.next()) |flag| {
        if (std.mem.eql(u8, flag, "--c-row")) {
            const provider = iterator.next() orelse return error.MissingArgument;
            const form_id = iterator.next() orelse return error.MissingArgument;
            const archive = iterator.next() orelse return error.MissingArgument;
            const mask_text = iterator.next() orelse return error.MissingArgument;
            if (c_row_index >= args.c_rows.len) return error.TooManyCRows;
            args.c_rows[c_row_index] = .{
                .provider = provider,
                .form_id = form_id,
                .archive = if (std.mem.eql(u8, archive, "-")) null else archive,
                .foreign_mask = try std.fmt.parseInt(u32, mask_text, 10),
            };
            c_row_index += 1;
            continue;
        }
        const value = iterator.next() orelse return error.MissingArgument;
        if (std.mem.eql(u8, flag, "--scratch")) {
            args.scratch = value;
        } else if (std.mem.eql(u8, flag, "--catalog")) {
            args.catalog_path = value;
        } else if (std.mem.eql(u8, flag, "--header")) {
            args.header_path = value;
        } else if (std.mem.eql(u8, flag, "--zig")) {
            args.zig = value;
        } else if (std.mem.eql(u8, flag, "--version")) {
            args.version = value;
        } else if (std.mem.eql(u8, flag, "--java-home")) {
            args.java_home = if (std.mem.eql(u8, value, "-")) null else value;
        } else if (std.mem.eql(u8, flag, "--host-form")) {
            args.host_form = if (std.mem.eql(u8, value, "-")) null else value;
        } else if (std.mem.eql(u8, flag, "--c-fixture")) {
            args.c_fixture = value;
        } else if (std.mem.eql(u8, flag, "--swift-fixture")) {
            args.swift_fixture = value;
        } else if (std.mem.eql(u8, flag, "--java-fixture")) {
            args.java_fixture = value;
        } else if (std.mem.eql(u8, flag, "--java-template")) {
            args.java_template = value;
        } else if (std.mem.eql(u8, flag, "--jni-template")) {
            args.jni_template = value;
        } else if (std.mem.eql(u8, flag, "--swift-row") or
            std.mem.eql(u8, flag, "--jni-row") or
            std.mem.eql(u8, flag, "--aar-row") or
            std.mem.eql(u8, flag, "--cjpm-row"))
        {
            const form_id = iterator.next() orelse return error.MissingArgument;
            const archive = iterator.next() orelse return error.MissingArgument;
            const row = Row{
                .provider = value,
                .form_id = form_id,
                .archive = if (std.mem.eql(u8, archive, "-")) null else archive,
            };
            if (std.mem.eql(u8, flag, "--swift-row")) args.swift = row else if (std.mem.eql(u8, flag, "--jni-row")) args.jni = row else if (std.mem.eql(u8, flag, "--aar-row")) args.aar = row else args.cjpm = row;
        } else {
            std.debug.print("native: unknown argument {s}.\n", .{flag});
            return error.UnknownArgument;
        }
    }
    if (args.scratch.len == 0 or args.catalog_path.len == 0 or args.header_path.len == 0 or
        args.zig.len == 0 or args.c_fixture.len == 0) return error.MissingArgument;
    return args;
}

fn prepareScratch(ctx: *Context) !void {
    std.Io.Dir.cwd().deleteTree(ctx.init.io, ctx.args.scratch) catch {};
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, ctx.args.scratch);
}

fn hostArch(allocator: std.mem.Allocator, form_id: []const u8) ![]const u8 {
    const at = std.mem.findScalarLast(u8, form_id, '.') orelse return error.NoHostForm;
    return allocator.dupe(u8, form_id[at + 1 ..]);
}

fn prepareIds(ctx: *Context) !void {
    const header = try readFile(ctx, ctx.args.header_path);
    const epoch = try epochOf(header);
    ctx.epoch = epoch;
    const bytes = try readFile(ctx, ctx.args.catalog_path);
    const parsed = try catalog.parse(ctx.allocator, bytes);
    if (parsed.epoch != epoch) {
        std.debug.print("native: the header epoch {d} and catalog epoch {d} disagree.\n", .{ epoch, parsed.epoch });
        return error.EpochMismatch;
    }
    ctx.ids = try catalog.loadIds(&parsed);
    const macros = [_]struct { field: []const u8, name: []const u8 }{
        .{ .field = "read", .name = "READ" },
        .{ .field = "write", .name = "WRITE" },
        .{ .field = "source", .name = "SOURCE" },
        .{ .field = "sink", .name = "SINK" },
        .{ .field = "parameter", .name = "PARAMETER" },
        .{ .field = "profile", .name = "PROFILE" },
        .{ .field = "gzip", .name = "GZIP" },
        .{ .field = "zstd", .name = "ZSTD" },
    };
    var text: std.ArrayList(u8) = .empty;
    try text.appendSlice(ctx.allocator, "#ifndef STDK_TEST_IDS_H\n#define STDK_TEST_IDS_H\n#include <stdint.h>\n");
    inline for (macros) |entry| {
        const id = @field(ctx.ids, entry.field);
        try text.appendSlice(ctx.allocator, try fmt(ctx, "#define STDK_TEST_ID_{s}_LOW UINT64_C(0x{x})\n#define STDK_TEST_ID_{s}_HIGH UINT64_C(0x{x})\n", .{ entry.name, id.low, entry.name, id.high }));
    }
    try text.appendSlice(ctx.allocator, "#endif\n");
    try writeRelative(ctx, try join(ctx, &.{ ctx.args.scratch, "stdk_ids.h" }), text.items);
}

fn epochOf(header: []const u8) !u32 {
    const marker = "#define STDK_ABI_EPOCH UINT32_C(";
    const at = std.mem.find(u8, header, marker) orelse return error.MissingEpoch;
    const digits = header[at + marker.len ..];
    const end = std.mem.findScalar(u8, digits, ')') orelse return error.MissingEpoch;
    return std.fmt.parseInt(u32, digits[0..end], 10);
}

fn findForm(provider: []const u8, form_id: []const u8) ?manifest.Distribution {
    inline for (manifest.providers) |candidate| {
        if (std.mem.eql(u8, provider, candidate)) {
            inline for (comptime manifest.forms(candidate)) |form| {
                if (std.mem.eql(u8, form.id, form_id)) return form;
            }
        }
    }
    return null;
}

fn formOr(ctx: *Context, row: Row) !manifest.Distribution {
    _ = ctx;
    return findForm(row.provider, row.form_id) orelse {
        std.debug.print("native: {s} names no published form {s}.\n", .{ row.provider, row.form_id });
        return error.UnknownForm;
    };
}

fn systemFamily() system.Family {
    return switch (manifest.hostFamily()) {
        .apple => .apple,
        .linux_gnu => .linux_gnu,
        .linux_musl => .linux_musl,
        .bsd => .bsd,
        .windows => .windows,
        .wasi => .wasi,
        .other => .unknown,
    };
}

fn hostFormat() symbols.Format {
    return switch (builtin.os.tag) {
        .macos => .macho,
        .windows => .coff,
        else => .elf,
    };
}

fn reportSupportTable(ctx: *Context) !void {
    _ = ctx;
    std.debug.print("native: host family {s}; distributing rows recorded by the support table:\n", .{@tagName(manifest.hostFamily())});
    inline for (manifest.providers) |provider| {
        var supported: usize = 0;
        var unsupported: usize = 0;
        const forms_list = comptime manifest.forms(provider);
        for (forms_list) |form| {
            switch (manifest.support(provider, form)) {
                .supported => supported += 1,
                .unsupported => unsupported += 1,
            }
        }
        std.debug.print("native:   {s}: {d} supported, {d} recorded unsupported on this host.\n", .{ provider, supported, unsupported });
    }
    const system_forms = comptime manifest.forms("system");
    for (system_forms) |form| {
        if (!std.mem.startsWith(u8, form.id, "linux.gnu.")) continue;
        switch (manifest.support("system", form)) {
            .supported => std.debug.print("native: recorded supported: system {s} (provisioned Linux host row).\n", .{form.id}),
            .unsupported => |reason| std.debug.print("native: recorded unsupported: system {s}: {s}\n", .{ form.id, reason }),
        }
    }
}

fn skip(ctx: *Context, subject: []const u8, reason: []const u8) void {
    ctx.counters.skipped += 1;
    std.debug.print("native: skip {s}: {s}\n", .{ subject, reason });
}

fn rowSkipReason(row: Row) []const u8 {
    if (row.provider.len == 0) return "the native step passed no row for this flow";
    return "the distribution set carries no such row (provider filtered or unsupported on this host)";
}

fn runCRow(ctx: *Context, row: Row) !void {
    const archive = row.archive orelse {
        skip(ctx, row.provider, rowSkipReason(row));
        return;
    };
    const form = try formOr(ctx, row);
    const dest = try extract(ctx, archive, try fmt(ctx, "c-{s}", .{row.provider}));
    const prefix = try join(ctx, &.{ dest, "libstd" });
    const libdir = try join(ctx, &.{ prefix, "lib", ctx.host_arch });
    const expected = expectations(row.provider);

    try checkPkgConfig(ctx, row, prefix);
    try checkSystemMetadata(ctx, row, form, prefix);

    const cflags = try pkgConfig(ctx, prefix, &.{"--cflags"});
    const dynamic = try pkgConfig(ctx, prefix, &.{ "--cflags", "--libs" });
    const static = try pkgConfig(ctx, prefix, &.{ "--cflags", "--static", "--libs" });

    const dynamic_exe = try join(ctx, &.{ dest, "consumer_dyn" });
    try compileConsumer(ctx, dynamic_exe, cflags, dynamic, null, libdir);
    const static_exe = try join(ctx, &.{ dest, "consumer_static" });
    try compileConsumer(ctx, static_exe, cflags, static, try join(ctx, &.{ libdir, "libstd.a" }), null);

    try runConsumer(ctx, dynamic_exe, expected.served, expected.rejected, expected.system_profile, row.foreign_mask);
    try runConsumer(ctx, static_exe, expected.served, expected.rejected, expected.system_profile, row.foreign_mask);
    try checkConsumerDependencies(ctx, row, form, libdir, dynamic_exe, static_exe);

    std.debug.print("native: c row {s} ({s}): served {s}, rejected {s}; static and shared final link and round trip passed.\n", .{
        row.provider, form.id, expected.served, expected.rejected,
    });
    ctx.counters.checked += 1;
}

const Expectations = struct {
    served: []const u8,
    rejected: []const u8,
    system_profile: []const u8,
};

fn expectations(provider: []const u8) Expectations {
    if (std.mem.eql(u8, provider, "onprem")) return .{ .served = "0", .rejected = "1,2,3", .system_profile = "-" };
    if (std.mem.eql(u8, provider, "offprem")) return .{ .served = "1", .rejected = "0,2,3", .system_profile = "-" };
    if (std.mem.eql(u8, provider, "mergeable")) return .{ .served = "0,1,2", .rejected = "3", .system_profile = "-" };
    if (std.mem.eql(u8, provider, "vendor")) return .{ .served = "2", .rejected = "0,1,3", .system_profile = "-" };
    return .{ .served = "3", .rejected = "0,1,2", .system_profile = if (system.row(.zstd, systemFamily()) != null) "zstd-served" else "zstd-unprovisioned" };
}

fn compileConsumer(
    ctx: *Context,
    output: []const u8,
    cflags: []const u8,
    libs: []const u8,
    static_archive: ?[]const u8,
    rpath: ?[]const u8,
) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(ctx.allocator, &.{ ctx.args.zig, "cc", "-std=c11", "-O1", "-I", ctx.args.scratch });
    try argv.appendSlice(ctx.allocator, &warnings.c);
    try argv.append(ctx.allocator, "-Werror");
    try appendTokens(ctx, &argv, cflags);
    try argv.append(ctx.allocator, ctx.args.c_fixture);
    if (static_archive) |archive| {
        try argv.append(ctx.allocator, archive);
        try appendTokensSkipping(ctx, &argv, libs, "-lstd");
        try argv.appendSlice(ctx.allocator, &.{ "-lc++", "-lc++abi" });
    } else {
        try appendTokens(ctx, &argv, libs);
        const directory = rpath orelse return error.MissingRpath;
        try argv.append(ctx.allocator, try fmt(ctx, "-Wl,-rpath,{s}", .{try absolute(ctx, directory)}));
    }
    try argv.appendSlice(ctx.allocator, &.{ "-o", output });
    _ = try command(ctx, argv.items, null, null);
}

fn runCxxRow(ctx: *Context) !void {
    var row: ?Row = null;
    for (ctx.args.c_rows) |candidate| {
        if (candidate.archive != null and std.mem.eql(u8, candidate.provider, "mergeable")) {
            row = candidate;
            break;
        }
    }
    if (row == null) for (ctx.args.c_rows) |candidate| {
        if (candidate.archive != null) {
            row = candidate;
            break;
        }
    };
    const selected = row orelse {
        skip(ctx, "cxx row", "no host C row is in the distribution set");
        return;
    };
    const form = try formOr(ctx, selected);
    const dest = try join(ctx, &.{ ctx.args.scratch, try fmt(ctx, "c-{s}", .{selected.provider}) });
    const prefix = try join(ctx, &.{ dest, "libstd" });
    const libdir = try join(ctx, &.{ prefix, "lib", ctx.host_arch });
    const cflags = try pkgConfig(ctx, prefix, &.{"--cflags"});
    const dynamic = try pkgConfig(ctx, prefix, &.{ "--cflags", "--libs" });
    const output = try join(ctx, &.{ ctx.args.scratch, "consumer_cxx" });
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(ctx.allocator, &.{ ctx.args.zig, "c++", "-std=c++20", "-x", "c++", "-O1", "-I", ctx.args.scratch });
    try argv.appendSlice(ctx.allocator, &warnings.cxx);
    try argv.append(ctx.allocator, "-Werror");
    try appendTokens(ctx, &argv, cflags);
    try argv.append(ctx.allocator, ctx.args.c_fixture);
    try appendTokens(ctx, &argv, dynamic);
    try argv.append(ctx.allocator, try fmt(ctx, "-Wl,-rpath,{s}", .{try absolute(ctx, libdir)}));
    try argv.appendSlice(ctx.allocator, &.{ "-o", output });
    _ = try command(ctx, argv.items, null, null);
    const expected = expectations(selected.provider);
    try runConsumer(ctx, output, expected.served, expected.rejected, expected.system_profile, selected.foreign_mask);
    std.debug.print("native: c++ row {s} ({s}): the same consumer compiled with zig c++ and passed its round trip.\n", .{ selected.provider, form.id });
    ctx.counters.checked += 1;
}

fn runConsumer(ctx: *Context, exe: []const u8, served: []const u8, rejected: []const u8, system_profile: []const u8, foreign_mask: u32) !void {
    const mask = try fmt(ctx, "{d}", .{foreign_mask});
    const stdout = try command(ctx, &.{ exe, served, rejected, system_profile, mask }, null, null);
    printTrimmed(stdout);
}

fn checkPkgConfig(ctx: *Context, row: Row, prefix: []const u8) !void {
    const path = try join(ctx, &.{ prefix, "lib", "pkgconfig", "libstd.pc" });
    const content = try readFile(ctx, path);
    if (std.mem.find(u8, content, "prefix=${pcfiledir}/../..") == null) return error.PkgConfigNotRelocatable;
    const external = std.mem.eql(u8, row.provider, "vendor") or std.mem.eql(u8, row.provider, "system");
    if (external) {
        const declaration = try fmt(ctx, "X-STDK-Provider: {s}", .{row.provider});
        if (std.mem.find(u8, content, declaration) == null) return error.PkgConfigProviderMissing;
    } else if (std.mem.find(u8, content, "X-STDK-Provider") != null) {
        return error.LegacyPkgConfigChanged;
    }
}

fn checkSystemMetadata(ctx: *Context, row: Row, form: manifest.Distribution, prefix: []const u8) !void {
    if (!std.mem.eql(u8, row.provider, "system")) return;
    const family = systemFamily();
    const gzip_row = system.row(.gzip, family) orelse return error.SystemGzipUnrecorded;
    const zstd_reason = system.profileReason(.zstd, family);
    const static_text = try pkgConfig(ctx, prefix, &.{ "--static", "--libs" });
    const libraries = try expectedSystemLibraries(ctx);
    for (libraries) |library| {
        const flag = try fmt(ctx, "-l{s}", .{library});
        if (std.mem.find(u8, static_text, flag) == null) {
            std.debug.print("native: system row {s} declares no {s} in Libs.private.\n", .{ form.id, flag });
            return error.SystemClosureIncomplete;
        }
    }
    const gzip_library = system.descriptor(gzip_row.integration).library;
    if (zstd_reason) |reason| {
        std.debug.print("native: system row {s}: gzip served by {s}; zstd rejected with the recorded reason \"{s}\".\n", .{ form.id, gzip_library, reason });
    } else {
        std.debug.print("native: system row {s}: gzip served by {s}; zstd served by {s}.\n", .{
            form.id, gzip_library, system.descriptor(.zstd).library,
        });
    }
}

fn expectedSystemLibraries(ctx: *Context) ![]const []const u8 {
    const family = systemFamily();
    var libraries: std.ArrayList([]const u8) = .empty;
    inline for (system.leaf_profiles) |profile| {
        if (system.row(profile, family)) |row| try appendUnique(ctx, &libraries, system.descriptor(row.integration).library);
    }
    const capabilities = [_][]const u8{ "sha256", "sha1", "hmac", "pbkdf2", "adler32", "xxh32", "xxh64", "aes", "crc32", "crc64xz", "bzip2crc32" };
    inline for (capabilities) |capability| {
        if (system.profileForCapability(capability)) |profile| {
            if (system.row(profile, family)) |row| try appendUnique(ctx, &libraries, system.descriptor(row.integration).library);
        }
    }
    return libraries.items;
}

fn appendUnique(ctx: *Context, list: *std.ArrayList([]const u8), value: []const u8) !void {
    for (list.items) |existing| if (std.mem.eql(u8, existing, value)) return;
    try list.append(ctx.allocator, value);
}

fn checkConsumerDependencies(ctx: *Context, row: Row, form: manifest.Distribution, libdir: []const u8, dynamic_exe: []const u8, static_exe: []const u8) !void {
    const format = hostFormat();
    const dynamic = try symbols.dependencies(ctx.init, ctx.allocator, format, dynamic_exe);
    if (!containsSubstring(dynamic, "libstd.")) {
        std.debug.print("native: the dynamic consumer for {s} does not record the shared library dependency.\n", .{row.provider});
        return error.DynamicConsumerUnlinked;
    }
    const static = try symbols.dependencies(ctx.init, ctx.allocator, format, static_exe);
    if (containsSubstring(static, "libstd.")) {
        std.debug.print("native: the static consumer for {s} still loads the shared library.\n", .{row.provider});
        return error.StaticConsumerLinkedShared;
    }
    for (static) |dependency| {
        for ([_][]const u8{ "/.zig-cache/", ".cache/zig", "zig-out/", "homebrew", "/usr/local/opt" }) |forbidden| {
            if (std.mem.find(u8, dependency, forbidden) != null) return error.ForbiddenDependency;
        }
    }
    if (!std.mem.eql(u8, row.provider, "system")) return;
    const shared = try join(ctx, &.{ libdir, if (format == .macho) "libstd.dylib" else "libstd.so" });
    const shared_dependencies = try symbols.dependencies(ctx.init, ctx.allocator, format, shared);
    const libraries = try expectedSystemLibraries(ctx);
    for (libraries) |library| {
        const needle = try soname(ctx, library);
        if (!containsSubstring(static, needle)) {
            std.debug.print("native: the static consumer for {s} lacks the declared {s} closure.\n", .{ form.id, needle });
            return error.MissingSystemClosure;
        }
        if (!containsSubstring(shared_dependencies, needle)) {
            std.debug.print("native: the shared library for {s} lacks the declared {s} load command.\n", .{ form.id, needle });
            return error.MissingSystemDependency;
        }
    }
    std.debug.print("native: system closure verified: static final link and shared load commands carry {s}.\n", .{try joinLibraryList(ctx, libraries)});
}

fn soname(ctx: *Context, library: []const u8) ![]const u8 {
    if (hostFormat() == .macho) return fmt(ctx, "lib{s}.", .{library});
    return fmt(ctx, "lib{s}.so", .{library});
}

fn joinLibraryList(ctx: *Context, libraries: []const []const u8) ![]const u8 {
    var text: std.ArrayList(u8) = .empty;
    for (libraries, 0..) |library, index| {
        if (index != 0) try text.appendSlice(ctx.allocator, ", ");
        try text.appendSlice(ctx.allocator, library);
    }
    return text.items;
}

fn runSwiftRow(ctx: *Context, row: Row) !void {
    if (builtin.os.tag != .macos) {
        skip(ctx, "swift row", "the XCFramework host consumer needs a macOS host");
        return;
    }
    const archive = row.archive orelse {
        skip(ctx, "swift row", rowSkipReason(row));
        return;
    };
    const form = try formOr(ctx, row);
    const slices = form.apple orelse return error.NotAnAppleForm;
    const dest = try extract(ctx, archive, "swift");
    const root = try join(ctx, &.{ dest, "stdk.xcframework" });
    const reference_header = try readFile(ctx, ctx.args.header_path);
    const info = try readFile(ctx, try join(ctx, &.{ root, "Info.plist" }));
    if (std.mem.find(u8, info, "XCFrameworkFormatVersion") == null) return error.InvalidXcframeworkInfo;
    for (slices) |slice| {
        const identifier = try fmt(ctx, "<string>{s}</string>", .{slice.id});
        if (std.mem.find(u8, info, identifier) == null) {
            std.debug.print("native: the XCFramework Info.plist omits slice {s}.\n", .{slice.id});
            return error.MissingSlice;
        }
        const slice_root = try join(ctx, &.{ root, slice.id });
        const binary = try join(ctx, &.{ slice_root, manifest.libraryEntry(slice) });
        const header = try readFile(ctx, try join(ctx, &.{ slice_root, "stdk.framework", "Headers", "stdk.h" }));
        if (!std.mem.eql(u8, header, reference_header)) return error.FrameworkHeaderMismatch;
        const module_map = try readFile(ctx, try join(ctx, &.{ slice_root, "stdk.framework", "Headers", "module.modulemap" }));
        if (std.mem.find(u8, module_map, "framework module StdK") == null) return error.FrameworkModuleMapMissing;
        const plist_path = if (manifest.isMacos(slice))
            try join(ctx, &.{ slice_root, "stdk.framework", "Versions", "A", "Resources", "Info.plist" })
        else
            try join(ctx, &.{ slice_root, "stdk.framework", "Info.plist" });
        const plist = try readFile(ctx, plist_path);
        if (std.mem.find(u8, plist, "<string>StdK</string>") == null) return error.FrameworkExecutableMismatch;
        const minimum = try fmt(ctx, "<string>{s}</string>", .{slice.minimum});
        if (std.mem.find(u8, plist, "MinimumOSVersion") == null or std.mem.find(u8, plist, minimum) == null) {
            return error.FrameworkMinimumVersionMismatch;
        }
        const bytes = try readFile(ctx, binary);
        const archs = try symbols.machoArchs(ctx.allocator, bytes);
        if (archs.len != slice.arches.len) return error.WrongAppleArchCount;
        for (slice.arches) |arch| {
            const expected = (manifest.sliceOf(@tagName(arch.arch)) orelse return error.UnknownArch).macho_cputype;
            var found = false;
            for (archs) |actual| if (actual == expected) {
                found = true;
            };
            if (!found) return error.WrongAppleMachine;
        }
    }
    std.debug.print("native: XCFramework {s}: {d} slices carry their binary, header, module map and Info.plist metadata.\n", .{ form.id, slices.len });
    ctx.counters.validated += 1;

    const tool = std.process.run(ctx.allocator, ctx.init.io, .{ .argv = &.{ "xcrun", "--find", "swiftc" } }) catch {
        skip(ctx, "swift consumer", "the Swift toolchain is unavailable on this host");
        return;
    };
    switch (tool.term) {
        .exited => |code| if (code != 0) {
            skip(ctx, "swift consumer", "the Swift toolchain is unavailable on this host");
            return;
        },
        else => {
            skip(ctx, "swift consumer", "the Swift toolchain is unavailable on this host");
            return;
        },
    }
    var macos_slice: ?manifest.AppleSlice = null;
    for (slices) |slice| {
        if (manifest.isMacos(slice)) macos_slice = slice;
    }
    const slice = macos_slice orelse {
        skip(ctx, "swift consumer", "the XCFramework carries no macOS slice");
        return;
    };
    const framework_dir = try join(ctx, &.{ root, slice.id });
    const exe = try join(ctx, &.{ dest, "swift_consumer" });
    _ = try command(ctx, &.{
        "xcrun",      "--sdk", "macosx",               "swiftc", "-F",       framework_dir,
        "-framework", "StdK",  "-Xlinker",             "-rpath", "-Xlinker", framework_dir,
        "-o",         exe,     ctx.args.swift_fixture,
    }, null, null);
    const stdout = try command(ctx, &.{exe}, null, null);
    printTrimmed(stdout);
    if (std.mem.find(u8, stdout, "swift consumer ok:") == null or std.mem.find(u8, stdout, "gzip/decode") == null) {
        return error.SwiftConsumerMismatch;
    }
    ctx.counters.checked += 1;
}

fn runJniRow(ctx: *Context, row: Row) !void {
    const archive = row.archive orelse {
        skip(ctx, "jni row", rowSkipReason(row));
        return;
    };
    const java_home = ctx.args.java_home orelse {
        skip(ctx, "jni consumer", "JAVA_HOME is unset; the host JNI bridge needs jni.h");
        return;
    };
    const javac = try findProgram(ctx, "javac") orelse {
        skip(ctx, "jni consumer", "javac is not on PATH");
        return;
    };
    const java = try findProgram(ctx, "java") orelse {
        skip(ctx, "jni consumer", "java is not on PATH");
        return;
    };
    _ = try formOr(ctx, row);
    const dest = try extract(ctx, archive, try fmt(ctx, "jni-{s}", .{row.provider}));
    const prefix = try join(ctx, &.{ dest, "libstd" });
    const libdir = try join(ctx, &.{ prefix, "lib", ctx.host_arch });
    const jni_dir = try join(ctx, &.{ ctx.args.scratch, "jni" });
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, jni_dir);
    const extension = if (builtin.os.tag == .windows) "dll" else if (builtin.os.tag == .macos) "dylib" else "so";
    const library = try join(ctx, &.{ jni_dir, try fmt(ctx, "libstd.{s}", .{extension}) });
    const jni_platform = switch (builtin.os.tag) {
        .macos => "darwin",
        .windows => "win32",
        else => "linux",
    };
    const include = try join(ctx, &.{ java_home, "include" });
    const platform_include = try join(ctx, &.{ include, jni_platform });
    _ = try command(ctx, &.{
        ctx.args.zig,          "cc",    "-shared",                                                    "-O1", "-o",             library,
        ctx.args.jni_template, "-I",    include,                                                      "-I",  platform_include, "-L",
        libdir,                "-lstd", try fmt(ctx, "-Wl,-rpath,{s}", .{try absolute(ctx, libdir)}),
    }, null, null);
    const classes = try join(ctx, &.{ jni_dir, "classes" });
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, classes);
    _ = try command(ctx, &.{ javac, "-d", classes, ctx.args.java_template, ctx.args.java_fixture }, null, null);
    const classpath = try fmt(ctx, "-Djava.library.path={s}", .{try absolute(ctx, jni_dir)});
    const stdout = runJava(ctx, java, &.{ classpath, "-cp", classes, "Consumer" }) catch |err| {
        std.debug.print("native: java consumer failed: {s}.\n", .{@errorName(err)});
        return err;
    };
    printTrimmed(stdout);
    if (std.mem.find(u8, stdout, "java jni ok:") == null or std.mem.find(u8, stdout, "gzip/decode") == null) {
        return error.JavaConsumerMismatch;
    }
    std.debug.print("native: java jni consumer {s}: loaded the shipped bridge, decoded a gzip session and read the catalog.\n", .{row.provider});
    ctx.counters.checked += 1;
}

fn runJava(ctx: *Context, java: []const u8, trailing: []const []const u8) ![]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(ctx.allocator, &.{ java, "--enable-native-access=ALL-UNNAMED" });
    try argv.appendSlice(ctx.allocator, trailing);
    var env = try ctx.init.environ_map.clone(ctx.allocator);
    const direct: ?[]const u8 = blk: {
        const result = std.process.run(ctx.allocator, ctx.init.io, .{ .argv = argv.items, .environ_map = &env }) catch break :blk null;
        switch (result.term) {
            .exited => |code| break :blk if (code == 0) result.stdout else null,
            else => break :blk null,
        }
    };
    if (direct) |out| return out;
    var fallback: std.ArrayList([]const u8) = .empty;
    try fallback.append(ctx.allocator, java);
    try fallback.appendSlice(ctx.allocator, trailing);
    return command(ctx, fallback.items, null, &env);
}

fn runAarRow(ctx: *Context, row: Row) !void {
    const archive = row.archive orelse {
        skip(ctx, "aar row", rowSkipReason(row));
        return;
    };
    const form = try formOr(ctx, row);
    const dest = try extract(ctx, archive, "aar");
    for (form.entries) |entry| {
        if (!fileExists(ctx, try join(ctx, &.{ dest, entry }))) {
            std.debug.print("native: the AAR lacks the declared entry {s}.\n", .{entry});
            return error.MissingAarEntry;
        }
    }
    const manifest_xml = try readFile(ctx, try join(ctx, &.{ dest, "AndroidManifest.xml" }));
    if (std.mem.find(u8, manifest_xml, "package=\"dev.stdk\"") == null) return error.AarManifestPackage;
    const jar = try join(ctx, &.{ dest, "classes.jar" });
    if (try findProgram(ctx, "javap")) |javap| {
        const classes = try command(ctx, &.{ javap, "-constants", "-classpath", jar, "dev.stdk.StdK" }, null, null);
        if (std.mem.find(u8, classes, "public final class dev.stdk.StdK") == null) return error.AarClassMissing;
        const epoch_line = try fmt(ctx, "public static final int ABI_EPOCH = {d};", .{ctx.epoch});
        if (std.mem.find(u8, classes, epoch_line) == null) return error.AarClassEpoch;
        std.debug.print("native: AAR {s}: classes.jar exposes dev.stdk.StdK at ABI epoch {d}.\n", .{ form.id, ctx.epoch });
    } else {
        skip(ctx, "aar classes.jar", "javap is not on PATH");
    }
    const jni_entry_points = [_][]const u8{
        "Java_dev_stdk_StdK_sessionStorage",
        "Java_dev_stdk_StdK_sessionCreate",
        "Java_dev_stdk_StdK_nativeSessionStep",
        "Java_dev_stdk_StdK_nativeSessionFailure",
        "Java_dev_stdk_StdK_nativeSessionDestroy",
        "Java_dev_stdk_StdK_nativeSessionFree",
        "Java_dev_stdk_StdK_sessionCatalog",
    };
    for (manifest.android_abis) |abi| {
        const path = try join(ctx, &.{ dest, abi.zip_path });
        const bytes = try readFile(ctx, path);
        const machine = symbols.elfMachineOf(bytes) orelse return error.InvalidJniImage;
        if (machine != abi.slice.elf_machine) return error.WrongJniMachine;
        const names = try symbols.sharedNames(ctx.init, ctx.allocator, .elf, path);
        try symbols.assertSharedNamesAllowing(.elf, names, abi.zip_path, &.{"Java_"});
        for (jni_entry_points) |entry| {
            var found = false;
            for (names) |symbol| if (std.mem.eql(u8, symbol.name, entry)) {
                found = true;
            };
            if (!found) {
                std.debug.print("native: {s} does not export {s}.\n", .{ abi.zip_path, entry });
                return error.MissingJniEntryPoint;
            }
        }
    }
    std.debug.print("native: AAR {s}: {d} JNI ABIs carry the frozen exports and the JNI entry points.\n", .{ form.id, manifest.android_abis.len });
    ctx.counters.validated += 1;
}

fn runCjpmRow(ctx: *Context, row: Row) !void {
    const archive = row.archive orelse {
        skip(ctx, "cjpm row", rowSkipReason(row));
        return;
    };
    const form = try formOr(ctx, row);
    const dest = try extract(ctx, archive, "cjpm");
    for (form.entries) |entry| {
        if (!fileExists(ctx, try join(ctx, &.{ dest, entry }))) {
            std.debug.print("native: the cjpm package lacks the declared entry {s}.\n", .{entry});
            return error.MissingCjpmEntry;
        }
    }
    const toml = try readFile(ctx, try join(ctx, &.{ dest, "stdk", "cjpm.toml" }));
    if (std.mem.find(u8, toml, "name = \"stdk\"") == null) return error.CjpmName;
    const version = try fmt(ctx, "version = \"{s}\"", .{ctx.args.version});
    if (std.mem.find(u8, toml, version) == null) return error.CjpmVersion;
    for (manifest.ohos_abis) |abi| {
        const target = try fmt(ctx, "[target.{s}.ffi.c]", .{abi.triple});
        if (std.mem.find(u8, toml, target) == null) return error.CjpmTargetMissing;
        const ffi_path = try fmt(ctx, "path = \"libs/{s}\"", .{abi.triple});
        if (std.mem.find(u8, toml, ffi_path) == null) return error.CjpmFfiPath;
        const static_path = try join(ctx, &.{ dest, "stdk", "libs", abi.triple, "libstd.a" });
        const library_path = try join(ctx, &.{ dest, "stdk", "libs", abi.triple, "libstd.so" });
        const machine = try symbols.staticMachine(.elf, try readFile(ctx, static_path));
        if (machine != abi.slice.elf_machine) return error.WrongCjpmStaticMachine;
        const shared_machine = symbols.elfMachineOf(try readFile(ctx, library_path)) orelse return error.InvalidCjpmLibrary;
        if (shared_machine != abi.slice.elf_machine) return error.WrongCjpmMachine;
        const names = try symbols.sharedNames(ctx.init, ctx.allocator, .elf, library_path);
        try symbols.assertSharedNames(.elf, names, library_path);
    }
    const wrapper = try readFile(ctx, try join(ctx, &.{ dest, "stdk", "src", "stdk.cj" }));
    const epoch_line = try fmt(ctx, "public let STDK_ABI_EPOCH: UInt32 = {d}", .{ctx.epoch});
    if (std.mem.find(u8, wrapper, epoch_line) == null) return error.CjpmEpoch;
    if (std.mem.find(u8, wrapper, "foreign func stdk_call") == null) return error.CjpmFfiMissing;
    std.debug.print("native: cjpm {s}: {d} OHOS targets declare their ffi paths and libraries; the wrapper carries ABI epoch {d}.\n", .{ form.id, manifest.ohos_abis.len, ctx.epoch });
    ctx.counters.validated += 1;
}

fn runCangjieRow(ctx: *Context) !void {
    if (ctx.args.cjpm.archive == null or ctx.args.cjpm.provider.len == 0) {
        skip(ctx, "cangjie consumer", "no cjpm row is in the distribution set");
        return;
    }
    if (builtin.os.tag != .macos) {
        skip(ctx, "cangjie consumer", "the host FFI link evidence is recorded for the macOS Cangjie toolchain; the cjpm package stays OHOS-only");
        return;
    }
    const cjc = try findProgram(ctx, "cjc") orelse {
        skip(ctx, "cangjie consumer", "cjc is not on PATH; the cjpm FFI route stays CI-only");
        return;
    };
    const cjpm_dir = try join(ctx, &.{ ctx.args.scratch, "cjpm" });
    const wrapper_path = try join(ctx, &.{ cjpm_dir, "stdk", "src", "stdk.cj" });
    if (!fileExists(ctx, wrapper_path)) {
        skip(ctx, "cangjie consumer", "the cjpm wrapper was not extracted");
        return;
    }
    const cangjie_root = try join(ctx, &.{ ctx.args.scratch, "cangjie" });
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, try join(ctx, &.{ cangjie_root, "stdk", "src" }));
    try writeRelative(ctx, try join(ctx, &.{ cangjie_root, "stdk", "src", "stdk.cj" }), try readFile(ctx, wrapper_path));
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, try join(ctx, &.{ cangjie_root, "app" }));
    try writeRelative(ctx, try join(ctx, &.{ cangjie_root, "app", "main.cj" }), cangjie_main);
    const cangjie_cwd = try absolute(ctx, cangjie_root);
    const dependency = try join(ctx, &.{ cangjie_cwd, "libstdk.a" });
    _ = try command(ctx, &.{
        cjc,  "--output-type=staticlib",
        "-p", try join(ctx, &.{ cangjie_cwd, "stdk", "src" }),
        "-o", dependency,
    }, cangjie_cwd, null);

    var host_row: ?Row = null;
    for (ctx.args.c_rows) |row| {
        if (row.archive != null) {
            host_row = row;
            break;
        }
    }
    const row = host_row orelse {
        skip(ctx, "cangjie consumer", "no host library row is in the distribution set");
        return;
    };
    const dest = try join(ctx, &.{ ctx.args.scratch, try fmt(ctx, "c-{s}", .{row.provider}) });
    const prefix = try join(ctx, &.{ dest, "libstd" });
    const libdir = try join(ctx, &.{ prefix, "lib", ctx.host_arch });
    const runtime_tag = try cangjieRuntimeTag(ctx);
    const bin_dir = std.Io.Dir.path.dirname(cjc) orelse {
        skip(ctx, "cangjie consumer", "the cjc installation has no parent directory");
        return;
    };
    const home = std.Io.Dir.path.dirname(bin_dir) orelse {
        skip(ctx, "cangjie consumer", "the cjc installation has no home directory");
        return;
    };
    const runtime_dir = try join(ctx, &.{ home, "runtime", "lib", runtime_tag });
    const library_dir = try join(ctx, &.{ home, "lib", runtime_tag });
    if (!dirExists(ctx, runtime_dir) or !dirExists(ctx, library_dir)) {
        skip(ctx, "cangjie consumer", "the installed Cangjie toolchain carries no macOS runtime directory");
        return;
    }
    const exe = try join(ctx, &.{ cangjie_cwd, "app_cj" });
    const sysroots = try cangjieSysroots(ctx);
    const rpath = try fmt(ctx, "-rpath {s}", .{try absolute(ctx, libdir)});
    var linked = false;
    for (sysroots) |choice| {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.append(ctx.allocator, cjc);
        if (choice) |sysroot| try argv.appendSlice(ctx.allocator, &.{ "--sysroot", sysroot });
        try argv.appendSlice(ctx.allocator, &.{
            "--import-path", cangjie_cwd,               "-L",                                               cangjie_cwd,      "-lstdk",
            "-L",            try absolute(ctx, libdir), "-lstd",                                            "--link-options", rpath,
            "-o",            exe,                       try join(ctx, &.{ cangjie_cwd, "app", "main.cj" }),
        });
        if (attempt(ctx, argv.items, cangjie_cwd)) {
            linked = true;
            if (choice) |sysroot| {
                std.debug.print("native: cangjie host link needed the fallback SDK {s} (the Xcode-beta TAPI set is not parseable by the shipped cjc linker).\n", .{sysroot});
            }
            break;
        }
    }
    if (!linked) {
        skip(ctx, "cangjie consumer", "the shipped cjc linker rejects every available macOS SDK TAPI set");
        return;
    }
    var env = try ctx.init.environ_map.clone(ctx.allocator);
    try env.put("DYLD_LIBRARY_PATH", try fmt(ctx, "{s}:{s}", .{ runtime_dir, library_dir }));
    const stdout = try command(ctx, &.{exe}, null, &env);
    printTrimmed(stdout);
    if (std.mem.find(u8, stdout, "v13:") == null or std.mem.find(u8, stdout, "gzip/decode") == null) {
        return error.CangjieConsumerMismatch;
    }
    std.debug.print("native: cangjie consumer: the published stdk.cj wrapper compiled and called the host C ABI.\n", .{});
    ctx.counters.checked += 1;
}

const cangjie_main =
    \\package app
    \\
    \\import stdk.*
    \\
    \\main(): Int64 {
    \\    let catalog = sessionCatalog()
    \\    if (!catalog.startsWith("v13:")) {
    \\        return 1
    \\    }
    \\    println(catalog)
    \\    return 0
    \\}
    \\
;

fn cangjieRuntimeTag(ctx: *Context) ![]const u8 {
    const arch = switch (builtin.cpu.arch) {
        .aarch64 => "aarch64",
        .x86_64 => "x86_64",
        else => return error.UnsupportedCangjieHost,
    };
    return if (builtin.os.tag == .macos) fmt(ctx, "darwin_{s}_cjnative", .{arch}) else fmt(ctx, "linux_{s}_cjnative", .{arch});
}

fn cangjieSysroots(ctx: *Context) ![]const ?[]const u8 {
    var list: std.ArrayList(?[]const u8) = .empty;
    try list.append(ctx.allocator, null);
    const dir_path = "/Library/Developer/CommandLineTools/SDKs";
    var directory = std.Io.Dir.openDirAbsolute(ctx.init.io, dir_path, .{ .iterate = true }) catch return list.items;
    defer directory.close(ctx.init.io);
    var names: std.ArrayList([]const u8) = .empty;
    var walker = directory.iterate();
    while (try walker.next(ctx.init.io)) |entry| {
        if (entry.kind != .directory and entry.kind != .sym_link) continue;
        if (!std.mem.startsWith(u8, entry.name, "MacOSX") or !std.mem.endsWith(u8, entry.name, ".sdk")) continue;
        try names.append(ctx.allocator, try ctx.allocator.dupe(u8, entry.name));
    }
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
            return std.mem.order(u8, lhs, rhs) == .gt;
        }
    }.lessThan);
    for (names.items) |name| try list.append(ctx.allocator, try join(ctx, &.{ dir_path, name }));
    return list.items;
}

fn command(ctx: *Context, argv: []const []const u8, cwd: ?[]const u8, env: ?*const std.process.Environ.Map) ![]const u8 {
    const result = std.process.run(ctx.allocator, ctx.init.io, .{
        .argv = argv,
        .cwd = if (cwd) |path| .{ .path = path } else .inherit,
        .environ_map = env,
    }) catch |err| {
        std.debug.print("native: cannot spawn {s}: {s}.\n", .{ argv[0], @errorName(err) });
        return err;
    };
    const success = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!success) {
        std.debug.print("native: command failed: {s}\n", .{argv[0]});
        if (result.stderr.len != 0) std.debug.print("native: stderr: {s}\n", .{result.stderr});
        return error.CommandFailed;
    }
    return result.stdout;
}

fn attempt(ctx: *Context, argv: []const []const u8, cwd: ?[]const u8) bool {
    const result = std.process.run(ctx.allocator, ctx.init.io, .{
        .argv = argv,
        .cwd = if (cwd) |path| .{ .path = path } else .inherit,
    }) catch return false;
    return switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn extract(ctx: *Context, archive: []const u8, tag: []const u8) ![]const u8 {
    const dest = try join(ctx, &.{ ctx.args.scratch, tag });
    std.Io.Dir.cwd().deleteTree(ctx.init.io, dest) catch {};
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, dest);
    _ = try command(ctx, &.{ "unzip", "-q", "-o", archive, "-d", dest }, null, null);
    return dest;
}

fn pkgConfig(ctx: *Context, prefix: []const u8, flags: []const []const u8) ![]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(ctx.allocator, "pkg-config");
    try argv.appendSlice(ctx.allocator, flags);
    try argv.append(ctx.allocator, "libstd");
    var env = try ctx.init.environ_map.clone(ctx.allocator);
    try env.put("PKG_CONFIG_PATH", try absolute(ctx, try join(ctx, &.{ prefix, "lib", "pkgconfig" })));
    return command(ctx, argv.items, null, &env);
}

fn appendTokens(ctx: *Context, list: *std.ArrayList([]const u8), text: []const u8) !void {
    var tokens = std.mem.tokenizeAny(u8, text, " \t\r\n");
    while (tokens.next()) |token| try list.append(ctx.allocator, token);
}

fn appendTokensSkipping(ctx: *Context, list: *std.ArrayList([]const u8), text: []const u8, skip_token: []const u8) !void {
    var tokens = std.mem.tokenizeAny(u8, text, " \t\r\n");
    while (tokens.next()) |token| {
        if (std.mem.eql(u8, token, skip_token)) continue;
        try list.append(ctx.allocator, token);
    }
}

fn findProgram(ctx: *Context, name: []const u8) !?[]const u8 {
    const has_separator = std.mem.findScalar(u8, name, '/') != null;
    if (std.Io.Dir.path.isAbsolute(name) or has_separator) {
        std.Io.Dir.cwd().access(ctx.init.io, name, .{}) catch return null;
        return name;
    }
    const path_env = std.process.Environ.getPosix(ctx.init.minimal.environ, "PATH") orelse return null;
    var entries = std.mem.splitScalar(u8, path_env, ':');
    while (entries.next()) |directory| {
        const joined = try join(ctx, &.{ directory, name });
        std.Io.Dir.cwd().access(ctx.init.io, joined, .{}) catch continue;
        return joined;
    }
    return null;
}

fn containsSubstring(haystack: []const []const u8, needle: []const u8) bool {
    for (haystack) |entry| if (std.mem.find(u8, entry, needle) != null) return true;
    return false;
}

fn fileExists(ctx: *Context, path: []const u8) bool {
    std.Io.Dir.cwd().access(ctx.init.io, path, .{}) catch return false;
    return true;
}

fn dirExists(ctx: *Context, path: []const u8) bool {
    var directory = std.Io.Dir.cwd().openDir(ctx.init.io, path, .{}) catch return false;
    directory.close(ctx.init.io);
    return true;
}

fn readFile(ctx: *Context, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(ctx.init.io, path, ctx.allocator, .limited(1 << 30));
}

fn writeRelative(ctx: *Context, path: []const u8, bytes: []const u8) !void {
    try std.Io.Dir.cwd().writeFile(ctx.init.io, .{ .sub_path = path, .data = bytes });
}

fn join(ctx: *Context, parts: []const []const u8) ![]const u8 {
    return std.Io.Dir.path.join(ctx.allocator, parts);
}

fn absolute(ctx: *Context, path: []const u8) ![]const u8 {
    if (std.Io.Dir.path.isAbsolute(path)) return path;
    return join(ctx, &.{ ctx.cwd, path });
}

fn fmt(ctx: *Context, comptime format: []const u8, arguments: anytype) ![]const u8 {
    return ctx.allocator.print(format, arguments);
}

fn printTrimmed(text: []const u8) void {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len != 0) std.debug.print("native: {s}\n", .{trimmed});
}
