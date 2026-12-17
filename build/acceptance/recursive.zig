const std = @import("std");

const default_modes = "onprem,vendor,system,mergeable";
const default_sources = "fresh,current";

const overlay_files = [_][]const u8{
    "build/providers.zig",
    "build/providers/stage.zig",
    "build/providers/system.zig",
};

const Args = struct {
    repo: []const u8 = "",
    scratch: []const u8 = "zig-out/recursive",
    fixture: []const u8 = "",
    zig: []const u8 = "",
    mirror: ?[]const u8 = null,
    modes: []const []const u8 = &.{},
    sources: []const []const u8 = &.{},
    keep: bool = false,
};

const Fixtures = struct {
    build: []const u8,
    zon: []const u8,
    main: []const u8,
};

const Consumer = struct {
    name: []const u8,
    dir: []const u8,
};

const Source = struct {
    name: []const u8,
    repo: []const u8,
    cache_local: []const u8,
    fresh: bool,
};

const Context = struct {
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: Args,
    cwd: []const u8,
    scratch: []const u8,
    mirror: ?[]const u8,
    fixtures: Fixtures,
    cache_global: []const u8,
    cache_local: []const u8,
    checked: usize = 0,
    diagnosed: usize = 0,
    skipped: usize = 0,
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
        .scratch = undefined,
        .mirror = null,
        .fixtures = .{ .build = "", .zon = "", .main = "" },
        .cache_global = undefined,
        .cache_local = undefined,
    };
    ctx.scratch = try absolute(&ctx, args.scratch);
    if (dirExists(&ctx, ctx.scratch) and !args.keep) try std.Io.Dir.cwd().deleteTree(init.io, ctx.scratch);
    try std.Io.Dir.cwd().createDirPath(init.io, ctx.scratch);
    ctx.cache_global = try join(&ctx, &.{ ctx.scratch, "cache", "global" });
    ctx.cache_local = try join(&ctx, &.{ ctx.scratch, "cache", "local" });
    try std.Io.Dir.cwd().createDirPath(init.io, ctx.cache_global);
    try std.Io.Dir.cwd().createDirPath(init.io, ctx.cache_local);
    try loadFixtures(&ctx);

    ctx.mirror = if (args.mirror) |candidate| blk: {
        const resolved = try absolute(&ctx, candidate);
        if (!dirExists(&ctx, resolved)) break :blk null;
        break :blk resolved;
    } else null;
    std.debug.print("recursive: aro resolution {s}; scratch {s}\n", .{
        if (ctx.mirror) |mirror| try fmt(&ctx, "offline from ZIG_LOCAL_PKG_DIR={s}", .{mirror}) else "from translate-c's pinned URL (one network fetch)",
        ctx.scratch,
    });

    var sources: std.ArrayList(Source) = .empty;
    for (args.sources) |name| {
        if (std.mem.eql(u8, name, "fresh")) {
            if (try prepareFresh(&ctx)) |source| try sources.append(allocator, source);
        } else if (std.mem.eql(u8, name, "current")) {
            try sources.append(allocator, try prepareCurrent(&ctx));
        } else {
            std.debug.print("recursive: unknown source {s}; use fresh or current.\n", .{name});
            return error.UnknownSource;
        }
    }

    for (sources.items) |source| {
        if (source.fresh) try runVendorDiagnostic(&ctx, source);
    }
    for (sources.items) |source| {
        for (args.modes) |mode| try runMode(&ctx, source, mode);
    }

    std.debug.print("recursive: {d} consumer runs checked, {d} uninitialized-vendor diagnostics, {d} skipped.\n", .{
        ctx.checked, ctx.diagnosed, ctx.skipped,
    });
}

fn parseArgs(init: std.process.Init, allocator: std.mem.Allocator) !Args {
    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer iterator.deinit();
    _ = iterator.next();
    var args = Args{};
    while (iterator.next()) |flag| {
        const value = iterator.next() orelse {
            std.debug.print("recursive: {s} needs a value.\n", .{flag});
            return error.MissingArgument;
        };
        if (std.mem.eql(u8, flag, "--repo")) {
            args.repo = value;
        } else if (std.mem.eql(u8, flag, "--scratch")) {
            args.scratch = value;
        } else if (std.mem.eql(u8, flag, "--fixture")) {
            args.fixture = value;
        } else if (std.mem.eql(u8, flag, "--zig")) {
            args.zig = value;
        } else if (std.mem.eql(u8, flag, "--mirror")) {
            args.mirror = value;
        } else if (std.mem.eql(u8, flag, "--modes")) {
            args.modes = try splitList(allocator, value);
        } else if (std.mem.eql(u8, flag, "--sources")) {
            args.sources = try splitList(allocator, value);
        } else if (std.mem.eql(u8, flag, "--keep")) {
            args.keep = std.mem.eql(u8, value, "true");
        } else {
            std.debug.print("recursive: unknown argument {s}.\n", .{flag});
            return error.UnknownArgument;
        }
    }
    if (args.repo.len == 0 or args.fixture.len == 0 or args.zig.len == 0) {
        std.debug.print("recursive: --repo, --fixture, and --zig are required.\n", .{});
        return error.MissingArgument;
    }
    if (args.modes.len == 0) args.modes = try splitList(allocator, default_modes);
    if (args.sources.len == 0) args.sources = try splitList(allocator, default_sources);
    return args;
}

fn splitList(allocator: std.mem.Allocator, text: []const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var tokens = std.mem.splitScalar(u8, text, ',');
    while (tokens.next()) |raw| {
        const name = std.mem.trim(u8, raw, " \t");
        if (name.len != 0) try list.append(allocator, name);
    }
    return list.items;
}

fn loadFixtures(ctx: *Context) !void {
    const dir = try absolute(ctx, ctx.args.fixture);
    ctx.fixtures.build = try readFile(ctx, try join(ctx, &.{ dir, "build.zig" }));
    ctx.fixtures.zon = try readFile(ctx, try join(ctx, &.{ dir, "build.zig.zon" }));
    ctx.fixtures.main = try readFile(ctx, try join(ctx, &.{ dir, "main.zig" }));
}

fn prepareCurrent(ctx: *Context) !Source {
    const root = try join(ctx, &.{ ctx.scratch, "current" });
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, root);
    const repo = try join(ctx, &.{ root, "repo" });
    if (dirExists(ctx, repo)) try std.Io.Dir.cwd().deleteTree(ctx.init.io, repo);
    try std.Io.Dir.cwd().symLink(ctx.init.io, try absolute(ctx, ctx.args.repo), repo, .{});
    return .{
        .name = "current",
        .repo = repo,
        .cache_local = ctx.cache_local,
        .fresh = false,
    };
}

fn prepareFresh(ctx: *Context) !?Source {
    const root = try join(ctx, &.{ ctx.scratch, "fresh" });
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, root);
    const repo = try join(ctx, &.{ root, "repo" });
    const current = try absolute(ctx, ctx.args.repo);
    if (!dirExists(ctx, try join(ctx, &.{ current, ".git" }))) {
        std.debug.print("recursive: {s} is not a git checkout; the fresh recursive source is skipped.\n", .{current});
        ctx.skipped += 1;
        return null;
    }
    _ = try command(ctx, &.{ "git", "clone", "--no-checkout", "--local", current, repo }, null, null);
    _ = try command(ctx, &.{ "git", "-C", repo, "checkout", "-q", "HEAD" }, null, null);
    const head = std.mem.trim(u8, try command(ctx, &.{ "git", "-C", repo, "rev-parse", "HEAD" }, null, null), " \t\r\n");
    const source_head = std.mem.trim(u8, try command(ctx, &.{ "git", "-C", current, "rev-parse", "HEAD" }, null, null), " \t\r\n");
    if (!std.mem.eql(u8, head, source_head)) {
        std.debug.print("recursive: the fresh clone is at {s}, the source checkout at {s}.\n", .{ head, source_head });
        return error.HeadMismatch;
    }
    try initSubmodules(ctx, current, repo);
    const submodules = try verifySubmodules(ctx, repo);
    for (overlay_files) |path| {
        const data = try readFile(ctx, try join(ctx, &.{ current, path }));
        try writeRelative(ctx, try join(ctx, &.{ repo, path }), data);
    }
    try verifyInputs(ctx, repo, "the fresh clone");
    std.debug.print("recursive: fresh clone at {s} with {d} recorded submodules initialized; overlay {d} uncommitted build files.\n", .{
        head[0..@min(head.len, 12)], submodules, overlay_files.len,
    });
    return .{
        .name = "fresh",
        .repo = repo,
        .cache_local = ctx.cache_local,
        .fresh = true,
    };
}

fn initSubmodules(ctx: *Context, current: []const u8, repo: []const u8) !void {
    const modules = try join(ctx, &.{ current, ".git", "modules" });
    if (dirExists(ctx, modules)) {
        _ = try command(ctx, &.{ "cp", "-al", modules, try join(ctx, &.{ repo, ".git", "modules" }) }, null, null);
    }
    const listing = try command(ctx, &.{ "git", "-C", repo, "config", "--file", ".gitmodules", "--get-regexp", "submodule\\..*\\.path" }, null, null);
    var lines = std.mem.splitScalar(u8, listing, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        var fields = std.mem.tokenizeAny(u8, trimmed, " \t");
        const key = fields.next() orelse continue;
        const path = fields.next() orelse continue;
        if (!std.mem.startsWith(u8, key, "submodule.") or !std.mem.endsWith(u8, key, ".path")) continue;
        const name = key["submodule.".len .. key.len - ".path".len];
        const local = try join(ctx, &.{ current, path });
        if (!dirExists(ctx, local)) continue;
        _ = try command(ctx, &.{ "git", "-C", repo, "config", try fmt(ctx, "submodule.{s}.url", .{name}), local }, null, null);
    }
    _ = try command(ctx, &.{ "git", "-c", "protocol.file.allow=always", "-C", repo, "submodule", "update", "--init" }, null, null);
}

fn verifySubmodules(ctx: *Context, repo: []const u8) !usize {
    const status = try command(ctx, &.{ "git", "-C", repo, "submodule", "status" }, null, null);
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, status, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == '-' or line[0] == '+' or line[0] == 'U') {
            std.debug.print("recursive: submodule not at its recorded revision: {s}\n", .{line});
            return error.SubmoduleMismatch;
        }
        count += 1;
    }
    if (count == 0) return error.NoSubmodules;
    const dirty = try command(ctx, &.{ "git", "-C", repo, "status", "--porcelain" }, null, null);
    const trimmed = std.mem.trim(u8, dirty, " \t\r\n");
    var dirty_lines = std.mem.splitScalar(u8, trimmed, '\n');
    while (dirty_lines.next()) |line| {
        if (std.mem.trim(u8, line, " \t\r").len == 0) continue;
        std.debug.print("recursive: the fresh checkout is not clean: {s}\n", .{line});
        return error.DirtyCheckout;
    }
    return count;
}

fn verifyInputs(ctx: *Context, repo: []const u8, what: []const u8) !void {
    const sentinels = [_][]const u8{
        "vendor/7zip/C/7zTypes.h",
        "vendor/bzip2/bzlib.h",
        "vendor/fast-lzma2/fast-lzma2.h",
        "vendor/libarchive/libarchive/archive.h",
        "vendor/libzip/lib/zip.h",
        "vendor/lz4/lib/lz4.h",
        "vendor/openssl/include/openssl/sha.h",
        "vendor/squashfs-tools/squashfs-tools/mksquashfs.h",
        "vendor/zlib/zlib.h",
        "vendor/zstd/lib/zstd.h",
        "pkg/translate-c/build.zig",
        "pkg/arocc/build.zig",
    };
    for (sentinels) |sentinel| {
        if (!fileExists(ctx, try join(ctx, &.{ repo, sentinel }))) {
            std.debug.print("recursive: {s} lacks {s}; prepare the recursive checkout first.\n", .{ what, sentinel });
            return error.MissingInput;
        }
    }
}

fn prepareConsumer(ctx: *Context, source: Source, name: []const u8) !Consumer {
    const dir = try join(ctx, &.{ ctx.scratch, source.name, name });
    if (dirExists(ctx, dir)) try std.Io.Dir.cwd().deleteTree(ctx.init.io, dir);
    try std.Io.Dir.cwd().createDirPath(ctx.init.io, try join(ctx, &.{ dir, "src" }));
    try writeRelative(ctx, try join(ctx, &.{ dir, "build.zig" }), ctx.fixtures.build);
    try writeRelative(ctx, try join(ctx, &.{ dir, "build.zig.zon" }), ctx.fixtures.zon);
    try writeRelative(ctx, try join(ctx, &.{ dir, "src", "main.zig" }), ctx.fixtures.main);
    return .{ .name = name, .dir = dir };
}

fn runMode(ctx: *Context, source: Source, mode: []const u8) !void {
    const provider = providerOrdinal(mode) orelse {
        std.debug.print("recursive: unknown provider mode {s}.\n", .{mode});
        return error.UnknownMode;
    };
    const consumer = try prepareConsumer(ctx, source, "consumer");
    const result = try runConsumer(ctx, consumer, source.cache_local, mode, true);
    const evidence = try std.mem.concat(ctx.allocator, u8, &.{ result.stdout, result.stderr });
    const marker = try fmt(ctx, "consumer: {s} provider={d} ", .{ mode, provider });
    if (std.mem.find(u8, evidence, marker) == null or std.mem.find(u8, evidence, "roundtrip ok") == null) {
        std.debug.print("recursive: {s}/{s}: the consumer did not report its provider identity.\n", .{ source.name, mode });
        printTrimmed(evidence);
        return error.ConsumerEvidence;
    }
    ctx.checked += 1;
    std.debug.print("recursive: {s}/{s}: {s}\n", .{ source.name, mode, messageLine(evidence, "consumer: ") });
}

fn runVendorDiagnostic(ctx: *Context, source: Source) !void {
    const vendor = try join(ctx, &.{ source.repo, "vendor", "zlib" });
    const hidden = try join(ctx, &.{ source.repo, "vendor", "zlib.u11-missing" });
    if (!dirExists(ctx, vendor)) return error.MissingInput;
    try std.Io.Dir.renameAbsolute(vendor, hidden, ctx.init.io);
    defer std.Io.Dir.renameAbsolute(hidden, vendor, ctx.init.io) catch {};
    const consumer = try prepareConsumer(ctx, source, "diagnostic");
    const cache = try join(ctx, &.{ ctx.scratch, "cache", "diagnostic-local" });
    const result = try runConsumer(ctx, consumer, cache, "vendor", false);
    const combined = try std.mem.concat(ctx.allocator, u8, &.{ result.stdout, result.stderr });
    const exited_zero = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (exited_zero) {
        std.debug.print("recursive: the uninitialized vendor input built successfully; the diagnostic is missing.\n", .{});
        return error.DiagnosticMissing;
    }
    const action = "vendor/zlib is not initialized: git submodule update --init ";
    if (std.mem.find(u8, combined, action) == null) {
        std.debug.print("recursive: the missing vendor input did not report its path and initialization action.\n", .{});
        printTrimmed(combined);
        return error.DiagnosticMessage;
    }
    ctx.diagnosed += 1;
    const line = messageLine(combined, action);
    std.debug.print("recursive: uninitialized vendor diagnostic ok: {s}\n", .{line});
}

fn runConsumer(ctx: *Context, consumer: Consumer, cache_local: []const u8, mode: []const u8, expect_success: bool) !std.process.RunResult {
    const mode_arg = try fmt(ctx, "-Dimpl={s}", .{mode});
    const argv = [_][]const u8{ ctx.args.zig, "build", "run", mode_arg, "-Doptimize=safe" };
    var env = try ctx.init.environ_map.clone(ctx.allocator);
    try env.put("ZIG_GLOBAL_CACHE_DIR", ctx.cache_global);
    try env.put("ZIG_LOCAL_CACHE_DIR", cache_local);
    if (ctx.mirror) |mirror| try env.put("ZIG_LOCAL_PKG_DIR", mirror);
    const result = std.process.run(ctx.allocator, ctx.init.io, .{
        .argv = &argv,
        .cwd = .{ .path = consumer.dir },
        .environ_map = &env,
    }) catch |err| {
        std.debug.print("recursive: cannot spawn {s}: {s}.\n", .{ ctx.args.zig, @errorName(err) });
        return err;
    };
    const success = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!success and expect_success) {
        std.debug.print("recursive: {s} consumer build failed (mode {s}).\n", .{ consumer.name, mode });
        printTrimmed(result.stderr);
        return error.BuildFailed;
    }
    return result;
}

fn providerOrdinal(mode: []const u8) ?u8 {
    if (std.mem.eql(u8, mode, "onprem")) return 0;
    if (std.mem.eql(u8, mode, "offprem")) return 1;
    if (std.mem.eql(u8, mode, "vendor")) return 2;
    if (std.mem.eql(u8, mode, "system")) return 3;
    if (std.mem.eql(u8, mode, "mergeable")) return 0;
    return null;
}

fn command(ctx: *Context, argv: []const []const u8, cwd: ?[]const u8, env: ?*const std.process.Environ.Map) ![]const u8 {
    const result = std.process.run(ctx.allocator, ctx.init.io, .{
        .argv = argv,
        .cwd = if (cwd) |path| .{ .path = path } else .inherit,
        .environ_map = env,
    }) catch |err| {
        std.debug.print("recursive: cannot spawn {s}: {s}.\n", .{ argv[0], @errorName(err) });
        return err;
    };
    const success = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!success) {
        std.debug.print("recursive: command failed: {s}\n", .{argv[0]});
        printTrimmed(result.stderr);
        return error.CommandFailed;
    }
    return result.stdout;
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
    return std.Io.Dir.cwd().readFileAlloc(ctx.init.io, path, ctx.allocator, .limited(1 << 24));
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
    if (trimmed.len != 0) std.debug.print("recursive: {s}\n", .{trimmed});
}

fn messageLine(text: []const u8, needle: []const u8) []const u8 {
    const index = std.mem.find(u8, text, needle) orelse return firstLine(text);
    const start = std.mem.findScalarLast(u8, text[0..index], '\n') orelse 0;
    const end = std.mem.findScalar(u8, text[index..], '\n') orelse return std.mem.trim(u8, text[start..], " \t\r\n");
    return std.mem.trim(u8, text[start .. index + end], " \t\r\n");
}

fn firstLine(text: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const newline = std.mem.findScalar(u8, trimmed, '\n') orelse return trimmed;
    return trimmed[0..newline];
}
