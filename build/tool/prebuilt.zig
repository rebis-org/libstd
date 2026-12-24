const std = @import("std");

const support = @import("support.zig");

const removed_env = [_][]const u8{ "CPPFLAGS", "LDFLAGS", "CFLAGS", "CXXFLAGS", "CXX" };

fn fail(comptime format: []const u8, args: anytype) noreturn {
    std.debug.print("invalid configuration: the OpenSSL prebuilt surface " ++ format ++ "\n", args);
    std.process.exit(1);
}

fn nextArg(iterator: *std.process.Args.Iterator) []const u8 {
    return iterator.next() orelse fail("is missing a command-line argument.", .{});
}

fn runChecked(
    allocator: std.mem.Allocator,
    io: std.Io,
    argv: []const []const u8,
    cwd: []const u8,
    env: *const std.process.Environ.Map,
    comptime message: []const u8,
    args: anytype,
) void {
    const result = std.process.run(allocator, io, .{ .argv = argv, .cwd = .{ .path = cwd }, .environ_map = env }) catch |err|
        fail("could not run {s} ({s}).", .{ argv[0], @errorName(err) });
    if (!support.succeeded(result)) {
        if (result.stdout.len != 0) std.debug.print("{s}", .{result.stdout});
        if (result.stderr.len != 0) std.debug.print("{s}", .{result.stderr});
        fail(message, args);
    }
}

fn requireOnPath(allocator: std.mem.Allocator, io: std.Io, path_env: []const u8, name: []const u8) void {
    var entries = std.mem.splitScalar(u8, path_env, std.Io.Dir.path.delimiter);
    while (entries.next()) |entry| {
        if (entry.len == 0) continue;
        const candidate = std.Io.Dir.path.join(allocator, &.{ entry, name }) catch continue;
        if (support.exists(io, candidate)) return;
    }
    fail("needs {s} on the host PATH.", .{name});
}

fn requireVersion(allocator: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, tool: []const u8, label: []const u8) void {
    const result = std.process.run(allocator, io, .{ .argv = &.{ tool, "--version" }, .environ_map = env }) catch |err|
        fail("needs {s} (install LLVM, for example 'brew install llvm'); '{s}' did not run ({s}).", .{ label, tool, @errorName(err) });
    if (!support.succeeded(result)) fail("needs {s} (install LLVM, for example 'brew install llvm'); '{s}' did not run.", .{ label, tool });
}

fn createPath(io: std.Io, path: []const u8) !void {
    if (std.Io.Dir.path.dirname(path)) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
}

fn safeMemberPath(allocator: std.mem.Allocator, root: []const u8, name: []const u8) ![]const u8 {
    if (std.Io.Dir.path.isAbsolute(name)) return error.absolute_tar_name;
    var cursor = support.lines(name);
    while (cursor.next()) |component| {
        if (std.mem.eql(u8, component, "..")) return error.traversal_tar_name;
    }
    return std.Io.Dir.path.join(allocator, &.{ root, name });
}

fn extractGitArchive(io: std.Io, allocator: std.mem.Allocator, archive: []const u8, root: []const u8) !void {
    var reader = std.Io.Reader.fixed(archive);
    var name_buffer: [support.max_path_bytes]u8 = undefined;
    var link_buffer: [support.max_path_bytes]u8 = undefined;
    var iterator = std.tar.Iterator.init(&reader, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    while (try iterator.next()) |entry| {
        const path = try safeMemberPath(allocator, root, entry.name);
        switch (entry.kind) {
            .directory => try std.Io.Dir.cwd().createDirPath(io, path),
            .sym_link => {
                try createPath(io, path);
                try std.Io.Dir.cwd().symLink(io, entry.link_name, path, .{});
            },
            .file => {
                const size: usize = @intCast(entry.size);
                const buffer = try allocator.alloc(u8, size);
                var writer = std.Io.Writer.fixed(buffer);
                try iterator.streamRemaining(entry, &writer);
                try createPath(io, path);
                try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = buffer });
                if (entry.mode & 0o111 != 0) {
                    const permissions: std.Io.File.Permissions = @fromBackingInt(@intCast(entry.mode & 0o7777));
                    std.Io.Dir.cwd().setFilePermissions(io, path, permissions, .{}) catch {};
                }
                allocator.free(buffer);
            },
        }
    }
}

fn copyTree(io: std.Io, allocator: std.mem.Allocator, source: []const u8, destination: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, destination);
    var source_dir = try std.Io.Dir.openDirAbsolute(io, source, .{ .iterate = true });
    defer source_dir.close(io);
    var walker = try source_dir.walk(allocator);
    defer walker.deinit();
    var link_buffer: [support.max_path_bytes]u8 = undefined;
    while (try walker.next(io)) |entry| {
        const target = try std.Io.Dir.path.join(allocator, &.{ destination, entry.path });
        switch (entry.kind) {
            .directory => try std.Io.Dir.cwd().createDirPath(io, target),
            .file => {
                const source_path = try std.Io.Dir.path.join(allocator, &.{ source, entry.path });
                try std.Io.Dir.copyFileAbsolute(source_path, target, io, .{ .make_path = true });
            },
            .sym_link => {
                const length = try source_dir.readLink(io, entry.path, &link_buffer);
                try createPath(io, target);
                try std.Io.Dir.cwd().symLink(io, link_buffer[0..length], target, .{});
            },
            else => {},
        }
    }
}

fn sortUnique(allocator: std.mem.Allocator, items: std.ArrayList([]const u8)) !std.ArrayList([]const u8) {
    std.mem.sort([]const u8, items.items, {}, lessName);
    var unique: std.ArrayList([]const u8) = .empty;
    for (items.items) |item| {
        if (unique.items.len != 0 and std.mem.eql(u8, unique.items[unique.items.len - 1], item)) continue;
        try unique.append(allocator, item);
    }
    return unique;
}

fn sliceListsEql(left: []const []const u8, right: []const []const u8) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| {
        if (!std.mem.eql(u8, a, b)) return false;
    }
    return true;
}

fn lessName(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.lessThan(u8, left, right);
}

fn isMangledCName(name: []const u8) bool {
    if (name.len < 2 or name[0] != '_') return false;
    if (!std.ascii.isAlphabetic(name[1]) and name[1] != '_') return false;
    for (name[2..]) |character| {
        if (!std.ascii.isAlphanumeric(character) and character != '_') return false;
    }
    return true;
}

fn collectSymbols(allocator: std.mem.Allocator, output: []const u8) !std.ArrayList([]const u8) {
    var items: std.ArrayList([]const u8) = .empty;
    var lines = support.lines(output);
    while (lines.next()) |line| {
        var tokens = std.mem.tokenizeAny(u8, line, " \t\r");
        _ = tokens.next() orelse continue;
        _ = tokens.next() orelse continue;
        const name = tokens.next() orelse continue;
        if (isMangledCName(name)) try items.append(allocator, name);
    }
    return sortUnique(allocator, items);
}

fn collectMembers(allocator: std.mem.Allocator, output: []const u8, prefix: []const u8) !std.ArrayList([]const u8) {
    var items: std.ArrayList([]const u8) = .empty;
    var lines = support.lines(output);
    while (lines.next()) |line| {
        const member = std.mem.trimEnd(u8, line, "\r");
        if (member.len == 0 or std.mem.startsWith(u8, member, "__.SYMDEF")) continue;
        try items.append(allocator, try allocator.print("{s}/{s}", .{ prefix, member }));
    }
    return sortUnique(allocator, items);
}

fn printInventoryDiff(expected: []const []const u8, actual: []const []const u8) void {
    var expected_at: usize = 0;
    var actual_at: usize = 0;
    while (expected_at < expected.len or actual_at < actual.len) {
        if (expected_at == expected.len) {
            std.debug.print("+ {s}\n", .{actual[actual_at]});
            actual_at += 1;
        } else if (actual_at == actual.len) {
            std.debug.print("- {s}\n", .{expected[expected_at]});
            expected_at += 1;
        } else if (std.mem.eql(u8, expected[expected_at], actual[actual_at])) {
            expected_at += 1;
            actual_at += 1;
        } else if (std.mem.lessThan(u8, expected[expected_at], actual[actual_at])) {
            std.debug.print("- {s}\n", .{expected[expected_at]});
            expected_at += 1;
        } else {
            std.debug.print("+ {s}\n", .{actual[actual_at]});
            actual_at += 1;
        }
    }
}

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const cwd = std.Io.Dir.cwd();

    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer iterator.deinit();
    for (0..skip) |_| _ = iterator.next();
    const output_argument = nextArg(&iterator);
    const zig = nextArg(&iterator);
    const vendor_argument = nextArg(&iterator);
    const revision = nextArg(&iterator);
    const configure_target = nextArg(&iterator);
    const objcopy = nextArg(&iterator);
    const nm = nextArg(&iterator);
    const objects_manifest = nextArg(&iterator);
    var headers: std.ArrayList([]const u8) = .empty;
    while (iterator.next()) |header| try headers.append(allocator, header);

    const process_cwd = try std.process.currentPathAlloc(io, allocator);
    const output = try std.Io.Dir.path.resolveAlloc(allocator, &.{ process_cwd, output_argument });
    const vendor = try std.Io.Dir.path.resolveAlloc(allocator, &.{ process_cwd, vendor_argument });
    const parent_env = init.environ_map;
    const path_env = parent_env.get("PATH") orelse fail("needs PATH on the host environment.", .{});

    for ([_][]const u8{ "git", "make", "perl", "ar" }) |tool| requireOnPath(allocator, io, path_env, tool);
    requireVersion(allocator, io, parent_env, objcopy, "llvm-objcopy");
    requireVersion(allocator, io, parent_env, nm, "llvm-nm");
    const zig_version = std.process.run(allocator, io, .{ .argv = &.{ zig, "version" }, .environ_map = parent_env }) catch |err|
        fail("could not run '{s}' ({s}).", .{ zig, @errorName(err) });
    if (!support.succeeded(zig_version)) fail("could not run '{s}'.", .{zig});

    try cwd.createDirPath(io, output);
    for ([_][]const u8{ "objects", "include", "openssl", "gen" }) |name| cwd.deleteTree(io, try std.Io.Dir.path.join(allocator, &.{ output, name })) catch {};
    for ([_][]const u8{ "symbols.txt", "libcrypto.a", "libssl.a" }) |name| cwd.deleteFile(io, try std.Io.Dir.path.join(allocator, &.{ output, name })) catch {};
    for ([_][]const u8{ "crypto", "ssl" }) |name| try cwd.createDirPath(io, try std.Io.Dir.path.join(allocator, &.{ output, "objects", name }));
    try cwd.createDirPath(io, try std.Io.Dir.path.join(allocator, &.{ output, "gen" }));

    const tmp_root = parent_env.get("TMPDIR") orelse "/tmp";
    const work = try allocator.print("{s}/stdk-openssl-{x}", .{ tmp_root, std.hash.Wyhash.hash(0, output) });
    cwd.deleteTree(io, work) catch {};
    try cwd.createDirPath(io, work);
    defer cwd.deleteTree(io, work) catch {};

    const archive = std.process.run(allocator, io, .{ .argv = &.{ "git", "-C", vendor, "archive", "--format=tar", revision }, .environ_map = parent_env }) catch |err|
        fail("could not stage {s} at {s} ({s}).", .{ vendor, revision, @errorName(err) });
    if (!support.succeeded(archive)) {
        if (archive.stderr.len != 0) std.debug.print("{s}", .{archive.stderr});
        fail("could not stage {s} at {s}.", .{ vendor, revision });
    }
    try extractGitArchive(io, allocator, archive.stdout, work);

    var build_env = std.process.Environ.Map.init(allocator);
    defer build_env.deinit();
    var environment = parent_env.iterator();
    while (environment.next()) |entry| {
        if (isRemoved(entry.key_ptr.*)) continue;
        try build_env.put(entry.key_ptr.*, entry.value_ptr.*);
    }
    try build_env.put("CC", try allocator.print("{s} cc", .{zig}));
    try build_env.put("AR", try allocator.print("{s} ar", .{zig}));
    try build_env.put("CFLAGS", "-fvisibility=hidden -fno-sanitize=undefined");
    try build_env.put("ZERO_AR_DATE", "1");

    runChecked(allocator, io, &.{
        "perl",   "Configure", configure_target, "no-shared", "no-tests",  "no-docs",
        "no-asm", "no-apps",   "no-zlib",        "no-zstd",   "no-brotli",
    }, work, &build_env, "could not build libcrypto and libssl for {s}.", .{configure_target});
    const jobs = std.Thread.getCpuCount() catch 4;
    const make_jobs = try allocator.print("-j{d}", .{jobs});
    runChecked(allocator, io, &.{ "make", make_jobs, "build_libs" }, work, &build_env, "could not build libcrypto and libssl for {s}.", .{configure_target});

    try copyTree(io, allocator, try std.Io.Dir.path.join(allocator, &.{ work, "include" }), try std.Io.Dir.path.join(allocator, &.{ output, "include" }));
    const crypto_source = try std.Io.Dir.path.join(allocator, &.{ work, "libcrypto.a" });
    const ssl_source = try std.Io.Dir.path.join(allocator, &.{ work, "libssl.a" });
    const crypto_output = try std.Io.Dir.path.join(allocator, &.{ output, "libcrypto.a" });
    const ssl_output = try std.Io.Dir.path.join(allocator, &.{ output, "libssl.a" });

    const original = std.process.run(allocator, io, .{ .argv = &.{ nm, "-g", "--defined-only", crypto_source, ssl_source }, .environ_map = parent_env }) catch |err|
        fail("could not read the defined archive symbols ({s}).", .{@errorName(err)});
    if (!support.succeeded(original)) fail("could not read the defined archive symbols.", .{});
    const mangled = try collectSymbols(allocator, original.stdout);
    if (mangled.items.len == 0) fail("found no defined C symbols in the built archives.", .{});

    var symbols: support.Text = .{};
    var rename: support.Text = .{};
    for (mangled.items) |name| {
        const plain = name[1..];
        try symbols.add(allocator, "{s}\n", .{plain});
        try rename.add(allocator, "{s} _stdk_vendor_openssl_{s}\n", .{ name, plain });
    }
    try support.writeFile(io, try std.Io.Dir.path.join(allocator, &.{ output, "symbols.txt" }), symbols.done());
    const rename_path = try std.Io.Dir.path.join(allocator, &.{ output, "gen", "rename.txt" });
    try support.writeFile(io, rename_path, rename.done());
    const redefine = try allocator.print("--redefine-syms={s}", .{rename_path});
    for ([_][]const u8{ crypto_source, ssl_source }) |source| {
        const destination = if (std.mem.endsWith(u8, source, "libcrypto.a")) crypto_output else ssl_output;
        const result = std.process.run(allocator, io, .{ .argv = &.{ objcopy, redefine, source, destination }, .environ_map = parent_env }) catch |err|
            fail("could not rename the archive symbols ({s}).", .{@errorName(err)});
        if (!support.succeeded(result)) fail("could not rename the archive symbols.", .{});
    }

    const renamed = std.process.run(allocator, io, .{ .argv = &.{ nm, "-g", "--defined-only", crypto_output, ssl_output }, .environ_map = parent_env }) catch |err|
        fail("could not audit the renamed archive symbols ({s}).", .{@errorName(err)});
    if (!support.succeeded(renamed)) fail("could not audit the renamed archive symbols.", .{});
    var prefixed: usize = 0;
    var unprefixed: usize = 0;
    var renamed_lines = support.lines(renamed.stdout);
    while (renamed_lines.next()) |line| {
        var tokens = std.mem.tokenizeAny(u8, line, " \t\r");
        _ = tokens.next() orelse continue;
        _ = tokens.next() orelse continue;
        const name = tokens.next() orelse continue;
        if (!std.mem.startsWith(u8, name, "_")) continue;
        if (std.mem.startsWith(u8, name, "_stdk_vendor_openssl_")) {
            prefixed += 1;
        } else {
            unprefixed += 1;
        }
    }
    if (prefixed != mangled.items.len) fail("defines {d} prefixed symbols but the manifest names {d}.", .{ prefixed, mangled.items.len });
    if (unprefixed != 0) fail("still defines {d} unprefixed C symbols.", .{unprefixed});

    runChecked(allocator, io, &.{ "ar", "x", crypto_output }, try std.Io.Dir.path.join(allocator, &.{ output, "objects", "crypto" }), parent_env, "could not extract the libcrypto archive.", .{});
    runChecked(allocator, io, &.{ "ar", "x", ssl_output }, try std.Io.Dir.path.join(allocator, &.{ output, "objects", "ssl" }), parent_env, "could not extract the libssl archive.", .{});

    const crypto_members = std.process.run(allocator, io, .{ .argv = &.{ "ar", "t", crypto_output }, .environ_map = parent_env }) catch |err|
        fail("could not list the libcrypto archive ({s}).", .{@errorName(err)});
    const ssl_members = std.process.run(allocator, io, .{ .argv = &.{ "ar", "t", ssl_output }, .environ_map = parent_env }) catch |err|
        fail("could not list the libssl archive ({s}).", .{@errorName(err)});
    if (!support.succeeded(crypto_members) or !support.succeeded(ssl_members)) fail("could not list the built archives.", .{});
    var members: std.ArrayList([]const u8) = .empty;
    try members.appendSlice(allocator, (try collectMembers(allocator, crypto_members.stdout, "crypto")).items);
    try members.appendSlice(allocator, (try collectMembers(allocator, ssl_members.stdout, "ssl")).items);
    const actual = try sortUnique(allocator, members);
    const expected = try sortUnique(allocator, blk: {
        var list: std.ArrayList([]const u8) = .empty;
        for (try support.dataLines(allocator, try support.readFile(io, allocator, objects_manifest, 1 << 20))) |line| try list.append(allocator, line);
        break :blk list;
    });
    if (!sliceListsEql(expected.items, actual.items)) {
        printInventoryDiff(expected.items, actual.items);
        fail("does not match the checked-in archive inventory; review build/providers/data/openssl/objects.txt.", .{});
    }

    cwd.deleteTree(io, try std.Io.Dir.path.join(allocator, &.{ output, "gen" })) catch {};

    var map = support.Map{ .index = std.StringHashMap(usize).init(allocator) };
    for (mangled.items) |name| {
        try map.index.put(name[1..], map.entries.items.len);
        try map.entries.append(allocator, .{ .symbol = name[1..], .owner = null });
    }
    const map_bytes = try map.renderHeader(allocator, "openssl", "Generated from the pinned OpenSSL closure; the map renames every defined global.");
    try support.writeFile(io, try std.Io.Dir.path.join(allocator, &.{ output, "openssl", "map.h" }), map_bytes);
    try support.writeFile(io, try std.Io.Dir.path.join(allocator, &.{ output, "openssl", "bridge.h" }), try support.renderBridge(allocator, "openssl", "openssl", headers.items, true));
}

fn isRemoved(key: []const u8) bool {
    for (removed_env) |name| if (std.mem.eql(u8, key, name)) return true;
    return false;
}
