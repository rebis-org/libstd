const std = @import("std");

const model = @import("../plan/library.zig");
const support = @import("support.zig");

const Specs = [_]support.Spec{
    .{ .flag = "lib", .field = "library", .required = true },
    .{ .flag = "vendor", .field = "vendor", .required = true },
    .{ .flag = "revision", .field = "revision", .required = true },
    .{ .flag = "target", .field = "target", .required = true },
    .{ .flag = "optimize", .field = "optimize", .required = true },
    .{ .flag = "map", .field = "map_path", .required = true },
    .{ .flag = "patch", .field = "patches", .arity = .many },
    .{ .flag = "generated", .field = "generated", .arity = .many },
    .{ .flag = "exclude", .field = "excludes", .arity = .many },
};

const Args = struct {
    library: []const u8 = "",
    vendor: []const u8 = "",
    revision: []const u8 = "",
    target: []const u8 = "",
    optimize: []const u8 = "",
    map_path: []const u8 = "",
    patches: std.ArrayList([]const u8) = .empty,
    generated: std.ArrayList([]const u8) = .empty,
    excludes: std.ArrayList([]const u8) = .empty,
};

const Generated = struct { destination: []const u8, source: []const u8 };

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    const args = parsed.args;
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];
    const library = model.byName(args.library) orelse return error.unknown_library;
    const identity = model.identity(library);
    var map = try support.Map.parse(allocator, try support.readFile(io, allocator, args.map_path, 1 << 20));
    const generated = try parseGenerated(allocator, args.generated.items);

    try verifyVendor(io, allocator, args);
    const archive_bytes = try archive(io, allocator, args);
    try extract(io, allocator, archive_bytes, output, args.excludes.items);
    try applyPatches(io, allocator, args, output, init.environ_map);
    try prefixStagedSources(io, allocator, output, identity, &map);
    for (generated) |file| try support.writeFile(io, try support.join(allocator, &.{ output, file.destination }), try support.readFile(io, allocator, file.source, 1 << 20));
    const comment = try allocator.print("Generated namespace map: defined vendor globals carry the stdk_vendor_{s}_ prefix.", .{identity.name});
    try support.writeFile(io, try support.join(allocator, &.{ output, identity.header_stem, "map.h" }), try map.renderHeader(allocator, identity.name, comment));
    _ = args.target;
    _ = args.optimize;
}

fn parseGenerated(allocator: std.mem.Allocator, values: []const []const u8) ![]Generated {
    const list = try allocator.alloc(Generated, values.len);
    for (values, 0..) |value, index| {
        const separator = std.mem.findScalar(u8, value, '=') orelse return error.invalid_generated;
        list[index] = .{ .destination = value[0..separator], .source = value[separator + 1 ..] };
        if (list[index].destination.len == 0 or list[index].source.len == 0) return error.invalid_generated;
    }
    return list;
}

fn verifyVendor(io: std.Io, allocator: std.mem.Allocator, args: Args) !void {
    const result = support.run(allocator, io, &.{ "git", "-C", args.vendor, "rev-parse", "HEAD" }, null) catch {
        std.debug.print("{s} is not initialized; run git submodule update --init {s}.\n", .{ args.vendor, args.vendor });
        return error.vendor_missing;
    };
    if (!support.succeeded(result)) {
        std.debug.print("{s} is not initialized; run git submodule update --init {s}.\n", .{ args.vendor, args.vendor });
        return error.vendor_missing;
    }
    const observed = std.mem.trim(u8, result.stdout, " \t\r\n");
    if (!std.mem.eql(u8, observed, args.revision)) {
        std.debug.print("{s} is at {s}, but the Vendor Revision Authority pins {s}.\n", .{ args.vendor, observed, args.revision });
        return error.vendor_revision_mismatch;
    }
}

fn archive(io: std.Io, allocator: std.mem.Allocator, args: Args) ![]u8 {
    const result = try support.run(allocator, io, &.{ "git", "-C", args.vendor, "archive", "--format=tar", args.revision }, null);
    if (!support.succeeded(result)) {
        std.debug.print("git archive failed for {s}.\n{s}\n", .{ args.vendor, result.stderr });
        return error.archive_failed;
    }
    return result.stdout;
}

fn memberPath(allocator: std.mem.Allocator, root: []const u8, name: []const u8) ![]const u8 {
    if (std.Io.Dir.path.isAbsolute(name)) return error.absolute_tar_name;
    var cursor = support.lines(name);
    while (cursor.next()) |component| {
        if (std.mem.eql(u8, component, "..")) return error.traversal_tar_name;
    }
    return std.Io.Dir.path.join(allocator, &.{ root, name });
}

fn extract(io: std.Io, allocator: std.mem.Allocator, archive_bytes: []const u8, output: []const u8, excludes: []const []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, output);
    var reader = std.Io.Reader.fixed(archive_bytes);
    var name_buffer: [support.max_path_bytes]u8 = undefined;
    var link_buffer: [support.max_path_bytes]u8 = undefined;
    var iterator = std.tar.Iterator.init(&reader, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    while (try iterator.next()) |entry| {
        var excluded = false;
        for (excludes) |skip| {
            if (std.mem.eql(u8, entry.name, skip)) excluded = true;
        }
        if (excluded) {
            var buffer: [4096]u8 = undefined;
            var discarding: std.Io.Writer.Discarding = .init(&buffer);
            try iterator.streamRemaining(entry, &discarding.writer);
            continue;
        }
        const path = try memberPath(allocator, output, entry.name);
        switch (entry.kind) {
            .directory => try std.Io.Dir.cwd().createDirPath(io, path),
            .sym_link => {
                try std.Io.Dir.cwd().createDirPath(io, std.Io.Dir.path.dirname(path) orelse ".");
                try std.Io.Dir.cwd().symLink(io, entry.link_name, path, .{});
            },
            .file => {
                const size: usize = @intCast(entry.size);
                const buffer = try allocator.alloc(u8, size);
                var writer = std.Io.Writer.fixed(buffer);
                try iterator.streamRemaining(entry, &writer);
                try support.writeFile(io, path, buffer);
            },
        }
    }
}

fn applyPatches(io: std.Io, allocator: std.mem.Allocator, args: Args, output: []const u8, parent_env: *const std.process.Environ.Map) !void {
    if (args.patches.items.len == 0) return;
    var env = try parent_env.clone(allocator);
    const cwd = try std.process.currentPathAlloc(io, allocator);
    const parent = std.Io.Dir.path.dirname(output) orelse output;
    try env.put("GIT_CEILING_DIRECTORIES", try std.Io.Dir.path.resolveAlloc(allocator, &.{ cwd, parent }));
    for (args.patches.items) |patch| {
        const result = try std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", output, "apply", "-p1", patch },
            .environ_map = &env,
        });
        if (!support.succeeded(result)) {
            std.debug.print("patch failed for {s}: {s}.\n{s}\n", .{ args.library, patch, result.stderr });
            return error.patch_failed;
        }
    }
}

fn isSourceFile(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".c") or
        std.mem.endsWith(u8, path, ".cc") or
        std.mem.endsWith(u8, path, ".cpp") or
        std.mem.endsWith(u8, path, ".cxx");
}

fn applyPrefix(allocator: std.mem.Allocator, content: []const u8, header: []const u8, map: *const support.Map, library: []const u8) ![]const u8 {
    var out: support.Text = .{};
    try out.add(allocator, "#include \"{s}\"\n", .{header});
    var at: usize = 0;
    while (at <= content.len) {
        const end = std.mem.findScalarPos(u8, content, at, '\n') orelse content.len;
        const line = content[at..end];
        try out.raw(allocator, line);
        try out.list.append(allocator, '\n');
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len != 0 and trimmed[0] == '#') {
            const directive = std.mem.trimStart(u8, trimmed[1..], " \t");
            if (std.mem.startsWith(u8, directive, "undef")) {
                const rest = directive["undef".len..];
                if (rest.len != 0 and (rest[0] == ' ' or rest[0] == '\t')) {
                    var tokens = std.mem.tokenizeAny(u8, rest, " \t\r");
                    if (tokens.next()) |symbol| {
                        if (map.lookup(symbol)) |entry| {
                            try out.add(allocator, "#define {s} stdk_vendor_{s}_{s}\n", .{ entry.symbol, entry.owner orelse library, entry.symbol });
                        }
                    }
                }
            }
        }
        if (end == content.len) break;
        at = end + 1;
    }
    if (content.len != 0 and content[content.len - 1] == '\n') _ = out.list.pop();
    return out.done();
}

fn prefixStagedSources(io: std.Io, allocator: std.mem.Allocator, output: []const u8, identity: model.Identity, map: *const support.Map) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, output, .{ .iterate = true });
    defer dir.close(io);
    var walker = dir.walk(allocator) catch |err| return err;
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file or !isSourceFile(entry.path)) continue;
        const content = try dir.readFileAlloc(io, entry.path, allocator, .limited(1 << 28));
        const prefixed = try applyPrefix(allocator, content, try allocator.print("{s}/map.h", .{identity.header_stem}), map, identity.name);
        try support.writeFile(io, try support.join(allocator, &.{ output, entry.path }), prefixed);
    }
}
