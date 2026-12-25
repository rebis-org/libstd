const std = @import("std");

const support = @import("support.zig");

const Specs = [_]support.Spec{
    .{ .flag = "add-dir", .field = "dirs", .arity = .many },
    .{ .flag = "add-file", .field = "files", .arity = .many },
};

const Args = struct {
    dirs: std.ArrayList([]const u8) = .empty,
    files: std.ArrayList([]const u8) = .empty,
};

const Entry = struct {
    arc: []const u8,
    source: []const u8,
    kind: std.Io.File.Kind,
};

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];
    var entries: std.ArrayList(Entry) = .empty;
    var seen: std.StringHashMap(void) = .init(allocator);
    for (parsed.args.dirs.items) |spec| {
        const split = std.mem.findScalar(u8, spec, '=') orelse return error.invalid_add_dir;
        try addDir(allocator, io, &entries, &seen, spec[split + 1 ..], spec[0..split]);
    }
    for (parsed.args.files.items) |spec| {
        const split = std.mem.findScalar(u8, spec, '=') orelse return error.invalid_add_file;
        const source = try allocator.dupe(u8, spec[split + 1 ..]);
        const stat = try std.Io.Dir.cwd().statFile(io, source, .{});
        try pushEntry(&entries, &seen, try allocator.dupe(u8, spec[0..split]), source, stat.kind);
    }
    std.sort.block(Entry, entries.items, {}, entryLess);
    try writeArchive(allocator, io, output, entries.items);
}

fn entryLess(_: void, left: Entry, right: Entry) bool {
    return std.mem.order(u8, left.arc, right.arc) == .lt;
}

fn pushEntry(entries: *std.ArrayList(Entry), seen: *std.StringHashMap(void), arc: []const u8, source: []const u8, kind: std.Io.File.Kind) !void {
    if (seen.contains(arc)) {
        if (kind == .directory) return;
        return error.duplicate_entry;
    }
    try seen.put(arc, {});
    try entries.append(seen.allocator, .{ .arc = arc, .source = source, .kind = kind });
}

fn addDir(allocator: std.mem.Allocator, io: std.Io, entries: *std.ArrayList(Entry), seen: *std.StringHashMap(void), root: []const u8, prefix: []const u8) !void {
    if (prefix.len != 0) try pushEntry(entries, seen, try allocator.dupe(u8, prefix), root, .directory);
    var dir = try std.Io.Dir.cwd().openDir(io, root, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        const arc = try archivePath(allocator, prefix, entry.path);
        const source = try support.join(allocator, &.{ root, entry.path });
        try pushEntry(entries, seen, arc, source, entry.kind);
    }
}

fn archivePath(allocator: std.mem.Allocator, prefix: []const u8, relative: []const u8) ![]const u8 {
    const normalized = try allocator.dupe(u8, relative);
    for (normalized) |*byte| {
        if (byte.* == '\\') byte.* = '/';
    }
    if (prefix.len == 0) return normalized;
    return std.mem.concat(allocator, u8, &.{ prefix, "/", normalized });
}

fn writeArchive(allocator: std.mem.Allocator, io: std.Io, output: []const u8, entries: []const Entry) !void {
    _ = allocator;
    const cwd = std.Io.Dir.cwd();
    if (std.Io.Dir.path.dirname(output)) |parent| try cwd.createDirPath(io, parent);
    const out_file = try cwd.createFile(io, output, .{});
    defer out_file.close(io);
    var out_buffer: [8192]u8 = undefined;
    var file_writer = std.Io.File.Writer.initStreaming(out_file, io, &out_buffer);
    var compress_buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var compressor = try std.compress.flate.Compress.init(&file_writer.interface, &compress_buffer, .gzip, .default);
    var tar_writer: std.tar.Writer = .{ .underlying_writer = &compressor.writer };
    for (entries) |entry| {
        switch (entry.kind) {
            .directory => try tar_writer.writeDir(entry.arc, .{ .mode = 0o755, .mtime = 0 }),
            .sym_link => {
                var link_buffer: [support.max_path_bytes]u8 = undefined;
                const target = link_buffer[0..try cwd.readLink(io, entry.source, &link_buffer)];
                try tar_writer.writeLink(entry.arc, target, .{ .mode = 0o777, .mtime = 0 });
            },
            .file => {
                var input = try cwd.openFile(io, entry.source, .{});
                defer input.close(io);
                var read_buffer: [8192]u8 = undefined;
                var reader = std.Io.File.Reader.init(input, io, &read_buffer);
                const stat = try input.stat(io);
                try tar_writer.writeFileStream(entry.arc, stat.size, &reader.interface, .{ .mode = tarFileMode(stat), .mtime = 0 });
            },
            else => return error.unsupported_entry_kind,
        }
    }
    try tar_writer.finishPedantically();
    try compressor.finish();
    try file_writer.flush();
}

fn tarFileMode(stat: std.Io.File.Stat) u32 {
    if (@hasDecl(@TypeOf(stat.permissions), "toMode")) {
        if (stat.permissions.toMode() & 0o111 != 0) return 0o755;
    }
    return 0o644;
}
