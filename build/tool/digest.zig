const std = @import("std");

const support = @import("support.zig");

const Specs = [_]support.Spec{
    .{ .flag = "git", .field = "git", .required = true },
    .{ .flag = "tree", .field = "trees", .arity = .many },
    .{ .flag = "patch", .field = "patches", .arity = .many },
    .{ .flag = "format", .field = "format" },
};

const Args = struct {
    git: []const u8 = "",
    trees: std.ArrayList([]const u8) = .empty,
    patches: std.ArrayList([]const u8) = .empty,
    format: []const u8 = "hex",
};

pub fn main(init: std.process.Init) !void {
    return hostMain(init, 1);
}

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    const args = parsed.args;
    const zig_format = std.mem.eql(u8, args.format, "zig");
    if (!zig_format and !std.mem.eql(u8, args.format, "hex")) {
        std.debug.print("digest: unknown format {s}.\n", .{args.format});
        return error.invalid_format;
    }
    if (args.trees.items.len == 0) {
        std.debug.print("digest: name at least one --tree.\n", .{});
        return error.missing_tree;
    }
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    for (args.trees.items) |tree| {
        const result = support.run(allocator, io, &.{ args.git, "-C", tree, "rev-parse", "HEAD" }, null) catch |err| {
            std.debug.print("digest: could not run {s} for {s}: {s}.\n", .{ args.git, tree, @errorName(err) });
            return err;
        };
        if (!support.succeeded(result)) {
            if (result.stderr.len != 0) std.debug.print("{s}", .{result.stderr});
            std.debug.print("digest: {s} is not a readable git tree.\n", .{tree});
            return error.tree_unavailable;
        }
        hash.update("tree\x00");
        hash.update(std.Io.Dir.path.basename(tree));
        hash.update("\x00");
        hash.update(std.mem.trim(u8, result.stdout, " \t\r\n"));
        hash.update("\x00");
    }
    for (args.patches.items) |patch| {
        const bytes = support.readFile(io, allocator, patch, 1 << 26) catch |err| {
            std.debug.print("digest: could not read patch {s}: {s}.\n", .{ patch, @errorName(err) });
            return err;
        };
        hash.update("patch\x00");
        hash.update(std.Io.Dir.path.basename(patch));
        hash.update("\x00");
        hash.update(bytes);
        hash.update("\x00");
    }
    var raw: [32]u8 = undefined;
    hash.final(&raw);
    const hex = std.fmt.bytesToHex(raw, .lower);
    if (parsed.positionals.len == 0) {
        var buffer: [65]u8 = undefined;
        @memcpy(buffer[0..64], &hex);
        buffer[64] = '\n';
        try std.Io.File.stdout().writeStreamingAll(io, &buffer);
        return;
    }
    const output = if (zig_format)
        try allocator.print("pub const digest = \"{s}\";\n", .{hex})
    else
        try allocator.print("{s}\n", .{hex});
    try support.writeFile(io, parsed.positionals[0], output);
}
