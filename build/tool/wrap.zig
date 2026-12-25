const std = @import("std");

const support = @import("support.zig");

const Specs = [_]support.Spec{
    .{ .flag = "library", .field = "library", .required = true },
    .{ .flag = "headers", .field = "headers", .required = true },
    .{ .flag = "plist", .field = "plist", .required = true },
    .{ .flag = "binary", .field = "binary", .required = true },
    .{ .flag = "versioned", .field = "versioned", .arity = .flag },
};

const Args = struct {
    library: []const u8 = "",
    headers: []const u8 = "",
    plist: []const u8 = "",
    binary: []const u8 = "",
    versioned: bool = false,
};

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];
    std.Io.Dir.cwd().deleteTree(io, output) catch {};
    const args = parsed.args;
    const header = try support.join(allocator, &.{ args.headers, "stdk.h" });
    const module_map = try support.join(allocator, &.{ args.headers, "module.modulemap" });
    if (args.versioned) {
        try wrapVersioned(allocator, io, args, output, header, module_map);
    } else {
        try wrapFlat(allocator, io, args, output, header, module_map);
    }
}

fn wrapVersioned(allocator: std.mem.Allocator, io: std.Io, args: Args, output: []const u8, header: []const u8, module_map: []const u8) !void {
    const versions_dir = try support.join(allocator, &.{ output, "Versions" });
    const current_dir = try support.join(allocator, &.{ versions_dir, "A" });
    try makeDir(io, try support.join(allocator, &.{ current_dir, "Headers" }));
    try makeDir(io, try support.join(allocator, &.{ current_dir, "Modules" }));
    try makeDir(io, try support.join(allocator, &.{ current_dir, "Resources" }));
    const binary = try support.join(allocator, &.{ current_dir, args.binary });
    try copyFile(io, args.library, binary);
    try removeSignature(allocator, io, binary);
    try copyFile(io, header, try support.join(allocator, &.{ current_dir, "Headers", "stdk.h" }));
    try copyFile(io, module_map, try support.join(allocator, &.{ current_dir, "Headers", "module.modulemap" }));
    try copyFile(io, module_map, try support.join(allocator, &.{ current_dir, "Modules", "module.modulemap" }));
    try copyFile(io, args.plist, try support.join(allocator, &.{ current_dir, "Resources", "Info.plist" }));
    const cwd = std.Io.Dir.cwd();
    try cwd.symLink(io, "A", try support.join(allocator, &.{ versions_dir, "Current" }), .{});
    try cwd.symLink(io, try support.join(allocator, &.{ "Versions", "Current", args.binary }), try support.join(allocator, &.{ output, args.binary }), .{});
    try cwd.symLink(io, "Versions/Current/Headers", try support.join(allocator, &.{ output, "Headers" }), .{});
    try cwd.symLink(io, "Versions/Current/Modules", try support.join(allocator, &.{ output, "Modules" }), .{});
    try cwd.symLink(io, "Versions/Current/Resources", try support.join(allocator, &.{ output, "Resources" }), .{});
    try sign(allocator, io, output);
}

fn wrapFlat(allocator: std.mem.Allocator, io: std.Io, args: Args, output: []const u8, header: []const u8, module_map: []const u8) !void {
    try makeDir(io, try support.join(allocator, &.{ output, "Headers" }));
    try makeDir(io, try support.join(allocator, &.{ output, "Modules" }));
    const binary = try support.join(allocator, &.{ output, args.binary });
    try copyFile(io, args.library, binary);
    try removeSignature(allocator, io, binary);
    try copyFile(io, header, try support.join(allocator, &.{ output, "Headers", "stdk.h" }));
    try copyFile(io, module_map, try support.join(allocator, &.{ output, "Headers", "module.modulemap" }));
    try copyFile(io, module_map, try support.join(allocator, &.{ output, "Modules", "module.modulemap" }));
    try copyFile(io, args.plist, try support.join(allocator, &.{ output, "Info.plist" }));
    try sign(allocator, io, output);
}

fn makeDir(io: std.Io, path: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, path);
}

fn copyFile(io: std.Io, source: []const u8, destination: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    if (std.Io.Dir.path.dirname(destination)) |parent| try cwd.createDirPath(io, parent);
    var input = try cwd.openFile(io, source, .{});
    defer input.close(io);
    const stat = try input.stat(io);
    var output = try cwd.createFile(io, destination, .{});
    defer output.close(io);
    var read_buffer: [8192]u8 = undefined;
    var reader = std.Io.File.Reader.init(input, io, &read_buffer);
    var write_buffer: [8192]u8 = undefined;
    var writer = std.Io.File.Writer.initStreaming(output, io, &write_buffer);
    _ = try writer.interface.sendFileAll(&reader, .unlimited);
    try writer.flush();
    try output.setPermissions(io, stat.permissions);
}

fn removeSignature(allocator: std.mem.Allocator, io: std.Io, binary: []const u8) !void {
    const result = support.run(allocator, io, &.{ "codesign", "--remove-signature", binary }, null) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    _ = result;
}

fn sign(allocator: std.mem.Allocator, io: std.Io, output: []const u8) !void {
    const result = try support.run(allocator, io, &.{ "codesign", "--force", "--sign", "-", output }, null);
    if (!support.succeeded(result)) {
        std.debug.print("codesign failed for {s}.\n{s}\n", .{ output, result.stderr });
        return error.codesign_failed;
    }
}
