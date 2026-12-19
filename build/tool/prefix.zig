const std = @import("std");

const model = @import("../plan/library.zig");
const support = @import("support.zig");

const Specs = [_]support.Spec{
    .{ .flag = "lib", .field = "library", .required = true },
    .{ .flag = "map", .field = "map_path", .required = true },
    .{ .flag = "bridge", .field = "bridges", .arity = .many },
};

const Args = struct {
    library: []const u8 = "",
    map_path: []const u8 = "",
    bridges: std.ArrayList([]const u8) = .empty,
};

pub fn hostMain(init: std.process.Init, skip: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const io = init.io;
    const parsed = try support.parseProcess(Args, &Specs, allocator, init.minimal.args, skip);
    if (parsed.positionals.len == 0) return error.missing_output;
    const output = parsed.positionals[0];
    const library = model.byName(parsed.args.library) orelse return error.unknown_library;
    const identity = model.identity(library);
    const map = try support.Map.parse(allocator, try support.readFile(io, allocator, parsed.args.map_path, 1 << 20));
    try std.Io.Dir.cwd().createDirPath(io, output);
    const comment = try allocator.print("Generated namespace map: defined vendor globals carry the stdk_vendor_{s}_ prefix.", .{identity.name});
    try support.writeFile(io, try support.join(allocator, &.{ output, identity.header_stem, "map.h" }), try map.renderHeader(allocator, identity.name, comment));
    try support.writeFile(io, try support.join(allocator, &.{ output, identity.header_stem, "bridge.h" }), try support.renderBridge(allocator, identity.name, identity.header_stem, parsed.args.bridges.items, false));
}
