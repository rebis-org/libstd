const std = @import("std");

const kernel_catalog = @import("kernel/catalog.zig");

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    const output_path = args.next() orelse return error.MissingArgument;
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = output_path, .data = kernel_catalog.catalog_json });
}
