const std = @import("std");

const kernel_catalog = @import("kernel/catalog.zig");
const render = @import("kernel/render.zig");

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();
    const catalog_path = args.next() orelse return error.MissingArgument;
    const header_path = args.next() orelse return error.MissingArgument;
    const module_map_path = args.next() orelse return error.MissingArgument;
    const framework_module_map_path = args.next() orelse return error.MissingArgument;
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = catalog_path, .data = kernel_catalog.catalog_json });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = header_path, .data = render.header });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = module_map_path, .data = render.module_map });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = framework_module_map_path, .data = render.framework_module_map });
}
