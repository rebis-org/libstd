const std = @import("std");

const abi_catalog = @import("abi/catalog.zig");
const abi_probe = @import("abi/probes/probe.zig");
const abi_render = @import("abi/render.zig");

const catalog_json = abi_catalog.json;

const module_map = "module StdK {\n  header \"stdk.h\"\n  export *\n}\n";

const framework_module_map = "framework module StdK {\n    header \"stdk.h\"\n    export *\n}\n";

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
    const probe_path = args.next() orelse return error.MissingArgument;
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = catalog_path, .data = catalog_json });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = header_path, .data = abi_render.section });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = module_map_path, .data = module_map });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = framework_module_map_path, .data = framework_module_map });
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = probe_path, .data = abi_probe.section });
}
