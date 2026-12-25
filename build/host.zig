const std = @import("std");

const audit = @import("tool/audit.zig");
const check = @import("tool/check.zig");
const digest = @import("tool/digest.zig");
const gen = @import("tool/gen.zig");
const pack = @import("tool/pack.zig");
const prebuilt = @import("tool/prebuilt.zig");
const prefix = @import("tool/prefix.zig");
const schema = @import("tool/schema.zig");
const select = @import("tool/select.zig");
const stage = @import("tool/stage.zig");
const wrap = @import("tool/wrap.zig");

pub fn main(init: std.process.Init) !void {
    var iterator = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer iterator.deinit();
    _ = iterator.next();
    const command = iterator.next() orelse return error.missing_command;
    const skip = 2;
    if (std.mem.eql(u8, command, "audit")) return audit.hostMain(init, skip);
    if (std.mem.eql(u8, command, "check")) return check.hostMain(init, skip);
    if (std.mem.eql(u8, command, "digest")) return digest.hostMain(init, skip);
    if (std.mem.eql(u8, command, "gen")) return gen.hostMain(init, skip);
    if (std.mem.eql(u8, command, "pack")) return pack.hostMain(init, skip);
    if (std.mem.eql(u8, command, "prefix")) return prefix.hostMain(init, skip);
    if (std.mem.eql(u8, command, "prebuilt")) return prebuilt.hostMain(init, skip);
    if (std.mem.eql(u8, command, "schema")) return schema.hostMain(init, skip);
    if (std.mem.eql(u8, command, "select")) return select.hostMain(init, skip);
    if (std.mem.eql(u8, command, "stage")) return stage.hostMain(init, skip);
    if (std.mem.eql(u8, command, "wrap")) return wrap.hostMain(init, skip);
    std.debug.print("unknown build command: {s}.\n", .{command});
    return error.unknown_command;
}
