const std = @import("std");

const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");
pub const Options = @import("options.zig").Options;

fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = scratch;
    var streams = options.streams;
    streams.main = input;
    const produced = try onprem.decode(streams, output);
    const declared = std.math.cast(usize, options.unpacked_size) orelse return error.ResourceException;
    if (produced != declared) return error.DataException;
    return produced;
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ input, scratch };
    return std.math.cast(usize, options.unpacked_size) orelse error.ResourceException;
}

fn noWorkspace(options: Options) usize {
    _ = options;
    return 0;
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "bcj2",
    .decode_only = true,
    .decode = decode,
    .decoded_size = decodedSize,
    .decode_workspace_size = noWorkspace,
};
