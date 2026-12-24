const std = @import("std");

const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");
pub const Options = @import("options.zig").Options;

fn prepare(input: []const u8, output: []u8) transform.Exception![]u8 {
    if (output.len < input.len) return error.CapacityException;
    @memcpy(output[0..input.len], input);
    return output[0..input.len];
}

fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = scratch;
    onprem.encode(options.kind, options.start_offset, try prepare(input, output));
    return input.len;
}

fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = scratch;
    onprem.decode(options.kind, options.start_offset, try prepare(input, output));
    return input.len;
}

fn requiredSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ scratch, options };
    return input.len;
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ scratch, options };
    return input.len;
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return input_len;
}

fn noWorkspace(options: Options) usize {
    _ = options;
    return 0;
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "bcj",
    .encode = encode,
    .required_size = requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = decode,
    .decode_in_place = decode,
    .decoded_size = decodedSize,
    .decode_workspace_size = noWorkspace,
    .encode_workspace_size = noWorkspace,
};
