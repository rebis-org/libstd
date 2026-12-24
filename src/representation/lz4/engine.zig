const std = @import("std");

const transform = @import("../transform.zig");
const seam = @import("seam.zig");
const steps = @import("steps.zig");
pub const Options = @import("options.zig").Options;

fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return seam.decode(options.provider, input, output, scratch, options);
}

fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return seam.decodeInPlace(options.provider, input, output, scratch, options);
}

fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) transform.Exception!void {
    return seam.decodeToWriter(options.provider, input, writer, scratch, options);
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return seam.decodedSize(options.provider, input, scratch, options);
}

fn requiredSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return seam.requiredSize(options.provider, input, scratch, options);
}

fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return seam.encode(options.provider, input, output, scratch, options);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return seam.encodedSizeBound(input_len);
}

fn decodeWorkspaceSize(options: Options) usize {
    return seam.decodeWorkspaceSize(options.provider);
}

fn encodeWorkspaceSize(options: Options) usize {
    return seam.encodeWorkspaceSize(options.provider);
}

fn frameContentSize(input: []const u8, options: Options) transform.Exception!?u64 {
    return seam.frameContentSize(options.provider, input);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "lz4",
    .encode = encode,
    .required_size = requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = decode,
    .decode_in_place = decodeInPlace,
    .decode_stream = decodeToWriter,
    .decoded_size = decodedSize,
    .frame_content_size = frameContentSize,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .DecodeStepped = steps.Decode,
    .EncodeStepped = steps.Encode,
};
