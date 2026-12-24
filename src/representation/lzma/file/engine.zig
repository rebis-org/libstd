const std = @import("std");

const transform = @import("../../transform.zig");
const lzma = @import("../onprem.zig");
const lzma_seam = @import("../seam.zig");
const onprem = @import("onprem.zig");

pub const Options = struct {
    codec: lzma.Options,
    provider: lzma_seam.Provider,
};

fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.encode(input, output, scratch, options.codec);
}

fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) transform.Exception!void {
    return onprem.encodeToWriter(input, writer, scratch, options.codec);
}

fn requiredSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.requiredSize(input, scratch, options.codec);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return onprem.encodedSizeBound(input_len);
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.decodedSize(input, scratch, options.provider);
}

fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    return onprem.decodeInPlace(input, output, scratch, options.provider);
}

fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) transform.Exception!void {
    return onprem.decodeToWriter(input, writer, scratch, options.provider);
}

fn decodeWorkspaceSize(options: Options) usize {
    return lzma.decodeWorkspaceSize(options.codec.properties);
}

fn encodeWorkspaceSize(options: Options) usize {
    if (options.codec.match_finder == .bt4) return lzma.encodeWorkspaceSizeBt(options.codec.properties);
    return lzma.encodeWorkspaceSize(options.codec.properties);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "lzma-file",
    .encode = encode,
    .encode_stream = encodeToWriter,
    .required_size = requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode_in_place = decodeInPlace,
    .decode_stream = decodeToWriter,
    .decoded_size = decodedSize,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
};
