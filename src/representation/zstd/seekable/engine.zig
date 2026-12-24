const std = @import("std");

const transform = @import("../../transform.zig");
const onprem = @import("onprem.zig");

pub const Options = struct {
    codec: onprem.Options,
    workspace: []u32 = &.{},
    records: []onprem.Record = &.{},
};

fn decodeStream(input: []const u8, writer: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    _ = try onprem.decode(input, writer, history, options.codec);
}

fn decodedSize(input: []const u8, history: []u8, options: Options) transform.Exception!usize {
    return onprem.decodedSize(input, history, options.codec);
}

fn encodeStream(input: []const u8, writer: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    return onprem.encodeToWriter(input, writer, history, options.workspace, options.records, options.codec);
}

fn encode(input: []const u8, output: []u8, history: []u8, options: Options) transform.Exception!usize {
    return onprem.encode(input, output, history, options.workspace, options.records, options.codec);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    return onprem.encodedSizeBound(input_len, options.codec);
}

fn historySize(options: Options) usize {
    return onprem.historySize(options.codec);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "zstd-seekable",
    .encode = encode,
    .encode_stream = encodeStream,
    .encoded_size_bound = encodedSizeBound,
    .decode_stream = decodeStream,
    .decoded_size = decodedSize,
    .decode_workspace_size = historySize,
    .encode_workspace_size = historySize,
};
