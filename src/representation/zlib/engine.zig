const std = @import("std");

const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");
const steps = @import("steps.zig");
pub const Options = @import("options.zig").Options;

fn encodeReader(source: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    return onprem.encodeStream(source, output, history, options);
}

fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    _ = try onprem.decode(input, writer, history, options.provider);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    return onprem.encodedSizeBound(input_len, options);
}

fn decodeWorkspaceSize(options: Options) usize {
    _ = options;
    return onprem.deflate_history_size;
}

fn encodeWorkspaceSize(options: Options) usize {
    return onprem.encodeWorkspaceSize(options);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "zlib",
    .encode_reader = encodeReader,
    .encoded_size_bound = encodedSizeBound,
    .decode_stream = decodeToWriter,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .DecodeStepped = steps.Decode,
    .EncodeStepped = steps.Encode,
};
