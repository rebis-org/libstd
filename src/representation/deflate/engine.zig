const std = @import("std");

const seam = @import("seam");

const transform = @import("../transform.zig");
const onprem = @import("onprem.zig");
const codec_options = @import("options.zig");
const deflate_seam = @import("seam.zig");
const steps = @import("steps.zig");

pub const Options = struct {
    codec: codec_options.Options,
    provider: seam.Provider,
};

fn encodeReader(source: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    var compressor = try deflate_seam.initCompress(options.provider, output, history, options.codec);
    defer compressor.deinit();
    _ = std.Io.Reader.streamRemaining(source, &compressor.writer) catch return error.IoException;
    compressor.finish() catch return deflate_seam.compressFailureHint(&compressor) orelse error.IoException;
}

fn decodeStream(input: []const u8, writer: *std.Io.Writer, history: []u8, options: Options) transform.Exception!void {
    var source = std.Io.Reader.fixed(input);
    var inflater = try deflate_seam.Decode.initBound(options.provider, &source, history);
    defer deflate_seam.deinitDecode(&inflater);
    _ = inflater.readerPtr().streamRemaining(writer) catch |err| return switch (err) {
        error.WriteFailed => error.IoException,
        else => deflate_seam.decodeFailureHint(&inflater) orelse error.DataException,
    };
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return onprem.encodedSizeBound(input_len);
}

fn decodeWorkspaceSize(options: Options) usize {
    _ = options;
    return onprem.history_size;
}

fn encodeWorkspaceSize(options: Options) usize {
    return deflate_seam.encodeWorkspaceSize(options.provider, options.codec);
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "deflate",
    .encode_reader = encodeReader,
    .encoded_size_bound = encodedSizeBound,
    .decode_stream = decodeStream,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .DecodeStepped = steps.Decode,
    .EncodeStepped = steps.Encode,
};
