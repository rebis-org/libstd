const std = @import("std");

const measurement = @import("../../common/primitive/measurement.zig");
const resource = @import("../../kernel/resource.zig");
const vocabulary = @import("../../kernel/vocabulary.zig");
const gzip = @import("../../representation/grammar/gzip/onprem.zig");
const zlib = @import("../../representation/grammar/zlib/onprem.zig");
const deflate = @import("../../representation/leaf/deflate/onprem.zig");
const deflate_seam = @import("../../representation/leaf/deflate/seam.zig");
const zstd = @import("../../representation/leaf/zstd/onprem.zig");
const zstd_seam = @import("../../representation/leaf/zstd/seam.zig");
const resource_helpers = @import("../resource.zig");

const Exception = vocabulary.Exception;

pub fn planCountedEncode(source: *resource.Resource, decoded_limit: u64, encoded_limit: u64, work_limit: u64, comptime map_io_failure: bool, comptime encode_fn: fn (input: *std.Io.Reader, output: *std.Io.Writer, args: anytype) Exception!void, args: anytype) Exception!usize {
    _ = map_io_failure;
    var bounded_source: resource.BoundedReader = undefined;
    bounded_source.init(source, decoded_limit);
    var counter = measurement.Counter.init(null);
    try encode_fn(&bounded_source.reader, &counter.writer, args);
    const output_size = try counter.written();
    if (output_size > encoded_limit) return error.ResourceException;
    const consumed = decoded_limit - bounded_source.limit;
    if (consumed + output_size > work_limit) return error.ResourceException;
    try resource_helpers.rejectOverLimit(source, bounded_source.limit == 0);
    try source.rewind();
    return std.math.cast(usize, output_size) orelse error.ResourceException;
}

pub fn planDeflateDecode(provider: deflate_seam.Provider, source: *resource.Resource, history: []u8, encoded_limit: u64, decoded_limit: u64) Exception!usize {
    var bounded_source: resource.BoundedReader = undefined;
    bounded_source.init(source, encoded_limit);
    var counter = measurement.Counter.init(null);
    var inflater = try deflate_seam.Decode.initBound(provider, &bounded_source.reader, history);
    defer deflate_seam.deinitDecode(&inflater);
    _ = inflater.readerPtr().streamRemaining(&counter.writer) catch |err| return switch (err) {
        error.WriteFailed => error.IoException,
        else => deflate_seam.decodeFailureHint(&inflater) orelse error.DataException,
    };
    try source.rewind();
    const output_size = try counter.written();
    if (output_size > decoded_limit) return error.ResourceException;
    return std.math.cast(usize, output_size) orelse error.ResourceException;
}

pub fn gzipEncodeStream(input: *std.Io.Reader, output: *std.Io.Writer, args: anytype) Exception!void {
    try gzip.encodeStream(input, output, args.history, args.options);
}

pub fn zlibEncodeStream(input: *std.Io.Reader, output: *std.Io.Writer, args: anytype) Exception!void {
    try zlib.encodeStream(input, output, args.history, args.options);
}

pub fn deflateEncodeStream(input: *std.Io.Reader, output: *std.Io.Writer, args: anytype) Exception!void {
    var compressor = try deflate_seam.initCompress(args.provider, output, args.history, args.options);
    defer compressor.deinit();
    _ = std.Io.Reader.streamRemaining(input, &compressor.writer) catch return error.IoException;
    compressor.finish() catch return error.IoException;
}

pub fn zstdEncodeStream(input: *std.Io.Reader, output: *std.Io.Writer, args: anytype) Exception!void {
    _ = try zstd_seam.encodeStream(args.provider, input, output, args.history, args.workspace, args.options);
}
