const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const tee = @import("../../../common/primitive/tee.zig");
const deflate = @import("../../leaf/deflate/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const frame = @import("frame.zig");

const Exception = exception_prim.Exception;
pub const deflate_history_size = deflate.history_size;
pub const default_provider = deflate_seam.default_provider;
pub const Header = frame.Header;
pub const Trailer = frame.Trailer;
pub const header_size = frame.header_size;
pub const trailer_size = frame.trailer_size;
pub const window_size_max = frame.window_size_max;

pub const Options = struct {
    deflate: deflate.Options,
    provider: checksum.Provider = deflate_seam.default_provider,
};

pub fn encodeWorkspaceSize(options: Options) usize {
    return deflate_seam.encodeWorkspaceSize(options.provider, options.deflate);
}

pub fn encodedSizeBound(input_len: usize, options: Options) usize {
    _ = options;
    return deflate.encodedSizeBound(input_len) +| (header_size + trailer_size);
}

pub fn inspect(input: []const u8) Exception!Header {
    return (try Header.parse(input)) orelse error.DataException;
}

pub fn decodedSize(input: []const u8, history: []u8, provider: checksum.Provider) Exception!usize {
    if (history.len < deflate_history_size) return error.CapacityException;
    var counter = measurement.Counter.init(null);
    _ = try decode(input, &counter.writer, history, provider);
    return measurement.measuredLength(&counter);
}

pub fn decode(input: []const u8, output: *std.Io.Writer, history: []u8, provider: checksum.Provider) Exception!usize {
    if (history.len < deflate_history_size) return error.CapacityException;
    if (!deflate_seam.decodeServed(provider)) return error.UnsupportedException;
    const header = (try Header.parse(input)) orelse return error.DataException;
    if (header.hasDictionary()) return error.UnsupportedException;
    const data_start = header.encodedLength();
    var tee_writer = tee.CountingTee(.{ .adler32 = true }).initWithProvider(output, checksum.default_provider);
    const consumed = try deflate_seam.decodeSliceConsumed(provider, input[data_start..], &tee_writer.writer, history);
    if (consumed > input.len - data_start) return error.DataException;
    const trailer_start = data_start + consumed;
    if (input.len - trailer_start != trailer_size) return error.DataException;
    const trailer = try Trailer.parse(input[trailer_start..]);
    if (!trailer.matches(try tee_writer.adler32Value())) return error.IntegrityException;
    return std.math.cast(usize, try tee_writer.written()) orelse error.ResourceException;
}

pub fn encodeStream(source: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) Exception!void {
    if (history.len < encodeWorkspaceSize(options)) return error.CapacityException;
    var compressor = try deflate_seam.initCompress(options.provider, output, history, options.deflate);
    defer compressor.deinit();
    const header = Header{ .window_size = window_size_max };
    try header.write(output);
    var adler32 = checksum.Adler32.bind(checksum.default_provider, {});
    _ = try deflate.feed(checksum.Adler32, source, &compressor, &adler32);
    compressor.finish() catch return deflate_seam.compressFailureHint(&compressor) orelse error.IoException;
    const trailer = Trailer{ .adler32 = adler32.final({}) };
    try trailer.write(output);
}

const test_options: Options = .{
    .deflate = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 },
};

fn encodeInto(output: []u8, payload: []const u8, history: []u8, options: Options) Exception![]const u8 {
    var source = std.Io.Reader.fixed(payload);
    var sink = std.Io.Writer.fixed(output);
    try encodeStream(&source, &sink, history, options);
    return output[0..sink.end];
}
