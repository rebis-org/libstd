const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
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
pub const Flags = frame.Flags;
pub const Header = frame.Header;
pub const HeaderFields = frame.HeaderFields;
pub const HeaderScanner = frame.HeaderScanner;
pub const Trailer = frame.Trailer;
pub const trailer_size = frame.trailer_size;

const Crc32Tee = tee.CountingTee(.{ .crc32 = true });

pub const Options = struct {
    header: HeaderFields = .{},
    deflate: deflate.Options,
    provider: checksum.Provider = deflate_seam.default_provider,
};

pub fn encodeWorkspaceSize(options: Options) usize {
    return deflate_seam.encodeWorkspaceSize(options.provider, options.deflate);
}

pub fn encodedSizeBound(input_len: usize, options: Options) usize {
    return deflate.encodedSizeBound(input_len) +|
        frame.HeaderLayout.init(options.header).encoded_len +| frame.trailer_size;
}

pub fn inspect(input: []const u8) Exception!Header {
    return frame.parseHeader(input);
}

pub fn decodedSize(input: []const u8, history: []u8, provider: checksum.Provider) Exception!usize {
    if (history.len < deflate_history_size) return error.CapacityException;
    var counter = measurement.Counter.init(null);
    _ = try decode(input, &counter.writer, history, provider);
    return measurement.measuredLength(&counter);
}

pub const SinglePass = union(enum) {
    decoded: usize,
    fallback: usize,
};

const Member = struct {
    decoded_size: usize,
    end: usize,
};

fn readMember(
    input: []const u8,
    at: usize,
    history: []u8,
    output: *std.Io.Writer,
    provider: checksum.Provider,
) Exception!Member {
    const header = try frame.parseHeader(input[at..]);
    const data_start = at + header.byte_length;
    var tee_writer = Crc32Tee.initWithProvider(output, checksum.default_provider);
    const data_size = try deflate_seam.decodeSliceConsumed(provider, input[data_start..], &tee_writer.writer, history);
    if (data_size > input.len - data_start) return error.DataException;
    const trailer = try frame.Trailer.parse(input[data_start + data_size ..]);
    const written = try tee_writer.written();
    if (!trailer.matches(try tee_writer.crc32Value(), written)) return error.IntegrityException;
    return .{
        .decoded_size = std.math.cast(usize, written) orelse return error.ResourceException,
        .end = data_start + data_size + frame.trailer_size,
    };
}

pub fn decodeSinglePass(
    input: []const u8,
    output: []u8,
    history: []u8,
    provider: checksum.Provider,
    max_decoded_bytes: u64,
) Exception!SinglePass {
    if (history.len < deflate_history_size) return error.CapacityException;
    if (input.len >= std.math.maxInt(u32)) return .{ .fallback = 0 };
    if (input.len < frame.fixed_header_size + frame.trailer_size) return .{ .fallback = 0 };
    const claimed_size = std.mem.readInt(u32, input[input.len - 4 ..][0..4], .little);
    if (output.len < claimed_size) return .{ .fallback = 0 };
    if (claimed_size > max_decoded_bytes) return .{ .fallback = 0 };
    var sink_writer = std.Io.Writer.fixed(output);
    const member = readMember(input, 0, history, &sink_writer, provider) catch return .{ .fallback = sink_writer.end };
    if (member.end != input.len) return .{ .fallback = sink_writer.end };
    if (member.decoded_size > max_decoded_bytes) return .{ .fallback = sink_writer.end };
    return .{ .decoded = member.decoded_size };
}

pub fn decode(
    input: []const u8,
    output: *std.Io.Writer,
    history: []u8,
    provider: checksum.Provider,
) Exception!usize {
    if (history.len < deflate_history_size) return error.CapacityException;
    if (input.len == 0) return error.DataException;
    var total: usize = 0;
    var at: usize = 0;
    while (at < input.len) {
        const member = try readMember(input, at, history, output, provider);
        total = try bounds.addUsize(total, member.decoded_size);
        at = member.end;
    }
    return total;
}

pub fn encodeStream(
    source: *std.Io.Reader,
    output: *std.Io.Writer,
    history: []u8,
    options: Options,
) Exception!void {
    if (history.len < encodeWorkspaceSize(options)) return error.CapacityException;
    try frame.HeaderLayout.init(options.header).write(output);
    var compressor = try deflate_seam.initCompress(options.provider, output, history, options.deflate);
    defer compressor.deinit();
    var crc32 = checksum.Crc32.bind(checksum.default_provider, {});
    const total = try deflate.feed(checksum.Crc32, source, &compressor, &crc32);
    compressor.finish() catch return deflate_seam.compressFailureHint(&compressor) orelse error.IoException;
    try frame.writeTrailer(output, crc32.final({}), total);
}

fn encodeInto(output: []u8, payload: []const u8, history: []u8, options: Options) Exception![]const u8 {
    var source = std.Io.Reader.fixed(payload);
    var sink = std.Io.Writer.fixed(output);
    try encodeStream(&source, &sink, history, options);
    return output[0..sink.end];
}

const test_options: Options = .{
    .deflate = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 },
};
