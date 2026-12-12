const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const spanguard = @import("../../../common/primitive/spanguard.zig");
const onprem = @import("onprem.zig");

const std_lzma = std.compress.lzma;
pub const Exception = exception.Exception;
pub const Options = onprem.Options;
pub const Properties = onprem.Properties;

fn scratchNeed(properties: Properties) usize {
    const literal = @as(usize, 0x300) * properties.literalContextCount() * @sizeOf(u16);
    const state: usize = 4096;
    return std.mem.alignForward(usize, literal + state + properties.dictionary_size, @alignOf(u64)) + @alignOf(u64);
}

fn stdProperties(properties: Properties) std_lzma.Decode.Properties {
    return .{ .lc = @intCast(properties.lc), .lp = @intCast(properties.lp), .pb = @intCast(properties.pb) };
}

fn initDecoder(reader: *std.Io.Reader, allocator: std.mem.Allocator, staging: []u8, options: Options) Exception!std_lzma.Decompress {
    const dictionary_size = options.properties.dictionary_size;
    const params: std_lzma.Decode.Params = .{
        .properties = stdProperties(options.properties),
        .dict_size = dictionary_size + 1,
        .unpacked_size = null,
    };
    return std_lzma.Decompress.initParams(reader, allocator, staging, params, dictionary_size) catch |err| return exception.fromStd(err);
}

fn primeWindow(decoder: *std_lzma.Decompress, options: Options) Exception!void {
    decoder.buffer.buf.ensureTotalCapacityPrecise(decoder.gpa, options.properties.dictionary_size) catch return error.CapacityException;
}

fn classifyFailure(options: Options, err: std_lzma.Decompress.Error, produced: usize, oom: Exception) Exception {
    return switch (err) {
        error.OutOfMemory => oom,
        error.CorruptInput => if (produced == options.properties.dictionary_size) error.UnsupportedException else error.DataException,
        else => error.DataException,
    };
}

fn spanOverflow(options: Options, span_len: usize) Exception {
    const declared = options.unpack_size orelse return error.CapacityException;
    const expected = std.math.cast(usize, declared) orelse return error.CapacityException;
    if (expected > span_len) return error.CapacityException;
    return error.DataException;
}

fn guardDecodedCount(options: Options, produced: usize) Exception!void {
    const declared = options.unpack_size orelse return;
    const expected = std.math.cast(usize, declared) orelse return error.ResourceException;
    if (produced != expected) return error.DataException;
}

fn overranDeclared(options: Options, written: usize, produced: usize) bool {
    const declared = options.unpack_size orelse return false;
    const expected = std.math.cast(usize, declared) orelse return false;
    return written == expected and produced > expected;
}

fn publishPrefix(decoder: *std_lzma.Decompress, output: []u8) void {
    const staged_len = @min(decoder.reader.end, output.len);
    if (decoder.reader.buffer.ptr != output.ptr) @memcpy(output[0..staged_len], decoder.reader.buffer[0..staged_len]);
    const produced = @min(decoder.buffer.len, output.len);
    const ring = decoder.buffer.buf.items;
    for (output[staged_len..produced], ring[staged_len..produced]) |*destination, source| destination.* = source;
}

fn drive(reader: *std.Io.Reader, output: []u8, scratch: []u8, options: Options) Exception!usize {
    try options.properties.validate();
    var fixed_buffer = std.heap.FixedBufferAllocator.init(scratch);
    var guard = spanguard.SpanGuardAllocator{ .backing = fixed_buffer.allocator(), .span = output };
    var decoder = try initDecoder(reader, guard.allocator(), output, options);
    defer decoder.deinit();
    defer {
        if (decoder.reader.buffer.ptr == output.ptr) decoder.reader.buffer = &.{};
    }
    try primeWindow(&decoder, options);
    var sink = std.Io.Writer.Discarding.init(&.{});
    _ = decoder.reader.streamRemaining(&sink.writer) catch |err| {
        if (decoder.err) |decoder_error| {
            const verdict = classifyFailure(options, decoder_error, decoder.buffer.len, spanOverflow(options, output.len));
            if (decoder_error == error.OutOfMemory and verdict == error.DataException) publishPrefix(&decoder, output);
            return verdict;
        }
        return exception.fromStd(err);
    };
    const produced = decoder.buffer.len;
    if (produced > output.len) {
        const verdict = spanOverflow(options, output.len);
        if (verdict == error.DataException) publishPrefix(&decoder, output);
        return verdict;
    }
    try guardDecodedCount(options, produced);
    return produced;
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    var reader = std.Io.Reader.fixed(input);
    const produced = try drive(&reader, output, scratch, options);
    if (options.reject_trailing and reader.seek != input.len) return error.DataException;
    return produced;
}

fn streamOwned(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options, comptime declared_overrun: bool) Exception!usize {
    try options.properties.validate();
    var fixed_buffer = std.heap.FixedBufferAllocator.init(scratch);
    var reader = std.Io.Reader.fixed(input);
    var decoder = try initDecoder(&reader, fixed_buffer.allocator(), &.{}, options);
    defer decoder.deinit();
    _ = decoder.reader.streamRemaining(writer) catch |err| {
        if (decoder.err) |decoder_error| return classifyFailure(options, decoder_error, decoder.buffer.len, error.CapacityException);
        if (declared_overrun and err == error.WriteFailed and overranDeclared(options, writer.end, decoder.buffer.len)) return error.DataException;
        return exception.fromStd(err);
    };
    try guardDecodedCount(options, decoder.buffer.len);
    if (options.reject_trailing and reader.seek != input.len) return error.DataException;
    return decoder.buffer.len;
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = try streamOwned(input, writer, scratch, options, true);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var sink = std.Io.Writer.Discarding.init(&.{});
    return streamOwned(input, &sink.writer, scratch, options, false);
}

pub const decodeInPlace = decode;

const Encoded = struct { buffer: []u8, len: usize };

fn encodePayload(allocator: std.mem.Allocator, input: []const u8, properties: Properties, options: Options) !Encoded {
    const encode_scratch = try allocator.alloc(u8, @max(onprem.encodeWorkspaceSize(properties), onprem.encodeWorkspaceSizeBt(properties)));
    defer allocator.free(encode_scratch);
    const buffer = try allocator.alloc(u8, onprem.encodedSizeBound(input.len));
    errdefer allocator.free(buffer);
    var sink = std.Io.Writer.fixed(buffer);
    try onprem.encodeToWriter(input, &sink, encode_scratch, options);
    return .{ .buffer = buffer, .len = sink.end };
}
