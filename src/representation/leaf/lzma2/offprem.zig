const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const spanguard = @import("../../../common/primitive/spanguard.zig");
const model = @import("model.zig");
const onprem = @import("onprem.zig");
const wire = @import("wire.zig");

const std_lzma2 = std.compress.lzma2;
pub const Exception = exception_prim.Exception;
pub const InPlaceResult = onprem.InPlaceResult;
pub const Options = onprem.Options;

pub const in_place_result = true;

fn decompress(reader: *std.Io.Reader, sink: *std.Io.Writer.Allocating) Exception!u64 {
    const allocator = sink.allocator;
    var decoder = std_lzma2.Decode.init(allocator) catch |err| return classify(err);
    defer decoder.deinit(allocator);
    return decoder.decompress(reader, sink) catch |err| return classify(err);
}

fn classify(err: anyerror) Exception {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.CapacityException,
        error.ReadFailed => error.IoException,
        else => error.DataException,
    };
}

fn decodeSpan(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!InPlaceResult {
    _ = try model.canonicalProperties(options);
    var fixed_buffer = std.heap.FixedBufferAllocator.init(scratch);
    var guard = spanguard.SpanGuardAllocator{ .backing = fixed_buffer.allocator(), .span = output };
    var sink: std.Io.Writer.Allocating = .initOwnedSlice(guard.allocator(), output);
    var reader = std.Io.Reader.fixed(input);
    const consumed = try decompress(&reader, &sink);
    const produced = sink.writer.end;
    if (produced > output.len) return error.CapacityException;
    try model.checkWork(input.len, produced, options);
    return .{
        .produced = produced,
        .consumed = std.math.cast(usize, consumed) orelse return error.ResourceException,
    };
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return (try decodeSpan(input, output, scratch, options)).produced;
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!InPlaceResult {
    return decodeSpan(input, output, scratch, options);
}

fn decodeTo(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options, input_len: ?usize) Exception!void {
    _ = try model.canonicalProperties(options);
    var fixed_buffer = std.heap.FixedBufferAllocator.init(scratch);
    var sink: std.Io.Writer.Allocating = .init(fixed_buffer.allocator());
    defer sink.deinit();
    _ = try decompress(reader, &sink);
    const produced = sink.writer.end;
    try model.checkWork(input_len orelse 0, produced, options);
    writer.writeAll(sink.writer.buffer[0..produced]) catch return error.CapacityException;
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    var reader = std.Io.Reader.fixed(input);
    try decodeTo(&reader, writer, scratch, options, input.len);
}

pub fn decodeStream(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    try decodeTo(reader, writer, scratch, options, null);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    return wire.decodedSize(input, options.max_work);
}
