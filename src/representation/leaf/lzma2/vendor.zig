const std = @import("std");

const c = @import("vendor_c_fast_lzma2");

const exception_prim = @import("../../../common/primitive/exception.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const model = @import("model.zig");
const onprem = @import("onprem.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
pub const InPlaceResult = onprem.InPlaceResult;
pub const Options = onprem.Options;
pub const encodedSizeBound = onprem.encodedSizeBound;

pub const in_place_result = true;

pub const declared_implementation: Implementation = .fast_lzma2;
pub const Implementation = enum { fast_lzma2, sevenzip };

const chunk_size = 64 * 1024;

fn noWorkspace(_: u32) usize {
    return 0;
}

pub const decodeWorkspaceSize = noWorkspace;
pub const decodeInPlaceWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSizeBt = noWorkspace;

fn isMemoryError(code: usize) bool {
    const name = c.stdk_vendor_fast_lzma2_FL2_getErrorName(code);
    if (name == null) return false;
    const text = std.mem.span(name);
    return std.mem.find(u8, text, "memory") != null or std.mem.find(u8, text, "Allocation") != null;
}

fn mapError(code: usize) Exception {
    return if (isMemoryError(code)) error.CapacityException else error.DataException;
}

fn levelFor(options: Options) c_int {
    const depth = @max(options.match_finder_depth, 1);
    const level: c_int = @intCast(@min(12, 1 + (depth - 1) / 8));
    return level;
}

fn setParameter(context: *c.FL2_CCtx, parameter: c.FL2_cParameter, value: usize) Exception!void {
    const code = c.stdk_vendor_fast_lzma2_FL2_CCtx_setParameter(context, parameter, value);
    if (c.stdk_vendor_fast_lzma2_FL2_isError(code) != 0) return error.UnsupportedException;
}

fn configure(context: *c.FL2_CCtx, options: Options) Exception!void {
    const properties = try model.canonicalProperties(options);
    try setParameter(context, c.FL2_p_compressionLevel, @intCast(levelFor(options)));
    try setParameter(context, c.FL2_p_dictionarySize, properties.dictionary_size);
    try setParameter(context, c.FL2_p_omitProperties, 1);
    if (options.match_finder == .bt4) try setParameter(context, c.FL2_p_highCompression, 1);
}

fn startDecodeStream(dstream: *c.FL2_DStream, options: Options) Exception!void {
    const properties = try model.canonicalProperties(options);
    const code = c.stdk_vendor_fast_lzma2_FL2_initDStream_withProp(dstream, wire.propertyFor(properties.dictionary_size));
    if (c.stdk_vendor_fast_lzma2_FL2_isError(code) != 0) return mapError(code);
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    if (input.len == 0) return error.DataException;
    const dstream = c.stdk_vendor_fast_lzma2_FL2_createDStream() orelse return error.CapacityException;
    defer _ = c.stdk_vendor_fast_lzma2_FL2_freeDStream(dstream);
    try startDecodeStream(dstream, options);
    var source = c.FL2_inBuffer{ .src = input.ptr, .size = input.len, .pos = 0 };
    var empty: [1]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const destination: [*]u8 = if (output.len == total) &empty else output.ptr + total;
        const capacity = output.len - total;
        var sink = c.FL2_outBuffer{ .dst = destination, .size = capacity, .pos = 0 };
        const status = c.stdk_vendor_fast_lzma2_FL2_decompressStream(dstream, &sink, &source);
        if (c.stdk_vendor_fast_lzma2_FL2_isError(status) != 0) return mapError(status);
        total += sink.pos;
        const produced: u64 = @intCast(total);
        const consumed: u64 = @intCast(input.len);
        const work = std.math.add(u64, produced, consumed) catch return error.ResourceException;
        if (work > options.max_work) return error.ResourceException;
        if (status == 0) return total;
        if (total == output.len) return error.CapacityException;
        if (sink.pos == 0 and source.pos == source.size) return error.DataException;
    }
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!InPlaceResult {
    const produced = try decode(input, output, scratch, options);
    const scanned = try wire.scan(input, options.max_work);
    return .{ .produced = produced, .consumed = scanned.consumed };
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    var source = std.Io.Reader.fixed(input);
    try decodeStream(&source, writer, scratch, options);
}

pub fn decodeStream(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    const dstream = c.stdk_vendor_fast_lzma2_FL2_createDStream() orelse return error.CapacityException;
    defer _ = c.stdk_vendor_fast_lzma2_FL2_freeDStream(dstream);
    try startDecodeStream(dstream, options);
    var out_buffer: [chunk_size]u8 = undefined;
    var work: u64 = 0;
    while (true) {
        if (reader.seek == reader.end) {
            _ = reader.peekByte() catch |err| switch (err) {
                error.EndOfStream => return error.DataException,
                error.ReadFailed => return error.IoException,
            };
        }
        const window = reader.buffer[reader.seek..reader.end];
        var source = c.FL2_inBuffer{ .src = window.ptr, .size = window.len, .pos = 0 };
        var finished = false;
        while (true) {
            var output = c.FL2_outBuffer{ .dst = &out_buffer, .size = out_buffer.len, .pos = 0 };
            const status = c.stdk_vendor_fast_lzma2_FL2_decompressStream(dstream, &output, &source);
            if (c.stdk_vendor_fast_lzma2_FL2_isError(status) != 0) return mapError(status);
            if (output.pos != 0) try wire.writeBytes(writer, out_buffer[0..output.pos]);
            work = std.math.add(u64, work, output.pos) catch return error.ResourceException;
            if (work > options.max_work) return error.ResourceException;
            if (status == 0) {
                finished = true;
                break;
            }
            if (source.pos == source.size) break;
            if (source.pos == 0 and output.pos == 0) return error.DataException;
        }
        reader.seek += source.pos;
        if (finished) return;
    }
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    var source = std.Io.Reader.fixed(input);
    try decodeStream(&source, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

fn encodeInner(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!void {
    if (input.len > options.max_work) return error.ResourceException;
    const cstream = c.stdk_vendor_fast_lzma2_FL2_createCStream() orelse return error.CapacityException;
    defer c.stdk_vendor_fast_lzma2_FL2_freeCStream(cstream);
    const context: *c.FL2_CCtx = @ptrCast(cstream);
    try configure(context, options);
    const init_code = c.stdk_vendor_fast_lzma2_FL2_initCStream(cstream, 0);
    if (c.stdk_vendor_fast_lzma2_FL2_isError(init_code) != 0) return mapError(init_code);
    var out_buffer: [chunk_size]u8 = undefined;
    var at: usize = 0;
    var work: u64 = 0;
    while (true) {
        const take = @min(input.len - at, chunk_size);
        var source = c.FL2_inBuffer{ .src = input.ptr + at, .size = take, .pos = 0 };
        var previous: usize = 0;
        while (true) {
            var output = c.FL2_outBuffer{ .dst = &out_buffer, .size = out_buffer.len, .pos = 0 };
            const status = c.stdk_vendor_fast_lzma2_FL2_compressStream(cstream, &output, &source);
            if (c.stdk_vendor_fast_lzma2_FL2_isError(status) != 0) return mapError(status);
            if (output.pos != 0) try wire.writeBytes(writer, out_buffer[0..output.pos]);
            work = std.math.add(u64, work, (source.pos - previous) + output.pos) catch return error.ResourceException;
            previous = source.pos;
            if (work > options.max_work) return error.ResourceException;
            if (source.pos == source.size) break;
        }
        at += take;
        if (at == input.len) break;
    }
    while (true) {
        var output = c.FL2_outBuffer{ .dst = &out_buffer, .size = out_buffer.len, .pos = 0 };
        const status = c.stdk_vendor_fast_lzma2_FL2_endStream(cstream, &output);
        if (c.stdk_vendor_fast_lzma2_FL2_isError(status) != 0) return mapError(status);
        if (output.pos != 0) wire.writeBytes(writer, out_buffer[0..output.pos]) catch return error.CapacityException;
        work = std.math.add(u64, work, output.pos) catch return error.ResourceException;
        if (work > options.max_work) return error.ResourceException;
        if (output.pos < out_buffer.len) return;
    }
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var counter = measurement.Counter.init(null);
    try encodeInner(input, &counter.writer, options);
    return measurement.measuredLength(&counter);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var fixed = std.Io.Writer.fixed(output);
    try encodeInner(input, &fixed, options);
    return fixed.end;
}
