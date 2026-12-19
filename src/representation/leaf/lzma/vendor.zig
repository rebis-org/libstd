const std = @import("std");

const c = @import("vendor_c_sevenzip");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const onprem = @import("onprem.zig");

const Exception = exception_prim.Exception;
pub const Options = onprem.Options;

pub const declared_implementation: Implementation = .sevenzip;
pub const Implementation = enum { sevenzip };

extern "c" fn malloc(size: usize) ?*anyopaque;
extern "c" fn free(address: ?*anyopaque) void;

fn allocate(_: c.ISzAllocPtr, size: usize) callconv(.c) ?*anyopaque {
    return malloc(size);
}

fn release(_: c.ISzAllocPtr, address: ?*anyopaque) callconv(.c) void {
    free(address);
}

const alloc = c.ISzAlloc{ .Alloc = allocate, .Free = release };

const status_finished_with_mark: c.ELzmaStatus = @intCast(c.LZMA_STATUS_FINISHED_WITH_MARK);
const status_maybe_finished: c.ELzmaStatus = @intCast(c.LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK);
const status_not_finished: c.ELzmaStatus = @intCast(c.LZMA_STATUS_NOT_FINISHED);
const status_needs_input: c.ELzmaStatus = @intCast(c.LZMA_STATUS_NEEDS_MORE_INPUT);
const finish_any: c.ELzmaFinishMode = @intCast(c.LZMA_FINISH_ANY);
const finish_end: c.ELzmaFinishMode = @intCast(c.LZMA_FINISH_END);

fn mapResult(result: c.SRes) Exception {
    return switch (result) {
        c.SZ_OK => error.InternalException,
        c.SZ_ERROR_MEM => error.CapacityException,
        c.SZ_ERROR_UNSUPPORTED => error.UnsupportedException,
        else => error.DataException,
    };
}

const props_size = 5;

fn propertyBytes(properties: onprem.Properties) [props_size]u8 {
    var bytes: [props_size]u8 = undefined;
    bytes[0] = properties.encode();
    std.mem.writeInt(u32, bytes[1..5], properties.dictionary_size, .little);
    return bytes;
}

fn open(comptime owned: bool, options: Options, dictionary: []u8) Exception!c.CLzmaDec {
    try options.properties.validate();
    const properties = propertyBytes(options.properties);
    var decoder: c.CLzmaDec = std.mem.zeroes(c.CLzmaDec);
    const allocated = if (owned)
        c.stdk_vendor_sevenzip_LzmaDec_Allocate(&decoder, &properties, props_size, &alloc)
    else
        c.stdk_vendor_sevenzip_LzmaDec_AllocateProbs(&decoder, &properties, props_size, &alloc);
    if (allocated != c.SZ_OK) return mapResult(allocated);
    if (!owned) {
        decoder.dic = dictionary.ptr;
        decoder.dicBufSize = dictionary.len;
    }
    c.stdk_vendor_sevenzip_LzmaDec_Init(&decoder);
    return decoder;
}

fn close(comptime owned: bool, decoder: *c.CLzmaDec) void {
    if (owned) {
        c.stdk_vendor_sevenzip_LzmaDec_Free(decoder, &alloc);
    } else {
        c.stdk_vendor_sevenzip_LzmaDec_FreeProbs(decoder, &alloc);
    }
}

fn classify(status: c.ELzmaStatus, options: Options, produced: u64, target: ?u64) Exception!bool {
    if (status == status_finished_with_mark) {
        if (target) |count| {
            if (produced != count) return error.DataException;
        }
        return true;
    }
    if (status == status_maybe_finished) {
        if (options.marker_required) return error.DataException;
        if (target) |count| {
            if (produced != count) return error.DataException;
        }
        return true;
    }
    if (status == status_not_finished or status == status_needs_input) return false;
    return error.DataException;
}

fn acceptTail(status: c.ELzmaStatus, options: Options) Exception!void {
    const done = try classify(status, options, 0, null);
    if (!done and options.marker_required) return error.DataException;
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    try options.properties.validate();
    if (input.len == 0) return error.DataException;
    if (input.len + output.len > options.max_work) return error.ResourceException;
    var decoder = try open(false, options, output);
    defer close(false, &decoder);
    const target: ?u64 = options.unpack_size;
    if (target) |count| {
        if (count > output.len) return error.CapacityException;
    }
    var source = input;
    var produced: u64 = 0;
    var need_tail = false;
    while (true) {
        var source_len: usize = source.len;
        var status: c.ELzmaStatus = 0;
        const limit: usize = if (target) |count| @intCast(count) else output.len;
        const result = c.stdk_vendor_sevenzip_LzmaDec_DecodeToDic(&decoder, limit, source.ptr, &source_len, finish_any, &status);
        if (result != c.SZ_OK) return mapResult(result);
        produced = decoder.dicPos;
        source = source[source_len..];
        if (try classify(status, options, produced, target)) break;
        if (produced == limit) {
            need_tail = true;
            break;
        }
        if (source_len == 0) return error.DataException;
    }
    if (need_tail) {
        var tail_len: usize = source.len;
        var tail_status: c.ELzmaStatus = 0;
        const result = c.stdk_vendor_sevenzip_LzmaDec_DecodeToDic(&decoder, @intCast(produced), source.ptr, &tail_len, finish_end, &tail_status);
        if (result != c.SZ_OK) return mapResult(result);
        source = source[tail_len..];
        try acceptTail(tail_status, options);
    }
    if (options.reject_trailing and source.len != 0) return error.DataException;
    return std.math.cast(usize, produced) orelse return error.ResourceException;
}

pub const decode = decodeInPlace;

fn writeBytes(writer: *std.Io.Writer, bytes: []const u8) Exception!void {
    io.writeBytes(writer, bytes) catch return error.CapacityException;
}

fn decodeOwned(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!void {
    try options.properties.validate();
    if (input.len == 0) return error.DataException;
    if (input.len > options.max_work) return error.ResourceException;
    var decoder = try open(true, options, &.{});
    defer close(true, &decoder);
    const target: ?u64 = options.unpack_size;
    var source = input;
    var staging: [64 * 1024]u8 = undefined;
    var produced: u64 = 0;
    while (true) {
        var capacity: usize = staging.len;
        if (target) |count| {
            if (produced >= count) break;
            capacity = @min(capacity, @as(usize, @intCast(count - produced)));
        }
        var destination_len: usize = capacity;
        var source_len: usize = source.len;
        var status: c.ELzmaStatus = 0;
        const result = c.stdk_vendor_sevenzip_LzmaDec_DecodeToBuf(&decoder, &staging, &destination_len, source.ptr, &source_len, finish_any, &status);
        if (result != c.SZ_OK) return mapResult(result);
        if (destination_len != 0) try writeBytes(writer, staging[0..destination_len]);
        produced += destination_len;
        source = source[source_len..];
        if (try classify(status, options, produced, target)) break;
        if (target == null and source.len == 0 and destination_len < capacity and !options.marker_required) break;
        if (source_len == 0 and destination_len == 0) return error.DataException;
    }
    if (target) |count| {
        if (produced == count and source.len != 0) {
            var tail_len: usize = source.len;
            var tail_dest: usize = 0;
            var tail_status: c.ELzmaStatus = 0;
            const result = c.stdk_vendor_sevenzip_LzmaDec_DecodeToBuf(&decoder, &staging, &tail_dest, source.ptr, &tail_len, finish_end, &tail_status);
            if (result != c.SZ_OK) return mapResult(result);
            source = source[tail_len..];
            try acceptTail(tail_status, options);
        }
    }
    if (options.reject_trailing and source.len != 0) return error.DataException;
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    try decodeOwned(input, writer, options);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var counter = measurement.Counter.init(null);
    try decodeOwned(input, &counter.writer, options);
    return measurement.measuredLength(&counter);
}
