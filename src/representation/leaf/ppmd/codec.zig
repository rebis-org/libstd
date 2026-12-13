const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const engine_h = @import("variant/h.zig");
const engine_i = @import("variant/i.zig");

const Exception = exception_prim.Exception;

fn encodeBytes(comptime Variant: type, model: *Variant.Model, input: []const u8, writer: *std.Io.Writer, end: ?i32) Exception!void {
    var rc = Variant.RangeEncoder.init(writer);
    for (input) |byte| try model.encodeSymbol(&rc, @as(i32, byte));
    if (end) |symbol| try model.encodeSymbol(&rc, symbol);
    try rc.flush();
}

pub const variant_h = struct {
    pub const Options = struct {
        order: u32,
        mem_size: u32,
        unpack_size: ?u64 = null,
        max_work: u64 = std.math.maxInt(u64),
    };

    pub const order_min = engine_h.order_min;
    pub const order_max = engine_h.order_max;
    pub const mem_min = engine_h.mem_min;
    pub const mem_max = engine_h.mem_max;

    pub fn decodeWorkspaceSize(mem_size: u32) usize {
        return engine_h.workspaceSize(mem_size);
    }

    pub const encodeWorkspaceSize = decodeWorkspaceSize;

    pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
        var counter = measurement.Counter.init(null);
        try encodeToWriter(input, &counter.writer, scratch, options);
        return measurement.measuredLength(&counter);
    }

    pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        var writer = std.Io.Writer.fixed(output);
        try encodeToWriter(input, &writer, scratch, options);
        return writer.end;
    }

    pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
        _ = input;
        _ = scratch;
        return std.math.cast(usize, options.unpack_size orelse return error.CallException) orelse error.ResourceException;
    }

    pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        const size = std.math.cast(usize, options.unpack_size orelse return error.CallException) orelse return error.ResourceException;
        if (output.len < size) return error.CapacityException;
        var writer = std.Io.Writer.fixed(output);
        try decodeToWriter(input, &writer, scratch, options);
        return writer.end;
    }

    pub const decodeInPlace = decode;

    pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        const size = std.math.cast(usize, options.unpack_size orelse return error.CallException) orelse return error.ResourceException;
        try validate(options, size);
        const model = try engine_h.prepare(scratch, options.order, options.mem_size);
        var rc = engine_h.RangeDecoder.init(input);
        try rc.initStream();
        var count: usize = 0;
        while (count < size) : (count += 1) {
            const symbol = model.decodeSymbol(&rc) catch return error.DataException;
            try io.writeByte(writer, @intCast(symbol));
        }
        if (rc.pos != input.len) return error.DataException;
        if (rc.code != 0) return error.DataException;
    }

    fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        const size = std.math.cast(usize, options.unpack_size orelse input.len) orelse return error.ResourceException;
        if (input.len != size) return error.CallException;
        try validate(options, size);
        const model = try engine_h.prepare(scratch, options.order, options.mem_size);
        try encodeBytes(engine_h, model, input, writer, null);
    }

    fn validate(options: Options, unpack_size: usize) Exception!void {
        if (options.order < order_min or options.order > order_max) return error.UnsupportedException;
        if (options.mem_size < mem_min or options.mem_size > mem_max) return error.UnsupportedException;
        if (options.mem_size & 3 != 0) return error.UnsupportedException;
        if (options.max_work < unpack_size) return error.ResourceException;
    }
};

pub const variant_i = struct {
    pub const Options = struct {
        order: u32,
        mem_size: u32,
        restore_method: u32,
    };

    pub const DecodeResult = struct {
        decoded: usize,
        consumed: usize,
    };

    pub const order_min = engine_i.order_min;
    pub const order_max = engine_i.order_max;
    pub const mem_mb_min = engine_i.mem_mb_min;
    pub const mem_mb_max = engine_i.mem_mb_max;
    pub const restore_restart = engine_i.restore_restart;
    pub const restore_cut_off = engine_i.restore_cut_off;

    pub fn decodeWorkspaceSize(mem_size: u32) usize {
        return engine_i.workspaceSize(mem_size);
    }

    pub const encodeWorkspaceSize = decodeWorkspaceSize;

    pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
        var counter = measurement.Counter.init(null);
        try encodeToWriter(input, &counter.writer, scratch, options);
        return measurement.measuredLength(&counter);
    }

    pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
        var writer = std.Io.Writer.fixed(output);
        try encodeToWriter(input, &writer, scratch, options);
        return writer.end;
    }

    pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!DecodeResult {
        try validate(options);
        const model = try engine_i.prepare(scratch, options.order, options.mem_size, options.restore_method);
        var rc = engine_i.RangeDecoder.init(input);
        try rc.initStream();
        var count: usize = 0;
        var finished = false;
        while (count < output.len) {
            const symbol = model.decodeSymbol(&rc) catch return error.DataException;
            if (symbol == -1) {
                finished = true;
                break;
            }
            output[count] = @intCast(symbol);
            count += 1;
        }
        if (!finished) {
            const symbol = model.decodeSymbol(&rc) catch return error.DataException;
            if (symbol != -1) return error.DataException;
        }
        if (rc.code != 0) return error.DataException;
        if (rc.pos != input.len) return error.DataException;
        return .{ .decoded = count, .consumed = rc.pos };
    }

    fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
        try validate(options);
        const model = try engine_i.prepare(scratch, options.order, options.mem_size, options.restore_method);
        try encodeBytes(engine_i, model, input, writer, -1);
    }

    fn validate(options: Options) Exception!void {
        if (options.order < order_min or options.order > order_max) return error.UnsupportedException;
        if (options.mem_size < (mem_mb_min << 20) or options.mem_size > (mem_mb_max << 20)) return error.UnsupportedException;
        if (options.mem_size & 3 != 0) return error.UnsupportedException;
        if (options.restore_method != restore_restart and options.restore_method != restore_cut_off) return error.UnsupportedException;
    }
};

fn fillPseudoRandom(bytes: []u8) void {
    var state: u64 = 0x9E3779B97F4A7C15;
    for (bytes) |*byte| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        byte.* = @truncate(state >> 24);
    }
}
