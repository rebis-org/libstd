const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

const probability_bits = 11;
const probability_total = 1 << probability_bits;
const probability_move_bits = 5;
const context_count = 258;
const call_context = 256;
const jcc_context = 257;
const range_top = 1 << 24;
const full_range: u32 = 0xFFFFFFFF;
const rc_init_bytes = 5;
const relative_limit: u32 = @as(u32, 0x0F) << 24;

fn StreamTuple(comptime Element: type) type {
    return struct {
        main: Element,
        call: Element,
        jump: Element,
        rc: Element,
    };
}

pub const Streams = StreamTuple([]const u8);
pub const Buffers = StreamTuple([]u8);
pub const Sizes = StreamTuple(usize);

const Fault = error{ Invalid, Overflow };

fn toException(failure: Fault) Exception {
    return switch (failure) {
        error.Invalid => error.DataException,
        error.Overflow => error.CapacityException,
    };
}

const Probability = struct {
    value: u16 = probability_total / 2,

    inline fn bound(self: Probability, range: u32) u32 {
        return (range >> probability_bits) * @as(u32, self.value);
    }

    inline fn update(self: *Probability, bit: u1) void {
        if (bit == 0) {
            self.value += (probability_total - self.value) >> probability_move_bits;
        } else {
            self.value -= self.value >> probability_move_bits;
        }
    }
};

const Cursor = struct {
    bytes: []const u8,
    pos: usize = 0,

    inline fn next(self: *Cursor) ?u8 {
        if (self.pos == self.bytes.len) return null;
        const byte = self.bytes[self.pos];
        self.pos += 1;
        return byte;
    }

    inline fn takeByte(self: *Cursor) Fault!u8 {
        return self.next() orelse error.Invalid;
    }

    inline fn takeU32Be(self: *Cursor) Fault!u32 {
        if (self.bytes.len - self.pos < 4) return error.Invalid;
        const value = std.mem.readInt(u32, self.bytes[self.pos..][0..4], .big);
        self.pos += 4;
        return value;
    }

    inline fn finished(self: Cursor) bool {
        return self.pos == self.bytes.len;
    }
};

const Sink = struct {
    bytes: []u8,
    pos: usize = 0,

    inline fn put(self: *Sink, byte: u8) Fault!void {
        if (self.pos == self.bytes.len) return error.Overflow;
        self.bytes[self.pos] = byte;
        self.pos += 1;
    }

    inline fn putU32Le(self: *Sink, value: u32) Fault!void {
        if (self.bytes.len - self.pos < 4) return error.Overflow;
        std.mem.writeInt(u32, self.bytes[self.pos..][0..4], value, .little);
        self.pos += 4;
    }

    inline fn putU32Be(self: *Sink, value: u32) Fault!void {
        if (self.bytes.len - self.pos < 4) return error.Overflow;
        std.mem.writeInt(u32, self.bytes[self.pos..][0..4], value, .big);
        self.pos += 4;
    }
};

const RangeDecoder = struct {
    code: u32,
    range: u32 = full_range,
    rc: Cursor,

    fn init(rc: Cursor) Fault!RangeDecoder {
        if (rc.bytes.len < rc_init_bytes or rc.bytes[0] != 0) return error.Invalid;
        const code = std.mem.readInt(u32, rc.bytes[1..5], .big);
        if (code == full_range) return error.Invalid;
        var cursor = rc;
        cursor.pos = rc_init_bytes;
        return .{ .code = code, .rc = cursor };
    }

    inline fn bit(self: *RangeDecoder, probability: *Probability) Fault!u1 {
        const bound = probability.bound(self.range);
        var decoded: u1 = undefined;
        if (self.code < bound) {
            self.range = bound;
            decoded = 0;
        } else {
            self.range -= bound;
            self.code -= bound;
            decoded = 1;
        }
        probability.update(decoded);
        if (self.range < range_top) {
            self.range <<= 8;
            self.code = (self.code << 8) | try self.rc.takeByte();
        }
        return decoded;
    }

    inline fn finished(self: RangeDecoder) bool {
        return self.code == 0;
    }
};

const RangeEncoder = struct {
    low: u64 = 0,
    range: u32 = full_range,
    cache: u8 = 0,
    pending: usize = 1,
    sink: Sink,

    inline fn bit(self: *RangeEncoder, probability: *Probability, value: u1) Fault!void {
        const bound = probability.bound(self.range);
        if (value == 0) {
            self.range = bound;
        } else {
            self.low += bound;
            self.range -= bound;
        }
        probability.update(value);
        if (self.range < range_top) {
            try self.shiftLow();
            self.range <<= 8;
        }
    }

    fn shiftLow(self: *RangeEncoder) Fault!void {
        const low: u32 = @truncate(self.low);
        const high: u32 = @truncate(self.low >> 32);
        if (low < 0xFF000000 or high != 0) {
            const carry: u8 = @truncate(high);
            try self.sink.put(self.cache +% carry);
            var remaining = self.pending - 1;
            while (remaining != 0) : (remaining -= 1) {
                try self.sink.put(0xFF +% carry);
            }
            self.pending = 1;
            self.cache = @truncate(low >> 24);
        } else {
            self.pending += 1;
        }
        const shifted: u32 = low << 8;
        self.low = shifted;
    }

    fn finish(self: *RangeEncoder) Fault!void {
        for (0..rc_init_bytes) |_| try self.shiftLow();
    }
};

const Target = enum { call, jump };

const Branch = struct {
    target: Target,
    context: usize,
};

inline fn branchFor(byte: u8, previous: u8) ?Branch {
    return switch (byte) {
        0xE8 => .{ .target = .call, .context = previous },
        0xE9 => .{ .target = .jump, .context = call_context },
        0x80...0x8F => if (previous == 0x0F)
            Branch{ .target = .jump, .context = jcc_context }
        else
            null,
        else => null,
    };
}

pub fn decode(streams: Streams, output: []u8) Exception!usize {
    return decodeStreams(streams, output) catch |failure| toException(failure);
}

fn decodeStreams(streams: Streams, output: []u8) Fault!usize {
    var main = Cursor{ .bytes = streams.main };
    var call = Cursor{ .bytes = streams.call };
    var jump = Cursor{ .bytes = streams.jump };
    var decoder = try RangeDecoder.init(.{ .bytes = streams.rc });
    var probabilities: [context_count]Probability = @splat(Probability{});
    var sink = Sink{ .bytes = output };
    var previous: u8 = 0;

    while (main.next()) |byte| {
        try sink.put(byte);
        if (branchFor(byte, previous)) |branch| {
            if (try decoder.bit(&probabilities[branch.context]) == 1) {
                const target = switch (branch.target) {
                    .call => &call,
                    .jump => &jump,
                };
                const address = try target.takeU32Be();
                const position = @as(u32, @truncate(sink.pos)) +% 4;
                const relative = address -% position;
                try sink.putU32Le(relative);
                previous = @intCast(relative >> 24);
                continue;
            }
        }
        previous = byte;
    }

    if (!decoder.finished()) return error.Invalid;
    if (!call.finished() or !jump.finished() or !decoder.rc.finished()) return error.Invalid;
    return sink.pos;
}

pub fn encodeSizesBound(input_len: usize) Sizes {
    return .{
        .main = input_len,
        .call = input_len,
        .jump = input_len,
        .rc = input_len +| rc_init_bytes,
    };
}

pub fn encode(input: []const u8, buffers: Buffers) Exception!Sizes {
    return encodeStreams(input, buffers) catch |failure| toException(failure);
}

fn encodeStreams(input: []const u8, buffers: Buffers) Fault!Sizes {
    var probabilities: [context_count]Probability = @splat(Probability{});
    var encoder = RangeEncoder{ .sink = .{ .bytes = buffers.rc } };
    var main = Sink{ .bytes = buffers.main };
    var call = Sink{ .bytes = buffers.call };
    var jump = Sink{ .bytes = buffers.jump };
    var previous: u8 = 0;
    var position: usize = 0;

    while (position < input.len) {
        const byte = input[position];
        try main.put(byte);
        position += 1;
        const branch = branchFor(byte, previous) orelse {
            previous = byte;
            continue;
        };
        var relative: u32 = 0;
        var converted = false;
        if (input.len - position >= 4) {
            relative = std.mem.readInt(u32, input[position..][0..4], .little);
            converted = ((relative +% relative_limit) >> 1) < relative_limit;
        }
        try encoder.bit(&probabilities[branch.context], @intFromBool(converted));
        if (!converted) {
            previous = byte;
            continue;
        }
        const target = switch (branch.target) {
            .call => &call,
            .jump => &jump,
        };
        const absolute = @as(u32, @truncate(position)) +% relative +% 4;
        try target.putU32Be(absolute);
        previous = @intCast(relative >> 24);
        position += 4;
    }
    try encoder.finish();
    return .{
        .main = main.pos,
        .call = call.pos,
        .jump = jump.pos,
        .rc = encoder.sink.pos,
    };
}

const finished_rc_one = [_]u8{ 0, 0x7F, 0xFF, 0xFC, 0x00 };
const finished_rc_two = [_]u8{ 0, 0xBF, 0xFF, 0xFC, 0x00 };

const Encoded = struct {
    main: []u8,
    call: []u8,
    jump: []u8,
    rc: []u8,
    sizes: Sizes,

    fn deinit(self: Encoded, allocator: std.mem.Allocator) void {
        allocator.free(self.main);
        allocator.free(self.call);
        allocator.free(self.jump);
        allocator.free(self.rc);
    }
};

fn encodeAlloc(allocator: std.mem.Allocator, input: []const u8) !Encoded {
    const bounds = encodeSizesBound(input.len);
    const main = try allocator.alloc(u8, bounds.main);
    errdefer allocator.free(main);
    const call = try allocator.alloc(u8, bounds.call);
    errdefer allocator.free(call);
    const jump = try allocator.alloc(u8, bounds.jump);
    errdefer allocator.free(jump);
    const rc = try allocator.alloc(u8, bounds.rc);
    errdefer allocator.free(rc);
    const sizes = try encode(input, .{ .main = main, .call = call, .jump = jump, .rc = rc });
    return .{ .main = main, .call = call, .jump = jump, .rc = rc, .sizes = sizes };
}
