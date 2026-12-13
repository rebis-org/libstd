const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Options = struct {};

const m2_max_offset: usize = 0x0800;
const m2_max_len: usize = 8;
const m3_max_offset: usize = 0x4000;
const m3_max_len: usize = 33;
const m4_bias: usize = 0x4000;
const m4_max_len: usize = 9;

const history_max: usize = 0xBFFF;
const chunk_max: usize = history_max + 1;

const stream_chunk: usize = 1 << 14;
const window_size: usize = history_max + stream_chunk;

const hash_bits = 14;
const hash_multiplier: u32 = 0x1824429d;
const dictionary_size: usize = (1 << hash_bits) * @sizeOf(u16);

const m3_marker: u8 = 0x20;
const m4_marker: u8 = 0x10;
const end_marker = [3]u8{ m4_marker | 1, 0, 0 };

pub fn decodeWorkspaceSize() usize {
    return window_size;
}

pub fn encodeWorkspaceSize() usize {
    return dictionary_size + @alignOf(u16) - 1;
}

pub fn encodedSizeBound(input_len: usize) usize {
    return input_len +| (input_len / 18) +| 64;
}

const Phase = enum { literals, matches };

const Cursor = struct {
    bytes: []const u8,
    pos: usize = 0,

    inline fn take(self: *Cursor) Exception!u8 {
        if (self.pos == self.bytes.len) return error.DataException;
        const byte = self.bytes[self.pos];
        self.pos += 1;
        return byte;
    }

    inline fn takeBytes(self: *Cursor, length: usize) Exception![]const u8 {
        if (length > self.bytes.len - self.pos) return error.DataException;
        const bytes = self.bytes[self.pos..][0..length];
        self.pos += length;
        return bytes;
    }

    inline fn takeU16Le(self: *Cursor) Exception!u16 {
        if (self.bytes.len - self.pos < 2) return error.DataException;
        const value = std.mem.readInt(u16, self.bytes[self.pos..][0..2], .little);
        self.pos += 2;
        return value;
    }

    fn extended(self: *Cursor, base: usize) Exception!usize {
        var value = base;
        while (true) {
            const byte = try self.take();
            if (byte != 0) {
                return std.math.add(usize, value, byte) catch return error.ResourceException;
            }
            value = std.math.add(usize, value, 255) catch return error.ResourceException;
        }
    }

    inline fn bridgeBits(self: *const Cursor) u8 {
        std.debug.assert(self.pos >= 2);
        return self.bytes[self.pos - 2] & 3;
    }

    inline fn atEnd(self: *const Cursor) bool {
        return self.pos == self.bytes.len;
    }
};

const Counter = struct {
    total: usize = 0,

    inline fn literals(self: *Counter, source: []const u8) Exception!void {
        self.total = std.math.add(usize, self.total, source.len) catch return error.ResourceException;
    }

    inline fn match(self: *Counter, distance: usize, length: usize) Exception!void {
        _ = distance;
        self.total = std.math.add(usize, self.total, length) catch return error.ResourceException;
    }

    inline fn history(self: *const Counter) usize {
        return self.total;
    }

    inline fn finish(self: *Counter) Exception!usize {
        return self.total;
    }
};

const Buffer = struct {
    bytes: []u8,
    pos: usize = 0,

    inline fn literals(self: *Buffer, source: []const u8) Exception!void {
        if (source.len > self.bytes.len - self.pos) return error.CapacityException;
        @memcpy(self.bytes[self.pos..][0..source.len], source);
        self.pos += source.len;
    }

    inline fn match(self: *Buffer, distance: usize, length: usize) Exception!void {
        if (length > self.bytes.len - self.pos) return error.CapacityException;
        copyMatchAt(self.bytes, self.pos, distance, length);
        self.pos += length;
    }

    inline fn history(self: *const Buffer) usize {
        return self.pos;
    }

    inline fn finish(self: *Buffer) Exception!usize {
        return self.pos;
    }
};

const Stream = struct {
    writer: *std.Io.Writer,
    window: []u8,
    position: usize = 0,
    flushed: usize = 0,
    total: usize = 0,

    fn init(writer: *std.Io.Writer, window: []u8) Stream {
        std.debug.assert(window.len > history_max);
        return .{ .writer = writer, .window = window };
    }

    fn literals(self: *Stream, source: []const u8) Exception!void {
        var done: usize = 0;
        while (done < source.len) {
            if (self.position == self.window.len) try self.flush(true);
            const count = @min(self.window.len - self.position, source.len - done);
            @memcpy(self.window[self.position..][0..count], source[done..][0..count]);
            self.position += count;
            done += count;
        }
    }

    fn match(self: *Stream, distance: usize, length: usize) Exception!void {
        var done: usize = 0;
        while (done < length) {
            if (self.position == self.window.len) try self.flush(true);
            const count = @min(self.window.len - self.position, length - done);
            copyMatchAt(self.window, self.position, distance, count);
            self.position += count;
            done += count;
        }
    }

    inline fn history(self: *const Stream) usize {
        return self.position;
    }

    fn flush(self: *Stream, comptime retain: bool) Exception!void {
        self.writer.writeAll(self.window[self.flushed..self.position]) catch return error.IoException;
        self.total = std.math.add(usize, self.total, self.position - self.flushed) catch return error.ResourceException;
        if (!retain) {
            self.flushed = self.position;
            return;
        }
        const keep = @min(history_max, self.position);
        slideHistory(self.window, self.position, keep);
        self.flushed = keep;
        self.position = keep;
    }

    inline fn finish(self: *Stream) Exception!usize {
        try self.flush(false);
        return self.total;
    }
};

fn slideHistory(window: []u8, position: usize, keep: usize) void {
    const source = position - keep;
    if (source < 16) {
        std.mem.copyForwards(u8, window[0..keep], window[source..position]);
        return;
    }
    var index: usize = 0;
    while (index + 16 <= keep) : (index += 16) {
        window[index..][0..16].* = window[source + index ..][0..16].*;
    }
    while (index < keep) : (index += 1) {
        window[index] = window[source + index];
    }
}

fn copyMatchAt(window: []u8, offset: usize, distance: usize, length: usize) void {
    std.debug.assert(distance > 0 and distance <= history_max);
    if (length <= std.math.maxInt(u32)) {
        kernels.copyMatch(window, offset, @intCast(distance), @intCast(length));
        return;
    }
    var index: usize = 0;
    while (index < length) : (index += 1) {
        window[offset + index] = window[offset - distance + index];
    }
}

inline fn requireHistory(available: usize, back: usize) Exception!void {
    if (back > available) return error.DataException;
}

fn matchAfterLiterals(comptime S: type, sink: *S, cursor: *Cursor, token: u8) Exception!?u8 {
    const low = try cursor.take();
    const back = 1 + m2_max_offset + (@as(usize, token >> 2)) + (@as(usize, low) << 2);
    try requireHistory(sink.history(), back);
    try sink.match(back, 3);
    const bridge = cursor.bridgeBits();
    if (bridge == 0) return null;
    try sink.literals(try cursor.takeBytes(bridge));
    return try cursor.take();
}

fn decodeWith(comptime S: type, sink: *S, input: []const u8) Exception!usize {
    var cursor = Cursor{ .bytes = input };
    var token = try cursor.take();
    var phase: Phase = .literals;

    if (token > 17) {
        const length: usize = token - 17;
        try sink.literals(try cursor.takeBytes(length));
        token = try cursor.take();
        if (length < 4) {
            phase = .matches;
        } else if (token < 16) {
            if (try matchAfterLiterals(S, sink, &cursor, token)) |next| {
                token = next;
                phase = .matches;
            } else {
                token = try cursor.take();
            }
        } else {
            phase = .matches;
        }
    }

    while (true) {
        if (phase == .literals) {
            if (token < 16) {
                var length: usize = token;
                if (length == 0) length = try cursor.extended(15);
                const run = std.math.add(usize, length, 3) catch return error.ResourceException;
                try sink.literals(try cursor.takeBytes(run));
                token = try cursor.take();
                if (token < 16) {
                    if (try matchAfterLiterals(S, sink, &cursor, token)) |next| {
                        token = next;
                    } else {
                        token = try cursor.take();
                        continue;
                    }
                }
            }
            phase = .matches;
            continue;
        }

        if (token >= 64) {
            const low = try cursor.take();
            const back = 1 + (@as(usize, (token >> 2) & 7)) + (@as(usize, low) << 3);
            try requireHistory(sink.history(), back);
            try sink.match(back, (@as(usize, token) >> 5) + 1);
        } else if (token >= 32) {
            var length: usize = token & 31;
            if (length == 0) length = try cursor.extended(31);
            const offset = try cursor.takeU16Le();
            const back = 1 + (@as(usize, offset) >> 2);
            try requireHistory(sink.history(), back);
            try sink.match(back, std.math.add(usize, length, 2) catch return error.ResourceException);
        } else if (token >= 16) {
            var length: usize = token & 7;
            if (length == 0) length = try cursor.extended(7);
            const offset = try cursor.takeU16Le();
            const wide = @as(usize, token & 8) << 11;
            if (wide == 0 and offset == 0) {
                if (!cursor.atEnd()) return error.DataException;
                return sink.finish();
            }
            const back = wide + (@as(usize, offset) >> 2) + m4_bias;
            try requireHistory(sink.history(), back);
            try sink.match(back, std.math.add(usize, length, 2) catch return error.ResourceException);
        } else {
            const low = try cursor.take();
            const back = 1 + (@as(usize, token >> 2)) + (@as(usize, low) << 2);
            try requireHistory(sink.history(), back);
            try sink.match(back, 2);
        }

        token = cursor.bridgeBits();
        if (token == 0) {
            token = try cursor.take();
            phase = .literals;
            continue;
        }
        try sink.literals(try cursor.takeBytes(token));
        token = try cursor.take();
    }
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    _ = options;
    var counter = Counter{};
    return decodeWith(Counter, &counter, input);
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    _ = options;
    var buffer = Buffer{ .bytes = output };
    return decodeWith(Buffer, &buffer, input);
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = options;
    if (scratch.len < decodeWorkspaceSize()) return error.CapacityException;
    var stream = Stream.init(writer, scratch);
    _ = try decodeWith(Stream, &stream, input);
}

fn Emit(comptime counting: bool) type {
    return struct {
        const Self = @This();

        out: []u8 = &.{},
        position: usize = 0,

        inline fn byte(self: *Self, value: u8) Exception!void {
            if (comptime !counting) {
                if (self.position == self.out.len) return error.CapacityException;
                self.out[self.position] = value;
            }
            self.position += 1;
        }

        inline fn bytes(self: *Self, values: []const u8) Exception!void {
            if (comptime !counting) {
                if (values.len > self.out.len - self.position) return error.CapacityException;
                @memcpy(self.out[self.position..][0..values.len], values);
            }
            self.position += values.len;
        }

        inline fn bridge(self: *Self, bits: u8) void {
            std.debug.assert(bits > 0 and bits < 4 and self.position >= 2);
            if (comptime !counting) self.out[self.position - 2] |= bits;
        }
    };
}

fn emitExtended(comptime E: type, emit: *E, value: usize) Exception!void {
    std.debug.assert(value > 0);
    var rest = value;
    while (rest > 255) {
        try emit.byte(0);
        rest -= 255;
    }
    try emit.byte(@intCast(rest));
}

fn emitLiterals(comptime E: type, emit: *E, input: []const u8, start: usize, length: usize) Exception!void {
    if (length == 0) return;
    if (length <= 3) {
        emit.bridge(@intCast(length));
    } else if (length <= 18) {
        try emit.byte(@intCast(length - 3));
    } else {
        try emit.byte(0);
        try emitExtended(E, emit, length - 18);
    }
    try emit.bytes(input[start..][0..length]);
}

fn emitMatch(comptime E: type, emit: *E, length: usize, offset: usize) Exception!void {
    if (length <= m2_max_len and offset <= m2_max_offset) {
        const shifted = offset - 1;
        try emit.byte(@intCast(((length - 1) << 5) | ((shifted & 7) << 2)));
        try emit.byte(@intCast(shifted >> 3));
    } else if (offset <= m3_max_offset) {
        const shifted = offset - 1;
        if (length <= m3_max_len) {
            try emit.byte(m3_marker | @as(u8, @intCast(length - 2)));
        } else {
            try emit.byte(m3_marker);
            try emitExtended(E, emit, length - m3_max_len);
        }
        try emit.byte(@truncate(shifted << 2));
        try emit.byte(@truncate(shifted >> 6));
    } else {
        std.debug.assert(offset <= history_max);
        const shifted = offset - m4_bias;
        const wide = @as(u8, @intCast((shifted >> 11) & 8));
        if (length <= m4_max_len) {
            try emit.byte(m4_marker | wide | @as(u8, @intCast(length - 2)));
        } else {
            try emit.byte(m4_marker | wide);
            try emitExtended(E, emit, length - m4_max_len);
        }
        try emit.byte(@truncate(shifted << 2));
        try emit.byte(@truncate(shifted >> 6));
    }
}

inline fn hash4(word: u32) usize {
    return @intCast((word *% hash_multiplier) >> (32 - hash_bits));
}

inline fn load32(bytes: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, bytes[at..][0..4], .little);
}

fn encodeChunk(
    comptime E: type,
    emit: *E,
    dictionary: []u16,
    input: []const u8,
    start: usize,
    length: usize,
    carry: usize,
) Exception!usize {
    @memset(dictionary, 0);
    const end = start + length;
    const limit = end -| 20;
    var ip = start;
    var literal_start = ip;
    var pending = carry;
    if (pending < 4) ip += 4 - pending;

    while (ip < limit) {
        const word = load32(input, ip);
        const slot = hash4(word);
        const candidate = dictionary[slot];
        dictionary[slot] = @intCast(ip - start);
        const match_pos = start + candidate;
        if (candidate == 0 or word != load32(input, match_pos) or ip - match_pos > history_max) {
            ip += 1 + ((ip - literal_start) >> 5);
            continue;
        }
        const match_len = 4 + kernels.matchLen8(input, match_pos + 4, ip + 4, end - ip - 4);
        const run_start = literal_start - pending;
        pending = 0;
        try emitLiterals(E, emit, input, run_start, ip - run_start);
        try emitMatch(E, emit, match_len, ip - match_pos);
        ip += match_len;
        literal_start = ip;
    }
    return end - (literal_start - pending);
}

fn encodeWith(comptime E: type, emit: *E, dictionary: []u16, input: []const u8) Exception!usize {
    var at: usize = 0;
    var pending: usize = 0;
    while (input.len - at > 20) {
        const length = @min(chunk_max, input.len - at);
        pending = try encodeChunk(E, emit, dictionary, input, at, length, pending);
        at += length;
    }
    pending += input.len - at;
    if (pending > 0) {
        const start = input.len - pending;
        if (emit.position == 0 and pending <= 238) {
            try emit.byte(@intCast(17 + pending));
            try emit.bytes(input[start..][0..pending]);
        } else {
            try emitLiterals(E, emit, input, start, pending);
        }
    }
    try emit.bytes(&end_marker);
    return emit.position;
}

fn carveDictionary(scratch: []u8) Exception![]u16 {
    const offset = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), @alignOf(u16)) - @intFromPtr(scratch.ptr);
    if (scratch.len < offset + dictionary_size) return error.CapacityException;
    return @alignCast(std.mem.bytesAsSlice(u16, scratch[offset..][0..dictionary_size]));
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = options;
    var emit: Emit(true) = .{};
    return encodeWith(Emit(true), &emit, try carveDictionary(scratch), input);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = options;
    var emit: Emit(false) = .{ .out = output };
    return encodeWith(Emit(false), &emit, try carveDictionary(scratch), input);
}

const Fixture = struct {
    plain: []const u8,
    compressed: []const u8,
};

const fixtures = [_]Fixture{
    .{
        .plain = "hello lzo world, hello lzo world, hello lzo world!",
        .compressed = "\x0ehello lzo world, 2@\x00\x0alo lzo world!\x11\x00\x00",
    },
    .{
        .plain = "ABCDEFGHABCDEFGHABCDEFGHABCDEFGH",
        .compressed = "\x05ABCDEFGH*\x1c\x00\x09EFGHABCDEFGH\x11\x00\x00",
    },
    .{
        .plain = "\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\x00\x00\x00\xff\xfe\xfd\x7f\x80\x81",
        .compressed = "\x08\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05a2\x00\x00\x00\x01aaaaaaaaa\x00\x00\x00\x00\xff\xfe\xfd\x7f\x80\x81\x11\x00\x00",
    },
};

const Shape = enum { text, period_61, zeros, xorshift, mixed };

fn fill(shape: Shape, bytes: []u8) void {
    const phrase = "the quick brown fox jumps over the lazy dog. ";
    switch (shape) {
        .text => {
            for (bytes, 0..) |*byte, index| {
                byte.* = phrase[index % phrase.len];
            }
        },
        .period_61 => {
            for (bytes, 0..) |*byte, index| {
                byte.* = @truncate(61 + (index % 61));
            }
        },
        .zeros => @memset(bytes, 0),
        .xorshift => {
            var seed: u32 = 0x9e3779b9;
            for (bytes) |*byte| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                byte.* = @truncate(seed);
            }
        },
        .mixed => {
            var seed: u32 = 0x9e3779b9;
            for (bytes, 0..) |*byte, index| {
                if (index < 32768) {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    byte.* = @truncate(seed);
                } else if (index < 131072) {
                    byte.* = @truncate(61 + (index % 61));
                } else {
                    byte.* = 0;
                }
            }
        },
    }
}

const boundary_sizes = [_]usize{
    0,     1,     2,     3,     4,      5,  17,  18,  19,  20,
    21,    22,    23,    63,    64,     65, 255, 256, 257, 1024,
    49151, 49152, 49153, 98304, 196608,
};
