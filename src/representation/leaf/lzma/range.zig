const std = @import("std");

const io = @import("../../../common/primitive/io.zig");
const model = @import("model.zig");

const Exception = model.Exception;
const Prob = model.Prob;

pub fn Decoder(comptime slice_input: bool) type {
    return struct {
        const Self = @This();
        const Input = if (slice_input) struct { data: []const u8, position: usize } else struct { reader: *std.Io.Reader };

        input: Input,
        range: u32,
        code: u32,
        failure: ?Exception,

        pub fn init(reader: *std.Io.Reader) Exception!Self {
            if (comptime slice_input) @compileError("a slice decoder starts with initSlice");
            var self = Self{
                .input = .{ .reader = reader },
                .range = 0xFFFFFFFF,
                .code = 0,
                .failure = null,
            };
            try self.start();
            return self;
        }

        pub fn initSlice(data: []const u8) Exception!Self {
            if (comptime !slice_input) @compileError("a reader decoder starts with init");
            var self = Self{
                .input = .{ .data = data, .position = 0 },
                .range = 0xFFFFFFFF,
                .code = 0,
                .failure = null,
            };
            try self.start();
            return self;
        }

        fn start(self: *Self) Exception!void {
            if (self.readByte() != 0) return error.DataException;
            for (0..4) |_| {
                self.code = (self.code << 8) | self.readByte();
            }
            if (self.failure) |failure| return failure;
            if (self.code == self.range) self.failure = error.DataException;
        }

        inline fn readByte(self: *Self) u8 {
            if (comptime slice_input) {
                const source = &self.input;
                if (source.position >= source.data.len) {
                    self.fail(error.DataException);
                    return 0;
                }
                const byte = source.data[source.position];
                source.position += 1;
                return byte;
            }
            var buffer: [1]u8 = undefined;
            var iovecs = [_][]u8{buffer[0..]};
            const count = self.input.reader.readVec(&iovecs) catch |err| switch (err) {
                error.EndOfStream => {
                    self.fail(error.DataException);
                    return 0;
                },
                else => {
                    self.fail(error.IoException);
                    return 0;
                },
            };
            if (count == 0) {
                self.fail(error.DataException);
                return 0;
            }
            return buffer[0];
        }

        inline fn fail(self: *Self, failure: Exception) void {
            if (self.failure == null) self.failure = failure;
        }

        pub inline fn stop(self: *const Self) Exception!void {
            if (self.failure) |failure| return failure;
        }

        inline fn normalize(self: *Self) void {
            if (self.range < model.top_value) {
                self.range <<= 8;
                self.code = (self.code << 8) | self.readByte();
            }
        }

        pub inline fn decodeBit(self: *Self, prob: *Prob) u1 {
            const probability: u32 = prob.*;
            const bound = (self.range >> model.prob_total_bits) * probability;
            const mask: u32 = 0 -% @as(u32, @intFromBool(self.code >= bound));
            self.code -%= bound & mask;
            self.range = bound +% ((self.range -% bound -% bound) & mask);
            const increase = (((@as(u32, 1) << model.prob_total_bits) - probability) >> model.prob_move_bits) & ~mask;
            const decrease = (probability >> model.prob_move_bits) & mask;
            prob.* = @intCast(probability + increase - decrease);
            self.normalize();
            return @intCast(mask & 1);
        }

        pub inline fn decodeDirectBits(self: *Self, num_bits: u5) u32 {
            var bits: u32 = 0;
            var remaining = num_bits;
            while (remaining > 0) {
                if (self.range < model.top_value) {
                    self.range <<= 8;
                    self.code = (self.code << 8) | self.readByte();
                }
                const leading_zeros = @clz(self.range);
                const max_batch: u32 = if (leading_zeros >= 7) 1 else 7 - @as(u32, leading_zeros);
                const batch: u5 = @intCast(@min(@as(u32, remaining), max_batch));
                var i: u5 = 0;
                while (i < batch) : (i += 1) {
                    self.range >>= 1;
                    self.code -%= self.range;
                    const top_bit_mask: u32 = 0 -% (self.code >> 31);
                    self.code +%= self.range & top_bit_mask;
                    if (self.code == self.range) self.fail(error.DataException);
                    bits = (bits << 1) +% top_bit_mask +% 1;
                }
                remaining -= batch;
            }
            if (self.range < model.top_value) {
                self.range <<= 8;
                self.code = (self.code << 8) | self.readByte();
            }
            return bits;
        }

        pub fn isFinishedOk(self: *const Self) bool {
            return self.code == 0;
        }
    };
}

pub const Encoder = struct {
    writer: *std.Io.Writer,
    range: u32 = 0xFFFFFFFF,
    low: u64 = 0,
    cache: u8 = 0,
    cache_size: u32 = 0,

    pub fn init(writer: *std.Io.Writer) Encoder {
        return .{ .writer = writer };
    }

    fn shiftLow(self: *Encoder) Exception!void {
        const low32: u32 = @intCast(self.low & 0xFFFFFFFF);
        const high: u32 = @intCast(self.low >> 32);
        self.low = @as(u64, std.math.shl(u32, low32, 8));
        if (low32 < 0xFF000000 or high != 0) {
            try io.writeByte(self.writer, self.cache +% @as(u8, @intCast(high)));
            self.cache = @intCast((low32 >> 24) & 0xFF);
            if (self.cache_size == 0) return;
            const fill: u8 = @intCast((high + 0xFF) & 0xFF);
            var remaining = self.cache_size;
            while (remaining > 0) : (remaining -= 1) try io.writeByte(self.writer, fill);
            self.cache_size = 0;
        } else {
            self.cache_size += 1;
        }
    }

    fn normalize(self: *Encoder) Exception!void {
        if (self.range < model.top_value) {
            self.range <<= 8;
            try self.shiftLow();
        }
    }

    pub inline fn encodeBit(self: *Encoder, prob: *Prob, symbol: u1) Exception!void {
        const probability: u32 = prob.*;
        const bound = (self.range >> model.prob_total_bits) * probability;
        model.updateProb(prob, symbol);
        if (symbol == 0) {
            self.range = bound;
        } else {
            self.low += bound;
            self.range -= bound;
        }
        try self.normalize();
    }

    pub inline fn encodeDirectBits(self: *Encoder, value: u32, num_bits: u5) Exception!void {
        var remaining = num_bits;
        while (remaining > 0) : (remaining -= 1) {
            self.range >>= 1;
            if (((value >> @intCast(remaining - 1)) & 1) == 1) self.low += self.range;
            try self.normalize();
        }
    }

    pub fn finish(self: *Encoder) Exception!void {
        var i: u32 = 0;
        while (i < 5) : (i += 1) try self.shiftLow();
    }
};
