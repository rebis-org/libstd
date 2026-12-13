const std = @import("std");

const rotate = @import("rotate.zig");

pub const Op = enum { add, xor };

pub fn Hash(comptime T: type, comptime P: anytype) type {
    const word_bytes = @sizeOf(T);

    return struct {
        const Self = @This();

        seed: T,
        total: u64,
        acc: [4]T,
        buffer: [P.stripe_bytes]u8,
        buffered: usize,

        pub const digest_length = word_bytes;
        pub const mac_length = 0;

        pub fn init(seed: T) Self {
            return .{
                .seed = seed,
                .total = 0,
                .acc = .{
                    seed +% P.prime_1 +% P.prime_2,
                    seed +% P.prime_2,
                    seed,
                    seed -% P.prime_1,
                },
                .buffer = undefined,
                .buffered = 0,
            };
        }

        pub fn update(self: *Self, input: []const u8) void {
            self.total += input.len;
            var rest_input = input;
            if (self.buffered != 0) {
                const want = P.stripe_bytes - self.buffered;
                const take = @min(want, rest_input.len);
                @memcpy(self.buffer[self.buffered..][0..take], rest_input[0..take]);
                self.buffered += take;
                rest_input = rest_input[take..];
                if (self.buffered == P.stripe_bytes) {
                    self.consumeStripe(&self.buffer);
                    self.buffered = 0;
                }
            }
            while (rest_input.len >= P.stripe_bytes) {
                self.consumeStripe(rest_input[0..P.stripe_bytes]);
                rest_input = rest_input[P.stripe_bytes..];
            }
            if (rest_input.len != 0) {
                @memcpy(self.buffer[0..rest_input.len], rest_input);
                self.buffered = rest_input.len;
            }
        }

        fn consumeStripe(self: *Self, stripe: *const [P.stripe_bytes]u8) void {
            inline for (&self.acc, 0..) |*acc, lane| {
                acc.* = round(acc.*, std.mem.readInt(T, stripe[lane * word_bytes ..][0..word_bytes], .little));
            }
        }

        fn round(acc: T, lane: T) T {
            return rotate.rotl(acc +% lane *% P.prime_2, @intCast(P.round_shift)) *% P.prime_1;
        }

        pub fn final(self: *Self) T {
            var hash: T = if (self.total >= P.stripe_bytes)
                rotate.rotl(self.acc[0], 1) +% rotate.rotl(self.acc[1], 7) +%
                    rotate.rotl(self.acc[2], 12) +% rotate.rotl(self.acc[3], 18)
            else
                self.seed +% P.prime_5;
            if (comptime P.merge) {
                if (self.total >= P.stripe_bytes) {
                    inline for (self.acc) |acc| hash = (hash ^ round(0, acc)) *% P.prime_1 +% P.prime_4;
                }
            }
            hash +%= @as(T, @truncate(self.total));
            var rest: []const u8 = self.buffer[0..self.buffered];
            if (comptime P.word_step) {
                while (rest.len >= 8) {
                    hash ^= round(0, std.mem.readInt(T, rest[0..8], .little));
                    hash = rotate.rotl(hash, 27) *% P.prime_1 +% P.prime_4;
                    rest = rest[8..];
                }
            }
            while (rest.len >= 4) {
                const lane = @as(T, std.mem.readInt(u32, rest[0..4], .little)) *% P.tail4_lane_mul;
                switch (P.tail4_op) {
                    .add => hash +%= lane,
                    .xor => hash ^= lane,
                }
                hash = rotate.rotl(hash, @intCast(P.tail4_shift)) *% P.tail4_round_mul +% P.tail4_round_add;
                rest = rest[4..];
            }
            while (rest.len != 0) {
                const lane = @as(T, rest[0]) *% P.prime_5;
                switch (P.byte_op) {
                    .add => hash +%= lane,
                    .xor => hash ^= lane,
                }
                hash = rotate.rotl(hash, 11) *% P.prime_1;
                rest = rest[1..];
            }
            hash ^= hash >> @intCast(P.avalanche_shift_1);
            hash *%= P.prime_2;
            hash ^= hash >> @intCast(P.avalanche_shift_2);
            hash *%= P.prime_3;
            hash ^= hash >> @intCast(P.avalanche_shift_3);
            return hash;
        }
    };
}

pub const XxHash32 = Hash(u32, .{
    .prime_1 = 0x9E3779B1,
    .prime_2 = 0x85EBCA77,
    .prime_3 = 0xC2B2AE3D,
    .prime_4 = 0x27D4EB2F,
    .prime_5 = 0x165667B1,
    .stripe_bytes = 16,
    .round_shift = 13,
    .merge = false,
    .word_step = false,
    .byte_op = @as(Op, .add),
    .tail4_op = @as(Op, .add),
    .tail4_lane_mul = 0xC2B2AE3D,
    .tail4_shift = 17,
    .tail4_round_mul = 0x27D4EB2F,
    .tail4_round_add = 0,
    .avalanche_shift_1 = 15,
    .avalanche_shift_2 = 13,
    .avalanche_shift_3 = 16,
});

pub const XxHash64 = Hash(u64, .{
    .prime_1 = 0x9E3779B185EBCA87,
    .prime_2 = 0xC2B2AE3D27D4EB4F,
    .prime_3 = 0x165667B19E3779F9,
    .prime_4 = 0x85EBCA77C2B2AE63,
    .prime_5 = 0x27D4EB2F165667C5,
    .stripe_bytes = 32,
    .round_shift = 31,
    .merge = true,
    .word_step = true,
    .byte_op = @as(Op, .xor),
    .tail4_op = @as(Op, .xor),
    .tail4_lane_mul = 0x9E3779B185EBCA87,
    .tail4_shift = 23,
    .tail4_round_mul = 0xC2B2AE3D27D4EB4F,
    .tail4_round_add = 0x165667B19E3779F9,
    .avalanche_shift_1 = 33,
    .avalanche_shift_2 = 29,
    .avalanche_shift_3 = 32,
});
