const std = @import("std");

pub const Strategy = enum(u8) {
    default,
    stored,
    fixed,
    huffman_only,
    rle,
    filtered,
};

pub const Options = struct {
    good: u16,
    nice: u16,
    lazy: u16,
    chain: u16,
    optimal: bool = false,
    strategy: Strategy = .default,
    iterations: u16 = 1,
};

pub const default_options: Options = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 };

pub const window_size = 32768;
pub const min_match = 3;
pub const max_match = 258;
pub const min_lookahead = max_match + min_match + 1;
pub const max_code_bits = 15;
pub const lit_alphabet = 288;
pub const dist_alphabet = 32;
pub const cl_alphabet = 19;
pub const block_tokens = 16384;
pub const staging_size = 4096;
pub const hash_bits = 15;
pub const hash_size = 1 << hash_bits;
pub const too_far = 4096;
pub const filtered_max_match = 5;
pub const no_position = std.math.maxInt(u32);
pub const token_literal: u64 = 1 << 63;

pub const optimal_span = window_size - min_lookahead;
pub const optimal_stride = 4;
pub const optimal_price_shift = 6;
pub const hash3_bits = 15;
pub const hash3_size = 1 << hash3_bits;

pub const OptimalScratch = struct {
    tokens: [optimal_span]u64,
    tokens_best: [optimal_span]u64,
    cost: [optimal_span + 1]u32,
    choice: [optimal_span]u32,
    candidates: [optimal_span * optimal_stride]u32,
    candidate_count: [optimal_span]u8,
};

pub const optimal_workspace_size = @sizeOf(OptimalScratch) + @alignOf(OptimalScratch);

pub const history_size = 2 * window_size;
pub const measurement_buffer_size = 64;

pub const codegen_order: [cl_alphabet]u8 = .{ 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
pub const length_base: [29]u16 = .{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
pub const length_extra: [29]u5 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
pub const dist_base: [30]u16 = .{ 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
pub const dist_extra: [30]u5 = .{ 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

pub const deflate64_window_size = 2 * window_size;
pub const deflate64_max_match = 65538;
pub const deflate64_length_base: [29]u16 = length_base[0..28].* ++ .{3};
pub const deflate64_length_extra: [29]u5 = length_extra[0..28].* ++ .{16};
pub const deflate64_dist_base: [32]u16 = dist_base ++ .{ 0x8001, 0xC001 };
pub const deflate64_dist_extra: [32]u5 = dist_extra ++ .{ 14, 14 };

pub const deflate64_encode_history_size = 2 * deflate64_window_size + deflate64_max_match + min_match + 1;
pub const deflate64_decode_history_size = deflate64_window_size + deflate64_max_match + 1;

pub const length_packed = packBaseExtra(&length_base, &length_extra);
pub const dist_packed = packBaseExtra(&dist_base, &dist_extra);
pub const deflate64_length_packed = packBaseExtra(&deflate64_length_base, &deflate64_length_extra);
pub const deflate64_dist_packed = packBaseExtra(&deflate64_dist_base, &deflate64_dist_extra);

fn packBaseExtra(comptime bases: []const u16, comptime extras: []const u5) [bases.len]u32 {
    var out: [bases.len]u32 = undefined;
    for (bases, extras, 0..) |base, extra, i| out[i] = @as(u32, base) | @as(u32, extra) << 16;
    return out;
}

pub const Variant = enum { deflate, deflate64 };

pub const Format = struct {
    window_size: usize,
    max_match: usize,
    min_lookahead: usize,
    encode_history_size: usize,
    decode_history_size: usize,
    hdist_max: u16,
    dist_max: u16,
    length_base: []const u16,
    length_extra: []const u5,
    dist_base: []const u16,
    dist_extra: []const u5,
    length_packed: []const u32,
    dist_packed: []const u32,
};

pub fn formatOf(comptime variant: Variant) Format {
    return switch (variant) {
        .deflate => .{
            .window_size = window_size,
            .max_match = max_match,
            .min_lookahead = min_lookahead,
            .encode_history_size = history_size,
            .decode_history_size = window_size + max_match + 1,
            .hdist_max = 30,
            .dist_max = 29,
            .length_base = &length_base,
            .length_extra = &length_extra,
            .dist_base = &dist_base,
            .dist_extra = &dist_extra,
            .length_packed = &length_packed,
            .dist_packed = &dist_packed,
        },
        .deflate64 => .{
            .window_size = deflate64_window_size,
            .max_match = deflate64_max_match,
            .min_lookahead = deflate64_max_match + min_match + 1,
            .encode_history_size = deflate64_encode_history_size,
            .decode_history_size = deflate64_decode_history_size,
            .hdist_max = 32,
            .dist_max = 31,
            .length_base = &deflate64_length_base,
            .length_extra = &deflate64_length_extra,
            .dist_base = &deflate64_dist_base,
            .dist_extra = &deflate64_dist_extra,
            .length_packed = &deflate64_length_packed,
            .dist_packed = &deflate64_dist_packed,
        },
    };
}

pub fn encodedSizeBound(input_len: usize) usize {
    return input_len +| 6 *| (input_len / block_tokens + 1) +| 8;
}
