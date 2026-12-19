const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const errors = @import("errors.zig");
const spec = @import("spec.zig");

pub const Options = struct {
    window_size: u32,
    max_encoded_bytes: u64 = std.math.maxInt(u64),
    max_decoded_bytes: u64 = std.math.maxInt(u64),
    dictionary: ?[]const u8 = null,
    hash_bits: u5 = 17,
    max_chain: u32 = 64,
    nice_len: u32 = 32,
    search_window: u32 = 32768,
    lazy: bool = false,
    skip_interior_insert: bool = false,
    double_hash: bool = true,
    row_match: bool = false,
    strategy: u32 = 0,
    entropy: u32 = 0,
    provider: checksum.Provider = checksum.default_provider,
};

pub const min_match_len: usize = 3;
pub const min_take_len: usize = 4;

pub const strategy = struct {
    pub const chain: u32 = 0;
    pub const greedy: u32 = 1;
    pub const lazy2: u32 = 2;
    pub const price: u32 = 3;
};

pub const SearchOptions = struct {
    d_values: []const usize = &.{ 6, 8, 12 },
    f_values: []const usize = &.{ 15, 17, 19 },
    k_values: []const usize = &.{ 32, 50, 84 },
    denominator: usize = 4,
};

pub fn isDfast(options: Options) bool {
    return options.double_hash and !options.lazy and !options.skip_interior_insert and options.strategy == strategy.chain;
}

pub fn isRowMatch(options: Options) bool {
    return options.row_match;
}

pub fn usesFixedTables(options: Options) bool {
    return isDfast(options) or isRowMatch(options);
}

pub fn validateEncode(options: Options) errors.EncodeError!void {
    if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.CallException;
    if (options.hash_bits < 10 or options.hash_bits > 17) return error.CallException;
    if (options.max_chain == 0) return error.CallException;
    if (options.nice_len < min_match_len) return error.CallException;
    if (options.search_window == 0) return error.CallException;
    if (options.strategy > strategy.price) return error.CallException;
    if (options.entropy > 1) return error.CallException;
}

pub fn validateDecode(options: Options) errors.DecodeError!void {
    if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.UnsupportedException;
}
