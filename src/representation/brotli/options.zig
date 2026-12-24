const std = @import("std");

pub const Options = struct {
    quality: u32 = 5,
    max_decoded_bytes: u64 = std.math.maxInt(u64),
    large_window: bool = false,
    custom_dictionary: ?[]const u8 = null,
    window_size: u32 = 0,
};

pub fn fits(produced: usize, mlen: usize, limit: u64) bool {
    if (limit == std.math.maxInt(u64)) return true;
    if (produced > limit) return false;
    return mlen <= limit - produced;
}
