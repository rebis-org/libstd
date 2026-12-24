const std = @import("std");

const checksum = @import("substrate").primitive.checksum;

pub const block_size_max: u32 = 4 * 1024 * 1024;
pub const block_size_default: u32 = block_size_max;

pub const Options = struct {
    block_size: u32 = block_size_default,
    content_checksum: bool = true,
    block_checksum: bool = false,
    acceleration: u32 = 1,
    provider: checksum.Provider = checksum.default_provider,
    search_depth: u32 = 0,
    max_work: u64 = std.math.maxInt(u64),
};
