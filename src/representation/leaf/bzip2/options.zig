const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const spec = @import("spec.zig");

pub const Options = struct {
    block_size: u32 = spec.block_size_default,
    max_work: u64 = std.math.maxInt(u64),
    provider: checksum.Provider = checksum.default_provider,
};
