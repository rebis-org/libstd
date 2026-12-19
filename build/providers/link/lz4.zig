const std = @import("std");

const lz4 = @import("system_lz4");

pub fn main() !void {
    _ = lz4.LZ4F_isError(0);
}
