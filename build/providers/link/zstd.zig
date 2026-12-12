const std = @import("std");

const zstd = @import("system_zstd");

pub fn main() !void {
    _ = zstd.ZSTD_versionNumber();
}
