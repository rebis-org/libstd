const std = @import("std");

const lzma = @import("system_liblzma");

pub fn main() !void {
    _ = lzma.lzma_version_string();
}
