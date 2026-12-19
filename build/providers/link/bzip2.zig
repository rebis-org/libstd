const std = @import("std");

const bzip2 = @import("system_bzip2");

pub fn main() !void {
    _ = bzip2.BZ2_bzlibVersion();
}
