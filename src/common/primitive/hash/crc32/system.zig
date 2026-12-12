const std = @import("std");

const c = @import("system_zlib");

pub const Crc32 = @import("../zlib.zig").Crc32(c, c.crc32, null);
