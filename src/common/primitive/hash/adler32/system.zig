const std = @import("std");

const c = @import("system_zlib");

pub const Adler32 = @import("../zlib.zig").Adler32(c, c.adler32, null);
