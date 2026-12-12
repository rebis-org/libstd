const std = @import("std");

const c = @import("vendor_c_zlib");

const counters = @import("../../invocation.zig");

pub const Crc32 = @import("../zlib.zig").Crc32(c, c.stdk_vendor_zlib_crc32, .zlib_crc32);
