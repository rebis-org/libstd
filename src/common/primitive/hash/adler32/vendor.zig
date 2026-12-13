const std = @import("std");

const c = @import("vendor_c_zlib");

const counters = @import("../../invocation.zig");

pub const Adler32 = @import("../zlib.zig").Adler32(c, c.stdk_vendor_zlib_adler32, .zlib_adler32);
