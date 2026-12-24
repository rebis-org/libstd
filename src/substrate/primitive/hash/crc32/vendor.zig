const c = @import("vendor_c_zlib");

pub const Crc32 = @import("../zlib.zig").Crc32(c, c.stdk_vendor_zlib_crc32);
