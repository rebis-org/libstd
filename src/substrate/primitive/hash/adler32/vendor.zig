const c = @import("vendor_c_zlib");

pub const Adler32 = @import("../zlib.zig").Adler32(c, c.stdk_vendor_zlib_adler32);
