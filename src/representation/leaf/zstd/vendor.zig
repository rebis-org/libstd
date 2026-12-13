const c = @import("vendor_c_zstd");

const foreign = @import("foreign.zig");

pub const Adapter = foreign.Adapter(c);
