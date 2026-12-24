const std = @import("std");

const c = @import("vendor_c_bzip2");

pub const Parts = @import("foreign.zig").Parts(struct {
    pub const library = c;
    pub const prefix = "stdk_vendor_bzip2_";
});
