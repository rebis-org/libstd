const c = @import("vendor_c_zstd");

const foreign = @import("foreign.zig");

const bridge_c = c;

pub const Parts = foreign.Parts(struct {
    pub const c = bridge_c;
});
