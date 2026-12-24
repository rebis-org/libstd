const std = @import("std");

const c = @import("system_zstd");

const foreign = @import("foreign.zig");

const bridge_c = c;

pub const Parts = foreign.Parts(struct {
    pub const c = bridge_c;
});
