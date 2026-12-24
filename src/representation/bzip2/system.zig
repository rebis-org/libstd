const std = @import("std");

const c = @import("system_bzip2");

pub const Parts = @import("foreign.zig").Parts(struct {
    pub const library = c;
    pub const prefix = "";
});
