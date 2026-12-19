const std = @import("std");

const c = @import("system_zstd");

const foreign = @import("foreign.zig");

pub const Adapter = foreign.Adapter(c);
