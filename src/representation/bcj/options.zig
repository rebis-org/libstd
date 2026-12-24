const onprem = @import("onprem.zig");

pub const Options = struct {
    kind: onprem.Kind,
    start_offset: u32 = 0,
};
