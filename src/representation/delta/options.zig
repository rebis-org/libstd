const onprem = @import("onprem.zig");

pub const Options = struct {
    distance: onprem.Distance = .one,
};
