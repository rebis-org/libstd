const onprem = @import("onprem.zig");

pub const Options = struct {
    streams: onprem.Streams,
    unpacked_size: u64,
};
