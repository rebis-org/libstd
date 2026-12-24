const std = @import("std");

const model = @import("model.zig");

pub const Options = struct {
    properties: model.Properties,
    unpack_size: ?u64 = null,
    marker_required: bool = false,
    allow_eopm: bool = false,
    reject_trailing: bool = false,
    max_work: u64 = std.math.maxInt(u64),
    match_finder_depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: model.MatchFinder = .bt4,
};
