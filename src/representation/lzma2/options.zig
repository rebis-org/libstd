const std = @import("std");

const model = @import("../lzma/model.zig");

pub const Options = struct {
    dictionary_size: u32,
    properties: model.Properties,
    max_work: u64 = std.math.maxInt(u64),
    match_finder_depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: model.MatchFinder = .bt4,
};
