const lzma = @import("../../leaf/lzma/onprem.zig");
const Check = @import("check.zig").Check;
const FilterChoice = @import("filter.zig").FilterChoice;

pub const Options = struct {
    dictionary_size: u32,
    check: Check,
    filters: FilterChoice = .none,
    delta_distance: u16 = 1,
    match_finder_depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: lzma.MatchFinder = .bt4,
    block_size: u32 = 0,
};
