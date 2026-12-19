const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const MatchFinder = model.MatchFinder;
const Properties = model.Properties;

pub const match_finder_hash_min_bits: u5 = 12;
pub const match_finder_hash_max_bits: u5 = 20;
pub const match_finder_hash2_bits: u5 = 16;
pub const match_finder_hash3_bits: u5 = 17;
pub const match_finder_hash3_shift: u5 = 32 - @as(u6, match_finder_hash3_bits);

pub fn matchFinderHashBits(dictionary_size: u32) u5 {
    var bits: u5 = 0;
    var window_size: u32 = dictionary_size;
    while (window_size > 1) : (window_size >>= 1) bits += 1;
    if (bits > 0) bits -= 1;
    if (bits < match_finder_hash_min_bits) bits = match_finder_hash_min_bits;
    if (bits > match_finder_hash_max_bits) bits = match_finder_hash_max_bits;
    return bits;
}

pub fn matchFinderHashSize(dictionary_size: u32) usize {
    return @as(usize, 1) << matchFinderHashBits(dictionary_size);
}

pub fn matchFinderChainSize(dictionary_size: u32) usize {
    return @as(usize, dictionary_size) + 1;
}

pub const Opt = struct {
    price: u32,
    previous_position: u16,
    distance: u32,
    state: u8,
    rep_distances: [4]u32,
};

pub const Decision = struct { distance: u32, length: u32 };
pub const MatchPair = struct { length: u16, distance: u32 };
pub const match_list_max = 64;

pub const PriceTables = struct {
    is_match: [model.is_match_count][2]u32,
    is_rep: [model.num_states][2]u32,
    is_rep_g0: [model.num_states][2]u32,
    is_rep_g1: [model.num_states][2]u32,
    is_rep_g2: [model.num_states][2]u32,
    is_rep0_long: [model.is_rep0_long_count][2]u32,
    length_prices: [model.low_coder_count][model.max_match_len + 1]u32,
    repeat_length_prices: [model.low_coder_count][model.max_match_len + 1]u32,
    slot: [model.num_len_to_pos_states][64]u32,
    distance_prices: [model.num_len_to_pos_states][model.num_full_distances]u32,
    align_prices: [model.align_size]u32,
};

pub const Finder = struct {
    head: []u32,
    chain: []u32,
    son: []u32,
    hash2: []u32,
    hash3: []u32,
    hash_mask: u32,
    chain_window: usize,

    pub fn carve(workspace: *io.Workspace, properties: Properties, kind: MatchFinder) Exception!Finder {
        const chain = try workspace.take(u32, matchFinderChainSize(properties.dictionary_size));
        const son = if (kind == .bt4) try workspace.take(u32, 2 * matchFinderChainSize(properties.dictionary_size)) else @constCast(&.{});
        const head = try workspace.take(u32, matchFinderHashSize(properties.dictionary_size));
        const hash2 = try workspace.take(u32, @as(usize, 1) << match_finder_hash2_bits);
        const hash3 = try workspace.take(u32, @as(usize, 1) << match_finder_hash3_bits);
        return .{
            .head = head,
            .chain = chain,
            .son = son,
            .hash2 = hash2,
            .hash3 = hash3,
            .hash_mask = @intCast(matchFinderHashSize(properties.dictionary_size) - 1),
            .chain_window = matchFinderChainSize(properties.dictionary_size),
        };
    }

    pub fn plan(workspace_plan: *io.WorkspacePlan, properties: Properties, kind: MatchFinder) Exception!void {
        try workspace_plan.take(u32, matchFinderChainSize(properties.dictionary_size));
        if (kind == .bt4) try workspace_plan.take(u32, 2 * matchFinderChainSize(properties.dictionary_size));
        try workspace_plan.take(u32, matchFinderHashSize(properties.dictionary_size));
        try workspace_plan.take(u32, @as(usize, 1) << match_finder_hash2_bits);
        try workspace_plan.take(u32, @as(usize, 1) << match_finder_hash3_bits);
    }

    pub fn reset(self: *Finder) void {
        @memset(self.head, 0);
        @memset(self.hash2, 0);
        @memset(self.hash3, 0);
    }
};
