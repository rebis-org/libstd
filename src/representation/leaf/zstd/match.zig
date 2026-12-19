const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const options_mod = @import("options.zig");

const Options = options_mod.Options;

pub const Match = struct { len: usize, offset: usize };

pub const extension_cap = 1 << 12;

pub const none_position = std.math.maxInt(u32);

pub inline fn at32(content: []const u8, pos: usize) u32 {
    return std.mem.readInt(u32, content[pos..][0..4], .little);
}

pub inline fn at64(content: []const u8, pos: usize) u64 {
    return std.mem.readInt(u64, content[pos..][0..8], .little);
}

pub inline fn hash5(content: []const u8, pos: usize, bits: u5) u32 {
    const word = at64(content, pos);
    const shift: u6 = @intCast(64 - @as(u7, bits));
    return @truncate(((word << 24) *% 889523592379) >> shift);
}

pub inline fn hash8(content: []const u8, pos: usize, bits: u5) u32 {
    const word = at64(content, pos);
    const shift: u6 = @intCast(64 - @as(u7, bits));
    return @truncate((word *% 0xCF1BBCDCB7A56463) >> shift);
}

pub fn hash4(content: []const u8, pos: usize, mask: u32) u32 {
    const word = @as(u32, content[pos]) | (@as(u32, content[pos + 1]) << 8) |
        (@as(u32, content[pos + 2]) << 16) | (@as(u32, content[pos + 3]) << 24);
    var h = word *% 0x9E37_79B1;
    h ^= h >> 16;
    return h & mask;
}

pub inline fn length(content: []const u8, match_pos: usize, scan_pos: usize, end: usize) usize {
    const max_len = end - @max(match_pos, scan_pos);
    return kernels.matchLen8(content, match_pos, scan_pos, max_len);
}

pub fn insert(content: []const u8, pos: usize, block_end: usize, head: []u32, chain: []u32, options: Options) void {
    if (pos + 4 > block_end) return;
    const mask = (@as(u32, 1) << options.hash_bits) - 1;
    const h = hash4(content, pos, mask);
    chain[pos] = head[h];
    head[h] = @intCast(pos);
}

pub fn find(content: []const u8, block_start: usize, block_end: usize, pos: usize, head: []u32, chain: []u32, options: Options, cap: usize) Match {
    const src_len = block_end - block_start;
    if (pos + options_mod.min_take_len > src_len) return .{ .len = 0, .offset = 0 };
    const current = block_start + pos;
    const limit = @min(current, @min(options.window_size, options.search_window));
    const min_abs = current - limit;
    const cap_len = @min(src_len - pos, cap);
    const mask = (@as(u32, 1) << options.hash_bits) - 1;
    var best_len: usize = options_mod.min_take_len - 1;
    var best_offset: usize = 0;
    var candidate = head[hash4(content, current, mask)];
    var steps: usize = 0;
    const current_word = at32(content, current);
    while (candidate != none_position and candidate >= min_abs and candidate < current and steps < options.max_chain) : (steps += 1) {
        if (best_len < cap_len and content[candidate + best_len] == content[current + best_len] and at32(content, candidate) == current_word) {
            const len = kernels.matchLen8(content, candidate, current, cap_len);
            if (len > best_len) {
                best_len = len;
                best_offset = current - candidate;
                if (len >= options.nice_len) break;
            }
        }
        candidate = chain[candidate];
    }
    if (best_len >= options_mod.min_take_len) return .{ .len = best_len, .offset = best_offset };
    return .{ .len = 0, .offset = 0 };
}

pub fn repeat(content: []const u8, block_start: usize, block_end: usize, pos: usize, held: *const [3]u32, min_abs: usize) Match {
    const src_len = block_end - block_start;
    if (pos + options_mod.min_take_len > src_len) return .{ .len = 0, .offset = 0 };
    const current = block_start + pos;
    const max_len = @min(src_len - pos, extension_cap);
    var found = Match{ .len = options_mod.min_take_len - 1, .offset = 0 };
    for (held) |offset| {
        if (offset != 0 and current >= offset and current - offset >= min_abs and found.len < max_len and
            content[current - offset + found.len] == content[current + found.len] and
            at32(content, current - offset) == at32(content, current))
        {
            const len = options_mod.min_take_len + length(content, current - offset + options_mod.min_take_len, current + options_mod.min_take_len, current + max_len);
            if (len > found.len) found = .{ .len = len, .offset = offset };
        }
    }
    if (found.len < options_mod.min_take_len) return .{ .len = 0, .offset = 0 };
    return found;
}

pub fn best(content: []const u8, block_start: usize, block_end: usize, pos: usize, head: []u32, chain: []u32, options: Options, held: *const [3]u32) Match {
    const current = block_start + pos;
    const window_limit = @min(options.window_size, options.search_window);
    const min_abs = current - @min(current, window_limit);
    const rep = repeat(content, block_start, block_end, pos, held, min_abs);
    const chained = find(content, block_start, block_end, pos, head, chain, options, extension_cap);
    if (rep.len >= chained.len) return rep;
    return chained;
}
