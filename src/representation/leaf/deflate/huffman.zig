const std = @import("std");

const weighted = @import("../../../common/primitive/huffman.zig");
const spec = @import("spec.zig");

const max_code_bits = spec.max_code_bits;

pub fn Tree(comptime max_root_bits: u5, comptime max_sub: usize) type {
    return struct {
        root: [1 << max_root_bits]u32,
        sub: [max_sub]u32,
        root_bits: u5 = 0,
        sub_len: u32 = 0,
        max_len: u5 = 0,
        empty: bool = false,
    };
}

pub fn buildTree(lengths: []const u8, tree: anytype, comptime max_root_bits: u5, allow_single: bool, allow_empty: bool) error{DataException}!void {
    tree.empty = false;
    tree.root_bits = 0;
    tree.sub_len = 0;
    tree.max_len = 0;

    var counts: [max_code_bits + 1]u16 = @splat(0);
    for (lengths) |length| {
        if (length > max_code_bits) return error.DataException;
        counts[length] += 1;
    }
    counts[0] = 0;
    var total: u32 = 0;
    for (1..max_code_bits + 1) |bits| {
        total += counts[bits];
        if (counts[bits] != 0) tree.max_len = @intCast(bits);
    }
    if (total == 0) {
        if (!allow_empty) return error.DataException;
        tree.empty = true;
        return;
    }
    var left: i32 = 1;
    for (1..max_code_bits + 1) |bits| {
        left = (left << 1) - counts[bits];
        if (left < 0) return error.DataException;
    }
    if (left > 0 and !(allow_single and tree.max_len == 1)) return error.DataException;

    const root_bits: u5 = @min(tree.max_len, max_root_bits);
    const root_size = @as(usize, 1) << root_bits;
    const root_mask = root_size - 1;
    tree.root_bits = root_bits;

    var first_code: [max_code_bits + 1]u16 = undefined;
    var code: u16 = 0;
    for (1..max_code_bits + 1) |bits| {
        code = (code + counts[bits - 1]) << 1;
        first_code[bits] = code;
    }
    var next_code = first_code;

    var max_extra: [1 << max_root_bits]u8 = @splat(0);
    for (lengths) |len| {
        if (len == 0 or len <= root_bits) continue;
        const c = reverseBits(next_code[len], len);
        next_code[len] += 1;
        const prefix = c & root_mask;
        const extra = len - root_bits;
        if (extra > max_extra[prefix]) max_extra[prefix] = @intCast(extra);
    }

    next_code = first_code;

    var sub_offset: [1 << max_root_bits]u32 = undefined;
    var sub_len: u32 = 0;
    for (0..root_size) |prefix| {
        if (max_extra[prefix] > 0) {
            sub_offset[prefix] = sub_len;
            sub_len += @as(u32, 1) << @intCast(max_extra[prefix]);
        } else {
            sub_offset[prefix] = 0;
        }
    }
    if (sub_len > tree.sub.len) return error.DataException;
    tree.sub_len = sub_len;

    @memset(tree.root[0..root_size], 0);
    @memset(tree.sub[0..sub_len], 0);

    for (lengths, 0..) |len, symbol| {
        if (len == 0 or len > root_bits) continue;
        const c = reverseBits(next_code[len], len);
        next_code[len] += 1;
        const entry = (@as(u32, @intCast(symbol)) << 16) | len;
        var slot: usize = c;
        while (slot < root_size) : (slot += @as(usize, 1) << @intCast(len)) tree.root[slot] = entry;
    }

    for (lengths, 0..) |len, symbol| {
        if (len == 0 or len <= root_bits) continue;
        const c = reverseBits(next_code[len], len);
        next_code[len] += 1;
        const prefix = c & root_mask;
        const extra = len - root_bits;
        const sub_bits = max_extra[prefix];
        const lower = (c >> @intCast(root_bits)) & ((@as(u16, 1) << @intCast(extra)) - 1);
        const base = sub_offset[prefix];
        const entry = (@as(u32, @intCast(symbol)) << 16) | @as(u32, extra);
        const start = base + @as(usize, lower);
        const step = @as(usize, 1) << @intCast(extra);
        const end = base + (@as(usize, 1) << @intCast(sub_bits));
        var slot = start;
        while (slot < end) : (slot += step) tree.sub[slot] = entry;
        if (tree.root[prefix] == 0) {
            tree.root[prefix] = (sub_offset[prefix] << 16) | (@as(u32, sub_bits) << 8);
        }
    }
}

pub fn buildTreeValue(comptime max_root_bits: u5, comptime max_sub: usize, lengths: []const u8, allow_single: bool, allow_empty: bool) error{DataException}!Tree(max_root_bits, max_sub) {
    @setEvalBranchQuota(1_000_000);
    var tree: Tree(max_root_bits, max_sub) = undefined;
    try buildTree(lengths, &tree, max_root_bits, allow_single, allow_empty);
    return tree;
}

pub fn reverseBits(value: u16, bits: u8) u16 {
    return @bitReverse(value) >> @intCast(16 - bits);
}

pub fn completeTree(freqs: []const u32, lengths: []u8) void {
    var used_count: usize = 0;
    var only_symbol: usize = 0;
    for (freqs, 0..) |freq, symbol| {
        if (freq != 0) {
            used_count += 1;
            only_symbol = symbol;
        }
    }
    if (used_count == 0) {
        lengths[0] = 1;
        lengths[1] = 1;
    } else if (used_count == 1) {
        lengths[only_symbol] = 1;
        lengths[if (only_symbol == 0) 1 else 0] = 1;
    }
}

pub fn canonicalCodes(lengths: []const u8, codes: []u16) void {
    var counts: [max_code_bits + 1]u16 = @splat(0);
    for (lengths) |length| {
        if (length != 0) counts[length] += 1;
    }
    var next: [max_code_bits + 1]u16 = undefined;
    var code: u16 = 0;
    for (1..max_code_bits + 1) |bits| {
        code = (code + counts[bits - 1]) << 1;
        next[bits] = code;
    }
    for (lengths, 0..) |length, symbol| {
        if (length == 0) continue;
        codes[symbol] = reverseBits(next[length], length);
        next[length] += 1;
    }
}

pub fn runLengthEncode(lengths: []const u8, symbols: []u8, values: []u8, cl_freq: *[spec.cl_alphabet]u32, cl_extra: *u64) usize {
    var count: usize = 0;
    var i: usize = 0;
    while (i < lengths.len) {
        const code_len = lengths[i];
        var run: usize = 1;
        while (i + run < lengths.len and lengths[i + run] == code_len) run += 1;
        i += run;
        if (code_len == 0) {
            while (run >= 11) {
                const n = @min(run, 138);
                symbols[count] = 18;
                values[count] = @intCast(n - 11);
                cl_freq[18] += 1;
                cl_extra.* += 7;
                count += 1;
                run -= n;
            }
            if (run >= 3) {
                symbols[count] = 17;
                values[count] = @intCast(run - 3);
                cl_freq[17] += 1;
                cl_extra.* += 3;
                count += 1;
                run = 0;
            }
            for (0..run) |_| {
                symbols[count] = 0;
                cl_freq[0] += 1;
                count += 1;
            }
        } else {
            symbols[count] = code_len;
            cl_freq[code_len] += 1;
            count += 1;
            run -= 1;
            while (run >= 3) {
                const n = @min(run, 6);
                symbols[count] = 16;
                values[count] = @intCast(n - 3);
                cl_freq[16] += 1;
                cl_extra.* += 2;
                count += 1;
                run -= n;
            }
            for (0..run) |_| {
                symbols[count] = code_len;
                cl_freq[code_len] += 1;
                count += 1;
            }
        }
    }
    return count;
}

pub const DynamicHeader = struct {
    hlit: usize,
    hdist: usize,
    hclen: usize,
    rle_count: usize,
    rle_symbol: [spec.lit_alphabet + spec.dist_alphabet]u8,
    rle_value: [spec.lit_alphabet + spec.dist_alphabet]u8,
    cl_freq: [spec.cl_alphabet]u32,
    cl_lengths: [spec.cl_alphabet]u8,
    cl_extra: u64,

    pub fn bits(self: *const DynamicHeader) u64 {
        var total: u64 = 3 + 14 + 3 * self.hclen + self.cl_extra;
        for (0..spec.cl_alphabet) |symbol| total += self.cl_freq[symbol] * self.cl_lengths[symbol];
        return total;
    }
};

pub fn planDynamicHeader(lit_lengths: []const u8, dist_lengths: []const u8, out: *DynamicHeader) void {
    var hlit: usize = spec.lit_alphabet;
    while (hlit > 257 and lit_lengths[hlit - 1] == 0) hlit -= 1;
    var hdist: usize = spec.dist_alphabet;
    while (hdist > 1 and dist_lengths[hdist - 1] == 0) hdist -= 1;
    var combined: [spec.lit_alphabet + spec.dist_alphabet]u8 = undefined;
    @memcpy(combined[0..hlit], lit_lengths[0..hlit]);
    @memcpy(combined[hlit..][0..hdist], dist_lengths[0..hdist]);
    out.hlit = hlit;
    out.hdist = hdist;
    out.cl_freq = @splat(0);
    var cl_extra: u64 = 0;
    out.rle_count = runLengthEncode(combined[0 .. hlit + hdist], &out.rle_symbol, &out.rle_value, &out.cl_freq, &cl_extra);
    out.cl_extra = cl_extra;
    weighted.limitedLengths(&out.cl_freq, &out.cl_lengths, 7);
    completeTree(&out.cl_freq, &out.cl_lengths);
    var hclen: usize = spec.cl_alphabet;
    while (hclen > 4 and out.cl_lengths[spec.codegen_order[hclen - 1]] == 0) hclen -= 1;
    out.hclen = hclen;
}

pub fn dynamicHeaderBits(lit_lengths: []const u8, dist_lengths: []const u8) u64 {
    var header: DynamicHeader = undefined;
    planDynamicHeader(lit_lengths, dist_lengths, &header);
    return header.bits();
}

pub const fixed_lit_lengths = blk: {
    var lengths: [spec.lit_alphabet]u8 = undefined;
    for (0..144) |i| lengths[i] = 8;
    for (144..256) |i| lengths[i] = 9;
    for (256..280) |i| lengths[i] = 7;
    for (280..288) |i| lengths[i] = 8;
    break :blk lengths;
};

pub const fixed_dist_lengths: [spec.dist_alphabet]u8 = @splat(5);

pub const fixed_lit_codes = blk: {
    var codes: [spec.lit_alphabet]u16 = undefined;
    for (0..144) |i| codes[i] = reverseBits(@intCast(0x30 + i), 8);
    for (144..256) |i| codes[i] = reverseBits(@intCast(0x190 + i - 144), 9);
    for (256..280) |i| codes[i] = reverseBits(@intCast(i - 256), 7);
    for (280..288) |i| codes[i] = reverseBits(@intCast(0xC0 + i - 280), 8);
    break :blk codes;
};

pub const fixed_dist_codes = blk: {
    var codes: [spec.dist_alphabet]u16 = undefined;
    for (0..spec.dist_alphabet) |i| codes[i] = reverseBits(@intCast(i), 5);
    break :blk codes;
};

pub const fixed_lit_tree = buildTreeValue(10, 9216, &fixed_lit_lengths, false, false) catch @compileError("the fixed huffman literal table failed to build.");
pub const fixed_dist_tree = buildTreeValue(8, 4096, &fixed_dist_lengths, false, false) catch @compileError("the fixed huffman distance table failed to build.");
