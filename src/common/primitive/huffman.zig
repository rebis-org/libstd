const std = @import("std");

const max_alphabet = 704;
const max_nodes = 2 * max_alphabet;
const max_code_len = 15;

pub fn limitedLengths(freqs: anytype, lengths: anytype, comptime limit: u8) void {
    const FreqType = @TypeOf(freqs);
    const LenType = @TypeOf(lengths);
    comptime {
        if (limit < 1 or limit > max_code_len) @compileError("limitedLengths: limit must be in 1..15");
        if (@typeInfo(FreqType) != .pointer or @typeInfo(LenType) != .pointer)
            @compileError("limitedLengths needs fixed-size arrays, not slices");
        const freq_child = @typeInfo(FreqType).pointer.child;
        const len_child = @typeInfo(LenType).pointer.child;
        if (@typeInfo(freq_child) != .array or @typeInfo(len_child) != .array)
            @compileError("limitedLengths needs fixed-size arrays, not slices");
        const N = @typeInfo(freq_child).array.len;
        if (@typeInfo(len_child).array.len != N) @compileError("limitedLengths: length array must match the alphabet");
        if (N > max_alphabet) @compileError("limitedLengths: alphabet exceeds the sized tables");
        if (N > (@as(usize, 1) << @intCast(limit)))
            @compileError("limitedLengths: alphabet exceeds 2^limit, no complete code exists");
    }
    const freq_slice: []const u32 = freqs;
    const len_slice: []u8 = lengths;
    @memset(len_slice, 0);
    var used: [max_alphabet]u16 = undefined;
    var count: usize = 0;
    for (freq_slice, 0..) |freq, symbol| {
        if (freq != 0) {
            used[count] = @intCast(symbol);
            count += 1;
        }
    }
    if (count == 0) return;
    if (count == 1) {
        len_slice[used[0]] = 1;
        return;
    }
    std.mem.sort(u16, used[0..count], freq_slice, struct {
        fn less(frequencies: []const u32, left: u16, right: u16) bool {
            const l = @as(usize, left);
            const r = @as(usize, right);
            return frequencies[l] < frequencies[r] or (frequencies[l] == frequencies[r] and l < r);
        }
    }.less);
    var weight: [max_nodes]u32 = undefined;
    var parent: [max_nodes]u16 = undefined;
    for (used[0..count], 0..) |symbol, i| weight[i] = freq_slice[symbol];
    var leaf: usize = 0;
    var internal: usize = 0;
    var created: usize = 0;
    while (created < count - 1) : (created += 1) {
        const first = takeLightest(&weight, &leaf, &internal, count, created);
        parent[first] = @intCast(count + created);
        const second = takeLightest(&weight, &leaf, &internal, count, created);
        parent[second] = @intCast(count + created);
        weight[count + created] = weight[first] + weight[second];
    }
    var depth: [max_nodes]u16 = undefined;
    depth[2 * count - 2] = 0;
    var node = 2 * count - 2;
    while (node > 0) {
        node -= 1;
        depth[node] = depth[parent[node]] + 1;
    }
    var bl_count: [max_code_len + 2]u16 = @splat(0);
    var overflow: i32 = 0;
    for (0..2 * count - 1) |node_index| overflow += @intFromBool(depth[node_index] > limit);
    for (0..count) |i| bl_count[@min(depth[i], limit)] += 1;
    while (overflow > 0) {
        var width: usize = limit - 1;
        while (width > 0 and bl_count[width] == 0) width -= 1;
        if (width == 0) break;
        bl_count[width] -= 1;
        bl_count[width + 1] += 2;
        bl_count[limit] -= 1;
        overflow -= 2;
    }
    var position: usize = 0;
    var width: usize = limit;
    while (width >= 1) : (width -= 1) {
        for (0..bl_count[width]) |_| {
            len_slice[used[position]] = @intCast(width);
            position += 1;
        }
    }
}

pub fn canonicalCodewords(comptime max_len: usize, num_symbols: usize, lens: []const u8, codes: []u32) void {
    var counts: [max_len + 1]u32 = @splat(0);
    for (lens[0..num_symbols]) |length| counts[length] += 1;
    counts[0] = 0;
    var next: [max_len + 1]u32 = undefined;
    var code: u32 = 0;
    for (1..max_len + 1) |length| {
        next[length] = code;
        code = (code + counts[length]) << 1;
    }
    for (0..num_symbols) |symbol| {
        const length = lens[symbol];
        if (length != 0) {
            codes[symbol] = next[length];
            next[length] += 1;
        } else {
            codes[symbol] = 0;
        }
    }
}

fn takeLightest(weight: *[max_nodes]u32, leaf: *usize, internal: *usize, count: usize, created: usize) u16 {
    const has_leaf = leaf.* < count;
    const has_internal = internal.* < created;
    if (has_internal and (!has_leaf or weight[count + internal.*] <= weight[leaf.*])) {
        const node = count + internal.*;
        internal.* += 1;
        return @intCast(node);
    }
    const node = leaf.*;
    leaf.* += 1;
    return @intCast(node);
}
