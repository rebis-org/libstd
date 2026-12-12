const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Scratch = struct {
    text: []u16,
    sa: []u32,
    types: []u8,
    pname: []u32,
    hist: []u32,
    bptr: []u32,
};

pub fn transform(block: []const u8, last: []u8, scratch: Scratch) Exception!u32 {
    const n = block.len;
    if (n == 0) return error.InternalException;
    const doubled = 2 * n + 1;
    std.debug.assert(scratch.text.len >= doubled);
    std.debug.assert(scratch.sa.len >= doubled);
    std.debug.assert(scratch.types.len >= 2 * doubled);
    std.debug.assert(last.len >= n);
    const text = scratch.text[0..doubled];
    const sa = scratch.sa[0..doubled];
    for (block, 0..) |byte, index| {
        const value: u16 = @as(u16, byte) + 1;
        text[index] = value;
        text[index + n] = value;
    }
    text[2 * n] = 0;
    sais(u16, text, sa, 257, scratch.types, scratch.pname, scratch.hist, scratch.bptr);
    var orig_ptr: u32 = 0;
    var rank: usize = 0;
    for (sa) |position| {
        if (position >= n) continue;
        if (position == 0) orig_ptr = @intCast(rank);
        const previous = if (position == 0) n - 1 else position - 1;
        last[rank] = block[previous];
        rank += 1;
    }
    if (rank != n) return error.InternalException;
    return orig_ptr;
}

pub const Inverse = struct {
    fwd: []const u32,
    cursor: u32,

    pub fn init(last: []const u8, fwd: []u32, orig_ptr: u32) Inverse {
        var cftab: [256]u32 = @splat(0);
        for (last) |byte| cftab[byte] += 1;
        var sum: u32 = 0;
        for (0..256) |index| {
            const count = cftab[index];
            cftab[index] = sum;
            sum += count;
        }
        var occurrence: [256]u32 = @splat(0);
        for (last, 0..) |byte, index| {
            fwd[cftab[byte] + occurrence[byte]] = (@as(u32, @intCast(index)) << 8) | byte;
            occurrence[byte] += 1;
        }
        return .{ .fwd = fwd, .cursor = orig_ptr };
    }

    pub fn next(self: *Inverse) u8 {
        const entry = self.fwd[self.cursor];
        self.cursor = entry >> 8;
        return @truncate(entry);
    }
};

const sais_empty = std.math.maxInt(u32);
const sais_type_s: u8 = 1;

fn saisIsLms(types: []const u8, index: usize) bool {
    return index > 0 and types[index] == sais_type_s and types[index - 1] != sais_type_s;
}

fn saisLmsEqual(comptime T: type, text: []const T, types: []const u8, a: usize, b: usize) bool {
    var offset: usize = 0;
    while (true) : (offset += 1) {
        const a_lms = offset > 0 and saisIsLms(types, a + offset);
        const b_lms = offset > 0 and saisIsLms(types, b + offset);
        if (text[a + offset] != text[b + offset] or types[a + offset] != types[b + offset]) return false;
        if (a_lms or b_lms) return a_lms and b_lms;
    }
}

fn saisBucketEnds(alphabet: u32, hist: []const u32, bptr: []u32) void {
    var sum: u32 = 0;
    for (0..alphabet) |byte| {
        sum += hist[byte];
        bptr[byte] = sum;
    }
}

fn saisInduce(comptime T: type, text: []const T, sa: []u32, alphabet: u32, types: []const u8, hist: []const u32, bptr: []u32) void {
    const m = text.len;
    {
        var sum: u32 = 0;
        var byte: usize = 0;
        while (byte < alphabet) : (byte += 1) {
            bptr[byte] = sum;
            sum += hist[byte];
        }
    }
    var index: usize = 0;
    while (index < m) : (index += 1) {
        const position = sa[index];
        if (position == sais_empty or position == 0) continue;
        const previous = position - 1;
        if (types[previous] != sais_type_s) {
            const byte = text[previous];
            sa[bptr[byte]] = previous;
            bptr[byte] += 1;
        }
    }
    saisBucketEnds(alphabet, hist, bptr);
    index = m;
    while (index > 0) {
        index -= 1;
        const position = sa[index];
        if (position == sais_empty or position == 0) continue;
        const previous = position - 1;
        if (types[previous] == sais_type_s) {
            const byte = text[previous];
            bptr[byte] -= 1;
            sa[bptr[byte]] = previous;
        }
    }
}

fn sais(comptime T: type, text: []const T, sa: []u32, alphabet: u32, types: []u8, pname: []u32, hist: []u32, bptr: []u32) void {
    const m = text.len;
    if (m == 1) {
        sa[0] = 0;
        return;
    }
    @memset(hist[0..alphabet], 0);
    {
        types[m - 1] = sais_type_s;
        var index = m - 1;
        while (index > 0) {
            index -= 1;
            types[index] = if (text[index] < text[index + 1] or (text[index] == text[index + 1] and types[index + 1] == sais_type_s)) sais_type_s else 0;
            hist[text[index]] += 1;
        }
        hist[text[m - 1]] += 1;
    }
    saisBucketEnds(alphabet, hist, bptr);
    @memset(sa, sais_empty);
    var n1: usize = 0;
    var index: usize = 1;
    while (index < m) : (index += 1) {
        if (saisIsLms(types, index)) {
            const byte = text[index];
            bptr[byte] -= 1;
            sa[bptr[byte]] = @intCast(index);
            n1 += 1;
        }
    }
    saisInduce(T, text, sa, alphabet, types, hist, bptr);
    var name: u32 = 0;
    var previous: u32 = sais_empty;
    for (sa) |position| {
        if (!saisIsLms(types, position)) continue;
        if (previous != sais_empty and !saisLmsEqual(T, text, types, previous, position)) name += 1;
        previous = position;
        pname[position / 2] = name;
    }
    const num_names = name + 1;
    {
        var placed: usize = 0;
        index = 1;
        while (index < m) : (index += 1) {
            if (saisIsLms(types, index)) {
                sa[m - n1 + placed] = pname[index / 2];
                placed += 1;
            }
        }
    }
    if (num_names == n1) {
        var placed: usize = 0;
        while (placed < n1) : (placed += 1) sa[sa[m - n1 + placed]] = @intCast(placed);
    } else {
        sais(u32, sa[m - n1 .. m], sa[0..n1], num_names, types[m..], pname, hist, bptr);
    }
    @memset(hist[0..alphabet], 0);
    for (text) |byte| hist[byte] += 1;
    {
        var placed: usize = 0;
        index = 1;
        while (index < m) : (index += 1) {
            if (saisIsLms(types, index)) {
                pname[placed] = @intCast(index);
                placed += 1;
            }
        }
    }
    @memset(sa[n1..m], sais_empty);
    {
        var sum: u32 = 0;
        var byte: usize = 0;
        while (byte < alphabet) : (byte += 1) {
            sum += hist[byte];
            bptr[byte] = sum;
        }
        var placed = n1;
        while (placed > 0) {
            placed -= 1;
            const position = pname[sa[placed]];
            sa[placed] = sais_empty;
            const value = text[position];
            bptr[value] -= 1;
            sa[bptr[value]] = position;
        }
    }
    saisInduce(T, text, sa, alphabet, types, hist, bptr);
}
