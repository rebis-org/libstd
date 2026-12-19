const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const huffman_prim = @import("../../../common/primitive/huffman.zig");

const Exception = exception_prim.Exception;

pub fn Decoder(comptime max_len: usize, comptime num_symbols: usize) type {
    return struct {
        counts: [max_len + 1]u16,
        first_code: [max_len + 1]u32,
        base: [max_len + 1]u16,
        sorted: [num_symbols]u16,

        const Self = @This();

        pub fn init(lens: []const u8) Exception!Self {
            if (lens.len > num_symbols) return error.DataException;
            var self: Self = undefined;
            self.counts = @splat(0);
            for (lens) |l| {
                if (l > max_len) return error.DataException;
                self.counts[l] += 1;
            }
            self.counts[0] = 0;
            var code: u32 = 0;
            var idx: u16 = 0;
            for (1..max_len + 1) |l| {
                self.first_code[l] = code;
                self.base[l] = idx;
                code = (code + self.counts[l]) << 1;
                idx += self.counts[l];
            }
            var cursor = self.base;
            for (lens, 0..) |l, sym| {
                if (l != 0) {
                    self.sorted[cursor[l]] = @intCast(sym);
                    cursor[l] += 1;
                }
            }
            return self;
        }

        pub fn read(self: *const Self, reader: anytype) Exception!u16 {
            var c: u32 = 0;
            var len: usize = 0;
            while (true) {
                len += 1;
                if (len > max_len) return error.DataException;
                reader.ensure(1);
                c = (c << 1) | @as(u32, @intCast(reader.peek(1)));
                reader.pop(1);
                const count = self.counts[len];
                if (c >= self.first_code[len] and c - self.first_code[len] < count) {
                    return self.sorted[self.base[len] + @as(u16, @intCast(c - self.first_code[len]))];
                }
            }
        }
    };
}

const symbol_bits: u6 = 16;
const symbol_mask: u64 = (1 << symbol_bits) - 1;
const freq_mask: u64 = ~symbol_mask;

pub fn lengths(comptime max_len: usize, comptime max_syms: usize, freqs: []const u32, lens: []u8) void {
    if (freqs.len > max_syms or lens.len < freqs.len or lens.len < 2) return;
    @memset(lens[0..freqs.len], 0);
    var a: [max_syms]u64 = undefined;
    var used: usize = 0;
    for (freqs, 0..) |f, sym| {
        if (f != 0) {
            a[used] = (@as(u64, f) << symbol_bits) | @as(u64, @intCast(sym));
            used += 1;
        }
    }
    if (used == 0) return;
    if (used == 1) {
        const sym: usize = @intCast(a[0] & symbol_mask);
        const other: usize = if (sym != 0) 0 else 1;
        lens[0] = 1;
        lens[other] = 1;
        lens[sym] = 1;
        return;
    }
    std.sort.pdq(u64, a[0..used], {}, struct {
        fn lessThan(_: void, x: u64, y: u64) bool {
            return x < y;
        }
    }.lessThan);
    buildTree(a[0..used]);
    var len_counts: [max_len + 1]u32 = @splat(0);
    const root_idx: usize = used - 2;
    len_counts[1] = 2;
    a[root_idx] &= symbol_mask;
    var node: i64 = @as(i64, @intCast(root_idx)) - 1;
    while (node >= 0) : (node -= 1) {
        const n: usize = @intCast(node);
        const parent: usize = @intCast(a[n] >> symbol_bits);
        const depth: u32 = @intCast((a[parent] >> symbol_bits) + 1);
        var len: u32 = depth;
        a[n] = (a[n] & symbol_mask) | (@as(u64, depth) << symbol_bits);
        if (len >= @as(u32, @intCast(max_len))) {
            len = @intCast(max_len);
            len -= 1;
            while (len_counts[len] == 0) len -= 1;
        }
        len_counts[len] -= 1;
        len_counts[len + 1] += 2;
    }
    var i: usize = 0;
    var len: usize = max_len;
    while (len >= 1) : (len -= 1) {
        var count = len_counts[len];
        while (count != 0) : (count -= 1) {
            lens[@intCast(a[i] & symbol_mask)] = @intCast(len);
            i += 1;
        }
    }
}

fn buildTree(a: []u64) void {
    const last_idx: usize = a.len - 1;
    var i: usize = 0;
    var b: usize = 0;
    var e: usize = 0;
    while (true) {
        var new_freq: u64 = undefined;
        if (i + 1 <= last_idx and
            (b == e or (a[i + 1] & freq_mask) <= (a[b] & freq_mask)))
        {
            new_freq = (a[i] & freq_mask) + (a[i + 1] & freq_mask);
            i += 2;
        } else if (b + 2 <= e and
            (i > last_idx or (a[b + 1] & freq_mask) < (a[i] & freq_mask)))
        {
            new_freq = (a[b] & freq_mask) + (a[b + 1] & freq_mask);
            a[b] = (@as(u64, @intCast(e)) << symbol_bits) | (a[b] & symbol_mask);
            a[b + 1] = (@as(u64, @intCast(e)) << symbol_bits) | (a[b + 1] & symbol_mask);
            b += 2;
        } else {
            new_freq = (a[i] & freq_mask) + (a[b] & freq_mask);
            a[b] = (@as(u64, @intCast(e)) << symbol_bits) | (a[b] & symbol_mask);
            i += 1;
            b += 1;
        }
        a[e] = new_freq | (a[e] & symbol_mask);
        e += 1;
        if (e >= last_idx) break;
    }
}

pub fn codewords(comptime max_len: usize, num_syms: usize, lens: []const u8, codes: []u32) void {
    huffman_prim.canonicalCodewords(max_len, num_syms, lens, codes);
}

pub fn build(comptime max_len: usize, comptime max_syms: usize, freqs: []const u32, lens: []u8, codes: []u32) void {
    lengths(max_len, max_syms, freqs, lens);
    codewords(max_len, freqs.len, lens, codes);
}
