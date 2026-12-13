const std = @import("std");

pub const max_alphabet = 704;

pub const max_trees = 256 * 3 + 16;

pub const window_size_min = 1 << 10;
pub const window_size_max = (1 << 24) - 16;
pub const window_size_large_max = (1 << 30) - 16;

pub fn windowSize(wbits: u32) u32 {
    return if (wbits >= 31) std.math.maxInt(u32) else (@as(u32, 1) << @intCast(wbits)) - 16;
}

pub const distance_ring_init = [4]u32{ 4, 11, 15, 16 };

pub const ring_slot = [16]u8{ 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1 };
pub const ring_off = [16]i8{ 0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3 };

pub fn pushRing(ring: *[4]u32, distance: u32) void {
    ring[3] = ring[2];
    ring[2] = ring[1];
    ring[1] = ring[0];
    ring[0] = distance;
}

pub const insert_base = [24]u32{ 0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594 };
pub const insert_extra = [24]u5{ 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24 };
pub const copy_base = [24]u32{ 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118 };
pub const copy_extra = [24]u5{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24 };

pub const block_count_base = [26]u32{ 1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625 };
pub const block_count_extra = [26]u5{ 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24 };

pub const lut0 = [256]u8{
    0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,  4,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    8,  12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
};
pub const lut1 = [256]u8{
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
};
pub const lut2 = [256]u8{
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
};

pub fn contextAfter(p1: *u8, p2: *u8, before: u8, last: u8, n: usize) void {
    if (n >= 2) {
        p2.* = before;
        p1.* = last;
    } else if (n == 1) {
        p2.* = p1.*;
        p1.* = last;
    }
}

pub fn literalContext(mode: u8, p1: u8, p2: u8) usize {
    return switch (mode) {
        0 => p1 & 0x3f,
        1 => p1 >> 2,
        2 => @as(usize, lut0[p1]) | lut1[p2],
        3 => (@as(usize, lut2[p1]) << 3) | lut2[p2],
        else => unreachable,
    };
}

pub fn lengthCode(len: u32, base: []const u32) u32 {
    var code: u32 = @intCast(base.len - 1);
    while (code > 0) : (code -= 1) {
        if (len >= base[code]) break;
    }
    return code;
}

pub const Cell = struct { implicit: bool, ins_code: usize, copy_code: usize };

pub fn icodeCell(icode: u32) ?Cell {
    var cell = icode;
    const implicit = cell < 128;
    if (implicit) cell += 128;
    const ins_base: u32 = switch (cell >> 6) {
        2, 3, 6 => 0,
        4, 5, 8 => 8,
        7, 9, 10 => 16,
        else => return null,
    };
    const copy_code_base: u32 = switch (cell >> 6) {
        2, 4, 7 => 0,
        3, 5, 9 => 8,
        6, 8, 10 => 16,
        else => return null,
    };
    return .{
        .implicit = implicit,
        .ins_code = ins_base + ((cell >> 3) & 7),
        .copy_code = copy_code_base + (cell & 7),
    };
}

pub fn icodeFor(ins_len: usize, copy_len: usize, implicit: bool) u16 {
    const ins_code: u32 = lengthCode(@intCast(ins_len), &insert_base);
    const copy_code: u32 = lengthCode(@intCast(copy_len), &copy_base);
    if (implicit and ins_code < 8) {
        if (copy_code < 8) return @intCast(ins_code * 8 + copy_code);
        if (copy_code < 16) return @intCast(64 + ins_code * 8 + (copy_code - 8));
    }
    const cell: u32 = if (copy_code < 8)
        (if (ins_code < 8) 128 else if (ins_code < 16) 256 else 448)
    else if (copy_code < 16)
        (if (ins_code < 8) 192 else if (ins_code < 16) 320 else 576)
    else
        (if (ins_code < 8) 384 else if (ins_code < 16) 512 else 640);
    return @intCast(cell + (ins_code & 7) * 8 + (copy_code & 7));
}

pub fn specialDistance(dcode: u16, ring: *const [4]u32) ?u32 {
    const index = ring_slot[dcode];
    const value = @as(i64, ring[index]) + ring_off[dcode];
    if (value <= 0) return null;
    return @intCast(value);
}

pub fn normalDistance(distance: u32) struct { dcode: u16, extra: u32, bits: u8 } {
    const d = distance;
    var n: u5 = 1;
    while (d >= ((@as(u32, 4) << n) - 3)) n += 1;
    const parity: u32 = if (d < ((@as(u32, 3) << n) - 3)) 0 else 1;
    const offset = ((@as(u32, 2) + parity) << n) - 4;
    return .{ .dcode = @intCast(16 + 2 * (@as(u32, n) - 1) + parity), .extra = d - offset - 1, .bits = n };
}

pub fn specialDcode(distance: u32, ring: *const [4]u32) ?u16 {
    for (0..16) |dcode| {
        if (@as(i64, ring[ring_slot[dcode]]) + ring_off[dcode] == distance) return @intCast(dcode);
    }
    return null;
}

pub fn distanceExtraBits(dcode: u32, ndirect: u32, npostfix: u5) ?u6 {
    const dc = dcode - ndirect - 16;
    const bits: u6 = @intCast(1 + (dc >> (npostfix + 1)));
    return if (bits > 31) null else bits;
}

pub fn normalDistanceValue(dcode: u32, dextra: u32, ndirect: u32, npostfix: u5, postfix_mask: u32) u32 {
    const dc = dcode - ndirect - 16;
    const ndistbits: u5 = @intCast(1 + (dc >> (npostfix + 1)));
    const hcode = dc >> npostfix;
    const lcode = dc & postfix_mask;
    const offset = ((@as(u32, 2) + (hcode & 1)) << ndistbits) - 4;
    return ((offset + dextra) << npostfix) + lcode + ndirect + 1;
}

pub const Band = union(enum) {
    static_word: u64,
    compound: struct { prefix_len: usize, dict_off: usize, rest: usize },
    match,
};

pub fn band(distance: u32, copy_len: usize, window_size: u32, in_stream: usize, dict_len: usize) Band {
    const max_distance = @min(@as(usize, window_size), in_stream);
    const compound_limit = max_distance + dict_len;
    const wide: usize = distance;
    if (wide > compound_limit) return .{ .static_word = @as(u64, distance) - @as(u64, @intCast(compound_limit)) - 1 };
    if (wide > max_distance) {
        const from_dict = wide - max_distance;
        const prefix_len = @min(copy_len, from_dict);
        return .{ .compound = .{
            .prefix_len = prefix_len,
            .dict_off = dict_len - from_dict,
            .rest = copy_len - prefix_len,
        } };
    }
    return .match;
}

pub const DistanceLimit = struct { max_alphabet_size: usize, max_distance: u32 };

pub fn distanceCodeLimit(max_distance: u32, npostfix: u5, ndirect: u32) DistanceLimit {
    const short_codes: usize = 16;
    if (max_distance <= ndirect) {
        return .{ .max_alphabet_size = @as(usize, max_distance) + short_codes, .max_distance = max_distance };
    }
    const forbidden: u64 = @as(u64, max_distance) + 1;
    var offset: u64 = forbidden - ndirect - 1;
    offset = (offset >> npostfix) + 4;
    var ndistbits: u32 = 0;
    var tmp: u64 = offset / 2;
    while (tmp != 0) : (tmp >>= 1) ndistbits += 1;
    ndistbits -= 1;
    const half: u64 = (offset >> @intCast(ndistbits)) & 1;
    var group: u64 = ((@as(u64, ndistbits) - 1) << 1) | half;
    if (group == 0) {
        return .{ .max_alphabet_size = @as(usize, ndirect) + short_codes, .max_distance = ndirect };
    }
    group -= 1;
    const ndb: u5 = @intCast((group >> 1) + 1);
    const extra: u64 = (@as(u64, 1) << ndb) - 1;
    var start: u64 = (@as(u64, 1) << (ndb + 1)) - 4;
    start += (group & 1) << ndb;
    const max_alphabet_size: usize = @intCast(((group << npostfix) | ((@as(u64, 1) << npostfix) - 1)) + ndirect + short_codes + 1);
    const max_distance_out: u64 = ((start + extra) << npostfix) + ((@as(u64, 1) << npostfix) - 1) + ndirect + 1;
    return .{ .max_alphabet_size = max_alphabet_size, .max_distance = @intCast(max_distance_out & 0xFFFFFFFF) };
}
