const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");

const Exception = exception.Exception;

pub const Slot = struct { base: u32, extra: u5 };

pub const max_match: u32 = 4097;

const length_bases = [28]u32{
    0,   1,   2,   3,   4,  5,  6,  7,
    8,   10,  12,  14,  16, 20, 24, 28,
    32,  40,  48,  56,  64, 80, 96, 112,
    128, 160, 192, 224,
};
const length_extra = [28]u5{
    0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4,
    5, 5, 5, 5,
};

pub const length_rar20: [28]Slot = blk: {
    var table: [28]Slot = undefined;
    for (0..28) |i| table[i] = .{ .base = length_bases[i], .extra = length_extra[i] };
    break :blk table;
};

pub const length_rar29: [28]Slot = length_rar20;

pub const length_rar50: [44]Slot = blk: {
    var table: [44]Slot = undefined;
    for (0..8) |i| table[i] = .{ .base = @intCast(i + 2), .extra = 0 };
    for (8..44) |slot| {
        const lbits: u5 = @intCast(slot / 4 - 1);
        table[slot] = .{
            .base = 2 + (@as(u32, 4 | @as(u32, @intCast(slot & 3))) << lbits),
            .extra = lbits,
        };
    }
    break :blk table;
};

pub const length_match_bonus: u32 = 3;
pub const length_rep_bonus: u32 = 2;

pub const distance_rar20: [48]Slot = blk: {
    const base = [48]u32{
        0,      1,      2,      3,      4,      6,      8,      12,
        16,     24,     32,     48,     64,     96,     128,    192,
        256,    384,    512,    768,    1024,   1536,   2048,   3072,
        4096,   6144,   8192,   12288,  16384,  24576,  32768,  49152,
        65536,  98304,  131072, 196608, 262144, 327680, 393216, 458752,
        524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    };
    const extra = [48]u5{
        0,  0,  0,  0,  1,  1,  2,  2,
        3,  3,  4,  4,  5,  5,  6,  6,
        7,  7,  8,  8,  9,  9,  10, 10,
        11, 11, 12, 12, 13, 13, 14, 14,
        15, 15, 16, 16, 16, 16, 16, 16,
        16, 16, 16, 16, 16, 16, 16, 16,
    };
    var table: [48]Slot = undefined;
    for (0..48) |i| table[i] = .{ .base = base[i], .extra = extra[i] };
    break :blk table;
};

const d_bit_length_counts = [19]u32{ 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12 };

pub const distance_rar29: [60]Slot = blk: {
    var table: [60]Slot = undefined;
    var dist: u32 = 0;
    var bit_length: u5 = 0;
    var slot: usize = 0;
    for (d_bit_length_counts) |count| {
        var j: u32 = 0;
        while (j < count) : (j += 1) {
            table[slot] = .{ .base = dist, .extra = bit_length };
            slot += 1;
            dist += @as(u32, 1) << bit_length;
        }
        bit_length += 1;
    }
    if (slot != table.len) @compileError("distance_rar29 must fill the table");
    break :blk table;
};

pub const distance_rar50: [64]Slot = blk: {
    var table: [64]Slot = undefined;
    for (0..4) |slot| table[slot] = .{ .base = @intCast(slot), .extra = 0 };
    for (4..64) |slot| {
        const extra: u5 = @intCast(slot / 2 - 1);
        table[slot] = .{ .base = (2 | @as(u32, @intCast(slot & 1))) << extra, .extra = extra };
    }
    break :blk table;
};

pub const short_base = [8]u32{ 1, 5, 9, 17, 33, 65, 129, 193 };
pub const short_extra = [8]u5{ 2, 2, 3, 4, 5, 6, 6, 6 };

pub fn bonusRar20Rep(distance: u32) u32 {
    if (distance >= 0x101) {
        if (distance >= 0x2000) {
            if (distance >= 0x40000) return 3;
            return 2;
        }
        return 1;
    }
    return 0;
}

pub fn bonusRar20New(distance: u32) u32 {
    if (distance >= 0x2000) {
        if (distance >= 0x40000) return 2;
        return 1;
    }
    return 0;
}

pub fn bonusRar29New(distance: u32) u32 {
    return bonusRar20New(distance);
}

pub fn bonusRar50New(distance: u64) u32 {
    if (distance > 0x100) {
        if (distance > 0x2000) {
            if (distance > 0x40000) return 3;
            return 2;
        }
        return 1;
    }
    return 0;
}

pub fn adjustLengthForDistance(length: u32, distance: u32) u32 {
    return length -| bonusRar50New(distance);
}

pub const LengthEncoding = struct {
    slot: u32,
    extra: u32,
    extra_bits: u5,
};

pub const DistanceEncoding = struct {
    dd_slot: u32,
    dd_extra: u32,
    dd_extra_bits: u5,
    use_ldd: bool,
    ldd_value: u32,
};

pub fn encodeLength(length: u32) LengthEncoding {
    std.debug.assert(length >= 2 and length <= max_match);
    for (length_rar50, 0..) |slot, index| {
        const span = @as(u32, 1) << slot.extra;
        if (length >= slot.base and length < slot.base + span) {
            return .{
                .slot = @intCast(index),
                .extra = length - slot.base,
                .extra_bits = slot.extra,
            };
        }
    }
    unreachable;
}

pub fn encodeDistance(distance: u32) DistanceEncoding {
    std.debug.assert(distance >= 1);
    const target = distance - 1;
    for (distance_rar50, 0..) |slot, index| {
        const top = @as(u64, slot.base) + (@as(u64, 1) << slot.extra);
        if (@as(u64, target) < slot.base or @as(u64, target) >= top) continue;
        const extra = target - slot.base;
        if (slot.extra < 4) {
            return .{
                .dd_slot = @intCast(index),
                .dd_extra = extra,
                .dd_extra_bits = slot.extra,
                .use_ldd = false,
                .ldd_value = 0,
            };
        }
        return .{
            .dd_slot = @intCast(index),
            .dd_extra = extra >> 4,
            .dd_extra_bits = slot.extra - 4,
            .use_ldd = true,
            .ldd_value = extra & 0xF,
        };
    }
    unreachable;
}
