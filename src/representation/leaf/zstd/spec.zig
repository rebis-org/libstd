const std = @import("std");

pub const frame_magic: u32 = 0xFD2FB528;
pub const dictionary_magic: u32 = 0xEC30A437;
pub const skippable_min: u32 = 0x184D2A50;
pub const skippable_max: u32 = 0x184D2A5F;

pub const block_size_max: usize = 1 << 17;
pub const encoder_block_size_max: usize = 128 * 1024;
pub const encoder_frame_size_max: usize = 1 << 26;
pub const window_size_min: u32 = 1024;
pub const window_size_max: u32 = 1 << 30;

pub const dictionary_header_size: usize = 28;
pub const dictionary_id_min: u32 = 32768;
pub const dictionary_id_max: u32 = (1 << 31) - 1;
pub const repeat_offsets_start = [3]u32{ 1, 4, 8 };

pub const offset_fse_log_max: u4 = 8;
pub const match_fse_log_max: u4 = 9;
pub const literal_fse_log_max: u4 = 9;
pub const weight_fse_log_max: u4 = 6;
pub const huffman_log_max: u4 = 12;

pub const BlockType = enum(u2) { raw, rle, compressed, reserved };
pub const SequenceMode = enum(u2) { predefined, rle, fse, repeat };
pub const LiteralType = enum(u2) { raw, rle, compressed, treeless };
pub const TableKind = enum { literal, match, offset, weight };
pub const FseChoice = enum { literal, match, offset };

pub const Code = struct { code: u8, extra: u32, bits: u5 };
pub const Fields = struct { base: u32, extra: u8 };
pub const invalid_extra: u8 = 0xFF;

const BaseBits = struct { u32, u5 };

const literals_length_code_table = [36]BaseBits{
    .{ 0, 0 },     .{ 1, 0 },      .{ 2, 0 },      .{ 3, 0 },
    .{ 4, 0 },     .{ 5, 0 },      .{ 6, 0 },      .{ 7, 0 },
    .{ 8, 0 },     .{ 9, 0 },      .{ 10, 0 },     .{ 11, 0 },
    .{ 12, 0 },    .{ 13, 0 },     .{ 14, 0 },     .{ 15, 0 },
    .{ 16, 1 },    .{ 18, 1 },     .{ 20, 1 },     .{ 22, 1 },
    .{ 24, 2 },    .{ 28, 2 },     .{ 32, 3 },     .{ 40, 3 },
    .{ 48, 4 },    .{ 64, 6 },     .{ 128, 7 },    .{ 256, 8 },
    .{ 512, 9 },   .{ 1024, 10 },  .{ 2048, 11 },  .{ 4096, 12 },
    .{ 8192, 13 }, .{ 16384, 14 }, .{ 32768, 15 }, .{ 65536, 16 },
};

const match_length_code_table = [53]BaseBits{
    .{ 3, 0 },     .{ 4, 0 },     .{ 5, 0 },      .{ 6, 0 },      .{ 7, 0 },      .{ 8, 0 },
    .{ 9, 0 },     .{ 10, 0 },    .{ 11, 0 },     .{ 12, 0 },     .{ 13, 0 },     .{ 14, 0 },
    .{ 15, 0 },    .{ 16, 0 },    .{ 17, 0 },     .{ 18, 0 },     .{ 19, 0 },     .{ 20, 0 },
    .{ 21, 0 },    .{ 22, 0 },    .{ 23, 0 },     .{ 24, 0 },     .{ 25, 0 },     .{ 26, 0 },
    .{ 27, 0 },    .{ 28, 0 },    .{ 29, 0 },     .{ 30, 0 },     .{ 31, 0 },     .{ 32, 0 },
    .{ 33, 0 },    .{ 34, 0 },    .{ 35, 1 },     .{ 37, 1 },     .{ 39, 1 },     .{ 41, 1 },
    .{ 43, 2 },    .{ 47, 2 },    .{ 51, 3 },     .{ 59, 3 },     .{ 67, 4 },     .{ 83, 4 },
    .{ 99, 5 },    .{ 131, 7 },   .{ 259, 8 },    .{ 515, 9 },    .{ 1027, 10 },  .{ 2051, 11 },
    .{ 4099, 12 }, .{ 8195, 13 }, .{ 16387, 14 }, .{ 32771, 15 }, .{ 65539, 16 },
};

const default_literal_probs = [36]i16{
    4,  3,  2,  2,  2, 2, 2, 2,
    2,  2,  2,  2,  2, 1, 1, 1,
    2,  2,  2,  2,  2, 2, 2, 2,
    2,  3,  2,  1,  1, 1, 1, 1,
    -1, -1, -1, -1,
};

const default_match_probs = [53]i16{
    1,  4,  3,  2,  2,  2, 2,  2,
    2,  1,  1,  1,  1,  1, 1,  1,
    1,  1,  1,  1,  1,  1, 1,  1,
    1,  1,  1,  1,  1,  1, 1,  1,
    1,  1,  1,  1,  1,  1, 1,  1,
    1,  1,  1,  1,  1,  1, -1, -1,
    -1, -1, -1, -1, -1,
};

const default_offset_probs = [29]i16{
    1,  1,  1,  1,  1,  1, 2, 2,
    2,  1,  1,  1,  1,  1, 1, 1,
    1,  1,  1,  1,  1,  1, 1, 1,
    -1, -1, -1, -1, -1,
};

pub fn kind(choice: FseChoice) TableKind {
    return switch (choice) {
        .literal => .literal,
        .match => .match,
        .offset => .offset,
    };
}

pub fn maxSymbols(choice: FseChoice) usize {
    return switch (choice) {
        .literal => literals_length_code_table.len,
        .match => match_length_code_table.len,
        .offset => 32,
    };
}

pub fn maxLog(choice: FseChoice) u4 {
    return switch (choice) {
        .literal => literal_fse_log_max,
        .match => match_fse_log_max,
        .offset => offset_fse_log_max,
    };
}

pub fn defaultAccuracyLog(choice: FseChoice) u5 {
    return switch (choice) {
        .literal, .match => 6,
        .offset => 5,
    };
}

pub fn defaultProbabilities(choice: FseChoice) []const i16 {
    return switch (choice) {
        .literal => &default_literal_probs,
        .match => &default_match_probs,
        .offset => &default_offset_probs,
    };
}

fn indexFor(table: []const BaseBits, length: u32) usize {
    var lo: usize = 0;
    var hi: usize = table.len - 1;
    while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (table[mid][0] <= length) lo = mid else hi = mid - 1;
    }
    return lo;
}

pub fn literalLength(length: u32) Code {
    if (length < 16) return .{ .code = @intCast(length), .extra = 0, .bits = 0 };
    const index = indexFor(&literals_length_code_table, length);
    const entry = literals_length_code_table[index];
    return .{ .code = @intCast(index), .extra = length - entry[0], .bits = entry[1] };
}

pub fn matchLength(length: u32) Code {
    std.debug.assert(length >= 3);
    if (length < 35) return .{ .code = @intCast(length - 3), .extra = 0, .bits = 0 };
    const index = indexFor(&match_length_code_table, length);
    const entry = match_length_code_table[index];
    return .{ .code = @intCast(index), .extra = length - entry[0], .bits = entry[1] };
}

pub fn offsetValue(value: u32) Code {
    const code = std.math.log2_int(u32, value);
    return .{ .code = @intCast(code), .extra = value - (@as(u32, 1) << @intCast(code)), .bits = @intCast(code) };
}

pub fn matchBase(code: usize) u32 {
    return match_length_code_table[code][0];
}

pub fn fields(kind_: TableKind, symbol: u16) Fields {
    return switch (kind_) {
        .literal => if (symbol < literals_length_code_table.len)
            .{ .base = literals_length_code_table[symbol][0], .extra = @intCast(literals_length_code_table[symbol][1]) }
        else
            .{ .base = 0, .extra = invalid_extra },
        .match => if (symbol < match_length_code_table.len)
            .{ .base = match_length_code_table[symbol][0], .extra = @intCast(match_length_code_table[symbol][1]) }
        else
            .{ .base = 0, .extra = invalid_extra },
        .offset => if (symbol < 32)
            .{ .base = @as(u32, 1) << @intCast(symbol), .extra = @intCast(symbol) }
        else
            .{ .base = 0, .extra = invalid_extra },
        .weight => .{ .base = symbol, .extra = 0 },
    };
}

pub fn windowFromDescriptor(descriptor: u8) u64 {
    const exponent = descriptor >> 3;
    const mantissa: u64 = descriptor & 0b111;
    const base = @as(u64, 1) << @intCast(10 + exponent);
    return base + (base / 8) * mantissa;
}

pub fn windowFloor(window_size: u32) u32 {
    const clamped: u32 = @min(@max(window_size, window_size_min), window_size_max);
    const exponent: u5 = @intCast(31 - @clz(clamped) - 10);
    const base: u32 = @as(u32, 1) << @intCast(exponent + 10);
    const step: u32 = base >> 3;
    const raw = @min(@as(u32, 7), (clamped - base) / step);
    return base + raw * step;
}

pub fn windowDescriptor(window_size: u32) u8 {
    if (window_size < window_size_min) return 0;
    var exponent: u5 = @intCast(31 - @clz(window_size) - 10);
    var base: u64 = @as(u64, 1) << @intCast(exponent + 10);
    if (window_size > base + 7 * (base / 8)) {
        exponent += 1;
        base <<= 1;
    }
    const raw: u64 = if (window_size > base)
        @divCeil(@as(u64, window_size) - base, base / 8)
    else
        0;
    return (@as(u8, exponent) << 3) | @as(u8, @intCast(@min(raw, 7)));
}
