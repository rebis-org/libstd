const std = @import("std");

const Exception = @import("../../../common/primitive/exception.zig").Exception;

pub const block_size_min: u32 = 100_000;
pub const block_size_max: u32 = 900_000;
pub const block_size_default: u32 = 900_000;

pub const max_groups: u32 = 6;
pub const group_size: u32 = 50;
pub const max_alpha_size: u32 = 258;
pub const max_code_len: u32 = 20;
pub const max_selectors: u32 = 2 + block_size_max / group_size;

pub const block_magic: u64 = 0x314159265359;
pub const end_magic: u64 = 0x177245385090;

pub const Header = struct {
    max_block: u32,
    body: []const u8,
};

pub fn parseHeader(input: []const u8) Exception!Header {
    if (input.len < 4) return error.DataException;
    if (input[0] != 'B' or input[1] != 'Z' or input[2] != 'h') return error.DataException;
    const digit = input[3];
    if (digit < '1' or digit > '9') return error.DataException;
    return .{ .max_block = maxBlockForDigit(digit - '0'), .body = input[4..] };
}

pub fn maxBlockForDigit(digit: u8) u32 {
    return @as(u32, digit) * 100_000;
}

pub fn blockSizeDigit(block_size: u32) Exception!u8 {
    if (block_size < block_size_min or block_size > block_size_max) return error.CallException;
    return @intCast(@max(1, @min(9, (block_size + 99_999) / 100_000)));
}

pub fn encodedSizeBound(input_len: usize) usize {
    return (input_len *| 13) / 4 +| 16384;
}

pub fn rleCapacity(max_block: u32) usize {
    return @as(usize, max_block) + 8;
}
