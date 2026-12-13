const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const block_size_max: u32 = 4 * 1024 * 1024;
pub const block_size_default: u32 = block_size_max;

pub const magic: u32 = 0x184D2204;
const skippable_magic: u32 = 0x184D2A50;
const skippable_magic_mask: u32 = 0xFFFFFFF0;
pub const legacy_magic: u32 = 0x184C2102;
pub const legacy_block_size: usize = 8 * 1024 * 1024;
pub const version_bits: u8 = 0x40;
pub const flag_block_independence: u8 = 0x20;
pub const flag_block_checksum: u8 = 0x10;
pub const window_size: usize = 64 * 1024;
pub const flag_content_size: u8 = 0x08;
pub const flag_content_checksum: u8 = 0x04;
pub const flag_dict_id: u8 = 0x01;
pub const flag_reserved: u8 = 0x02;
pub const bd_reserved_mask: u8 = 0x8F;
pub const uncompressed_block: u32 = 0x80000000;

pub const header_size_max: usize = 4 + 1 + 1 + 8 + 1;
const checksum_length: usize = 4;

pub const Options = struct {
    block_size: u32 = block_size_default,
    content_checksum: bool = true,
    block_checksum: bool = false,
    acceleration: u32 = 1,
    provider: checksum.Provider = checksum.default_provider,
    search_depth: u32 = 0,
    max_work: u64 = std.math.maxInt(u64),
};

pub fn encodedSizeBound(input_len: usize) usize {
    const blocks = input_len / (64 * 1024) + 1;
    return input_len +| input_len / 255 +| blocks *| 28 +| 64;
}

pub fn blockCompressBound(block_len: usize) usize {
    return block_len + block_len / 255 + 16;
}

pub fn blockSizeCode(block_size: u32) Exception!u8 {
    return switch (block_size) {
        64 * 1024 => 4,
        256 * 1024 => 5,
        1024 * 1024 => 6,
        4 * 1024 * 1024 => 7,
        else => error.CallException,
    };
}

pub fn blockSizeMax(code: u8) Exception!usize {
    if (code < 4 or code > 7) return error.DataException;
    const shift: u6 = @intCast(2 * (code - 4));
    return @intCast(@as(u64, 65536) << shift);
}

pub fn isSkippableMagic(value: u32) bool {
    return (value & skippable_magic_mask) == skippable_magic;
}

pub fn isLegacyMagic(value: u32) bool {
    return value == legacy_magic;
}

pub fn isFrameMagic(value: u32) bool {
    return value == magic or isSkippableMagic(value) or isLegacyMagic(value);
}

pub fn skippableFrameSize(frame: []const u8) Exception!usize {
    if (frame.len < 8) return error.DataException;
    const user_size: usize = std.mem.readInt(u32, frame[4..8], .little);
    if (user_size > frame.len - 8) return error.DataException;
    return 8 + user_size;
}

pub const Cursor = struct {
    input: []const u8,
    at: usize = 0,

    pub fn take(self: *Cursor, len: usize) Exception![]const u8 {
        if (len > self.input.len - self.at) return error.DataException;
        const slice = self.input[self.at..][0..len];
        self.at += len;
        return slice;
    }

    pub fn skip(self: *Cursor, len: usize) Exception!void {
        _ = try self.take(len);
    }

    pub fn readU8(self: *Cursor) Exception!u8 {
        return (try self.take(1))[0];
    }

    pub fn readU32(self: *Cursor) Exception!u32 {
        return std.mem.readInt(u32, (try self.take(4))[0..4], .little);
    }

    pub fn readU64(self: *Cursor) Exception!u64 {
        return std.mem.readInt(u64, (try self.take(8))[0..8], .little);
    }

    pub fn remaining(self: Cursor) usize {
        return self.input.len - self.at;
    }
};

pub const FrameDescriptor = struct {
    flags: u8,
    linked: bool,
    max_block: usize,
    content_size: ?u64,
    offset: usize,
};

pub fn readFrameDescriptor(input: []const u8, provider: checksum.Provider) Exception!FrameDescriptor {
    var cursor = Cursor{ .input = input };
    if (try cursor.readU32() != magic) return error.DataException;
    const flags = try cursor.readU8();
    if ((flags & 0xC0) != version_bits) return error.UnsupportedException;
    if (flags & flag_reserved != 0) return error.DataException;
    const block_size_byte = try cursor.readU8();
    if (block_size_byte & bd_reserved_mask != 0) return error.DataException;
    const max_block = try blockSizeMax((block_size_byte >> 4) & 0x07);
    var content_size: ?u64 = null;
    if (flags & flag_content_size != 0) content_size = try cursor.readU64();
    if (flags & flag_dict_id != 0) try cursor.skip(4);
    const header_end = cursor.at;
    const stored_header_sum = try cursor.readU8();
    if (stored_header_sum != @as(u8, @truncate(checksum.xxh32With(provider, input[4..header_end]) >> 8))) return error.IntegrityException;
    return .{
        .flags = flags,
        .linked = flags & flag_block_independence == 0,
        .max_block = max_block,
        .content_size = content_size,
        .offset = cursor.at,
    };
}

pub fn frameContentSize(input: []const u8) Exception!?u64 {
    if (input.len == 0) return error.DataException;
    var start: usize = 0;
    while (input.len - start >= 4) {
        const value = std.mem.readInt(u32, input[start..][0..4], .little);
        if (!isSkippableMagic(value)) break;
        start += try skippableFrameSize(input[start..]);
    }
    if (start == input.len) return null;
    if (input.len - start < 4) return error.DataException;
    const value = std.mem.readInt(u32, input[start..][0..4], .little);
    if (isLegacyMagic(value)) return null;
    if (value != magic) return error.DataException;
    return (try readFrameDescriptor(input[start..], checksum.default_provider)).content_size;
}

pub const Block = struct {
    data: []const u8,
    stored: bool,
};

pub fn nextBlock(
    cursor: *Cursor,
    max_block: usize,
    has_block_checksum: bool,
    provider: checksum.Provider,
) Exception!?Block {
    const field = try cursor.readU32();
    if (field == 0) return null;
    const stored = (field & uncompressed_block) != 0;
    const block_len: usize = @intCast(field & ~uncompressed_block);
    if (block_len > max_block) return error.DataException;
    const data = try cursor.take(block_len);
    if (has_block_checksum) {
        const stored_sum = try cursor.readU32();
        if (stored_sum != checksum.xxh32With(provider, data)) return error.IntegrityException;
    }
    return .{ .data = data, .stored = stored };
}
