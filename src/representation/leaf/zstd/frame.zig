const std = @import("std");

const blocks = @import("blocks.zig");
const bytes = @import("bytes.zig");
const errors = @import("errors.zig");
const spec = @import("spec.zig");

const DecodeError = errors.DecodeError;
const EncodeError = errors.EncodeError;

pub const Header = struct {
    has_content_size: bool,
    content_size: u64,
    has_checksum: bool,
    dictionary_id: u32,
    window_size: u64,
};

pub fn parseHeader(reader: *std.Io.Reader, window_limit: u32) DecodeError!Header {
    const descriptor = try bytes.readByte(reader);
    const dictionary_flag: u2 = @intCast(descriptor & 0b11);
    const content_flag: u2 = @intCast((descriptor >> 6) & 0b11);
    const single_segment = (descriptor & 0b100000) != 0;
    const reserved = (descriptor & 0b1000) != 0;
    const checksum = (descriptor & 0b100) != 0;
    if (reserved) return error.DataException;
    const window_descriptor = if (!single_segment) try bytes.readByte(reader) else 0;
    var window_size = spec.windowFromDescriptor(window_descriptor);
    const dictionary_id: u32 = if (dictionary_flag == 0) 0 else blk: {
        const width: u4 = switch (dictionary_flag) {
            1 => 1,
            2 => 2,
            3 => 4,
            else => unreachable,
        };
        break :blk std.math.cast(u32, try bytes.readVarInt(reader, width)) orelse return error.ResourceException;
    };
    var content_size: u64 = 0;
    var has_content_size = false;
    if (single_segment) {
        const width: u4 = @as(u4, 1) << content_flag;
        content_size = try bytes.readVarInt(reader, width);
        if (width == 2) content_size += 256;
        has_content_size = true;
        window_size = content_size;
    } else if (content_flag != 0) {
        const width: u4 = @as(u4, 1) << content_flag;
        content_size = try bytes.readVarInt(reader, width);
        if (width == 2) content_size += 256;
        has_content_size = true;
    }
    if (window_size > window_limit) return error.UnsupportedException;
    return .{
        .has_content_size = has_content_size,
        .content_size = content_size,
        .has_checksum = checksum,
        .dictionary_id = dictionary_id,
        .window_size = window_size,
    };
}

pub fn writeHeader(writer: *std.Io.Writer, content_size: usize, window_size: u32, dictionary_id: u32) EncodeError!void {
    var content_flag: u2 = 0;
    var field_size: u4 = 1;
    var encoded_size: u64 = content_size;
    if (content_size > 0xFFFFFFFF) {
        content_flag = 3;
        field_size = 8;
    } else if (content_size > 65791) {
        content_flag = 2;
        field_size = 4;
    } else if (content_size > 255) {
        content_flag = 1;
        field_size = 2;
        encoded_size -%= 256;
    }
    var dictionary_flag: u2 = 0;
    var dictionary_size: u4 = 0;
    if (dictionary_id != 0) {
        if (dictionary_id <= 0xFF) {
            dictionary_flag = 1;
            dictionary_size = 1;
        } else if (dictionary_id <= 0xFFFF) {
            dictionary_flag = 2;
            dictionary_size = 2;
        } else {
            dictionary_flag = 3;
            dictionary_size = 4;
        }
    }
    const single_segment = content_size <= 0xFFFF and content_size <= window_size;
    const descriptor: u8 = (@as(u8, content_flag) << 6) | 0x04 |
        (if (single_segment) @as(u8, 0x20) else @as(u8, 0)) | @as(u8, dictionary_flag);
    try bytes.writeByte(writer, descriptor);
    if (!single_segment) try bytes.writeByte(writer, spec.windowDescriptor(window_size));
    for (0..dictionary_size) |i| {
        try bytes.writeByte(writer, @truncate(dictionary_id >> @intCast(i * 8)));
    }
    for (0..field_size) |i| {
        try bytes.writeByte(writer, @truncate(encoded_size >> @intCast(i * 8)));
    }
}

fn skipBlocks(reader: *std.Io.Reader) DecodeError!void {
    while (true) {
        const header = try blocks.readHeader(reader);
        if (header.size > spec.block_size_max) return error.UnsupportedException;
        switch (header.type) {
            .raw, .compressed => try bytes.skip(reader, header.size),
            .rle => try bytes.skip(reader, 1),
            .reserved => return error.DataException,
        }
        if (header.last) break;
    }
}

pub fn contentSize(reader: *std.Io.Reader, max_window: u32) DecodeError!usize {
    if (max_window < spec.window_size_min or max_window > spec.window_size_max) return error.UnsupportedException;
    var total: u64 = 0;
    while (true) {
        const magic = try bytes.readU32OrEnd(reader);
        if (magic == null) break;
        if (magic.? == spec.frame_magic) {
            const header = try parseHeader(reader, max_window);
            if (!header.has_content_size) return error.UnsupportedException;
            total = std.math.add(u64, total, header.content_size) catch return error.ResourceException;
            try skipBlocks(reader);
            if (header.has_checksum) try bytes.skip(reader, 4);
        } else if (magic.? >= spec.skippable_min and magic.? <= spec.skippable_max) {
            try bytes.skip(reader, try bytes.readU32(reader));
        } else {
            return error.DataException;
        }
    }
    return std.math.cast(usize, total) orelse error.ResourceException;
}

pub fn windowSize(reader: *std.Io.Reader, window_limit: u32) DecodeError!u32 {
    while (true) {
        const magic = try bytes.readU32(reader);
        if (magic == spec.frame_magic) {
            const header = try parseHeader(reader, window_limit);
            return std.math.cast(u32, header.window_size) orelse return error.ResourceException;
        }
        if (magic >= spec.skippable_min and magic <= spec.skippable_max) {
            try bytes.skip(reader, try bytes.readU32(reader));
            continue;
        }
        return error.DataException;
    }
}
