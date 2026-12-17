const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;

pub fn readNumber(cursor: *binary.ReadCursor) Exception!u64 {
    const first = try cursor.readU8();
    var value: u64 = 0;
    var mask: u8 = 0x80;
    var extra: u6 = 0;
    while (extra < 8) : (extra += 1) {
        if ((first & mask) == 0) {
            const payload: u64 = first & (mask - 1);
            return value | (payload << (extra * 8));
        }
        value |= @as(u64, try cursor.readU8()) << (extra * 8);
        mask >>= 1;
    }
    return value;
}

pub fn writeNumber(writer: *std.Io.Writer, value: u64) Exception!void {
    if (value < 0x80) {
        try io.writeBytes(writer, &.{@intCast(value)});
        return;
    }
    var extra: u6 = 1;
    while (extra < 8 and value >= (@as(u64, 1) << @intCast(7 * @as(u32, extra) + 7))) extra += 1;
    if (extra == 8) {
        try io.writeBytes(writer, &.{0xFF});
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        try io.writeBytes(writer, &bytes);
        return;
    }
    const pattern: u8 = @as(u8, 0xFF) << @intCast(8 - extra);
    const payload: u8 = @intCast(value >> @intCast(8 * @as(u64, extra)));
    try io.writeBytes(writer, &.{pattern | payload});
    const remainder = value & ((@as(u64, 1) << @intCast(8 * @as(u64, extra))) - 1);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, remainder, .little);
    try io.writeBytes(writer, bytes[0..extra]);
}

pub fn writeBitVector(writer: *std.Io.Writer, bits: []const bool) Exception!void {
    if (bits.len == 0) return;
    var byte: u8 = 0;
    for (bits, 0..) |bit, index| {
        if (bit) byte |= @as(u8, 0x80) >> @intCast(index % 8);
        if ((index + 1) % 8 == 0 or index + 1 == bits.len) {
            try io.writeBytes(writer, &.{byte});
            byte = 0;
        }
    }
}

pub fn bitVectorSize(count: usize) usize {
    return (count + 7) / 8;
}

pub fn readBitVector(cursor: *binary.ReadCursor, count: usize, workspace: *Workspace) Exception![]const bool {
    if (count == 0) return &.{};
    const byte_count = bitVectorSize(count);
    if (cursor.remaining() < byte_count) return error.DataException;
    const bytes = try cursor.readSlice(byte_count);
    const result = try workspace.take(bool, count);
    for (0..count) |index| {
        const shift: u3 = @intCast(7 - (index % 8));
        result[index] = (bytes[index / 8] >> shift) & 1 != 0;
    }
    return result;
}

pub fn readDigests(cursor: *binary.ReadCursor, count: usize, workspace: *Workspace) Exception![]?u32 {
    const all_defined = try cursor.readU8();
    if (all_defined == 1) {
        const crcs = try workspace.take(?u32, count);
        for (crcs) |*crc| {
            var bytes = try cursor.readBytes(4);
            crc.* = std.mem.readInt(u32, &bytes, .little);
        }
        return crcs;
    }
    if (all_defined == 0) {
        const defined = try readBitVector(cursor, count, workspace);
        const crcs = try workspace.take(?u32, count);
        for (crcs, 0..) |*crc, index| {
            if (defined[index]) {
                var bytes = try cursor.readBytes(4);
                crc.* = std.mem.readInt(u32, &bytes, .little);
            } else {
                crc.* = null;
            }
        }
        return crcs;
    }
    return error.UnsupportedException;
}

pub fn readName(cursor: *binary.ReadCursor, workspace: *Workspace) Exception![]const u8 {
    const start = cursor.pos;
    while (true) {
        if (cursor.remaining() < 2) return error.DataException;
        const unit = std.mem.readInt(u16, &(try cursor.readBytes(2)), .little);
        if (unit == 0) break;
    }
    const byte_count = cursor.pos - start;
    const bytes = try workspace.take(u8, byte_count);
    @memcpy(bytes, cursor.buffer[start..cursor.pos]);
    return bytes;
}

pub fn decodeName(name_utf16: []const u8, workspace: *Workspace) Exception![]const u8 {
    if (name_utf16.len < 2 or name_utf16.len % 2 != 0) return error.DataException;
    var utf8_len: usize = 0;
    var index: usize = 0;
    while (index + 2 <= name_utf16.len) : (index += 2) {
        const unit = std.mem.readInt(u16, name_utf16[index..][0..2], .little);
        if (unit == 0) break;
        var code_point: u21 = unit;
        if (unit >= 0xD800 and unit <= 0xDBFF) {
            if (index + 4 > name_utf16.len) return error.DataException;
            const low = std.mem.readInt(u16, name_utf16[index + 2 ..][0..2], .little);
            if (low < 0xDC00 or low > 0xDFFF) return error.DataException;
            code_point = 0x10000 + ((@as(u21, unit - 0xD800) << 10) | @as(u21, low - 0xDC00));
            index += 2;
        } else if (unit >= 0xDC00 and unit <= 0xDFFF) {
            return error.DataException;
        }
        utf8_len = try bounds.addUsize(utf8_len, std.unicode.utf8CodepointSequenceLength(code_point) catch return error.DataException);
    }
    const result = try workspace.take(u8, utf8_len);
    index = 0;
    var offset: usize = 0;
    while (index + 2 <= name_utf16.len) : (index += 2) {
        const unit = std.mem.readInt(u16, name_utf16[index..][0..2], .little);
        if (unit == 0) break;
        var code_point: u21 = unit;
        if (unit >= 0xD800 and unit <= 0xDBFF) {
            const low = std.mem.readInt(u16, name_utf16[index + 2 ..][0..2], .little);
            code_point = 0x10000 + ((@as(u21, unit - 0xD800) << 10) | @as(u21, low - 0xDC00));
            index += 2;
        }
        offset += std.unicode.utf8Encode(code_point, result[offset..]) catch return error.DataException;
    }
    return result;
}

fn strippedName(name: []const u8) []const u8 {
    return if (name.len != 0 and name[name.len - 1] == '/') name[0 .. name.len - 1] else name;
}

pub fn nameUtf16Size(name: []const u8) Exception!usize {
    const view = std.unicode.Utf8View.init(strippedName(name)) catch return error.DataException;
    var total: usize = 2;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |code_point| {
        total = try bounds.addUsize(total, 2 * binary.utf16LeUnits(code_point));
    }
    return total;
}

pub fn writeName(writer: *std.Io.Writer, name: []const u8) Exception!void {
    const view = std.unicode.Utf8View.init(strippedName(name)) catch return error.DataException;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |code_point| {
        if (code_point < 0x10000) {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, @intCast(code_point), .little);
            try io.writeBytes(writer, &bytes);
        } else {
            const high: u16 = @intCast(0xD800 + ((code_point - 0x10000) >> 10));
            const low: u16 = @intCast(0xDC00 + ((code_point - 0x10000) & 0x3FF));
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u16, bytes[0..2], high, .little);
            std.mem.writeInt(u16, bytes[2..4], low, .little);
            try io.writeBytes(writer, &bytes);
        }
    }
    try io.writeBytes(writer, &.{ 0, 0 });
}

pub fn passwordToUtf16(password: []const u8, workspace: *Workspace) Exception![]const u8 {
    const view = std.unicode.Utf8View.init(password) catch return error.DataException;
    var byte_count: usize = 0;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |code_point| {
        byte_count = try bounds.addUsize(byte_count, 2 * binary.utf16LeUnits(code_point));
    }
    const bytes = try workspace.take(u8, byte_count);
    var cursor = binary.WriteCursor.init(bytes);
    var encode_iterator = view.iterator();
    while (encode_iterator.nextCodepoint()) |code_point| try cursor.writeUtf16Le(code_point);
    return bytes;
}
