const std = @import("std");

pub const ReadError = error{ DataException, IoException };
pub const WriteError = error{IoException};

pub fn readByte(reader: *std.Io.Reader) ReadError!u8 {
    return reader.takeByte() catch |err| switch (err) {
        error.EndOfStream => error.DataException,
        error.ReadFailed => error.IoException,
    };
}

pub fn readExact(reader: *std.Io.Reader, dest: []u8) ReadError!void {
    var target = std.Io.Writer.fixed(dest);
    reader.streamExact(&target, dest.len) catch |err| switch (err) {
        error.EndOfStream => return error.DataException,
        error.ReadFailed => return error.IoException,
        error.WriteFailed => return error.IoException,
    };
}

pub fn readU32(reader: *std.Io.Reader) ReadError!u32 {
    var storage: [4]u8 = undefined;
    try readExact(reader, &storage);
    return std.mem.readInt(u32, &storage, .little);
}

pub fn readU32OrEnd(reader: *std.Io.Reader) ReadError!?u32 {
    const first = reader.takeByte() catch |err| switch (err) {
        error.EndOfStream => return null,
        error.ReadFailed => return error.IoException,
    };
    var storage: [4]u8 = undefined;
    storage[0] = first;
    try readExact(reader, storage[1..]);
    return std.mem.readInt(u32, &storage, .little);
}

pub fn readVarInt(reader: *std.Io.Reader, count: u4) ReadError!u64 {
    var value: u64 = 0;
    var shift: u7 = 0;
    for (0..count) |_| {
        const byte = try readByte(reader);
        value |= @as(u64, byte) << @intCast(shift);
        shift += 8;
    }
    return value;
}

pub fn skip(reader: *std.Io.Reader, count: usize) ReadError!void {
    var remaining = count;
    while (remaining > 0) {
        const step = @min(remaining, 4096);
        const discarded = reader.discard(.limited(step)) catch |err| switch (err) {
            error.EndOfStream => return error.DataException,
            error.ReadFailed => return error.IoException,
        };
        if (discarded == 0) return error.DataException;
        remaining -= discarded;
    }
}

pub fn writeAll(writer: *std.Io.Writer, chunk: []const u8) WriteError!void {
    writer.writeAll(chunk) catch return error.IoException;
}

pub fn writeByte(writer: *std.Io.Writer, byte: u8) WriteError!void {
    const storage = [1]u8{byte};
    try writeAll(writer, &storage);
}

pub fn writeU32(writer: *std.Io.Writer, value: u32) WriteError!void {
    var storage: [4]u8 = undefined;
    std.mem.writeInt(u32, &storage, value, .little);
    try writeAll(writer, &storage);
}
