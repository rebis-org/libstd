const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const lzma_model = @import("../lzma/model.zig");

const Exception = exception_prim.Exception;

pub const max_unpacked: usize = 1 << 21;
pub const max_packed: usize = 1 << 16;
pub const min_packed: usize = 5;

pub const Kind = enum(u3) {
    copy = 0,
    copy_reset = 1,
    lzma = 2,
    lzma_state = 3,
    lzma_properties = 4,
    lzma_dictionary = 5,

    pub fn isCopy(self: Kind) bool {
        return self == .copy or self == .copy_reset;
    }
};

pub const Shape = struct {
    lc: u4,
    lp: u4,
    pb: u4,

    pub fn parse(byte: u8) Exception!Shape {
        const shape = lzma_model.unpackShape(byte) orelse return error.DataException;
        if (shape.lc + shape.lp > 4) return error.DataException;
        return .{ .lc = shape.lc, .lp = shape.lp, .pb = shape.pb };
    }

    pub fn encode(self: Shape) u8 {
        return lzma_model.packShape(self.lc, self.lp, self.pb);
    }
};

pub const Chunk = struct {
    kind: Kind,
    unpacked: u22,
    packed_size: u17,
    properties: ?Shape = null,

    pub fn wireLength(self: Chunk) usize {
        const payload = self.payloadSize();
        if (self.isCopy()) return 3 + payload;
        return 5 + payload + (if (self.properties != null) @as(usize, 1) else 0);
    }

    pub fn payloadSize(self: Chunk) usize {
        return if (self.isCopy()) self.unpacked else self.packed_size;
    }

    pub fn isCopy(self: Chunk) bool {
        return self.kind.isCopy();
    }
};

pub const Parser = struct {
    need_init: u8 = 0xE0,

    pub fn next(self: *Parser, reader: *std.Io.Reader) Exception!?Chunk {
        const control = try takeByte(reader);
        if (control == 0) return null;
        if (control & 0x80 == 0) return try self.nextCopy(reader, control);
        return try self.nextLzma(reader, control);
    }

    fn nextCopy(self: *Parser, reader: *std.Io.Reader, control: u8) Exception!Chunk {
        if (control > 2) return error.DataException;
        if (control == 1) {
            self.need_init = 0xC0;
        } else if (self.need_init == 0xE0) {
            return error.DataException;
        }
        const unpacked = try readSize(reader);
        if (unpacked > max_unpacked) return error.DataException;
        return .{
            .kind = if (control == 1) .copy_reset else .copy,
            .unpacked = @intCast(unpacked),
            .packed_size = @intCast(unpacked),
        };
    }

    fn nextLzma(self: *Parser, reader: *std.Io.Reader, control: u8) Exception!Chunk {
        if (control < self.need_init) return error.DataException;
        self.need_init = 0;
        const high: usize = control & 0x1F;
        const middle = try takeByte(reader);
        const low = try takeByte(reader);
        const unpacked = ((high << 16) | (@as(usize, middle) << 8) | low) + 1;
        if (unpacked > max_unpacked) return error.DataException;
        const packed_size = try readSize(reader);
        if (packed_size < min_packed or packed_size > max_packed) return error.DataException;
        const reset_level = (control >> 5) & 0x3;
        const kind: Kind = switch (reset_level) {
            0 => .lzma,
            1 => .lzma_state,
            2 => .lzma_properties,
            3 => .lzma_dictionary,
            else => unreachable,
        };
        const properties = if (reset_level >= 2)
            try Shape.parse(try takeByte(reader))
        else
            null;
        return .{
            .kind = kind,
            .unpacked = @intCast(unpacked),
            .packed_size = @intCast(packed_size),
            .properties = properties,
        };
    }
};

pub fn writeChunkHeader(writer: *std.Io.Writer, chunk: Chunk) Exception!void {
    std.debug.assert(chunk.unpacked >= 1);
    switch (chunk.kind) {
        .copy, .copy_reset => {
            try writeByte(writer, if (chunk.kind == .copy_reset) 1 else 2);
            try writeSize(writer, chunk.unpacked);
        },
        .lzma, .lzma_state, .lzma_properties, .lzma_dictionary => {
            const base: u8 = switch (chunk.kind) {
                .lzma => 0x80,
                .lzma_state => 0xA0,
                .lzma_properties => 0xC0,
                .lzma_dictionary => 0xE0,
                else => unreachable,
            };
            std.debug.assert(chunk.packed_size >= min_packed and chunk.packed_size <= max_packed);
            const unpacked = @as(usize, chunk.unpacked) - 1;
            const packed_size = @as(usize, chunk.packed_size) - 1;
            try writeByte(writer, base | @as(u8, @intCast((unpacked >> 16) & 0x1F)));
            try writeByte(writer, @intCast((unpacked >> 8) & 0xFF));
            try writeByte(writer, @intCast(unpacked & 0xFF));
            try writeByte(writer, @intCast((packed_size >> 8) & 0xFF));
            try writeByte(writer, @intCast(packed_size & 0xFF));
            if (chunk.properties) |shape| try writeByte(writer, shape.encode());
        },
    }
}

pub fn dictionarySize(property: u8) u32 {
    if (property >= 40) return std.math.maxInt(u32);
    return @as(u32, 2 | (property & 1)) << @intCast(property / 2 + 11);
}

pub fn propertyFor(dictionary_size: u32) u8 {
    var property: u8 = 0;
    while (property < 40) : (property += 1) {
        if (dictionarySize(property) >= dictionary_size) return property;
    }
    return 40;
}

pub const Scan = struct { decoded: usize, consumed: usize };

pub fn scanReader(reader: *std.Io.Reader, input_len: usize, max_work: u64) Exception!usize {
    const input_work: u64 = @intCast(input_len);
    if (input_work > max_work) return error.ResourceException;
    var parser = Parser{};
    var total: u64 = 0;
    while (try parser.next(reader)) |chunk| {
        total = std.math.add(u64, total, chunk.unpacked) catch return error.ResourceException;
        try skip(reader, chunk.payloadSize());
        if (exceedsWork(input_work, total, max_work)) return error.ResourceException;
    }
    return std.math.cast(usize, total) orelse return error.ResourceException;
}

pub fn scan(input: []const u8, max_work: u64) Exception!Scan {
    var reader = std.Io.Reader.fixed(input);
    const decoded = try scanReader(&reader, input.len, max_work);
    return .{ .decoded = decoded, .consumed = reader.seek };
}

pub fn decodedSize(input: []const u8, max_work: u64) Exception!usize {
    return (try scan(input, max_work)).decoded;
}

pub fn exceedsWork(input: u64, output: u64, max_work: u64) bool {
    const work = std.math.add(u64, input, output) catch return true;
    return work > max_work;
}

pub fn writeEnd(writer: *std.Io.Writer) Exception!void {
    try writeByte(writer, 0);
}

pub fn readExact(reader: *std.Io.Reader, buffer: []u8) Exception!void {
    if (buffer.len == 0) return;
    var iovecs = [_][]u8{buffer};
    reader.readVecAll(&iovecs) catch |err| return readError(err);
}

pub fn skip(reader: *std.Io.Reader, count: usize) Exception!void {
    reader.discardAll(count) catch |err| return readError(err);
}

pub fn writeBytes(writer: *std.Io.Writer, bytes: []const u8) Exception!void {
    writer.writeAll(bytes) catch return error.CapacityException;
}

pub fn writeByte(writer: *std.Io.Writer, byte: u8) Exception!void {
    try writeBytes(writer, &.{byte});
}

fn writeSize(writer: *std.Io.Writer, value: u22) Exception!void {
    std.debug.assert(value >= 1 and value <= max_packed);
    const raw = @as(usize, value) - 1;
    try writeByte(writer, @intCast((raw >> 8) & 0xFF));
    try writeByte(writer, @intCast(raw & 0xFF));
}

fn takeByte(reader: *std.Io.Reader) Exception!u8 {
    return reader.takeByte() catch |err| return readError(err);
}

fn readSize(reader: *std.Io.Reader) Exception!usize {
    const high = try takeByte(reader);
    const low = try takeByte(reader);
    return ((@as(usize, high) << 8) | low) + 1;
}

fn readError(err: anyerror) Exception {
    return switch (err) {
        error.EndOfStream => error.DataException,
        else => error.IoException,
    };
}
