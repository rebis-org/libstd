const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

const Exception = exception_prim.Exception;

pub const Reader = struct {
    bytes: []const u8,
    byte_pos: usize,
    bits: u64,
    bit_count: u8,

    pub fn init(bytes: []const u8) Reader {
        return .{ .bytes = bytes, .byte_pos = 0, .bits = 0, .bit_count = 0 };
    }

    pub fn refill(self: *Reader) Exception!void {
        if (self.byte_pos >= self.bytes.len) return error.DataException;
        self.bits = (self.bits << 8) | self.bytes[self.byte_pos];
        self.byte_pos += 1;
        self.bit_count += 8;
    }

    pub fn readBit(self: *Reader) Exception!u32 {
        if (self.bit_count == 0) try self.refill();
        self.bit_count -= 1;
        const left: u6 = @intCast(self.bit_count);
        const bit: u32 = @intCast((self.bits >> left) & 1);
        self.bits &= (@as(u64, 1) << left) - 1;
        return bit;
    }

    pub fn readBits(self: *Reader, n: u6) Exception!u64 {
        while (self.bit_count < n) try self.refill();
        const shift: u6 = @intCast(self.bit_count - n);
        const value = (self.bits >> shift) & ((@as(u64, 1) << n) - 1);
        self.bits &= (@as(u64, 1) << shift) - 1;
        self.bit_count = shift;
        return value;
    }

    pub fn readU32be(self: *Reader) Exception!u32 {
        return @intCast(try self.readBits(32));
    }

    pub fn isZeroPadded(self: *const Reader) bool {
        return self.bits == 0;
    }

    pub fn remaining(self: *const Reader) []const u8 {
        return self.bytes[self.byte_pos..];
    }
};

pub const Writer = struct {
    writer: *std.Io.Writer,
    buffer: u64 = 0,
    bits: u7 = 0,
    pending: [512]u8 = undefined,
    pending_len: usize = 0,

    pub fn init(writer: *std.Io.Writer) Writer {
        return .{ .writer = writer, .buffer = 0, .bits = 0, .pending = undefined };
    }

    fn emit(self: *Writer, byte: u8) Exception!void {
        self.pending[self.pending_len] = byte;
        self.pending_len += 1;
        if (self.pending_len == self.pending.len) {
            try io.writeBytes(self.writer, &self.pending);
            self.pending_len = 0;
        }
    }

    pub fn writeByte(self: *Writer, byte: u8) Exception!void {
        try self.writeBits(8, byte);
    }

    pub fn writeU32be(self: *Writer, value: u32) Exception!void {
        try self.writeU64be(value, 4);
    }

    pub fn writeU64be(self: *Writer, value: u64, comptime bytes: u6) Exception!void {
        var index: u6 = bytes;
        while (index > 0) {
            index -= 1;
            try self.writeBits(8, value >> @intCast(index * 8));
        }
    }

    pub fn writeBit(self: *Writer, bit: u32) Exception!void {
        try self.writeBits(1, bit);
    }

    pub fn writeBits(self: *Writer, n: u6, value: u64) Exception!void {
        self.buffer = (self.buffer << @intCast(n)) | (value & ((@as(u64, 1) << n) - 1));
        self.bits += n;
        if (self.bits < 32) return;
        if (self.pending_len + 8 > self.pending.len) {
            try io.writeBytes(self.writer, self.pending[0..self.pending_len]);
            self.pending_len = 0;
        }
        std.mem.writeInt(u64, self.pending[self.pending_len..][0..8], self.buffer << @intCast(64 - self.bits), .big);
        const written: u7 = self.bits >> 3;
        self.pending_len += written;
        self.bits &= 7;
        self.buffer &= (@as(u64, 1) << @intCast(self.bits)) - 1;
    }

    pub fn flush(self: *Writer) Exception!void {
        while (self.bits >= 8) {
            self.bits -= 8;
            try self.emit(@truncate(self.buffer >> @as(u6, @intCast(self.bits))));
            self.buffer &= (@as(u64, 1) << @intCast(self.bits)) - 1;
        }
        if (self.bits > 0) {
            const byte: u8 = @intCast(self.buffer << @as(u6, @intCast(8 - self.bits)));
            try self.emit(byte);
        }
        self.bits = 0;
        self.buffer = 0;
        if (self.pending_len > 0) {
            try io.writeBytes(self.writer, self.pending[0..self.pending_len]);
            self.pending_len = 0;
        }
    }
};
