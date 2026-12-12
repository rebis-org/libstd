const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const run_max: usize = 259;

pub fn scan(input: []const u8, start: usize) usize {
    const byte = input[start];
    const limit = @min(input.len, start + run_max);
    var at = start + 1;
    while (at + 8 <= limit) {
        const mismatch = std.mem.readInt(u64, input[at..][0..8], .little) ^ (@as(u64, byte) *% 0x0101010101010101);
        if (mismatch != 0) {
            at += @ctz(mismatch) / 8;
            return at;
        }
        at += 8;
    }
    while (at < limit and input[at] == byte) at += 1;
    return at;
}

pub fn append(buffer: []u8, len: *usize, byte: u8, count: usize) Exception!void {
    if (count == 0) return;
    std.debug.assert(count <= run_max);
    if (count < 4) {
        var index: usize = 0;
        while (index < count) : (index += 1) {
            if (len.* >= buffer.len) return error.ResourceException;
            buffer[len.*] = byte;
            len.* += 1;
        }
        return;
    }
    var index: usize = 0;
    while (index < 4) : (index += 1) {
        if (len.* >= buffer.len) return error.ResourceException;
        buffer[len.*] = byte;
        len.* += 1;
    }
    if (len.* >= buffer.len) return error.ResourceException;
    buffer[len.*] = @intCast(count - 4);
    len.* += 1;
}

pub const Piece = struct {
    byte: u8,
    copies: u32,
};

pub const Decoder = struct {
    last: u8 = 0,
    run: u32 = 0,

    pub fn push(self: *Decoder, byte: u8) Piece {
        if (self.run == 4) {
            self.run = 0;
            return .{ .byte = self.last, .copies = byte };
        }
        if (byte == self.last) {
            self.run += 1;
        } else {
            self.last = byte;
            self.run = 1;
        }
        return .{ .byte = byte, .copies = 1 };
    }
};
