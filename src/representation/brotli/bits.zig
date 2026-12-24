const std = @import("std");

const errors = @import("errors.zig");

const DecodeError = errors.DecodeError;
const Status = errors.Status;

pub const Slice = struct {
    data: []const u8,
    pos: usize = 0,
    mask: u8 = 0,

    pub fn readBit(self: *Slice) DecodeError!u32 {
        if (self.mask == 0) {
            if (self.pos >= self.data.len) return error.DataException;
            self.mask = 1;
        }
        const bit = (self.data[self.pos] & self.mask) != 0;
        self.mask <<= 1;
        if (self.mask == 0) self.pos += 1;
        return @intFromBool(bit);
    }

    pub fn readBits(self: *Slice, n: u6) DecodeError!u32 {
        var value: u32 = 0;
        var i: u6 = 0;
        while (i < n) : (i += 1) {
            if (self.mask == 0) {
                if (self.pos >= self.data.len) return error.DataException;
                self.mask = 1;
            }
            const bit = (self.data[self.pos] & self.mask) != 0;
            self.mask <<= 1;
            if (self.mask == 0) self.pos += 1;
            value |= @as(u32, @intFromBool(bit)) << @intCast(i);
        }
        return value;
    }

    pub fn peekUpTo(self: *const Slice, want: u6) struct { bits: u32, n: u6 } {
        var pos = self.pos;
        var value: u32 = 0;
        var n: u6 = 0;
        if (self.mask != 0) {
            const shift: u3 = @intCast(@ctz(self.mask));
            value = @as(u32, self.data[pos]) >> shift;
            n = 8 - @as(u6, shift);
            pos += 1;
        } else if (pos < self.data.len) {
            value = self.data[pos];
            n = 8;
            pos += 1;
        } else {
            return .{ .bits = 0, .n = 0 };
        }
        while (n < want and pos < self.data.len) {
            value |= @as(u32, self.data[pos]) << @intCast(n);
            n += 8;
            pos += 1;
        }
        if (n > want) n = want;
        value &= (@as(u32, 1) << @intCast(n)) - 1;
        return .{ .bits = value, .n = n };
    }

    pub fn drop(self: *Slice, n: u6) void {
        var remaining = n;
        while (remaining > 0) {
            if (self.mask == 0) self.mask = 1;
            const shift: u3 = @intCast(@ctz(self.mask));
            const available: u6 = 8 - @as(u6, shift);
            if (remaining >= available) {
                remaining -= available;
                self.mask = 0;
                self.pos += 1;
            } else {
                self.mask <<= @intCast(remaining);
                remaining = 0;
            }
        }
    }

    pub fn alignToByte(self: *Slice) DecodeError!void {
        if (self.mask != 0) {
            while (self.mask != 0) : (self.mask <<= 1) {
                if ((self.data[self.pos] & self.mask) != 0) return error.DataException;
            }
            self.pos += 1;
        }
    }

    pub fn atEnd(self: *const Slice) bool {
        return self.mask == 0 and self.pos >= self.data.len;
    }

    pub fn readByte(self: *Slice) DecodeError!u8 {
        std.debug.assert(self.mask == 0);
        if (self.pos >= self.data.len) return error.DataException;
        const byte = self.data[self.pos];
        self.pos += 1;
        return byte;
    }

    pub fn skipBytes(self: *Slice, n: usize) DecodeError!void {
        std.debug.assert(self.mask == 0);
        if (n > self.data.len - self.pos) return error.DataException;
        self.pos += n;
    }
};

pub const Refill = struct {
    data: []const u8 = &.{},
    pos: usize = 0,
    acc: u64 = 0,
    nbits: u6 = 0,

    pub fn refill(self: *Refill) void {
        while (self.nbits < 56 and self.pos < self.data.len) {
            self.acc |= @as(u64, self.data[self.pos]) << self.nbits;
            self.nbits += 8;
            self.pos += 1;
        }
    }

    pub fn peek(self: *const Refill, n: u6) u64 {
        return self.acc & ((@as(u64, 1) << n) - 1);
    }

    pub fn peekUpTo(self: *Refill, want: u6) struct { bits: u64, n: u6 } {
        if (self.nbits < want) self.refill();
        const n = @min(self.nbits, want);
        return .{ .bits = self.peek(n), .n = n };
    }

    pub fn drop(self: *Refill, n: u6) void {
        self.acc >>= n;
        self.nbits -= n;
    }

    pub fn readBits(self: *Refill, n: u6) Status!u64 {
        if (self.nbits < n) {
            self.refill();
            if (self.nbits < n) return error.NeedInput;
        }
        const value = self.peek(n);
        self.drop(n);
        return value;
    }

    pub fn readBit(self: *Refill) Status!u32 {
        return @intCast(try self.readBits(1));
    }

    pub fn alignToByte(self: *Refill) Status!void {
        const rem: u6 = self.nbits & 7;
        if (rem != 0) {
            const fill = self.peek(rem);
            if (fill != 0) return error.DataException;
            self.drop(rem);
        }
    }

    pub fn readByte(self: *Refill) Status!u8 {
        std.debug.assert(self.nbits % 8 == 0);
        if (self.nbits >= 8) {
            const byte: u8 = @intCast(self.peek(8));
            self.drop(8);
            return byte;
        }
        if (self.pos < self.data.len) {
            const byte = self.data[self.pos];
            self.pos += 1;
            return byte;
        }
        self.refill();
        if (self.nbits >= 8) {
            const byte: u8 = @intCast(self.peek(8));
            self.drop(8);
            return byte;
        }
        return error.NeedInput;
    }
};
