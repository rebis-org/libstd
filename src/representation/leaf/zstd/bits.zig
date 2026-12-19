const std = @import("std");

pub const Forward = struct {
    buf: []u8,
    pos: usize,
    acc: u64 = 0,
    acc_bits: u6 = 0,

    pub fn init(buf: []u8) Forward {
        return .{ .buf = buf, .pos = 0 };
    }

    pub fn write(self: *Forward, value: u64, count: u5) error{OutOfSpace}!void {
        if (count == 0) return;
        self.acc = (self.acc << count) | (value & ((@as(u64, 1) << count) - 1));
        self.acc_bits += count;
        while (self.acc_bits >= 32 and self.pos + 4 <= self.buf.len) {
            const top: u32 = @truncate(self.acc >> @intCast(self.acc_bits - 32));
            std.mem.writeInt(u32, self.buf[self.pos..][0..4], top, .big);
            self.pos += 4;
            self.acc_bits -= 32;
            self.acc &= (@as(u64, 1) << self.acc_bits) - 1;
        }
        while (self.acc_bits >= 8) {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.acc_bits -= 8;
            self.buf[self.pos] = @intCast((self.acc >> self.acc_bits) & 0xFF);
            self.acc &= ((@as(u64, 1) << self.acc_bits) - 1);
            self.pos += 1;
        }
    }

    pub fn finish(self: *Forward) error{OutOfSpace}![]u8 {
        var used: u4 = 0;
        if (self.acc_bits > 0) {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.buf[self.pos] = @intCast(self.acc << @intCast(8 - self.acc_bits));
            used = @intCast(self.acc_bits);
            self.acc_bits = 0;
        }
        const total = self.pos * 8 + used;
        if (total == 0) {
            if (self.buf.len == 0) return error.OutOfSpace;
            self.buf[0] = 0x01;
            return self.buf[0..1];
        }
        const rest = total % 8;
        const data = (total + 7) / 8;
        const out_len = if (rest == 0) data + 1 else data;
        if (out_len > self.buf.len) return error.OutOfSpace;
        if (rest == 0) {
            self.buf[data] = 0x01;
        } else {
            const shift: u3 = @intCast(8 - rest);
            const low_mask: u8 = lowMask(@intCast(8 - rest));
            var carry: u8 = 0;
            const low_repeat: u64 = ((@as(u64, 1) << @intCast(rest)) - 1) * 0x0101_0101_0101_0101;
            const high_repeat: u64 = ~low_repeat;
            var i: usize = 0;
            while (i + 8 <= data) : (i += 8) {
                const w = std.mem.readInt(u64, self.buf[i..][0..8], .little);
                const shifted = ((w >> shift) & low_repeat) | ((w << @intCast(8 + rest)) & high_repeat) | @as(u64, carry);
                std.mem.writeInt(u64, self.buf[i..][0..8], shifted, .little);
                carry = @intCast(((w >> 56) & low_mask) << @intCast(rest));
            }
            for (i..data) |j| {
                const cur = self.buf[j];
                self.buf[j] = carry | (cur >> shift);
                carry = (cur & low_mask) << @intCast(rest);
            }
            self.buf[0] |= @as(u8, 1) << @intCast(rest);
        }
        var lo: usize = 0;
        var hi: usize = data;
        while (lo < hi and hi - lo >= 8) {
            hi -= 8;
            const w_lo = std.mem.readInt(u64, self.buf[lo..][0..8], .little);
            const w_hi = std.mem.readInt(u64, self.buf[hi..][0..8], .little);
            std.mem.writeInt(u64, self.buf[lo..][0..8], @byteSwap(w_hi), .little);
            std.mem.writeInt(u64, self.buf[hi..][0..8], @byteSwap(w_lo), .little);
            lo += 8;
        }
        var tail: usize = 0;
        while (lo < hi and tail < (hi - lo) / 2) : (tail += 1) {
            std.mem.swap(u8, &self.buf[lo + tail], &self.buf[hi - 1 - tail]);
        }
        return self.buf[0..out_len];
    }
};

pub const Backward = struct {
    buf: []u8,
    pos: usize = 0,
    acc: u64 = 0,
    count: u6 = 0,

    pub fn init(buf: []u8) Backward {
        return .{ .buf = buf };
    }

    pub fn write(self: *Backward, value: u64, count: u5) error{OutOfSpace}!void {
        if (count == 0) return;
        self.acc |= (value & ((@as(u64, 1) << @intCast(count)) - 1)) << @intCast(self.count);
        self.count += count;
        if (self.count >= 8 and self.pos + 8 <= self.buf.len) {
            std.mem.writeInt(u64, self.buf[self.pos..][0..8], self.acc, .little);
            const full: u6 = self.count >> 3;
            self.pos += full;
            self.acc >>= @intCast(full * 8);
            self.count &= 7;
            return;
        }
        while (self.count >= 8) {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.buf[self.pos] = @intCast(self.acc & 0xFF);
            self.pos += 1;
            self.acc >>= 8;
            self.count -= 8;
        }
    }

    pub fn finish(self: *Backward) error{OutOfSpace}![]u8 {
        if (self.count > 0) {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.buf[self.pos] = @intCast((self.acc & ((@as(u64, 1) << @intCast(self.count)) - 1)) | (@as(u64, 1) << @intCast(self.count)));
            self.pos += 1;
            self.count = 0;
        } else {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.buf[self.pos] = 0x01;
            self.pos += 1;
        }
        return self.buf[0..self.pos];
    }

    pub fn finishRaw(self: *Backward) error{OutOfSpace}![]u8 {
        if (self.count > 0) {
            if (self.pos >= self.buf.len) return error.OutOfSpace;
            self.buf[self.pos] = @intCast(self.acc & ((@as(u64, 1) << @intCast(self.count)) - 1));
            self.pos += 1;
            self.count = 0;
        }
        return self.buf[0..self.pos];
    }
};

pub const Reader = struct {
    bytes: []const u8,
    pos: usize,
    container: u64,
    consumed: u8,
    tail_pad: u8,

    pub fn init(bytes: []const u8) error{DataException}!Reader {
        var self: Reader = .{ .bytes = bytes, .pos = 0, .container = 0, .consumed = 64, .tail_pad = 0 };
        if (bytes.len == 0) return self;
        const last = bytes[bytes.len - 1];
        if (last == 0) return error.DataException;
        const highbit = std.math.log2_int(u8, last);
        if (bytes.len >= 8) {
            self.container = std.mem.readInt(u64, bytes[bytes.len - 8 ..][0..8], .little);
            self.pos = bytes.len - 8;
            self.consumed = 8 - @as(u8, highbit);
        } else {
            for (0..bytes.len) |i| {
                self.container |= @as(u64, bytes[bytes.len - 1 - i]) << @intCast(56 - 8 * i);
            }
            self.tail_pad = @intCast(8 * (8 - bytes.len));
            self.consumed = 8 - @as(u8, highbit);
        }
        return self;
    }

    pub fn valid(self: *const Reader) u8 {
        return 64 - self.consumed - self.tail_pad;
    }

    pub fn remaining(self: *const Reader) usize {
        return 8 * self.pos + self.valid();
    }

    pub fn refill(self: *Reader) void {
        const shift = self.consumed >> 3;
        if (shift == 0) return;
        if (shift <= self.pos) {
            self.pos -= shift;
            self.consumed &= 7;
            self.container = std.mem.readInt(u64, self.bytes[self.pos..][0..8], .little);
        } else if (self.pos != 0) {
            self.consumed -= @intCast(8 * self.pos);
            self.pos = 0;
            self.container = std.mem.readInt(u64, self.bytes[0..8], .little);
        }
    }

    pub fn peek(self: *const Reader, count: u6) u64 {
        if (count == 0) return 0;
        return (self.container << @as(u6, @intCast(self.consumed))) >> @as(u6, @intCast(63 - (count - 1)));
    }

    pub fn skip(self: *Reader, count: u8) void {
        self.consumed += count;
    }

    pub fn read(self: *Reader, count: u6) error{DataException}!u64 {
        if (count == 0) return 0;
        if (self.valid() < @as(u8, @intCast(count))) self.refill();
        if (self.remaining() < count) return error.DataException;
        const value = self.peek(count);
        self.skip(@intCast(count));
        return value;
    }

    pub fn readAny(self: *Reader, comptime T: type, count: u16) struct { value: T, count: u16 } {
        const want: u6 = @intCast(@min(count, 63));
        if (self.valid() < @as(u8, @intCast(want))) self.refill();
        const take: u6 = @intCast(@min(@as(usize, want), self.remaining()));
        const value: T = @intCast(self.peek(take));
        self.skip(@intCast(take));
        return .{ .value = value, .count = take };
    }

    pub fn isEmpty(self: *const Reader) bool {
        return self.pos == 0 and self.valid() == 0;
    }
};

pub fn lowMask(count: u4) u8 {
    return if (count == 0) 0 else @as(u8, 0xFF) >> @intCast(8 - count);
}
