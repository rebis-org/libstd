const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Forward = struct {
    data: []const u8,
    bitbuf: u32 = 0,
    bitsleft: u6 = 0,
    next: usize = 0,

    pub fn ensure(b: *Forward, num_bits: u6) void {
        if (b.bitsleft >= num_bits) return;
        if (b.data.len - b.next < 2) {
            b.bitsleft = 32;
            return;
        }
        const word: u32 = b.data[b.next] | (@as(u32, b.data[b.next + 1]) << 8);
        b.bitbuf |= word << @intCast(16 - b.bitsleft);
        b.next += 2;
        b.bitsleft += 16;
        if (num_bits == 17 and b.bitsleft == 16) {
            if (b.data.len - b.next < 2) {
                b.bitsleft = 32;
                return;
            }
            b.bitbuf |= @as(u32, b.data[b.next]) | (@as(u32, b.data[b.next + 1]) << 8);
            b.next += 2;
            b.bitsleft = 32;
        }
    }

    pub fn peek(b: *const Forward, width: u5) u32 {
        return if (width == 0) 0 else b.bitbuf >> @intCast(@as(u6, 32) - width);
    }

    pub fn pop(b: *Forward, width: u5) void {
        b.bitbuf <<= width;
        b.bitsleft -= width;
    }

    pub fn read(b: *Forward, width: u5) u32 {
        b.ensure(width);
        const v = b.peek(width);
        b.pop(width);
        return v;
    }

    pub fn readByte(b: *Forward) u32 {
        if (b.next == b.data.len) return 0;
        defer b.next += 1;
        return b.data[b.next];
    }

    pub fn readU16(b: *Forward) u32 {
        if (b.data.len - b.next < 2) return 0;
        defer b.next += 2;
        return b.data[b.next] | (@as(u32, b.data[b.next + 1]) << 8);
    }

    pub fn readU32(b: *Forward) u32 {
        if (b.data.len - b.next < 4) return 0;
        const v = std.mem.readInt(u32, b.data[b.next..][0..4], .little);
        b.next += 4;
        return v;
    }

    pub fn dropToCursor(b: *Forward) void {
        b.bitsleft = 0;
        b.bitbuf = 0;
    }

    pub fn readBytes(b: *Forward, dst: []u8) Exception!void {
        if (b.data.len - b.next < dst.len) return error.DataException;
        @memcpy(dst, b.data[b.next .. b.next + dst.len]);
        b.next += dst.len;
    }
};

pub const Backward = struct {
    data: []const u8,
    bitbuf: u64 = 0,
    bitsleft: u7 = 0,
    next: usize,

    pub fn init(data: []const u8) Backward {
        return .{ .data = data, .next = data.len };
    }

    pub fn ensure(self: *Backward, num_bits: u7) void {
        if (self.bitsleft >= num_bits) return;
        const avail: u7 = 64 - self.bitsleft;
        for ([_]u7{ 16, 32 }) |shift| {
            if (self.next != 0) {
                self.next -= 2;
                const word: u64 = std.mem.readInt(u16, self.data[self.next..][0..2], .little);
                self.bitbuf |= word << @intCast(avail - shift);
            }
        }
        self.bitsleft += 32;
    }

    pub fn peek(self: *const Backward, width: u7) u64 {
        if (width == 0) return 0;
        return self.bitbuf >> @intCast(@as(u8, 64) - width);
    }

    pub fn pop(self: *Backward, width: u7) void {
        self.bitbuf <<= @intCast(width);
        self.bitsleft -= width;
    }

    pub fn read(self: *Backward, width: u7) u64 {
        self.ensure(width);
        const v = self.peek(width);
        self.pop(width);
        return v;
    }
};

pub const Writer = struct {
    data: []u8,
    bitbuf: u64 = 0,
    bitcount: u6 = 0,
    next: usize = 0,
    overflow: bool = false,

    pub fn write(self: *Writer, value: u64, num_bits: u6) void {
        self.bitcount += num_bits;
        self.bitbuf = (self.bitbuf << num_bits) | value;
        while (self.bitcount >= 16) {
            self.bitcount -= 16;
            if (self.next + 2 <= self.data.len) {
                std.mem.writeInt(u16, self.data[self.next..][0..2], @truncate(self.bitbuf >> @intCast(self.bitcount)), .little);
                self.next += 2;
            } else {
                self.overflow = true;
            }
        }
    }

    pub fn finish(self: *Writer) Exception!usize {
        if (self.overflow) return error.CapacityException;
        if (self.bitcount != 0) {
            if (self.next + 2 > self.data.len) return error.CapacityException;
            std.mem.writeInt(u16, self.data[self.next..][0..2], @truncate(self.bitbuf << @intCast(16 - self.bitcount)), .little);
            self.next += 2;
        }
        return self.next;
    }
};

pub const BackWriter = struct {
    bitbuf: u64 = 0,
    bitcount: u6 = 0,
    data: []u8,
    next: usize,
    overflow: bool = false,

    pub fn init(data: []u8) BackWriter {
        return .{ .data = data, .next = data.len & ~@as(usize, 1) };
    }

    pub fn write(self: *BackWriter, value: u64, num_bits: u6) void {
        self.bitcount += num_bits;
        self.bitbuf = (self.bitbuf << num_bits) | value;
        while (self.bitcount >= 16) {
            self.bitcount -= 16;
            if (self.next != 0) {
                self.next -= 2;
                std.mem.writeInt(u16, self.data[self.next..][0..2], @truncate(self.bitbuf >> @intCast(self.bitcount)), .little);
            } else {
                self.overflow = true;
            }
        }
    }

    pub fn finish(self: *BackWriter) Exception!usize {
        if (self.overflow or self.next == 0) return error.CapacityException;
        if (self.bitcount != 0) {
            self.next -= 2;
            std.mem.writeInt(u16, self.data[self.next..][0..2], @truncate(self.bitbuf << @intCast(16 - self.bitcount)), .little);
        }
        return self.next;
    }
};
