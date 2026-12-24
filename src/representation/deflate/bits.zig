const std = @import("std");

const spec = @import("spec.zig");

pub const Error = error{ Truncated, DataException };

pub const Writer = struct {
    downstream: *std.Io.Writer,
    bits: u64 = 0,
    bit_count: u7 = 0,
    staging: [spec.staging_size]u8 = undefined,
    staging_len: usize = 0,

    pub fn init(downstream: *std.Io.Writer) Writer {
        return .{ .downstream = downstream };
    }

    pub inline fn writeBits(self: *Writer, value: u32, count: u8) std.Io.Writer.Error!void {
        if (count == 0) return;
        const mask = (@as(u64, 1) << @intCast(count)) - 1;
        self.bits |= (@as(u64, value) & mask) << @intCast(self.bit_count);
        self.bit_count += @intCast(count);
        if (self.bit_count < 8) return;
        if (self.staging_len + 8 > spec.staging_size) try self.flushStaging();
        std.mem.writeInt(u64, self.staging[self.staging_len..][0..8], self.bits, .little);
        const written: u7 = self.bit_count >> 3;
        self.staging_len += written;
        self.bits >>= @intCast(written * 8);
        self.bit_count &= 7;
    }

    pub fn writeRaw(self: *Writer, bytes: []const u8) std.Io.Writer.Error!void {
        try self.flush();
        return self.downstream.writeAll(bytes);
    }

    pub fn flush(self: *Writer) std.Io.Writer.Error!void {
        try self.flushStaging();
    }

    fn flushStaging(self: *Writer) std.Io.Writer.Error!void {
        if (self.staging_len == 0) return;
        try self.downstream.writeAll(self.staging[0..self.staging_len]);
        self.staging_len = 0;
    }
};

pub const Reader = struct {
    bits: u64 = 0,
    bit_count: u7 = 0,

    pub inline fn take(self: *Reader, count: u7) u32 {
        const value: u32 = @truncate(self.bits & ((@as(u64, 1) << @intCast(count)) - 1));
        self.bits >>= @intCast(count);
        self.bit_count -= count;
        return value;
    }

    pub inline fn decode(self: *Reader, tree: anytype) Error!u16 {
        if (tree.empty) return error.DataException;
        const root_bits = tree.root_bits;
        const entry = tree.root[@intCast(self.bits & ((@as(u64, 1) << @intCast(root_bits)) - 1))];
        if (entry == 0) return error.DataException;
        const len: u7 = @intCast(entry & 0xFF);
        if (len != 0) {
            if (len > self.bit_count) return error.Truncated;
            self.bits >>= @intCast(len);
            self.bit_count -= len;
            return @intCast(entry >> 16);
        }
        const sub_bits: u7 = @intCast((entry >> 8) & 0xFF);
        const sub_entry = tree.sub[@intCast((entry >> 16) + ((self.bits >> @intCast(root_bits)) & ((@as(u64, 1) << @intCast(sub_bits)) - 1)))];
        const sub_len: u7 = @intCast(sub_entry & 0xFF);
        const consumed = @as(u7, root_bits) + sub_len;
        if (consumed > self.bit_count) return error.Truncated;
        self.bits >>= @intCast(consumed);
        self.bit_count -= consumed;
        return @intCast(sub_entry >> 16);
    }

    pub inline fn refillBytes(self: *Reader, bytes: []const u8, pos: *usize) void {
        if (self.bit_count > 56) return;
        if (pos.* + 8 <= bytes.len) {
            const word = std.mem.readInt(u64, bytes[pos.*..][0..8], .little);
            const advance: u7 = @min((64 - self.bit_count) >> 3, 8);
            const mask = ~@as(u64, 0) >> @intCast(64 - @as(u8, advance) * 8);
            self.bits |= (word & mask) << @intCast(self.bit_count);
            pos.* += advance;
            self.bit_count += advance * 8;
            return;
        }
        while (self.bit_count <= 56 and pos.* < bytes.len) {
            self.bits |= @as(u64, bytes[pos.*]) << @intCast(self.bit_count);
            self.bit_count += 8;
            pos.* += 1;
        }
    }
};

pub const Slice = struct {
    bytes: []const u8,
    pos: usize,
    bits: Reader = .{},

    pub fn init(bytes: []const u8) Slice {
        return .{ .bytes = bytes, .pos = 0 };
    }

    pub inline fn refill(self: *Slice, need: u7) void {
        while (self.bits.bit_count < need) {
            const before = self.pos;
            self.bits.refillBytes(self.bytes, &self.pos);
            if (self.pos == before) return;
        }
    }

    pub inline fn take(self: *Slice, count: u7) Error!u32 {
        if (count == 0) return 0;
        self.refill(count);
        if (self.bits.bit_count < count) return error.Truncated;
        return self.bits.take(count);
    }

    pub inline fn decode(self: *Slice, tree: anytype) Error!u16 {
        self.refill(@intCast(spec.max_code_bits));
        return self.bits.decode(tree);
    }
};
