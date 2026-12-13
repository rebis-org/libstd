const std = @import("std");

const exception_prim = @import("../primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const SeekCost = enum {
    none,
    constant,
    linear,
};

pub const SliceSource = struct {
    bytes: []const u8,
    pos: usize,

    pub const seek_cost: SeekCost = .constant;

    pub fn init(bytes: []const u8) SliceSource {
        return .{ .bytes = bytes, .pos = 0 };
    }

    pub fn take(self: *SliceSource, buf: []u8) Exception!usize {
        const n = @min(self.bytes.len - self.pos, buf.len);
        @memcpy(buf[0..n], self.bytes[self.pos..][0..n]);
        self.pos += n;
        return n;
    }

    pub fn discard(self: *SliceSource, n: u64) Exception!void {
        const count = std.math.cast(usize, n) orelse return error.DataException;
        if (count > self.bytes.len - self.pos) return error.DataException;
        self.pos += count;
    }

    pub fn slice(self: SliceSource, offset: u64, length: u64) Exception!SliceSource {
        const off = std.math.cast(usize, offset) orelse return error.DataException;
        const len = std.math.cast(usize, length) orelse return error.DataException;
        if (off > self.bytes.len or len > self.bytes.len - off) return error.DataException;
        return .{ .bytes = self.bytes[off..][0..len], .pos = 0 };
    }

    pub fn seekTo(self: *SliceSource, offset: u64) Exception!void {
        const off = std.math.cast(usize, offset) orelse return error.DataException;
        if (off > self.bytes.len) return error.DataException;
        self.pos = off;
    }
};

pub const ReaderSource = struct {
    reader: *std.Io.Reader,
    declared_len: u64,
    consumed: u64,
    epoch: u64,

    pub const seek_cost: SeekCost = .none;

    pub fn init(reader: *std.Io.Reader, declared_len: u64) ReaderSource {
        return .{ .reader = reader, .declared_len = declared_len, .consumed = 0, .epoch = 0 };
    }

    pub fn take(self: *ReaderSource, buf: []u8) Exception!usize {
        const budget = self.declared_len - self.consumed;
        if (budget == 0) return 0;
        const want: usize = if (budget >= buf.len) buf.len else @intCast(budget);
        const got = self.reader.readSliceShort(buf[0..want]) catch |err| switch (err) {
            error.ReadFailed => return error.IoException,
        };
        if (got < want) return error.DataException;
        self.consumed += got;
        if (got != 0) self.epoch += 1;
        return got;
    }

    pub fn discard(self: *ReaderSource, n: u64) Exception!void {
        if (n > self.declared_len - self.consumed) return error.DataException;
        try self.discardExact(n);
    }

    pub fn slice(self: *ReaderSource, offset: u64, length: u64) Exception!Window {
        if (offset < self.consumed) return error.DataException;
        if (offset > self.declared_len or length > self.declared_len - offset) return error.DataException;
        const len = std.math.cast(usize, length) orelse return error.DataException;
        self.epoch += 1;
        try self.discardExact(offset - self.consumed);
        return Window{
            .src = self,
            .limited = self.reader.limited(.limited(len), &.{}),
            .born_epoch = self.epoch,
            .len = length,
            .pos = 0,
        };
    }

    fn discardExact(self: *ReaderSource, n: u64) Exception!void {
        var remaining = n;
        while (remaining > 0) {
            const chunk = std.math.cast(usize, remaining) orelse std.math.maxInt(usize);
            const got = self.reader.discardShort(chunk) catch |err| switch (err) {
                error.ReadFailed => return error.IoException,
            };
            self.consumed += got;
            if (got != 0) self.epoch += 1;
            if (got < chunk) return error.DataException;
            remaining -= got;
        }
    }
};

pub const Window = struct {
    src: *ReaderSource,
    limited: std.Io.Reader.Limited,
    born_epoch: u64,
    len: u64,
    pos: u64,

    pub const seek_cost: SeekCost = .none;

    fn check(self: *const Window) void {
        if (self.born_epoch != self.src.epoch)
            @panic("session: window used after exclusivity was superseded");
    }

    pub fn take(self: *Window, buf: []u8) Exception!usize {
        self.check();
        const budget = self.len - self.pos;
        if (budget == 0) return 0;
        const want: usize = if (budget >= buf.len) buf.len else @intCast(budget);
        const got = self.limited.interface.readSliceShort(buf[0..want]) catch |err| switch (err) {
            error.ReadFailed => return error.IoException,
        };
        if (got < want) return error.DataException;
        self.pos += got;
        self.src.consumed += got;
        return got;
    }

    pub fn discard(self: *Window, n: u64) Exception!void {
        self.check();
        if (n > self.len - self.pos) return error.DataException;
        var remaining = n;
        while (remaining > 0) {
            const chunk = std.math.cast(usize, remaining) orelse std.math.maxInt(usize);
            const got = self.limited.interface.discardShort(chunk) catch |err| switch (err) {
                error.ReadFailed => return error.IoException,
            };
            self.pos += got;
            self.src.consumed += got;
            if (got < chunk) return error.DataException;
            remaining -= got;
        }
    }

    pub fn slice(self: *Window, offset: u64, length: u64) Exception!Window {
        self.check();
        if (offset < self.pos) return error.DataException;
        if (offset > self.len or length > self.len - offset) return error.DataException;
        const len = std.math.cast(usize, length) orelse return error.DataException;
        var remaining = offset - self.pos;
        while (remaining > 0) {
            const chunk = std.math.cast(usize, remaining) orelse std.math.maxInt(usize);
            const got = self.limited.interface.discardShort(chunk) catch |err| switch (err) {
                error.ReadFailed => return error.IoException,
            };
            self.pos += got;
            self.src.consumed += got;
            if (got < chunk) return error.DataException;
            remaining -= got;
        }
        self.src.epoch += 1;
        return Window{
            .src = self.src,
            .limited = self.src.reader.limited(.limited(len), &.{}),
            .born_epoch = self.src.epoch,
            .len = length,
            .pos = 0,
        };
    }
};
