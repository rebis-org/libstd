const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");

const window_len = std.compress.flate.max_window_len;
const Exception = exception_prim.Exception;

pub const Decompress = struct {
    inner: std.compress.flate.Decompress,
    fixed_input: std.Io.Reader,
    slice_bound: bool,

    pub fn init(input: *std.Io.Reader, history: []u8) @This() {
        std.debug.assert(history.len >= window_len);
        return .{ .inner = std.compress.flate.Decompress.init(input, .raw, history), .fixed_input = undefined, .slice_bound = false };
    }

    pub fn initSliceInPlace(self: *@This(), data: []const u8, history: []u8) void {
        std.debug.assert(history.len >= window_len);
        self.slice_bound = true;
        self.fixed_input = .fixed(data);
        self.inner = std.compress.flate.Decompress.init(&self.fixed_input, .raw, history);
    }

    pub fn initSliceBoundInPlace(self: *@This(), provider: anytype, data: []const u8, history: []u8) error{ UnsupportedException, CapacityException }!void {
        if (provider != .offprem) return error.UnsupportedException;
        if (history.len < window_len) return error.CapacityException;
        self.initSliceInPlace(data, history);
    }

    pub fn inputBitsConsumed(self: *const @This()) usize {
        std.debug.assert(self.slice_bound);
        return self.inner.input.seek * 8 + self.inner.consumed_bits;
    }

    pub fn initBound(provider: anytype, input: *std.Io.Reader, history: []u8) error{ UnsupportedException, CapacityException }!@This() {
        if (provider != .offprem) return error.UnsupportedException;
        if (history.len < window_len) return error.CapacityException;
        return init(input, history);
    }

    pub fn initEmptyInPlace(self: *@This(), provider: anytype, history: []u8) error{ UnsupportedException, CapacityException }!void {
        if (provider != .offprem) return error.UnsupportedException;
        if (history.len < window_len) return error.CapacityException;
        self.initSliceInPlace(&.{}, history);
    }

    pub fn deinit(self: *@This()) void {
        _ = self;
    }

    pub fn isBound(self: *const @This()) bool {
        _ = self;
        return false;
    }

    pub fn failureHint(self: *const @This()) ?Exception {
        _ = self;
        return null;
    }

    pub fn setFramePos(self: *@This(), pos: usize) void {
        std.debug.assert(self.slice_bound);
        self.inner.input.seek = pos;
        self.inner.consumed_bits = 0;
    }

    pub fn streamPosition(self: *const @This()) usize {
        std.debug.assert(self.slice_bound);
        return self.inner.input.seek;
    }

    pub fn restage(self: *@This(), data: []const u8, pos: usize) void {
        std.debug.assert(self.slice_bound);
        self.inner.input.buffer = @constCast(data);
        self.inner.input.end = data.len;
        self.inner.input.seek = pos;
    }

    pub fn atEnd(self: *const @This()) bool {
        return switch (self.inner.state) {
            .end => true,
            else => false,
        };
    }

    pub fn clearFailure(self: *@This()) void {
        self.inner.err = null;
    }

    pub fn isFailed(self: *const @This()) bool {
        const err = self.inner.err orelse return false;
        return err != error.EndOfStream;
    }

    fn starved(self: *const @This()) bool {
        const err = self.inner.err orelse return false;
        return err == error.EndOfStream;
    }

    pub fn readerPtr(self: *@This()) *std.Io.Reader {
        return &self.inner.reader;
    }

    pub fn streamTo(self: *@This(), writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const reader = &self.inner.reader;
        var produced: usize = 0;
        var remaining: usize = @backingInt(limit);
        while (true) {
            const fill = reader.seek >= reader.end;
            if (fill) {
                const window = std.compress.flate.history_len;
                if (reader.buffer.len - reader.end < window and reader.end >= window) {
                    @memmove(reader.buffer[0..window], reader.buffer[reader.end - window .. reader.end]);
                    reader.end = window;
                    reader.seek = window;
                }
            }
            const saved_inner = if (fill) self.inner else undefined;
            const saved_input = if (fill) self.fixed_input else undefined;
            const emitted = reader.stream(writer, std.Io.Limit.limited(remaining)) catch |err| {
                if (fill and err == error.ReadFailed and self.starved()) {
                    self.inner = saved_inner;
                    self.fixed_input = saved_input;
                }
                if (err == error.EndOfStream and produced != 0) break;
                return err;
            };
            produced += emitted;
            if (emitted > remaining) return error.ReadFailed;
            remaining -= emitted;
            if (remaining == 0) break;
            if (emitted == 0 and reader.seek >= reader.end) {
                if (produced == 0 and self.atEnd()) return error.EndOfStream;
                break;
            }
        }
        return produced;
    }
};
