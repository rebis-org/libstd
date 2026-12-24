const std = @import("std");

const kernels = @import("substrate").kernels;

const spec = @import("spec.zig");

pub const Window = struct {
    history: []u8,
    sink: *std.Io.Writer,
    window_size: usize,
    in_place: bool,
    end: usize = 0,
    base: usize = 0,
    origin: usize = 0,

    pub fn init(history: []u8, sink: *std.Io.Writer, window_size: usize, in_place: bool) Window {
        return .{ .history = history, .sink = sink, .window_size = window_size, .in_place = in_place };
    }

    pub fn beginFrame(self: *Window) void {
        self.origin = self.end;
    }

    pub fn seed(self: *Window, content: []const u8) error{ResourceException}!void {
        if (content.len > self.history.len) return error.ResourceException;
        @memcpy(self.history[0..content.len], content);
        self.end = content.len;
        self.base = content.len;
        self.origin = 0;
    }

    pub fn ensureBlock(self: *Window) error{ ResourceException, IoException }!void {
        if (self.end + spec.block_size_max <= self.history.len) return;
        if (self.in_place) return error.ResourceException;
        try self.slide();
        if (self.end + spec.block_size_max > self.history.len) return error.ResourceException;
    }

    fn slide(self: *Window) error{IoException}!void {
        const keep = @min(self.end, self.window_size);
        const flush = self.end - keep;
        if (flush == 0) return;
        if (flush > self.base) {
            self.sink.writeAll(self.history[self.base..flush]) catch return error.IoException;
        }
        @memmove(self.history[0..keep], self.history[flush..self.end]);
        self.base = if (flush >= self.base) 0 else self.base - flush;
        self.end = keep;
        self.origin = 0;
    }

    pub fn flushFrame(self: *Window) error{IoException}!void {
        if (self.in_place) return;
        if (self.end > self.base) {
            self.sink.writeAll(self.history[self.base..self.end]) catch return error.IoException;
        }
        self.end = 0;
        self.base = 0;
        self.origin = 0;
    }

    pub fn reserve(self: *Window, produced: usize, length: usize) error{ResourceException}![]u8 {
        const start = self.end + produced;
        if (length > self.history.len - start) return error.ResourceException;
        return self.history[start..][0..length];
    }

    pub fn copyMatch(self: *Window, produced: usize, offset: u32, length: usize) error{DataException}!void {
        if (offset == 0) return error.DataException;
        if (offset > self.window_size) return error.DataException;
        const write_at = self.end + produced;
        if (offset > write_at - self.origin) return error.DataException;
        if (length > self.history.len - write_at) return error.DataException;
        const source = write_at - offset;
        if (offset >= length and length > 512) {
            @memcpy(self.history[write_at..][0..length], self.history[source..][0..length]);
            return;
        }
        kernels.copyMatchCore(.{ .Ret = void, .short_one = .memset }, self.history, write_at, offset, length);
    }

    pub fn prefetchMatch(self: *const Window, produced: usize, offset: u32) void {
        const write_at = self.end + produced;
        if (offset == 0 or offset > self.window_size or offset > write_at - self.origin) return;
        @prefetch(self.history[write_at - offset ..].ptr, .{ .rw = .read, .locality = 3, .cache = .data });
    }

    pub fn pending(self: *const Window, produced: usize) []const u8 {
        return self.history[self.end..][0..produced];
    }

    pub fn commit(self: *Window, produced: usize) void {
        self.end += produced;
    }

    pub fn writePosition(self: *const Window) usize {
        return self.end;
    }
};
