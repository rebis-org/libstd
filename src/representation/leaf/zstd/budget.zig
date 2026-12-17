const std = @import("std");

pub const Reader = struct {
    inner: *std.Io.Reader,
    limit: u64,
    consumed: u64 = 0,
    limit_reached: bool = false,
    buffer: [4096]u8 = undefined,
    interface: std.Io.Reader,

    pub fn init(inner: *std.Io.Reader, limit: u64) Reader {
        return .{
            .inner = inner,
            .limit = limit,
            .interface = .{ .vtable = &.{ .stream = stream, .discard = discard }, .buffer = &.{}, .seek = 0, .end = 0 },
        };
    }

    pub fn start(self: *Reader) *std.Io.Reader {
        self.interface.buffer = &self.buffer;
        return &self.interface;
    }

    fn stream(reader: *std.Io.Reader, writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Reader = @alignCast(@fieldParentPtr("interface", reader));
        if (self.consumed >= self.limit) {
            self.limit_reached = true;
            return error.EndOfStream;
        }
        const remaining = self.limit - self.consumed;
        const effective = limit.min(std.Io.Limit.limited64(remaining));
        const count = try self.inner.stream(writer, effective);
        self.consumed += count;
        return count;
    }

    fn discard(reader: *std.Io.Reader, limit: std.Io.Limit) std.Io.Reader.Error!usize {
        const self: *Reader = @alignCast(@fieldParentPtr("interface", reader));
        if (self.consumed >= self.limit) {
            self.limit_reached = true;
            return error.EndOfStream;
        }
        const remaining = self.limit - self.consumed;
        const effective = limit.min(std.Io.Limit.limited64(remaining));
        const count = try self.inner.discard(effective);
        self.consumed += count;
        return count;
    }
};

pub const Writer = struct {
    downstream: *std.Io.Writer,
    limit: u64,
    written: u64 = 0,
    limit_reached: bool = false,
    interface: std.Io.Writer,

    pub fn init(downstream: *std.Io.Writer, limit: u64) Writer {
        return .{ .downstream = downstream, .limit = limit, .interface = .{ .vtable = &vtable, .buffer = &.{}, .end = 0 } };
    }

    pub fn start(self: *Writer) *std.Io.Writer {
        return &self.interface;
    }

    fn drain(writer: *std.Io.Writer, chunks: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Writer = @alignCast(@fieldParentPtr("interface", writer));
        if (chunks.len == 0) return 0;
        var total: usize = 0;
        for (chunks[0 .. chunks.len - 1]) |part| {
            total = std.math.add(usize, total, part.len) catch return error.WriteFailed;
        }
        const tail = std.math.mul(usize, chunks[chunks.len - 1].len, splat) catch return error.WriteFailed;
        total = std.math.add(usize, total, tail) catch return error.WriteFailed;
        const next = std.math.add(u64, self.written, total) catch return error.WriteFailed;
        if (next > self.limit) {
            self.limit_reached = true;
            return error.WriteFailed;
        }
        for (chunks[0 .. chunks.len - 1]) |part| self.downstream.writeAll(part) catch return error.WriteFailed;
        const last = chunks[chunks.len - 1];
        for (0..splat) |_| self.downstream.writeAll(last) catch return error.WriteFailed;
        self.written += total;
        return total;
    }

    const vtable = std.Io.Writer.VTable{
        .drain = drain,
        .flush = std.Io.Writer.noopFlush,
        .rebase = std.Io.Writer.failingRebase,
    };
};
