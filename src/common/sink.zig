const std = @import("std");

pub const Sink = struct {
    ctx: *anyopaque,
    write_fn: *const fn (ctx: *anyopaque, chunk: []const u8) void,

    pub inline fn write(self: Sink, chunk: []const u8) void {
        self.write_fn(self.ctx, chunk);
    }
};

pub const BufferSink = struct {
    storage: []u8,
    len: usize = 0,
    overflowed: bool = false,

    pub fn init(storage: []u8) BufferSink {
        return .{ .storage = storage };
    }

    pub fn sink(self: *BufferSink) Sink {
        return .{ .ctx = self, .write_fn = writeImpl };
    }

    fn writeImpl(ctx: *anyopaque, chunk: []const u8) void {
        const self: *BufferSink = @ptrCast(@alignCast(ctx));
        const room = self.storage.len - self.len;
        if (chunk.len > room) {
            self.overflowed = true;
            if (room == 0) return;
            @memcpy(self.storage[self.len..][0..room], chunk[0..room]);
            self.len += room;
            return;
        }
        @memcpy(self.storage[self.len..][0..chunk.len], chunk);
        self.len += chunk.len;
    }
};

pub const DiscardSink = struct {
    len: u64 = 0,

    pub fn sink(self: *DiscardSink) Sink {
        return .{ .ctx = self, .write_fn = writeImpl };
    }

    fn writeImpl(ctx: *anyopaque, chunk: []const u8) void {
        const self: *DiscardSink = @ptrCast(@alignCast(ctx));
        self.len += chunk.len;
    }
};
