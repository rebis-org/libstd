const std = @import("std");

const bounds = @import("../../common/primitive/bounds.zig");
const resource = @import("../../kernel/resource.zig");

const Exception = resource.Exception;
const Resource = resource.Resource;

pub const View = struct {
    source: *Resource,
    buffer: []u8,
    limit: u64,
    total: ?u64,
    pulled: u64 = 0,
    filled: usize = 0,
    skipped: usize = 0,

    pub fn init(source: *Resource, buffer: []u8, declared: ?usize, limit: u64) Exception!View {
        try source.requireCapability(resource.capability_bit_replay);
        return .{
            .source = source,
            .buffer = buffer,
            .limit = limit,
            .total = if (declared) |size| size else null,
        };
    }

    pub fn restart(self: *View) Exception!void {
        try self.source.rewind();
        self.pulled = 0;
        self.filled = 0;
        self.skipped = 0;
    }

    pub fn declaredSize(source: *Resource, limit: u64) Exception!?usize {
        if (!source.hasCapability(resource.capability_bit_size)) return null;
        const size = try source.size();
        if (size > limit) return error.ResourceException;
        return std.math.cast(usize, size) orelse error.ResourceException;
    }

    pub fn declaredTotal(self: View) ?u64 {
        return self.total;
    }

    pub fn position(self: View) u64 {
        return self.pulled - self.filled + self.skipped;
    }

    pub fn hold(self: *View, length: u64) Exception![]const u8 {
        return self.fill(length, false);
    }

    pub fn holdUpTo(self: *View, length: u64) Exception![]const u8 {
        return self.fill(length, true);
    }

    pub fn skip(self: *View, count: u64) Exception!void {
        const held: u64 = self.filled - self.skipped;
        if (count <= held) {
            self.skipped += @intCast(count);
            return;
        }
        if (self.source.hasCapability(resource.capability_bit_seek)) {
            const target = try bounds.addU64(self.position(), count);
            try self.source.seek(target);
            self.filled = 0;
            self.skipped = 0;
            self.pulled = target;
            if (self.pulled > self.limit) return error.ResourceException;
            return;
        }
        self.filled = 0;
        self.skipped = 0;
        var remaining = count - held;
        while (remaining > 0) {
            const bytes_read = try self.drain(@min(remaining, self.buffer.len));
            if (bytes_read == 0) return error.DataException;
            remaining -= bytes_read;
        }
    }

    fn fill(self: *View, length: u64, tolerate_end: bool) Exception![]const u8 {
        const want = std.math.cast(usize, length) orelse return error.ResourceException;
        if (want > self.buffer.len) return error.ResourceException;
        if (self.filled - self.skipped < want) {
            if (self.skipped != 0) {
                std.mem.copyForwards(u8, self.buffer[0..], self.buffer[self.skipped..self.filled]);
                self.filled -= self.skipped;
                self.skipped = 0;
            }
            while (self.filled < want) {
                const bytes_read = try self.pull(want - self.filled);
                if (bytes_read == 0) {
                    if (!tolerate_end) return error.DataException;
                    break;
                }
            }
        }
        const available = self.filled - self.skipped;
        return self.buffer[self.skipped..][0..@min(available, want)];
    }

    fn pull(self: *View, want: usize) Exception!usize {
        const step = @min(want, self.buffer.len - self.filled);
        if (step == 0) return 0;
        const bytes_read = try self.source.read(self.buffer[self.filled..][0..step]);
        self.filled += bytes_read;
        self.pulled += bytes_read;
        if (self.pulled > self.limit) return error.ResourceException;
        return bytes_read;
    }

    fn drain(self: *View, want: usize) Exception!usize {
        const step = @min(want, self.buffer.len);
        const bytes_read = try self.source.read(self.buffer[0..step]);
        self.pulled += bytes_read;
        if (self.pulled > self.limit) return error.ResourceException;
        return bytes_read;
    }
};
