const std = @import("std");

pub const header_size: usize = 8;
pub const item_alignment: usize = 4;

pub const Item = struct {
    tag: u32,
    value: []const u8,
};

pub const ParseError = error{ TruncatedItem, NonZeroPadding };

pub const Iterator = struct {
    blob: []const u8,
    position: usize = 0,

    pub fn next(self: *Iterator) ParseError!?Item {
        if (self.position == self.blob.len) return null;
        if (self.blob.len - self.position < header_size) return error.TruncatedItem;
        const tag = std.mem.readInt(u32, self.blob[self.position..][0..4], .little);
        const length = std.mem.readInt(u32, self.blob[self.position + 4 ..][0..4], .little);
        const start = self.position + header_size;
        if (length > self.blob.len - start) return error.TruncatedItem;
        const end = start + length;
        const padded = std.mem.alignForward(usize, end, item_alignment);
        if (padded > self.blob.len) return error.TruncatedItem;
        if (!std.mem.allEqual(u8, self.blob[end..padded], 0)) return error.NonZeroPadding;
        self.position = padded;
        return .{ .tag = tag, .value = self.blob[start..end] };
    }
};
