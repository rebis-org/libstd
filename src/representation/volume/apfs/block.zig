const std = @import("std");

const layout = @import("layout.zig");

pub const Exception = layout.Exception;

pub const Kind = enum(u16) {
    container_superblock = layout.kind.container_superblock,
    btree = layout.kind.btree,
    btree_node = layout.kind.btree_node,
    object_map = layout.kind.object_map,
    checkpoint_map = layout.kind.checkpoint_map,
    file_system = layout.kind.file_system,
};

pub const Storage = enum(u2) {
    virtual = 0,
    physical = 1,
    ephemeral = 2,

    pub fn bits(self: Storage) u32 {
        return switch (self) {
            .virtual => 0,
            .physical => layout.storage_physical,
            .ephemeral => layout.storage_ephemeral,
        };
    }
};

pub const Header = struct {
    oid: u64,
    xid: u64,
    kind: Kind,
    subtype: u32,
    storage: Storage,

    pub fn parse(bytes: []const u8) Exception!Header {
        if (bytes.len < 0x20) return error.DataException;
        const raw = layout.readU32(bytes, layout.object.kind);
        if (raw & ~(layout.storage_mask | 0x0000ffff) != 0) return error.DataException;
        const selected = std.enums.fromInt(Kind, @as(u16, @truncate(raw))) orelse
            return error.DataException;
        const storage: Storage = switch (raw & layout.storage_mask) {
            0 => .virtual,
            layout.storage_physical => .physical,
            layout.storage_ephemeral => .ephemeral,
            else => return error.DataException,
        };
        return .{
            .oid = layout.readU64(bytes, layout.object.oid),
            .xid = layout.readU64(bytes, layout.object.xid),
            .kind = selected,
            .subtype = layout.readU32(bytes, layout.object.subtype),
            .storage = storage,
        };
    }

    pub fn write(self: Header, bytes: []u8) void {
        layout.writeU64(bytes, layout.object.oid, self.oid);
        layout.writeU64(bytes, layout.object.xid, self.xid);
        layout.writeU32(bytes, layout.object.kind, self.storage.bits() | @backingInt(self.kind));
        layout.writeU32(bytes, layout.object.subtype, self.subtype);
    }
};

pub const Geometry = struct {
    block_size: u64,
    block_count: u64,

    pub fn of(bytes: []const u8, block_size: u64) Exception!Geometry {
        if (block_size < layout.block_size_min or block_size > layout.block_size_max or
            !std.math.isPowerOfTwo(block_size)) return error.UnsupportedException;
        if (bytes.len == 0 or bytes.len % block_size != 0) return error.DataException;
        return .{ .block_size = block_size, .block_count = bytes.len / block_size };
    }
};

pub const Image = struct {
    bytes: []const u8,
    geometry: Geometry,

    pub fn init(bytes: []const u8, block_size: u64) Exception!Image {
        return .{ .bytes = bytes, .geometry = try Geometry.of(bytes, block_size) };
    }

    pub fn block(self: Image, paddr: u64) Exception![]const u8 {
        if (paddr >= self.geometry.block_count) return error.DataException;
        return span([]const u8, self.bytes, self.geometry.block_size, paddr);
    }
};

pub fn span(comptime Bytes: type, bytes: Bytes, block_size: u64, paddr: u64) Exception!Bytes {
    const start64 = std.math.mul(u64, paddr, block_size) catch return error.DataException;
    const start = std.math.cast(usize, start64) orelse return error.DataException;
    const length = std.math.cast(usize, block_size) orelse return error.DataException;
    if (start > bytes.len or length > bytes.len - start) return error.DataException;
    return bytes[start..][0..length];
}

pub fn blockAt(bytes: []u8, block_size: u64, paddr: u64) Exception![]u8 {
    return span([]u8, bytes, block_size, paddr);
}
