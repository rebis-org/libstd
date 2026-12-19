const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const lz4_seam = @import("../../leaf/lz4/seam.zig");
const zstd_seam = @import("../../leaf/zstd/seam.zig");

const Exception = exception_prim.Exception;

pub const header_size: usize = 64;
pub const magic = "DWARFS";

pub const section_block: u16 = 0;
pub const section_schema: u16 = 7;
pub const section_metadata: u16 = 8;
pub const section_index: u16 = 9;

pub const section_offset_mask: u64 = (1 << 48) - 1;

pub const compression_none: u16 = 0;
pub const compression_zstd: u16 = 2;
pub const compression_lz4: u16 = 3;

const section_scale: u64 = 16;
const section_slack: u64 = 1 << 16;

pub const Block = struct {
    at: u64,
    len: u64,
    compression: u16,
};

pub const Sections = struct {
    blocks: []const Block,
    schema: Block,
    metadata: Block,
};

const Header = struct {
    kind: u16,
    compression: u16,
    payload_at: u64,
    len: u64,
};

fn parseHeader(archive: []const u8, at: u64) Exception!Header {
    const start = std.math.cast(usize, at) orelse return error.DataException;
    if (start > archive.len or archive.len - start < header_size) return error.DataException;
    const head = archive[start..][0..header_size];
    if (!std.mem.eql(u8, head[0..6], magic)) return error.DataException;
    if (head[6] != 2 or head[7] < 2 or head[7] > 6) return error.UnsupportedException;
    const payload_at = std.math.add(u64, at, header_size) catch return error.DataException;
    const len = std.mem.readInt(u64, head[56..64], .little);
    _ = std.math.add(u64, payload_at, len) catch return error.DataException;
    return .{
        .kind = std.mem.readInt(u16, head[52..54], .little),
        .compression = std.mem.readInt(u16, head[54..56], .little),
        .payload_at = payload_at,
        .len = len,
    };
}

pub fn parseSections(archive: []const u8, arena: std.mem.Allocator) Exception!Sections {
    if (archive.len < header_size) return error.DataException;
    if (!std.mem.eql(u8, archive[0..6], magic)) return error.DataException;
    var blocks: std.ArrayList(Block) = .empty;
    var schema: ?Block = null;
    var metadata: ?Block = null;
    var at: u64 = 0;
    while (at <= archive.len and archive.len - at >= header_size) {
        const header = try parseHeader(archive, at);
        const end = std.math.add(u64, header.payload_at, header.len) catch return error.DataException;
        if (end > archive.len) return error.DataException;
        const block = Block{
            .at = header.payload_at,
            .len = header.len,
            .compression = header.compression,
        };
        switch (header.kind) {
            section_block => blocks.append(arena, block) catch return error.ResourceException,
            section_schema => schema = block,
            section_metadata => metadata = block,
            else => {},
        }
        at = end;
    }
    return .{
        .blocks = blocks.items,
        .schema = schema orelse return error.DataException,
        .metadata = metadata orelse return error.DataException,
    };
}

pub fn emitHeader(out: []u8, number: u32, kind: u16, compression: u16, payload: []const u8) void {
    const head = out[0..header_size];
    @memset(head, 0);
    @memcpy(head[0..6], magic);
    head[6] = 2;
    head[7] = 5;
    std.mem.writeInt(u32, head[48..52], number, .little);
    std.mem.writeInt(u16, head[52..54], kind, .little);
    std.mem.writeInt(u16, head[54..56], compression, .little);
    std.mem.writeInt(u64, head[56..64], payload.len, .little);
    var xxh = std.hash.XxHash3.init(0);
    xxh.update(head[48..64]);
    xxh.update(payload);
    std.mem.writeInt(u64, head[40..48], xxh.final(), .little);
    var sha = std.crypto.hash.sha2.Sha512_256.init(.{});
    sha.update(head[40..64]);
    sha.update(payload);
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    @memcpy(head[8..40], &digest);
}

fn zstdNeed(raw: []const u8) Exception!usize {
    const window = zstd_seam.frameWindowSize(zstd_seam.default_provider, raw, zstd_seam.window_size_max) catch return error.DataException;
    const floor: u32 = @max(window, zstd_seam.window_size_min);
    return std.math.add(usize, floor, zstd_seam.block_size_max) catch error.DataException;
}

fn lz4Size(raw: []const u8) Exception!usize {
    if (raw.len < 4) return error.DataException;
    return std.mem.readInt(u32, raw[0..4], .little);
}

pub const Codec = struct {
    zstd_history: []u8 = &.{},

    pub fn prime(self: *Codec, archive: []const u8, blocks: []const Block, arena: std.mem.Allocator) Exception!void {
        var largest: usize = 0;
        for (blocks) |block| {
            if (block.compression != compression_zstd) continue;
            const raw = bounds.slice(archive, block.at, block.len) catch continue;
            const need = zstdNeed(raw) catch continue;
            if (need > largest) largest = need;
        }
        if (largest > self.zstd_history.len) {
            self.zstd_history = arena.alloc(u8, largest) catch return error.ResourceException;
        }
    }

    fn history(self: *Codec, arena: std.mem.Allocator, raw: []const u8) Exception!struct { slice: []u8, window: u32 } {
        const need = try zstdNeed(raw);
        if (self.zstd_history.len < need) {
            self.zstd_history = arena.alloc(u8, need) catch return error.ResourceException;
        }
        const window: u32 = @intCast(need - zstd_seam.block_size_max);
        return .{ .slice = self.zstd_history[0..need], .window = window };
    }

    fn inflate(self: *Codec, arena: std.mem.Allocator, raw: []const u8, compression: u16, dest: []u8, allow_surplus: bool, block_limit: usize) Exception!usize {
        switch (compression) {
            compression_none => {
                if (raw.len > dest.len) return error.DataException;
                @memcpy(dest[0..raw.len], raw);
                return raw.len;
            },
            compression_zstd => {
                const probe = try self.history(arena, raw);
                var reader = std.Io.Reader.fixed(raw);
                if (!allow_surplus) {
                    var writer = std.Io.Writer.fixed(dest);
                    _ = zstd_seam.decodeStream(zstd_seam.default_provider, &reader, &writer, probe.slice, .{ .window_size = probe.window }) catch return error.DataException;
                    return writer.end;
                }
                if (dest.len < 2) return error.DataException;
                const declared = zstd_seam.frameContentSize(zstd_seam.default_provider, raw, zstd_seam.window_size_max) catch return error.DataException;
                if (declared > block_limit) return error.DataException;
                const reach = dest.len - 1;
                var writer = std.Io.Writer.fixed(dest);
                if (declared <= reach) {
                    _ = zstd_seam.decodeStream(zstd_seam.default_provider, &reader, &writer, probe.slice, .{ .window_size = probe.window }) catch return error.DataException;
                    if (writer.end != declared) return error.DataException;
                    return writer.end;
                }
                _ = zstd_seam.decodeStream(zstd_seam.default_provider, &reader, &writer, probe.slice, .{ .window_size = probe.window }) catch |err| switch (err) {
                    error.IoException => if (writer.end == dest.len) return reach else return error.DataException,
                    else => return error.DataException,
                };
                if (writer.end > reach) return reach;
                if (writer.end != declared) return error.DataException;
                return writer.end;
            },
            compression_lz4 => {
                const size = try lz4Size(raw);
                if (size > dest.len) return error.DataException;
                const produced = lz4_seam.decompressBlock(lz4_seam.default_provider, raw[4..], dest[0..size], &.{}) catch |err| return switch (err) {
                    error.CapacityException => error.DataException,
                    else => err,
                };
                if (produced != size) return error.DataException;
                return produced;
            },
            else => return error.UnsupportedException,
        }
    }
};

pub fn sectionPayload(archive: []const u8, arena: std.mem.Allocator, codec: *Codec, block: Block) Exception![]const u8 {
    const raw = try bounds.slice(archive, block.at, block.len);
    if (block.compression == compression_none) return raw;
    const scaled = std.math.mul(u64, @as(u64, raw.len), section_scale) catch return error.ResourceException;
    const bound = std.math.add(u64, scaled, section_slack) catch return error.ResourceException;
    const capacity: usize = switch (block.compression) {
        compression_zstd => std.math.cast(usize, bound) orelse return error.ResourceException,
        compression_lz4 => blk: {
            const size = try lz4Size(raw);
            if (size > bound) return error.ResourceException;
            break :blk size;
        },
        else => return error.UnsupportedException,
    };
    const dest = arena.alloc(u8, capacity) catch return error.ResourceException;
    const produced = try codec.inflate(arena, raw, block.compression, dest, false, 0);
    return dest[0..produced];
}

pub const Store = struct {
    archive: []const u8,
    blocks: []const Block,
    reach: []const u32,
    block_size: u32,
    codec: *Codec,
    arena: std.mem.Allocator,
    buffer: []u8 = &.{},
    cached_index: u32 = std.math.maxInt(u32),
    cached: []const u8 = &.{},

    pub fn init(archive: []const u8, blocks: []const Block, reach: []const u32, block_size: u32, codec: *Codec, arena: std.mem.Allocator) Exception!Store {
        if (reach.len != blocks.len) return error.InternalException;
        try codec.prime(archive, blocks, arena);
        return .{
            .archive = archive,
            .blocks = blocks,
            .reach = reach,
            .block_size = block_size,
            .codec = codec,
            .arena = arena,
        };
    }

    pub fn payload(self: *Store, index: u32) Exception![]const u8 {
        if (index >= self.blocks.len) return error.DataException;
        if (index == self.cached_index) return self.cached;
        const block = self.blocks[index];
        const raw = try bounds.slice(self.archive, block.at, block.len);
        if (block.compression == compression_none) {
            self.cached_index = index;
            self.cached = raw;
            return raw;
        }
        const capacity: usize = switch (block.compression) {
            compression_zstd => self.reach[index],
            compression_lz4 => blk: {
                const size = try lz4Size(raw);
                if (size > self.block_size) return error.DataException;
                break :blk size;
            },
            else => return error.UnsupportedException,
        };
        if (capacity == 0) {
            self.cached_index = index;
            self.cached = &.{};
            return self.cached;
        }
        if (block.compression == compression_zstd) {
            const required = std.math.add(usize, capacity, 1) catch return error.ResourceException;
            if (self.buffer.len < required) {
                const target = @max(required, @min(@as(usize, self.block_size), self.buffer.len *| 2));
                self.buffer = self.arena.alloc(u8, target) catch return error.ResourceException;
            }
            const dest = self.buffer[0..required];
            const produced = try self.codec.inflate(self.arena, raw, block.compression, dest, true, self.block_size);
            self.cached_index = index;
            self.cached = dest[0..produced];
            return self.cached;
        }
        if (self.buffer.len < capacity) {
            const target = @max(capacity, @min(@as(usize, self.block_size), self.buffer.len *| 2));
            self.buffer = self.arena.alloc(u8, target) catch return error.ResourceException;
        }
        const dest = self.buffer[0..capacity];
        const produced = try self.codec.inflate(self.arena, raw, block.compression, dest, false, self.block_size);
        self.cached_index = index;
        self.cached = dest[0..produced];
        return self.cached;
    }
};
