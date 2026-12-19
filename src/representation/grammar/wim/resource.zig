const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const codec = @import("codec.zig");

const Exception = exception_prim.Exception;

pub const magic: u64 = 0x0000_004D_4957_534D;
pub const version: u32 = 0x10D00;
pub const version_solid: u32 = 0x0E00;
pub const header_size: usize = 208;
pub const blob_row_size: usize = 50;
pub const sha1_len: usize = 20;
pub const solid_magic: u64 = 0x1_0000_0000;
pub const reshdr_metadata: u8 = 0x02;
pub const reshdr_compressed: u8 = 0x04;
pub const reshdr_solid: u8 = 0x10;

pub const Reshdr = struct {
    size_in_wim: u64,
    flags: u8,
    offset: u64,
    uncompressed_size: u64 = 0,

    pub const zero = Reshdr{ .size_in_wim = 0, .flags = 0, .offset = 0, .uncompressed_size = 0 };

    pub fn read(data: []const u8, at: usize) Exception!Reshdr {
        if (at > data.len or data.len - at < 24) return error.DataException;
        var size: u64 = 0;
        var shift: u6 = 0;
        for (data[at..][0..7]) |byte| {
            size |= @as(u64, byte) << shift;
            shift += 8;
        }
        return .{
            .size_in_wim = size,
            .flags = data[at + 7],
            .offset = std.mem.readInt(u64, data[at + 8 ..][0..8], .little),
            .uncompressed_size = std.mem.readInt(u64, data[at + 16 ..][0..8], .little),
        };
    }

    pub fn write(out: []u8, res: Reshdr) void {
        var size = res.size_in_wim;
        for (out[0..7]) |*byte| {
            byte.* = @truncate(size);
            size >>= 8;
        }
        out[7] = res.flags;
        std.mem.writeInt(u64, out[8..16], res.offset, .little);
        std.mem.writeInt(u64, out[16..24], res.uncompressed_size, .little);
    }
};

pub const Row = struct {
    res: Reshdr,
    part: u16,
    refcnt: u32,
    hash: [sha1_len]u8,

    pub fn read(table: []const u8, at: usize) Exception!Row {
        if (at > table.len or table.len - at < blob_row_size) return error.DataException;
        return .{
            .res = try Reshdr.read(table, at),
            .part = std.mem.readInt(u16, table[at + 24 ..][0..2], .little),
            .refcnt = std.mem.readInt(u32, table[at + 26 ..][0..4], .little),
            .hash = table[at + 30 ..][0..sha1_len].*,
        };
    }

    pub fn write(out: []u8, row: Row) void {
        Reshdr.write(out[0..24], row.res);
        std.mem.writeInt(u16, out[24..26], row.part, .little);
        std.mem.writeInt(u32, out[26..30], row.refcnt, .little);
        @memcpy(out[30..50], &row.hash);
    }
};

pub const Header = struct {
    version: u32,
    flags: u32,
    chunk_size: u32,
    guid: [16]u8,
    part: u16,
    total: u16,
    image_count: u32,
    blob_table: Reshdr,
    xml: Reshdr,
    boot: Reshdr,
    integrity: Reshdr,
    boot_index: u32,
    compression: codec.Codec,

    pub fn read(archive: []const u8) Exception!Header {
        if (archive.len < header_size) return error.DataException;
        if (std.mem.readInt(u64, archive[0..8], .little) != magic) return error.DataException;
        if (std.mem.readInt(u32, archive[8..12], .little) != header_size) return error.DataException;
        const file_version = std.mem.readInt(u32, archive[12..16], .little);
        if (file_version != version and file_version != version_solid) return error.DataException;
        const header_flags = std.mem.readInt(u32, archive[16..20], .little);
        const chunk_size = std.mem.readInt(u32, archive[20..24], .little);
        const compression = try codec.fromHeader(header_flags);
        const part = std.mem.readInt(u16, archive[40..42], .little);
        const total = std.mem.readInt(u16, archive[42..44], .little);
        if (part == 0 or total == 0 or part > total) return error.DataException;
        if (compression == .store) {
            if (chunk_size != 0 and (chunk_size & (chunk_size - 1)) != 0) return error.DataException;
        } else {
            if (chunk_size == 0) return error.DataException;
            try codec.validateChunk(compression, chunk_size);
        }
        return .{
            .version = file_version,
            .flags = header_flags,
            .chunk_size = chunk_size,
            .guid = archive[24..40].*,
            .part = part,
            .total = total,
            .image_count = std.mem.readInt(u32, archive[44..48], .little),
            .blob_table = try Reshdr.read(archive, 48),
            .xml = try Reshdr.read(archive, 72),
            .boot = try Reshdr.read(archive, 96),
            .integrity = try Reshdr.read(archive, 124),
            .boot_index = std.mem.readInt(u32, archive[120..124], .little),
            .compression = compression,
        };
    }

    pub fn write(self: Header, out: []u8) void {
        @memset(out[0..header_size], 0);
        std.mem.writeInt(u64, out[0..8], magic, .little);
        std.mem.writeInt(u32, out[8..12], header_size, .little);
        std.mem.writeInt(u32, out[12..16], self.version, .little);
        std.mem.writeInt(u32, out[16..20], self.flags, .little);
        std.mem.writeInt(u32, out[20..24], self.chunk_size, .little);
        @memcpy(out[24..40], &self.guid);
        std.mem.writeInt(u16, out[40..42], self.part, .little);
        std.mem.writeInt(u16, out[42..44], self.total, .little);
        std.mem.writeInt(u32, out[44..48], self.image_count, .little);
        Reshdr.write(out[48..72], self.blob_table);
        Reshdr.write(out[72..96], self.xml);
        Reshdr.write(out[96..120], self.boot);
        std.mem.writeInt(u32, out[120..124], self.boot_index, .little);
        Reshdr.write(out[124..148], self.integrity);
    }

    pub fn isSolid(self: Header) bool {
        return self.version == version_solid;
    }
};

pub const Parts = struct {
    slices: []const []const u8,

    pub fn bytes(self: Parts, part: u16) Exception![]const u8 {
        if (part == 0 or part > self.slices.len) return error.DataException;
        return self.slices[part - 1];
    }
};

pub const ChunkLoc = struct {
    offset: u64,
    start: u64,
    csize: u64,
    usize: u64,
};

pub const Chunked = struct {
    bytes: []const u8,
    table_off: u64,
    data_off: u64,
    area_len: u64,
    uncompressed_size: u64,
    chunk_size: u64,
    entry_size: u64,
    num_chunks: u64,
    entries: u64,
    solid: bool,

    pub fn init(bytes: []const u8, offset: u64, size_in_wim: u64, uncompressed_size: u64, chunk_size: u64, solid: bool) Exception!Chunked {
        if (uncompressed_size == 0 or chunk_size == 0) return error.DataException;
        const num_chunks = codec.chunkCount(uncompressed_size, chunk_size);
        const entry_size: u64 = if (solid or uncompressed_size <= std.math.maxInt(u32)) 4 else 8;
        const entries = num_chunks - @intFromBool(!solid);
        const table_bytes = std.math.mul(u64, entries, entry_size) catch return error.ResourceException;
        const header_len: u64 = if (solid) 16 else 0;
        const table_full = std.math.add(u64, table_bytes, header_len) catch return error.DataException;
        if (size_in_wim < table_full) return error.DataException;
        return .{
            .bytes = bytes,
            .table_off = try bounds.addU64(offset, header_len),
            .data_off = try bounds.addU64(offset, table_full),
            .area_len = size_in_wim - table_full,
            .uncompressed_size = uncompressed_size,
            .chunk_size = chunk_size,
            .entry_size = entry_size,
            .num_chunks = num_chunks,
            .entries = entries,
            .solid = solid,
        };
    }

    pub fn entryAt(res: *const Chunked, index: u64) Exception!u64 {
        if (index >= res.entries) return error.DataException;
        const at = try bounds.addU64(res.table_off, std.math.mul(u64, index, res.entry_size) catch return error.ResourceException);
        const raw = try bounds.slice(res.bytes, at, res.entry_size);
        return if (res.entry_size == 4) std.mem.readInt(u32, raw[0..4], .little) else std.mem.readInt(u64, raw[0..8], .little);
    }
};

pub const ChunkIter = struct {
    res: *const Chunked,
    index: u64 = 0,
    solid_off: u64 = 0,

    pub fn next(it: *ChunkIter) Exception!?ChunkLoc {
        const res = it.res;
        if (it.index >= res.num_chunks) return null;
        const i = it.index;
        const chunk_usize = if (i + 1 == res.num_chunks) res.uncompressed_size - i * res.chunk_size else res.chunk_size;
        var offset: u64 = undefined;
        var csize: u64 = undefined;
        if (res.solid) {
            const base = it.solid_off;
            if (base > res.area_len) return error.DataException;
            offset = base;
            if (i + 1 != res.num_chunks) {
                csize = try res.entryAt(i);
                it.solid_off = std.math.add(u64, base, csize) catch return error.DataException;
            } else {
                csize = res.area_len - base;
            }
        } else {
            const start: u64 = if (i == 0) 0 else try res.entryAt(i - 1);
            const end: u64 = if (i + 1 == res.num_chunks) res.area_len else try res.entryAt(i);
            if (end < start or end > res.area_len) return error.DataException;
            offset = start;
            csize = end - start;
        }
        if (csize == 0 or csize > chunk_usize) return error.DataException;
        it.index += 1;
        return .{ .offset = try bounds.addU64(res.data_off, offset), .start = i * res.chunk_size, .csize = csize, .usize = chunk_usize };
    }
};

pub fn readResource(parts: Parts, part: u16, res: Reshdr, chunk_size: u32, c: codec.Codec, out: []u8) Exception!void {
    const archive = try parts.bytes(part);
    if (res.flags & reshdr_solid != 0) return error.DataException;
    if (res.flags & reshdr_compressed == 0) {
        const data = try bounds.slice(archive, res.offset, res.size_in_wim);
        if (data.len != out.len) return error.DataException;
        @memcpy(out, data);
        return;
    }
    const uncompressed = std.math.cast(usize, res.uncompressed_size) orelse return error.ResourceException;
    if (out.len != uncompressed) return error.CapacityException;
    if (uncompressed == 0) return;
    try codec.validateChunk(c, chunk_size);
    const chunked = try Chunked.init(archive, res.offset, res.size_in_wim, uncompressed, chunk_size, false);
    var it = ChunkIter{ .res = &chunked };
    while (try it.next()) |loc| {
        const payload = try bounds.slice(archive, loc.offset, loc.csize);
        const out_slice = out[@intCast(loc.start)..][0..@intCast(loc.usize)];
        if (payload.len == loc.usize) {
            @memcpy(out_slice, payload);
        } else {
            try codec.spec(c).decode(chunk_size, payload, out_slice);
        }
    }
}
pub const Solid = struct {
    offset: u64,
    size_in_wim: u64,
    uncompressed_size: u64,
    chunk_size: u64,
    compression: codec.Codec,
    part: u16 = 1,
};

pub fn loadSolid(parts: Parts, part: u16, res: Reshdr) Exception!Solid {
    const header = try bounds.slice(try parts.bytes(part), res.offset, 16);
    const format = std.mem.readInt(u32, header[12..16], .little);
    return .{
        .offset = res.offset,
        .size_in_wim = res.size_in_wim,
        .uncompressed_size = std.mem.readInt(u64, header[0..8], .little),
        .chunk_size = std.mem.readInt(u32, header[8..12], .little),
        .compression = try codec.fromFormat(format),
        .part = part,
    };
}

pub fn readSolidRange(parts: Parts, sr: Solid, blob_offset: u64, out: []u8, temp: []u8) Exception!void {
    const archive = try parts.bytes(sr.part);
    const out_len: u64 = std.math.cast(u64, out.len) orelse return error.ResourceException;
    const end = blob_offset +% out_len;
    if (end < out_len or end > sr.uncompressed_size) return error.DataException;
    if (out.len == 0) return;
    try codec.validateChunk(sr.compression, sr.chunk_size);
    const chunk_usize = std.math.cast(usize, sr.chunk_size) orelse return error.ResourceException;
    const chunked = try Chunked.init(archive, sr.offset, sr.size_in_wim, sr.uncompressed_size, sr.chunk_size, true);
    var produced: u64 = 0;
    var it = ChunkIter{ .res = &chunked };
    while (try it.next()) |loc| {
        const chunk_end = loc.start + loc.usize;
        if (chunk_end <= blob_offset) continue;
        if (loc.start >= end) break;
        const isect_start = @max(blob_offset, loc.start);
        const isect_end = @min(end, chunk_end);
        const payload = try bounds.slice(archive, loc.offset, loc.csize);
        const out_from: usize = @intCast(isect_start - blob_offset);
        const out_to: usize = @intCast(isect_end - blob_offset);
        const in_from: usize = @intCast(isect_start - loc.start);
        const in_to: usize = @intCast(isect_end - loc.start);
        if (payload.len == loc.usize) {
            @memcpy(out[out_from..out_to], payload[in_from..in_to]);
        } else if (isect_start == loc.start and isect_end == chunk_end) {
            try codec.spec(sr.compression).decode(chunk_usize, payload, out[out_from..out_to]);
        } else {
            if (temp.len < loc.usize) return error.ResourceException;
            try codec.spec(sr.compression).decode(chunk_usize, payload, temp[0..@intCast(loc.usize)]);
            @memcpy(out[out_from..out_to], temp[in_from..in_to]);
        }
        produced += isect_end - isect_start;
        if (produced == out_len) break;
    }
    if (produced != out_len) return error.DataException;
}

pub const SolidFit = struct {
    index: u64,
    offset: u64,
};

pub fn assignSolid(run: []const Solid, res: Reshdr) Exception!SolidFit {
    const size = res.size_in_wim;
    var off = res.offset;
    for (run, 0..) |sr, i| {
        if (off +% size < size) return error.DataException;
        if (off + size <= sr.uncompressed_size) return .{ .index = i, .offset = off };
        if (off < sr.uncompressed_size) return error.DataException;
        off -= sr.uncompressed_size;
    }
    return error.DataException;
}

pub fn isZeroHash(hash: *const [sha1_len]u8) bool {
    for (hash) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

pub fn tableHas(table: []const u8, hash: *const [sha1_len]u8) bool {
    var at: usize = 0;
    while (at + blob_row_size <= table.len) : (at += blob_row_size) {
        if (std.mem.eql(u8, table[at + 30 ..][0..sha1_len], hash)) return true;
    }
    return false;
}

pub fn decodedTable(archive: []const u8, region: []u8) Exception![]const u8 {
    const header = try Header.read(archive);
    const table_len = std.math.cast(usize, header.blob_table.uncompressed_size) orelse return error.ResourceException;
    if (region.len < table_len) return error.ResourceException;
    const table = region[0..table_len];
    var one = [_][]const u8{archive};
    try readResource(.{ .slices = &one }, 1, header.blob_table, header.chunk_size, header.compression, table);
    return table;
}
