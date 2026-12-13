const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const codec = @import("codec.zig");
const metadata = @import("metadata.zig");
const resource = @import("resource.zig");

const Exception = exception_prim.Exception;
const EntryInfo = metadata.EntryInfo;

pub const scratch_size: usize = 64 * 1024;

pub const DecodeOptions = struct {
    references: []const []const u8 = &.{},
};

pub const BlobEntry = struct {
    hash: [resource.sha1_len]u8,
    size: u64,
    res: resource.Reshdr,
    part: u16,
    solid: bool = false,
    solid_index: u64 = 0,
    solid_offset: u64 = 0,
};

pub const Parsed = struct {
    blobs: []BlobEntry,
    solids: []resource.Solid,
    metadata: []const u8,
    md_hash: [resource.sha1_len]u8 = @splat(0),
    temp: []u8,
};

const Verdict = enum { drop, take, err };

fn metadataVerdict(refcnt: u32, entry_solid: bool, part: u16, image_count: u32, image_index: u32) Verdict {
    if (refcnt == 0) return .drop;
    if (refcnt != 1) return .err;
    if (entry_solid) return .err;
    if (part != 1) return .drop;
    if (image_index == image_count) return .drop;
    return .take;
}

fn loadSolidRun(parts: resource.Parts, table: []const u8, start: usize, out: []resource.Solid) Exception!usize {
    var count: usize = 0;
    var at = start;
    while (at + resource.blob_row_size <= table.len) : (at += resource.blob_row_size) {
        const row = try resource.Row.read(table, at);
        if (row.res.flags & resource.reshdr_solid == 0) break;
        if (row.res.uncompressed_size == resource.solid_magic) {
            count += 1;
            if (count > out.len) return error.DataException;
        }
    }
    if (count == 0) return error.DataException;
    var filled: usize = 0;
    at = start;
    while (at + resource.blob_row_size <= table.len) : (at += resource.blob_row_size) {
        const row = try resource.Row.read(table, at);
        if (row.res.flags & resource.reshdr_solid == 0) break;
        if (row.res.uncompressed_size != resource.solid_magic) continue;
        out[filled] = try resource.loadSolid(parts, row.part, row.res);
        filled += 1;
        if (filled == count) break;
    }
    if (filled != count) return error.DataException;
    return filled;
}

fn isDuplicate(blobs: []const BlobEntry, hash: *const [resource.sha1_len]u8) bool {
    for (blobs) |entry| {
        if (std.mem.eql(u8, &entry.hash, hash)) return true;
    }
    return false;
}

fn appendBlob(blobs: []BlobEntry, filled: *usize, hash: *const [resource.sha1_len]u8, size: u64, res: resource.Reshdr, part: u16, fit: ?resource.SolidFit) void {
    blobs[filled.*] = .{
        .hash = hash.*,
        .size = size,
        .res = res,
        .part = part,
        .solid = fit != null,
        .solid_index = if (fit) |f| f.index else 0,
        .solid_offset = if (fit) |f| f.offset else 0,
    };
    filled.* += 1;
}

fn blobLookup(blobs: []const BlobEntry, hash: [resource.sha1_len]u8) Exception!BlobEntry {
    for (blobs) |entry| {
        if (std.mem.eql(u8, &entry.hash, &hash)) return entry;
    }
    return error.DataException;
}

fn alignUp(value: usize) Exception!usize {
    if (value > std.math.maxInt(usize) - 7) return error.ResourceException;
    return std.mem.alignForward(usize, value, 8);
}

pub fn parse(parts: resource.Parts, scratch: []u8) Exception!Parsed {
    if (parts.slices.len == 0) return error.DataException;
    const archive = parts.slices[0];
    const header = try resource.Header.read(archive);
    if (header.part != 1) return error.DataException;
    if (header.image_count == 0) return error.DataException;
    const table_len = std.math.cast(usize, header.blob_table.uncompressed_size) orelse return error.ResourceException;
    if (table_len > scratch.len) return error.ResourceException;
    const carve_align = @max(@alignOf(BlobEntry), @alignOf(resource.Solid));
    const misalign = @intFromPtr(scratch.ptr) & (carve_align - 1);
    const align_pad = (carve_align - misalign) & (carve_align - 1);
    if (table_len > scratch.len or align_pad > scratch.len - table_len) return error.ResourceException;
    const buf = scratch[align_pad..];
    const table = buf[0..table_len];
    try resource.readResource(parts, 1, header.blob_table, header.chunk_size, header.compression, table);

    const rows = table_len / resource.blob_row_size;
    const blob_bytes = std.math.mul(usize, rows, @sizeOf(BlobEntry)) catch return error.ResourceException;
    const solid_bytes = std.math.mul(usize, rows, @sizeOf(resource.Solid)) catch return error.ResourceException;
    const blobs_off = try alignUp(table_len);
    const solids_off = try alignUp(try bounds.addUsize(blobs_off, blob_bytes));
    const md_off = try alignUp(try bounds.addUsize(solids_off, solid_bytes));
    if (md_off > buf.len) return error.ResourceException;
    const blobs: []BlobEntry = @alignCast(std.mem.bytesAsSlice(BlobEntry, buf[blobs_off..][0..blob_bytes]));
    const solids: []resource.Solid = @alignCast(std.mem.bytesAsSlice(resource.Solid, buf[solids_off..][0..solid_bytes]));

    var blobs_filled: usize = 0;
    var solids_filled: usize = 0;
    var in_run = false;
    var run_base: usize = 0;
    var run: []const resource.Solid = &.{};
    var image_index: u32 = 0;
    var md_res: ?resource.Reshdr = null;
    var md_hash: [resource.sha1_len]u8 = @splat(0);
    var at: usize = 0;
    while (at + resource.blob_row_size <= table.len) : (at += resource.blob_row_size) {
        var row = try resource.Row.read(table, at);
        if (!header.isSolid()) row.res.flags &= ~resource.reshdr_solid;
        const entry_solid = row.res.flags & resource.reshdr_solid != 0;
        if (entry_solid and !in_run) {
            run_base = solids_filled;
            solids_filled += try loadSolidRun(parts, table, at, solids[solids_filled..]);
            run = solids[run_base..solids_filled];
            in_run = true;
        }
        if (entry_solid and row.res.uncompressed_size == resource.solid_magic) continue;
        var fit: ?resource.SolidFit = null;
        if (entry_solid) {
            var found = try resource.assignSolid(run, row.res);
            found.index += run_base;
            fit = found;
        } else {
            in_run = false;
            if (row.res.flags & resource.reshdr_compressed == 0 and row.res.size_in_wim != row.res.uncompressed_size) return error.DataException;
        }
        if (resource.isZeroHash(&row.hash)) continue;
        if (row.part == 0 or row.part > parts.slices.len) continue;
        if (row.res.flags & resource.reshdr_metadata != 0) {
            switch (metadataVerdict(row.refcnt, entry_solid, row.part, header.image_count, image_index)) {
                .take => {
                    if (md_res == null) {
                        md_res = row.res;
                        md_hash = row.hash;
                    }
                    image_index += 1;
                },
                .err => return error.DataException,
                .drop => {},
            }
            continue;
        }
        const blob_size: u64 = if (entry_solid) row.res.size_in_wim else row.res.uncompressed_size;
        if (isDuplicate(blobs[0..blobs_filled], &row.hash)) continue;
        appendBlob(blobs, &blobs_filled, &row.hash, blob_size, row.res, row.part, fit);
    }

    const resolved = md_res orelse blk: {
        if (header.part != 1) return error.DataException;
        if (header.boot.size_in_wim == 0) return error.DataException;
        break :blk header.boot;
    };
    const md_size = std.math.cast(usize, resolved.uncompressed_size) orelse return error.ResourceException;
    if (md_size == 0) return error.DataException;
    const temp_at = try alignUp(try bounds.addUsize(md_off, md_size));
    if (temp_at > buf.len) return error.ResourceException;
    const md_buf = buf[md_off..][0..md_size];
    try resource.readResource(parts, 1, resolved, header.chunk_size, header.compression, md_buf);
    return .{
        .blobs = blobs[0..blobs_filled],
        .solids = solids[0..solids_filled],
        .metadata = md_buf,
        .md_hash = md_hash,
        .temp = buf[temp_at..],
    };
}

fn readBlob(parts: resource.Parts, parsed: Parsed, blob: BlobEntry, output: []u8) Exception!usize {
    const size = std.math.cast(usize, blob.size) orelse return error.ResourceException;
    if (output.len < size) return error.CapacityException;
    if (blob.solid) {
        const sr = parsed.solids[@intCast(blob.solid_index)];
        try resource.readSolidRange(parts, sr, blob.solid_offset, output[0..size], parsed.temp);
    } else {
        const part_bytes = try parts.bytes(blob.part);
        const header = try resource.Header.read(part_bytes);
        try resource.readResource(parts, blob.part, blob.res, header.chunk_size, header.compression, output[0..size]);
    }
    return size;
}

fn entrySizeEx(parsed: Parsed, hash: [resource.sha1_len]u8, options: DecodeOptions, carve: []u8) Exception!u64 {
    if (blobLookup(parsed.blobs, hash) catch null) |blob| return blob.size;
    for (options.references) |ref| {
        var ref_parts = [_][]const u8{ref};
        const rp = try parse(.{ .slices = &ref_parts }, carve);
        if (blobLookup(rp.blobs, hash) catch null) |blob| return blob.size;
    }
    return error.DataException;
}

fn recordOrdinal(ctx: anytype, name: []const u8, hash: *const [resource.sha1_len]u8) Exception!void {
    if (ctx.index == ctx.ordinal) {
        if (name.len > ctx.name_buf.len) return error.ResourceException;
        @memcpy(ctx.name_buf[0..name.len], name);
        ctx.found.* = .{ .name = ctx.name_buf[0..name.len], .size = 0, .hash = hash.*, .ordinal = ctx.index };
    }
    ctx.index += 1;
}

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    var one = [_][]const u8{archive};
    return inspectCountParts(.{ .slices = &one }, scratch);
}

fn inspectCountParts(parts: resource.Parts, scratch: []u8) Exception!u64 {
    const parsed = try parse(parts, scratch);
    var count: u64 = 0;
    const Ctx = struct { count: *u64 };
    var ctx = Ctx{ .count = &count };
    try metadata.walk(parsed.metadata, &ctx, struct {
        fn visit(c: *Ctx, _: []const u8, _: *const [resource.sha1_len]u8) Exception!void {
            c.count.* = try bounds.addU64(c.count.*, 1);
        }
    }.visit);
    return count;
}

fn findEntry(parsed: Parsed, ordinal: u64, name_buf: []u8) Exception!?EntryInfo {
    var info: ?EntryInfo = null;
    const Ctx = struct {
        ordinal: u64,
        index: u64 = 0,
        found: *?EntryInfo,
        name_buf: []u8,
    };
    var ctx = Ctx{ .ordinal = ordinal, .found = &info, .name_buf = name_buf };
    try metadata.walk(parsed.metadata, &ctx, recordOrdinal);
    return info;
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    return inspectOrdinalEx(archive, ordinal, scratch, .{});
}

pub fn inspectOrdinalEx(archive: []const u8, ordinal: u64, scratch: []u8, options: DecodeOptions) Exception!EntryInfo {
    var one = [_][]const u8{archive};
    return inspectOrdinalExParts(.{ .slices = &one }, ordinal, scratch, options);
}

fn inspectOrdinalExParts(parts: resource.Parts, ordinal: u64, scratch: []u8, options: DecodeOptions) Exception!EntryInfo {
    if (scratch.len < metadata.max_name_bytes + 1024) return error.ResourceException;
    const carve = scratch[0 .. scratch.len - metadata.max_name_bytes];
    const parsed = try parse(parts, carve);
    var found = (try findEntry(parsed, ordinal, scratch[scratch.len - metadata.max_name_bytes ..])) orelse return error.DataException;
    if (resource.isZeroHash(&found.hash)) {
        found.size = 0;
    } else {
        found.size = try entrySizeEx(parsed, found.hash, options, carve);
    }
    return found;
}

pub fn volumeInspectOrdinal(parts: []const []const u8, ordinal: u64, scratch: []u8, options: DecodeOptions) Exception!EntryInfo {
    try volumeSetChecks(parts);
    return inspectOrdinalExParts(.{ .slices = parts }, ordinal, scratch, options);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return decodeOrdinalEx(archive, ordinal, output, scratch, .{});
}

pub fn decodeOrdinalEx(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8, options: DecodeOptions) Exception!usize {
    var one = [_][]const u8{archive};
    return decodeOrdinalExParts(.{ .slices = &one }, ordinal, output, scratch, options);
}

fn decodeOrdinalExParts(parts: resource.Parts, ordinal: u64, output: []u8, scratch: []u8, options: DecodeOptions) Exception!usize {
    if (scratch.len < metadata.max_name_bytes + 1024) return error.ResourceException;
    const carve = scratch[0 .. scratch.len - metadata.max_name_bytes];
    const parsed = try parse(parts, carve);
    const found = (try findEntry(parsed, ordinal, scratch[scratch.len - metadata.max_name_bytes ..])) orelse return error.DataException;
    if (resource.isZeroHash(&found.hash)) return 0;
    if (blobLookup(parsed.blobs, found.hash) catch null) |blob| {
        return readBlob(parts, parsed, blob, output);
    }
    for (options.references) |ref| {
        var ref_parts = [_][]const u8{ref};
        const rp = try parse(.{ .slices = &ref_parts }, carve);
        if (blobLookup(rp.blobs, found.hash) catch null) |blob| {
            return readBlob(.{ .slices = &ref_parts }, rp, blob, output);
        }
    }
    return error.DataException;
}

pub fn volumeDecodeOrdinal(parts: []const []const u8, ordinal: u64, output: []u8, scratch: []u8, options: DecodeOptions) Exception!usize {
    try volumeSetChecks(parts);
    return decodeOrdinalExParts(.{ .slices = parts }, ordinal, output, scratch, options);
}

pub fn volumeSetChecks(parts: []const []const u8) Exception!void {
    if (parts.len == 0) return error.DataException;
    if (parts.len > std.math.maxInt(u16)) return error.ResourceException;
    const head = try resource.Header.read(parts[0]);
    if (head.total != parts.len) return error.DataException;
    for (parts, 0..) |part, index| {
        const header = try resource.Header.read(part);
        if (!std.mem.eql(u8, &header.guid, &head.guid)) return error.DataException;
        if (header.part != index + 1) return error.DataException;
        if (header.total != head.total) return error.DataException;
    }
}

pub fn volumeInspectCount(parts: []const []const u8, scratch: []u8) Exception!u64 {
    try volumeSetChecks(parts);
    return inspectCountParts(.{ .slices = parts }, scratch);
}

pub fn parseScratchLen(parts: []const []const u8) Exception!usize {
    if (parts.len == 0) return error.DataException;
    const archive = parts[0];
    const header = try resource.Header.read(archive);
    const table_len = std.math.cast(usize, header.blob_table.uncompressed_size) orelse return error.ResourceException;
    const rows = table_len / resource.blob_row_size;
    const blob_bytes = std.math.mul(u64, rows, @sizeOf(BlobEntry)) catch return error.ResourceException;
    const solid_bytes = std.math.mul(u64, rows, @sizeOf(resource.Solid)) catch return error.ResourceException;
    var md_size: u64 = 0;
    var temp_need: u64 = 0;
    if (header.blob_table.flags & resource.reshdr_compressed == 0 and header.blob_table.size_in_wim == header.blob_table.uncompressed_size) {
        const table = try bounds.slice(archive, header.blob_table.offset, table_len);
        var candidate = false;
        const image_index: u32 = 0;
        var at: usize = 0;
        while (at + resource.blob_row_size <= table.len) : (at += resource.blob_row_size) {
            var row = try resource.Row.read(table, at);
            if (!header.isSolid()) row.res.flags &= ~resource.reshdr_solid;
            const entry_solid = row.res.flags & resource.reshdr_solid != 0;
            if (entry_solid and row.res.uncompressed_size == resource.solid_magic) {
                const sr = try resource.loadSolid(resource.Parts{ .slices = parts }, row.part, row.res);
                temp_need = @max(temp_need, @min(sr.chunk_size, sr.uncompressed_size));
                continue;
            }
            if (!entry_solid and row.res.flags & resource.reshdr_compressed == 0 and row.res.size_in_wim != row.res.uncompressed_size) return error.DataException;
            if (resource.isZeroHash(&row.hash)) continue;
            if (row.part == 0 or row.part > parts.len) continue;
            if (row.res.flags & resource.reshdr_metadata != 0) {
                if (!candidate and metadataVerdict(row.refcnt, entry_solid, row.part, header.image_count, image_index) == .take) {
                    md_size = row.res.uncompressed_size;
                    candidate = true;
                }
            }
        }
        if (md_size == 0) md_size = archive.len;
    } else {
        md_size = archive.len;
        if (header.isSolid()) temp_need = codec.spec(header.compression).max_chunk;
    }
    var need: u64 = table_len;
    need = try bounds.addU64(need, blob_bytes);
    need = try bounds.addU64(need, solid_bytes);
    need = try bounds.addU64(need, md_size);
    need = try bounds.addU64(need, scratch_size);
    need = try bounds.addU64(need, temp_need);
    need = try bounds.addU64(need, 32);
    return std.math.cast(usize, need) orelse return error.ResourceException;
}

fn hexNibble(comptime c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => @compileError("bad hex digit"),
    };
}

fn hexCount(comptime s: []const u8) usize {
    comptime {
        @setEvalBranchQuota(4 * s.len + 1000);
        var n: usize = 0;
        for (s) |c| {
            switch (c) {
                '0'...'9', 'a'...'f' => n += 1,
                else => {},
            }
        }
        return n;
    }
}

fn unhex(comptime s: []const u8) [hexCount(s) / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(8 * s.len + 1000);
        var out: [hexCount(s) / 2]u8 = undefined;
        var at: usize = 0;
        var hi: ?u8 = null;
        for (s) |c| {
            switch (c) {
                '0'...'9', 'a'...'f' => {
                    const v = hexNibble(c);
                    if (hi) |h| {
                        out[at] = h * 16 + v;
                        at += 1;
                        hi = null;
                    } else {
                        hi = v;
                    }
                },
                else => {},
            }
        }
        break :blk out;
    };
}
