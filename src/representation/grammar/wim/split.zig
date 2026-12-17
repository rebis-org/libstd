const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const metadata = @import("metadata.zig");
const read = @import("read.zig");
const resource = @import("resource.zig");
const write = @import("write.zig");

const Exception = exception_prim.Exception;
const Entry = metadata.Entry;

pub const SplitPlan = struct { count: usize, total: u64 };

const SplitSpan = struct {
    start: u64,
    len: u64,
    part: u64 = 0,
    new_offset: u64 = 0,
};

fn writeSplitHeader(out: []u8, header: resource.Header, part: u16, total: u16, zero_tables: bool) void {
    var value = header;
    value.part = part;
    value.total = total;
    if (zero_tables) {
        value.blob_table = resource.Reshdr.zero;
        value.xml = resource.Reshdr.zero;
    }
    value.write(out);
}

fn splitCore(archive: []const u8, volume_size: u64, output: ?[]u8, lengths: ?[]u64, scratch: []u8) Exception!SplitPlan {
    if (volume_size <= resource.header_size) return error.CallException;
    const header = try resource.Header.read(archive);
    if (header.isSolid()) return error.UnsupportedException;
    if (header.image_count != 1) return error.UnsupportedException;
    if (header.total != 1) return error.UnsupportedException;
    if (header.blob_table.flags & resource.reshdr_compressed != 0) return error.UnsupportedException;
    const table_len = std.math.cast(usize, header.blob_table.uncompressed_size) orelse return error.ResourceException;
    if (header.xml.flags & resource.reshdr_compressed != 0) return error.UnsupportedException;
    const xml_len = header.xml.size_in_wim;
    const xml_end = bounds.addU64(header.xml.offset, xml_len) catch return error.DataException;
    if (xml_end > archive.len) return error.DataException;
    const span_room = @max(table_len / resource.blob_row_size, 2);
    const span_bytes = std.math.mul(usize, span_room, @sizeOf(SplitSpan)) catch return error.ResourceException;
    const spans = try write.alignedTail(scratch, span_bytes, @alignOf(SplitSpan));
    const span_list: []SplitSpan = @alignCast(std.mem.bytesAsSlice(SplitSpan, spans[0..span_bytes]));
    var parts_one = [_][]const u8{archive};
    const parsed = try read.parse(.{ .slices = &parts_one }, scratch);
    if (parsed.solids.len != 0) return error.UnsupportedException;
    if (span_list.len < parsed.blobs.len) return error.ResourceException;
    const md_len: u64 = parsed.metadata.len;
    const payload_start: u64 = resource.header_size + md_len;
    for (parsed.blobs, 0..) |blob, index| {
        if (blob.res.flags & resource.reshdr_metadata != 0) return error.DataException;
        if (blob.res.offset < payload_start) return error.DataException;
        const span_end = bounds.addU64(blob.res.offset, blob.res.size_in_wim) catch return error.DataException;
        if (span_end > archive.len) return error.DataException;
        span_list[index] = .{ .start = blob.res.offset, .len = blob.res.size_in_wim };
    }
    const used_spans = span_list[0..parsed.blobs.len];
    var previous_end: u64 = payload_start;
    for (used_spans) |*span| {
        if (span.start < previous_end) return error.DataException;
        previous_end = span.start + span.len;
    }
    const new_table_len: u64 = std.math.mul(u64, @as(u64, parsed.blobs.len) + 2, resource.blob_row_size) catch return error.ResourceException;
    const part1_fixed: u64 = try bounds.addU64(try bounds.addU64(try bounds.addU64(resource.header_size, md_len), new_table_len), xml_len);
    if (volume_size <= part1_fixed) return error.CallException;
    const cap1: u64 = volume_size - part1_fixed;
    const capk: u64 = volume_size - resource.header_size;
    var count: u64 = 1;
    var used: u64 = 0;
    var cap: u64 = cap1;
    var total: u64 = part1_fixed;
    for (used_spans) |*span| {
        if (span.len > cap - used) {
            count += 1;
            if (count > std.math.maxInt(u16)) return error.ResourceException;
            used = 0;
            cap = capk;
            total = try bounds.addU64(total, resource.header_size);
        }
        if (span.len > cap) return error.ResourceException;
        span.part = count;
        used += span.len;
        total = try bounds.addU64(total, span.len);
    }
    if (lengths) |l| {
        if (l.len < count) return error.CapacityException;
    }
    var cursor: u64 = try bounds.addU64(resource.header_size, md_len);
    for (used_spans) |*span| {
        if (span.part != 1) continue;
        span.new_offset = cursor;
        cursor += span.len;
    }
    const table_off: u64 = cursor;
    const xml_off: u64 = try bounds.addU64(table_off, new_table_len);
    const part1_len: u64 = try bounds.addU64(xml_off, xml_len);
    if (lengths) |l| l[0] = part1_len;
    var part_at: u64 = part1_len;
    var part: u64 = 2;
    while (part <= count) : (part += 1) {
        var inner: u64 = resource.header_size;
        for (used_spans) |*span| {
            if (span.part != part) continue;
            span.new_offset = inner;
            inner += span.len;
        }
        if (lengths) |l| l[@intCast(part - 1)] = inner;
        part_at += inner;
    }
    const out = output orelse return .{ .count = @intCast(count), .total = total };
    if (out.len < total) return error.CapacityException;
    if (total != part_at) return error.InternalException;
    var h1 = header;
    h1.part = 1;
    h1.total = @intCast(count);
    h1.blob_table = .{ .size_in_wim = new_table_len, .flags = 0, .offset = table_off, .uncompressed_size = new_table_len };
    h1.xml = .{ .size_in_wim = xml_len, .flags = 0, .offset = xml_off, .uncompressed_size = xml_len };
    h1.write(out[0..resource.header_size]);
    @memcpy(out[@intCast(resource.header_size)..][0..@intCast(md_len)], parsed.metadata);
    var emit_cursor: u64 = payload_start;
    for (used_spans) |span| {
        if (span.part != 1) continue;
        const take: usize = @intCast(span.len);
        const src = try bounds.slice(archive, span.start, span.len);
        @memcpy(out[@intCast(emit_cursor)..][0..take], src);
        emit_cursor += span.len;
    }
    var row: [resource.blob_row_size]u8 = undefined;
    for (parsed.blobs, 0..) |blob, index| {
        resource.Row.write(&row, .{
            .res = .{
                .size_in_wim = blob.res.size_in_wim,
                .flags = blob.res.flags,
                .offset = used_spans[index].new_offset,
                .uncompressed_size = blob.res.uncompressed_size,
            },
            .part = @intCast(used_spans[index].part),
            .refcnt = 1,
            .hash = blob.hash,
        });
        const at = table_off + @as(u64, index) * resource.blob_row_size;
        @memcpy(out[@intCast(at)..][0..resource.blob_row_size], &row);
    }
    resource.Row.write(&row, .{
        .res = .{ .size_in_wim = md_len, .flags = resource.reshdr_metadata, .offset = resource.header_size, .uncompressed_size = md_len },
        .part = 1,
        .refcnt = 1,
        .hash = parsed.md_hash,
    });
    const md_at = table_off + @as(u64, parsed.blobs.len) * resource.blob_row_size;
    @memcpy(out[@intCast(md_at)..][0..resource.blob_row_size], &row);
    const zeros: [resource.blob_row_size]u8 = @splat(0);
    const zero_at = table_off + @as(u64, parsed.blobs.len + 1) * resource.blob_row_size;
    @memcpy(out[@intCast(zero_at)..][0..resource.blob_row_size], &zeros);
    const xml_bytes = try bounds.slice(archive, header.xml.offset, xml_len);
    @memcpy(out[@intCast(xml_off)..][0..@intCast(xml_len)], xml_bytes);
    part_at = part1_len;
    part = 2;
    while (part <= count) : (part += 1) {
        writeSplitHeader(out[@intCast(part_at)..][0..resource.header_size], header, @intCast(part), @intCast(count), true);
        emit_cursor = part_at + resource.header_size;
        for (used_spans) |span| {
            if (span.part != part) continue;
            const take: usize = @intCast(span.len);
            const src = try bounds.slice(archive, span.start, span.len);
            @memcpy(out[@intCast(emit_cursor)..][0..take], src);
            emit_cursor += span.len;
        }
        part_at = emit_cursor;
    }
    return .{ .count = @intCast(count), .total = total };
}

pub fn wimSplitPlan(archive: []const u8, volume_size: u64, scratch: []u8) Exception!SplitPlan {
    return splitCore(archive, volume_size, null, null, scratch);
}

pub fn wimSplitEmit(archive: []const u8, volume_size: u64, output: []u8, lengths: []u64, scratch: []u8) Exception!SplitPlan {
    return splitCore(archive, volume_size, output, lengths, scratch);
}

pub fn splitScratchLen(archive: []const u8) Exception!usize {
    const header = try resource.Header.read(archive);
    const table_len = std.math.cast(usize, header.blob_table.uncompressed_size) orelse return error.ResourceException;
    const span_room = @max(table_len / resource.blob_row_size, 2);
    const span_bytes = std.math.mul(usize, span_room, @sizeOf(SplitSpan)) catch return error.ResourceException;
    const one = [_][]const u8{archive};
    const parse_need = try read.parseScratchLen(&one);
    return bounds.addUsize(try bounds.addUsize(span_bytes, @alignOf(SplitSpan) - 1), parse_need);
}
