const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const resource = @import("resource.zig");

const isSafeComponent = entry_prim.isSafeComponent;
const leafName = entry_prim.leafName;
const Exception = exception_prim.Exception;

pub const Entry = struct {
    name: []const u8,
    data: []const u8,
    is_dir: bool = false,
};

pub const EntryInfo = struct {
    name: []const u8,
    size: u64,
    hash: [resource.sha1_len]u8,
    ordinal: u64,
    is_dir: bool = false,
};

pub const dentry_disk_size: usize = 102;
pub const stream_disk_size: usize = 40;
pub const security_len: usize = 8;
pub const root_record_len: usize = 104;
pub const max_walk_depth: usize = 64;
pub const max_path_bytes: usize = 4096;
pub const max_name_bytes: usize = max_path_bytes;

fn nextCodepoint(name: []const u8, i: *usize) Exception!u21 {
    const len = std.unicode.utf8ByteSequenceLength(name[i.*]) catch return error.CallException;
    if (i.* + len > name.len) return error.CallException;
    const bytes = name[i.*..][0..len];
    const cp: u21 = switch (len) {
        1 => bytes[0],
        2 => std.unicode.utf8Decode2(bytes[0..2].*) catch return error.CallException,
        3 => std.unicode.utf8Decode3(bytes[0..3].*) catch return error.CallException,
        4 => std.unicode.utf8Decode4(bytes[0..4].*) catch return error.CallException,
        else => unreachable,
    };
    i.* += len;
    return cp;
}

pub fn utf16Len(name: []const u8) Exception!usize {
    var units: usize = 0;
    var i: usize = 0;
    while (i < name.len) {
        const cp = try nextCodepoint(name, &i);
        units += if (cp >= 0x10000) 2 else 1;
    }
    return units;
}

fn writeUtf16Le(out: []u8, name: []const u8) Exception!usize {
    var written: usize = 0;
    var i: usize = 0;
    while (i < name.len) {
        const cp = try nextCodepoint(name, &i);
        if (cp >= 0x10000) {
            const v = cp - 0x10000;
            std.mem.writeInt(u16, out[written..][0..2], @intCast(0xD800 + (v >> 10)), .little);
            std.mem.writeInt(u16, out[written + 2 ..][0..2], @intCast(0xDC00 + (v & 0x3FF)), .little);
            written += 4;
        } else {
            std.mem.writeInt(u16, out[written..][0..2], @intCast(cp), .little);
            written += 2;
        }
    }
    return written;
}

pub fn dentryWireLen(name_units: usize) usize {
    const name_bytes = name_units *| 2;
    const raw = dentry_disk_size +| (if (name_bytes != 0) name_bytes +| 2 else 0);
    return (raw +| 7) & ~@as(usize, 7);
}

pub fn recordLen(name: []const u8) Exception!u64 {
    return dentryWireLen(try utf16Len(name));
}

pub fn writeDentry(out: []u8, name: []const u8, hash: *const [resource.sha1_len]u8, subdir_offset: u64, is_dir: bool) Exception!usize {
    const units = try utf16Len(name);
    const wire_len = dentryWireLen(units);
    @memset(out[0..wire_len], 0);
    std.mem.writeInt(u64, out[0..8], wire_len, .little);
    std.mem.writeInt(u32, out[8..12], if (is_dir) 0x00000010 else 0x000000A0, .little);
    std.mem.writeInt(u32, out[12..16], 0xFFFFFFFF, .little);
    std.mem.writeInt(u64, out[16..24], subdir_offset, .little);
    @memcpy(out[64..84], hash);
    std.mem.writeInt(u16, out[96..98], 0, .little);
    std.mem.writeInt(u16, out[98..100], 0, .little);
    const name_bytes = std.math.mul(usize, units, 2) catch return error.CallException;
    std.mem.writeInt(u16, out[100..102], std.math.cast(u16, name_bytes) orelse return error.CallException, .little);
    if (units != 0) {
        var pos: usize = dentry_disk_size;
        pos += try writeUtf16Le(out[pos..], name);
        std.mem.writeInt(u16, out[pos..][0..2], 0, .little);
    }
    return wire_len;
}

pub fn securityDataLen(metadata: []const u8) Exception!usize {
    if (metadata.len < 8) return error.DataException;
    const total = std.mem.readInt(u32, metadata[0..4], .little);
    if (total < 8 or total > metadata.len or total % 8 != 0) return error.DataException;
    return total;
}

pub fn utf16NameInto(buf: []u8, units: []const u8) Exception![]const u8 {
    if (units.len % 2 != 0) return error.DataException;
    var out_len: usize = 0;
    var i: usize = 0;
    while (i + 1 < units.len) : (i += 2) {
        const unit = std.mem.readInt(u16, units[i..][0..2], .little);
        const cp: u21 = if (unit >= 0xD800 and unit < 0xDC00) blk: {
            if (i + 3 >= units.len) return error.DataException;
            const low = std.mem.readInt(u16, units[i + 2 ..][0..2], .little);
            if (low < 0xDC00 or low > 0xDFFF) return error.DataException;
            i += 2;
            break :blk 0x10000 + ((@as(u21, unit) - 0xD800) << 10) + (@as(u21, low) - 0xDC00);
        } else unit;
        const need: usize = std.unicode.utf8CodepointSequenceLength(cp) catch return error.DataException;
        if (buf.len - out_len < need) return error.UnsupportedException;
        const n = std.unicode.utf8Encode(cp, buf[out_len..]) catch return error.DataException;
        out_len += n;
    }
    return buf[0..out_len];
}

pub fn walk(metadata: []const u8, ctx: anytype, comptime visit: anytype) Exception!void {
    const root_at = try securityDataLen(metadata);
    if (root_at + dentry_disk_size > metadata.len) return error.DataException;
    const root_subdir = std.mem.readInt(u64, metadata[root_at + 16 ..][0..8], .little);
    if (root_subdir == 0) return;
    var stack: [max_walk_depth]usize = undefined;
    var prefix: [max_walk_depth]usize = @splat(0);
    var path: [max_path_bytes]u8 = undefined;
    var depth: usize = 0;
    stack[0] = std.math.cast(usize, root_subdir) orelse return error.DataException;
    while (true) {
        const pos = stack[depth];
        const pos8 = std.math.add(usize, pos, 8) catch return error.DataException;
        if (pos8 > metadata.len) return error.DataException;
        const length = std.mem.readInt(u64, metadata[pos..][0..8], .little);
        const aligned_wide = std.math.add(u64, length, 7) catch return error.DataException;
        const aligned = aligned_wide & ~@as(u64, 7);
        if (aligned <= 8) {
            if (depth == 0) return;
            depth -= 1;
            continue;
        }
        const dentry_end = std.math.add(u64, @intCast(pos), aligned) catch return error.DataException;
        if (dentry_end > metadata.len or aligned < dentry_disk_size) return error.DataException;
        const stream_count = std.mem.readInt(u16, metadata[pos + 96 ..][0..2], .little);
        const name_nbytes = std.mem.readInt(u16, metadata[pos + 100 ..][0..2], .little);
        var name_buf: [max_name_bytes]u8 = undefined;
        var name: []const u8 = &.{};
        if (name_nbytes != 0) {
            const name_start = pos + dentry_disk_size;
            if (name_start > metadata.len or name_nbytes > metadata.len - name_start) return error.DataException;
            name = try utf16NameInto(&name_buf, metadata[name_start..][0..name_nbytes]);
            if (!isSafeComponent(name)) return error.DataException;
        }
        var hash: [resource.sha1_len]u8 = undefined;
        @memcpy(&hash, metadata[pos + 64 ..][0..resource.sha1_len]);
        const base = prefix[depth];
        if (base + name.len > path.len) return error.UnsupportedException;
        @memcpy(path[base..][0..name.len], name);
        const name_end = base + name.len;
        const attributes = std.mem.readInt(u32, metadata[pos + 8 ..][0..4], .little);
        try visit(ctx, path[0..name_end], &hash, (attributes & 0x10) != 0);
        var next = pos + @as(usize, @intCast(aligned));
        for (0..stream_count) |_| {
            if (next + 8 > metadata.len) return error.DataException;
            const stream_len = std.mem.readInt(u64, metadata[next..][0..8], .little);
            const stream_wide = std.math.add(u64, stream_len, 7) catch return error.DataException;
            const stream_aligned = stream_wide & ~@as(u64, 7);
            if (stream_len < stream_disk_size) return error.DataException;
            const stream_end = std.math.add(u64, @intCast(next), stream_aligned) catch return error.DataException;
            if (stream_end > metadata.len) return error.DataException;
            next += @intCast(stream_aligned);
        }
        stack[depth] = next;
        const subdir = std.mem.readInt(u64, metadata[pos + 16 ..][0..8], .little);
        if (subdir != 0) {
            if (depth + 1 == max_walk_depth) return error.UnsupportedException;
            if (name_end + 1 > path.len) return error.UnsupportedException;
            path[name_end] = '/';
            depth += 1;
            prefix[depth] = name_end + 1;
            stack[depth] = std.math.cast(usize, subdir) orelse return error.DataException;
        }
    }
}
