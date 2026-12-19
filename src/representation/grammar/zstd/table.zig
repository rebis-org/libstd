const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const wire = @import("wire.zig");

const Exception = exception.Exception;

pub const Record = struct {
    compressed_size: u32,
    decompressed_size: u32,
};

pub const Span = struct {
    offset: usize,
    compressed_size: u32,
    decompressed_size: u32,
    checksum: ?u32,
};

pub const Info = struct {
    frame_count: u32,
    has_checksums: bool,
};

pub const Table = struct {
    input: []const u8,
    entries: []const u8,
    frame_count: u32,
    has_checksums: bool,
    stride: usize,

    pub fn parse(input: []const u8) Exception!Table {
        if (input.len < wire.header_size + wire.footer_size) return error.DataException;
        const footer = input[input.len - wire.footer_size ..];
        if (readU32(footer[5..]) != wire.seekable_magic) return error.DataException;
        const descriptor = footer[4];
        if (descriptor & wire.descriptor_reserved_mask != 0) return error.UnsupportedException;
        const has_checksums = descriptor & wire.descriptor_checksum != 0;
        const frame_count = readU32(footer[0..4]);
        const stride = wire.entryStride(has_checksums);
        const entry_bytes: u64 = @as(u64, frame_count) * @as(u64, stride);
        const minimum = @as(u64, wire.header_size) + entry_bytes + @as(u64, wire.footer_size);
        if (@as(u64, input.len) < minimum) return error.DataException;
        const entry_count = std.math.cast(usize, entry_bytes) orelse return error.DataException;
        const entries_start = input.len - wire.footer_size - entry_count;
        if (readU32(input[entries_start - wire.header_size ..][0..4]) != wire.seek_table_magic) {
            return error.DataException;
        }
        if (@as(u64, readU32(input[entries_start - 4 ..][0..4])) != entry_bytes + wire.footer_size) {
            return error.DataException;
        }
        const entries = input[entries_start..][0..entry_count];
        const data_end = entries_start - wire.header_size;
        var offset: usize = 0;
        var index: u32 = 0;
        while (index < frame_count) : (index += 1) {
            const row = readRecord(entries[@as(usize, index) * stride ..]);
            if (row.compressed_size < 4) return error.DataException;
            const end = std.math.add(usize, offset, row.compressed_size) catch return error.DataException;
            if (end > data_end) return error.DataException;
            const magic = readU32(input[offset..][0..4]);
            if (wire.isSkippable(magic)) {
                if (row.compressed_size < wire.header_size or row.decompressed_size != 0) {
                    return error.DataException;
                }
                const payload = readU32(input[offset + 4 ..][0..4]);
                if (@as(u64, payload) + wire.header_size != row.compressed_size) {
                    return error.DataException;
                }
            } else if (magic != wire.frame_magic) {
                return error.DataException;
            }
            offset = end;
        }
        if (offset != data_end) return error.DataException;
        return .{
            .input = input,
            .entries = entries,
            .frame_count = frame_count,
            .has_checksums = has_checksums,
            .stride = stride,
        };
    }

    pub fn info(self: Table) Info {
        return .{ .frame_count = self.frame_count, .has_checksums = self.has_checksums };
    }

    pub fn record(self: Table, index: u32) Exception!Record {
        if (index >= self.frame_count) return error.DataException;
        return readRecord(self.entries[@as(usize, index) * self.stride ..]);
    }

    pub fn checksum(self: Table, index: u32) Exception!?u32 {
        if (!self.has_checksums) return null;
        if (index >= self.frame_count) return error.DataException;
        const start = @as(usize, index) * self.stride + wire.entry_size;
        return readU32(self.entries[start..][0..4]);
    }

    pub fn cursor(self: Table) Cursor {
        return .{ .table = self };
    }
};

pub const Cursor = struct {
    table: Table,
    index: u32 = 0,
    offset: usize = 0,

    pub fn next(self: *Cursor) Exception!?Span {
        if (self.index == self.table.frame_count) return null;
        const record = try self.table.record(self.index);
        const span: Span = .{
            .offset = self.offset,
            .compressed_size = record.compressed_size,
            .decompressed_size = record.decompressed_size,
            .checksum = try self.table.checksum(self.index),
        };
        self.index += 1;
        self.offset += record.compressed_size;
        return span;
    }

    pub fn checksumAt(self: *const Cursor, index: u32) Exception!?u32 {
        return self.table.checksum(index);
    }
};

fn readRecord(entry: []const u8) Record {
    return .{
        .compressed_size = readU32(entry[0..4]),
        .decompressed_size = readU32(entry[4..8]),
    };
}

fn readU32(bytes: []const u8) u32 {
    return std.mem.readInt(u32, bytes[0..4], .little);
}
