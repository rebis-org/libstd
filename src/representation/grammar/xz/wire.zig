const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const Check = @import("check.zig").Check;
const FilterChain = @import("filter.zig").FilterChain;
const FilterChoice = @import("filter.zig").FilterChoice;

const Exception = exception_prim.Exception;

pub const header_magic = [6]u8{ 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 };
pub const footer_magic = [2]u8{ 0x59, 0x5A };
pub const stream_header_size = 12;
pub const stream_footer_size = 12;

pub const workspace_headroom: usize = 65536;

pub fn blockPadding(data_size: usize) usize {
    const remainder = data_size % 4;
    return if (remainder == 0) 0 else 4 - remainder;
}

fn skipZeroes(cursor: *binary.ReadCursor, count: usize) Exception!void {
    if (count == 0) return;
    const bytes = try cursor.readSlice(count);
    for (bytes) |byte| if (byte != 0) return error.DataException;
}

pub const StreamHeader = struct {
    check: Check,

    pub fn parse(cursor: *binary.ReadCursor) Exception!StreamHeader {
        const bytes = try cursor.readSlice(stream_header_size);
        if (!std.mem.eql(u8, bytes[0..6], &header_magic)) return error.DataException;
        const flags_crc = std.mem.readInt(u32, bytes[8..12], .little);
        if (checksum.crc32(bytes[6..8]) != flags_crc) return error.IntegrityException;
        if (bytes[6] != 0x00) return error.DataException;
        if (bytes[7] & 0xF0 != 0) return error.DataException;
        return .{ .check = try Check.fromWire(bytes[7]) };
    }

    pub fn write(writer: *std.Io.Writer, check: Check) Exception!void {
        const flags = [2]u8{ 0x00, check.wire() };
        try io.writeBytes(writer, &header_magic);
        try io.writeBytes(writer, &flags);
        var crc_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_bytes, checksum.crc32(&flags), .little);
        try io.writeBytes(writer, &crc_bytes);
    }
};

pub const StreamFooter = struct {
    backward_size: u32,
    check: Check,

    pub fn parse(cursor: *binary.ReadCursor) Exception!StreamFooter {
        const footer = try cursor.readSlice(stream_footer_size);
        const footer_crc = std.mem.readInt(u32, footer[0..4], .little);
        if (checksum.crc32(footer[4..10]) != footer_crc) return error.IntegrityException;
        if (footer[8] != 0x00) return error.DataException;
        if (footer[9] & 0xF0 != 0) return error.DataException;
        if (!std.mem.eql(u8, footer[10..12], &footer_magic)) return error.DataException;
        return .{
            .backward_size = std.mem.readInt(u32, footer[4..8], .little),
            .check = try Check.fromWire(footer[9]),
        };
    }

    pub fn write(writer: *std.Io.Writer, check: Check, index_size: usize) Exception!void {
        if (index_size < 4 or index_size % 4 != 0) return error.InternalException;
        const backward = std.math.cast(u32, index_size / 4 - 1) orelse
            return error.InternalException;
        var tail: [8]u8 = undefined;
        std.mem.writeInt(u32, tail[0..4], backward, .little);
        tail[4] = 0x00;
        tail[5] = check.wire();
        tail[6] = footer_magic[0];
        tail[7] = footer_magic[1];
        var footer: [12]u8 = undefined;
        std.mem.writeInt(u32, footer[0..4], checksum.crc32(tail[0..6]), .little);
        @memcpy(footer[4..12], &tail);
        try io.writeBytes(writer, &footer);
    }
};

pub const Record = struct {
    unpadded_size: u64,
    uncompressed_size: u64,
};

pub const Index = struct {
    records: []const u8,
    count: u64,
    size: usize,
    block_area: u64,
    uncompressed_total: u64,

    pub const Cursor = struct {
        cursor: binary.ReadCursor,
        remaining: u64,

        pub fn next(self: *Cursor) Exception!?Record {
            if (self.remaining == 0) return null;
            const unpadded_size = try self.cursor.readUleb128();
            const uncompressed_size = try self.cursor.readUleb128();
            self.remaining -= 1;
            return .{ .unpadded_size = unpadded_size, .uncompressed_size = uncompressed_size };
        }
    };

    pub fn parse(cursor: *binary.ReadCursor) Exception!Index {
        const start = cursor.pos;
        if (try cursor.readU8() != 0x00) return error.DataException;
        const count = try cursor.readUleb128();
        const records_start = cursor.pos;
        var records: Cursor = .{
            .cursor = binary.ReadCursor.init(cursor.buffer[records_start..]),
            .remaining = count,
        };
        var block_area: u64 = 0;
        var uncompressed_total: u64 = 0;
        while (try records.next()) |record| {
            const unpadded = std.math.cast(usize, record.unpadded_size) orelse
                return error.ResourceException;
            const stride = std.math.add(usize, unpadded, blockPadding(unpadded)) catch {
                return error.ResourceException;
            };
            block_area = std.math.add(u64, block_area, @intCast(stride)) catch {
                return error.ResourceException;
            };
            uncompressed_total = std.math.add(u64, uncompressed_total, record.uncompressed_size) catch {
                return error.ResourceException;
            };
        }
        const records_end = records_start + records.cursor.pos;
        const content_size = records_end - start;
        const padding = blockPadding(content_size);
        const crc_start = std.math.add(usize, records_end, padding) catch {
            return error.DataException;
        };
        const crc_end = std.math.add(usize, crc_start, 4) catch {
            return error.DataException;
        };
        if (crc_end > cursor.buffer.len) return error.DataException;
        for (cursor.buffer[records_end..crc_start]) |byte| {
            if (byte != 0) return error.DataException;
        }
        const index_crc = std.mem.readInt(u32, cursor.buffer[crc_start..][0..4], .little);
        if (checksum.crc32(cursor.buffer[start..crc_start]) != index_crc)
            return error.IntegrityException;
        cursor.pos = crc_end;
        return .{
            .records = cursor.buffer[records_start..records_end],
            .count = count,
            .size = crc_end - start,
            .block_area = block_area,
            .uncompressed_total = uncompressed_total,
        };
    }

    pub fn write(writer: *std.Io.Writer, records: []align(1) const Record) Exception!usize {
        var crc = checksum.Crc32.bind(checksum.default_provider, {});
        var content_size: usize = 0;
        const indicator = [1]u8{0x00};
        try writeHashed(writer, &crc, &indicator);
        content_size += 1;
        var buffer: [10]u8 = undefined;
        const count_len = uleb128(records.len, &buffer);
        try writeHashed(writer, &crc, buffer[0..count_len]);
        content_size += count_len;
        for (records) |record| {
            const unpadded_len = uleb128(record.unpadded_size, &buffer);
            try writeHashed(writer, &crc, buffer[0..unpadded_len]);
            content_size += unpadded_len;
            const uncompressed_len = uleb128(record.uncompressed_size, &buffer);
            try writeHashed(writer, &crc, buffer[0..uncompressed_len]);
            content_size += uncompressed_len;
        }
        const padding = blockPadding(content_size);
        if (padding != 0) {
            const zeroes: [3]u8 = @splat(0);
            try writeHashed(writer, &crc, zeroes[0..padding]);
            content_size += padding;
        }
        var crc_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_bytes, crc.final({}), .little);
        try io.writeBytes(writer, &crc_bytes);
        return content_size + 4;
    }

    pub fn recordCursor(self: Index) Cursor {
        return .{ .cursor = binary.ReadCursor.init(self.records), .remaining = self.count };
    }
};

pub const HeaderBytes = struct {
    bytes: [64]u8,
    len: usize,

    pub fn slice(self: *const HeaderBytes) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const BlockHeader = struct {
    header_size: usize,
    compressed_size: ?usize,
    uncompressed_size: ?usize,
    filters: FilterChain,

    pub fn parse(cursor: *binary.ReadCursor) Exception!BlockHeader {
        const header_start = cursor.pos;
        const size_byte = try cursor.readU8();
        const header_size = (@as(usize, size_byte) + 1) * 4;
        if (header_size < 8) return error.DataException;
        const header_end = std.math.add(usize, header_start, header_size) catch {
            return error.DataException;
        };
        if (header_end > cursor.buffer.len) return error.DataException;
        const header_bytes = cursor.buffer[header_start..header_end];
        cursor.pos = header_end;
        const flags = header_bytes[1];
        if (flags & 0x3C != 0) return error.DataException;
        const requested_filters: usize = @as(usize, flags & 0x03) + 1;
        const header_crc = std.mem.readInt(u32, header_bytes[header_size - 4 ..][0..4], .little);
        if (checksum.crc32(header_bytes[0 .. header_size - 4]) != header_crc)
            return error.IntegrityException;
        var sub = binary.ReadCursor.init(header_bytes[2 .. header_size - 4]);
        const compressed_size: ?usize = if (flags & 0x40 != 0) blk: {
            const value = try sub.readUleb128();
            if (value == 0) return error.DataException;
            break :blk std.math.cast(usize, value) orelse return error.ResourceException;
        } else null;
        const uncompressed_size: ?usize = if (flags & 0x80 != 0)
            std.math.cast(usize, try sub.readUleb128()) orelse return error.ResourceException
        else
            null;
        const filters = try FilterChain.parse(&sub, requested_filters);
        try skipZeroes(&sub, sub.remaining());
        return .{
            .header_size = header_size,
            .compressed_size = compressed_size,
            .uncompressed_size = uncompressed_size,
            .filters = filters,
        };
    }

    pub fn build(
        uncompressed_size: usize,
        dictionary_props: u8,
        filter: FilterChoice,
        delta_distance: u16,
    ) Exception!HeaderBytes {
        var content: [60]u8 = undefined;
        var cursor = binary.WriteCursor.init(&content);
        cursor.writeUleb128(@intCast(uncompressed_size)) catch return error.InternalException;
        filter.write(&cursor, delta_distance) catch |err| return switch (err) {
            error.CallException => error.CallException,
            else => error.InternalException,
        };
        cursor.writeUleb128(0x21) catch return error.InternalException;
        cursor.writeUleb128(1) catch return error.InternalException;
        cursor.writeU8(dictionary_props) catch return error.InternalException;
        const content_size = cursor.written();
        const header_without_crc = 2 + content_size;
        const header_size = std.mem.alignForward(usize, header_without_crc + 4, 4);
        const padding = header_size - header_without_crc - 4;
        var header: HeaderBytes = .{ .bytes = undefined, .len = header_size };
        header.bytes[0] = @intCast(header_size / 4 - 1);
        header.bytes[1] = 0x80 | @as(u8, if (filter != .none) 1 else 0);
        @memcpy(header.bytes[2 .. 2 + content_size], content[0..content_size]);
        var index: usize = 2 + content_size;
        for (0..padding) |_| {
            header.bytes[index] = 0;
            index += 1;
        }
        std.mem.writeInt(
            u32,
            header.bytes[index..][0..4],
            checksum.crc32(header.bytes[0..index]),
            .little,
        );
        return header;
    }
};

pub const Block = struct {
    header: BlockHeader,
    data: []const u8,
    check_bytes: []const u8,
    record: Record,
    check: Check,
};

pub const Stream = struct {
    block_cursor: binary.ReadCursor,
    index_cursor: Index.Cursor,
    check: Check,
    max_dictionary: u32,
    next_stream_offset: usize,

    pub fn init(input: []const u8, start: usize) Exception!Stream {
        if (start >= input.len) return error.DataException;
        var cursor = binary.ReadCursor.init(input[start..]);
        const header = try StreamHeader.parse(&cursor);
        const blocks_start = start + cursor.pos;
        var blocks_cursor = binary.ReadCursor.init(input[blocks_start..]);
        const scan = try scanBlocks(&blocks_cursor, header.check);
        const index_start = blocks_start + blocks_cursor.pos;
        var index_cursor = binary.ReadCursor.init(input[index_start..]);
        const index = try Index.parse(&index_cursor);
        const footer_offset = index_start + index_cursor.pos;
        var footer_cursor = binary.ReadCursor.init(input[footer_offset..]);
        const footer = try StreamFooter.parse(&footer_cursor);
        if (footer.check != header.check) return error.IntegrityException;
        if (index.size < 4 or index.size % 4 != 0) return error.IntegrityException;
        const units = @as(u64, footer.backward_size) + 1;
        if (units != @as(u64, index.size / 4)) return error.IntegrityException;
        const actual_block_area = index_start - blocks_start;
        if (index.block_area != @as(u64, actual_block_area)) return error.IntegrityException;
        if (scan.uncompressed_total != index.uncompressed_total) return error.IntegrityException;
        const after_footer = footer_offset + footer_cursor.pos;
        return .{
            .block_cursor = binary.ReadCursor.init(input[blocks_start..index_start]),
            .index_cursor = index.recordCursor(),
            .check = header.check,
            .max_dictionary = scan.max_dictionary,
            .next_stream_offset = try skipStreamPadding(input, after_footer),
        };
    }

    pub fn next(self: *Stream) Exception!?Block {
        if (self.index_cursor.remaining == 0) {
            if (self.block_cursor.remaining() != 0) return error.IntegrityException;
            return null;
        }
        const record = (try self.index_cursor.next()) orelse return error.IntegrityException;
        const header = try BlockHeader.parse(&self.block_cursor);
        const check_size = self.check.size();
        const minimum = std.math.add(usize, header.header_size, check_size) catch {
            return error.DataException;
        };
        const unpadded = std.math.cast(usize, record.unpadded_size) orelse
            return error.ResourceException;
        if (unpadded < minimum) return error.DataException;
        const compressed = unpadded - minimum;
        if (header.compressed_size) |declared| {
            if (declared != compressed) return error.IntegrityException;
        }
        if (header.uncompressed_size) |declared| {
            if (declared != record.uncompressed_size) return error.IntegrityException;
        }
        const data = try self.block_cursor.readSlice(compressed);
        try skipZeroes(&self.block_cursor, blockPadding(compressed));
        return .{
            .header = header,
            .data = data,
            .check_bytes = try self.block_cursor.readSlice(check_size),
            .record = record,
            .check = self.check,
        };
    }
};

pub const Blocks = struct {
    input: []const u8,
    offset: usize = 0,
    stream: ?Stream = null,

    pub fn init(input: []const u8) Blocks {
        return .{ .input = input };
    }

    pub fn next(self: *Blocks) Exception!?Block {
        while (true) {
            if (self.stream) |*stream| {
                if (try stream.next()) |block| return block;
                self.offset = stream.next_stream_offset;
                self.stream = null;
            }
            if (self.offset >= self.input.len) return null;
            self.stream = try Stream.init(self.input, self.offset);
        }
    }
};

const Scan = struct {
    max_dictionary: u32,
    uncompressed_total: u64,
};

fn scanBlocks(cursor: *binary.ReadCursor, check: Check) Exception!Scan {
    var max_dictionary: u32 = 0;
    var uncompressed_total: u64 = 0;
    while (true) {
        if (cursor.remaining() == 0) return error.DataException;
        if (cursor.buffer[cursor.pos] == 0x00) break;
        const header = try BlockHeader.parse(cursor);
        max_dictionary = @max(
            max_dictionary,
            lzma2.dictionarySizeFromProperties(header.filters.lzma2Props()),
        );
        var decoded: u64 = 0;
        var scanned_for_span = false;
        const compressed = if (header.compressed_size) |size| size else blk: {
            const scanned = try lzma2.scan(cursor.remainingSlice(), std.math.maxInt(u64));
            decoded = scanned.decoded;
            scanned_for_span = true;
            break :blk scanned.consumed;
        };
        if (header.uncompressed_size) |size| {
            if (scanned_for_span and decoded != size) return error.IntegrityException;
            decoded = size;
        } else if (header.compressed_size != null) {
            if (compressed > cursor.remaining()) return error.DataException;
            const scanned = try lzma2.scan(cursor.remainingSlice()[0..compressed], std.math.maxInt(u64));
            if (scanned.consumed != compressed) return error.IntegrityException;
            decoded = scanned.decoded;
        }
        uncompressed_total = std.math.add(u64, uncompressed_total, decoded) catch {
            return error.ResourceException;
        };
        try cursor.advance(compressed);
        try skipZeroes(cursor, blockPadding(compressed));
        try cursor.advance(check.size());
    }
    return .{ .max_dictionary = max_dictionary, .uncompressed_total = uncompressed_total };
}

fn skipStreamPadding(input: []const u8, start: usize) Exception!usize {
    var offset = start;
    while (offset < input.len and input[offset] == 0x00) {
        if (input.len - offset < 4) return error.DataException;
        for (input[offset..][0..4]) |byte| if (byte != 0) return error.DataException;
        offset += 4;
    }
    return offset;
}

fn writeHashed(writer: *std.Io.Writer, crc: *checksum.Crc32, bytes: []const u8) Exception!void {
    try io.writeBytes(writer, bytes);
    crc.update(bytes);
}

fn uleb128(value: u64, buffer: *[10]u8) usize {
    var cursor = binary.WriteCursor.init(buffer);
    cursor.writeUleb128(value) catch unreachable;
    return cursor.written();
}
