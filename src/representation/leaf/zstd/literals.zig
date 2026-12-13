const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bits = @import("bits.zig");
const errors = @import("errors.zig");
const huffman = @import("huffman.zig");
const spec = @import("spec.zig");

const ReadCursor = binary.ReadCursor;
const DecodeError = errors.DecodeError;

pub const Streams = union(enum) {
    one: []const u8,
    four: [4][]const u8,
};

pub const Split = struct { streams: Streams, regenerated: usize };

pub const Section = union(enum) {
    raw: struct { data: []const u8 },
    rle: struct { byte: u8, size: usize },
    compressed: Split,
    treeless: Split,

    pub fn size(self: Section) usize {
        return switch (self) {
            .raw => |value| value.data.len,
            .rle => |value| value.size,
            .compressed, .treeless => |value| value.regenerated,
        };
    }

    pub fn split(self: Section) ?Streams {
        return switch (self) {
            .compressed, .treeless => |value| value.streams,
            .raw, .rle => null,
        };
    }
};

fn streamsOf(size_format: u2, data: []const u8) DecodeError!Streams {
    if (size_format == 0) return .{ .one = data };
    if (data.len < 6) return error.DataException;
    const first = std.mem.readInt(u16, data[0..2], .little);
    const second = std.mem.readInt(u16, data[2..4], .little);
    const third = std.mem.readInt(u16, data[4..6], .little);
    const start1: usize = 6;
    const start2 = start1 + first;
    const start3 = start2 + second;
    const start4 = start3 + third;
    if (data.len < start4) return error.DataException;
    return .{ .four = .{
        data[start1..start2],
        data[start2..start3],
        data[start3..start4],
        data[start4..],
    } };
}

pub fn parse(cursor: *ReadCursor, tree: *?huffman.Tree) DecodeError!Section {
    const header = try cursor.readU8();
    const block_type: spec.LiteralType = @fromBackingInt(@intCast(header & 0b11));
    const size_format: u2 = @intCast((header >> 2) & 0b11);
    var regenerated: usize = 0;
    var compressed_size: ?usize = null;
    switch (block_type) {
        .raw, .rle => {
            switch (size_format) {
                0, 2 => regenerated = header >> 3,
                1 => {
                    const next = try cursor.readU8();
                    regenerated = (header >> 4) + (@as(usize, next) << 4);
                },
                3 => {
                    const next = try cursor.readU8();
                    const high = try cursor.readU8();
                    regenerated = (header >> 4) + (@as(usize, next) << 4) + (@as(usize, high) << 12);
                },
            }
        },
        .compressed, .treeless => {
            const second = try cursor.readU8();
            const third = try cursor.readU8();
            switch (size_format) {
                0, 1 => {
                    regenerated = (header >> 4) + ((@as(usize, second) & 0b00111111) << 4);
                    compressed_size = ((second & 0b11000000) >> 6) + (@as(usize, third) << 2);
                },
                2 => {
                    const fourth = try cursor.readU8();
                    regenerated = (header >> 4) + (@as(usize, second) << 4) + ((@as(usize, third) & 0b00000011) << 12);
                    compressed_size = ((third & 0b11111100) >> 2) + (@as(usize, fourth) << 6);
                },
                3 => {
                    const fourth = try cursor.readU8();
                    const fifth = try cursor.readU8();
                    regenerated = (header >> 4) + (@as(usize, second) << 4) + ((@as(usize, third) & 0b00111111) << 12);
                    compressed_size = ((third & 0b11000000) >> 6) + (@as(usize, fourth) << 2) + (@as(usize, fifth) << 10);
                },
            }
        },
    }
    switch (block_type) {
        .raw => return .{ .raw = .{ .data = try cursor.readSlice(regenerated) } },
        .rle => return .{ .rle = .{ .byte = try cursor.readU8(), .size = regenerated } },
        .compressed, .treeless => {
            if (block_type == .treeless and tree.* == null) return error.DataException;
            const tree_size = if (block_type == .compressed) blk: {
                if (tree.* == null) tree.* = huffman.Tree{};
                const before = cursor.pos;
                try huffman.decode(cursor, &tree.*.?);
                break :blk cursor.pos - before;
            } else 0;
            const compressed = compressed_size.?;
            if (tree_size > compressed) return error.DataException;
            const data = try cursor.readSlice(compressed - tree_size);
            const streams = try streamsOf(size_format, data);
            return switch (block_type) {
                .compressed => .{ .compressed = .{ .streams = streams, .regenerated = regenerated } },
                else => .{ .treeless = .{ .streams = streams, .regenerated = regenerated } },
            };
        },
    }
}

pub const Cursor = struct {
    streams: [4][]const u8,
    count: u8,
    segment: usize,
    total: usize,
    produced: usize = 0,
    index: u8 = 0,
    reader: bits.Reader,

    pub fn init(section: Section) error{DataException}!Cursor {
        const split = section.split() orelse return error.DataException;
        var streams: [4][]const u8 = undefined;
        var count: u8 = 0;
        switch (split) {
            .one => |data| {
                streams[0] = data;
                count = 1;
            },
            .four => |list| {
                streams = list;
                count = 4;
            },
        }
        const total = section.size();
        return .{
            .streams = streams,
            .count = count,
            .segment = (total + 3) / 4,
            .total = total,
            .reader = try bits.Reader.init(streams[0]),
        };
    }

    fn limit(self: *const Cursor) usize {
        const boundary = self.segment * (@as(usize, self.index) + 1);
        return if (self.index + 1 >= self.count) self.total else @min(boundary, self.total);
    }

    pub fn read(self: *Cursor, tree: *const huffman.Tree, dest: []u8) error{DataException}!void {
        var emitted: usize = 0;
        while (emitted < dest.len) {
            if (self.produced >= self.total) return error.DataException;
            if (self.produced == self.limit()) {
                if (self.reader.remaining() != 0) return error.DataException;
                self.index += 1;
                self.reader = try bits.Reader.init(self.streams[self.index]);
            }
            if (self.reader.valid() < tree.max_bits) self.reader.refill();
            const available: u4 = @intCast(@min(self.reader.valid(), tree.max_bits));
            if (available == 0) return error.DataException;
            const index: u16 = @intCast(self.reader.peek(available));
            const entry = tree.lookup_two[index << @intCast(tree.max_bits - available)];
            const first: u8 = @intCast((entry >> 16) & 0x1F);
            const second: u8 = @intCast((entry >> 21) & 0x1F);
            if (first == 0 or first > available) return error.DataException;
            const room = self.limit() - self.produced;
            if (second != 0 and first + second <= available and room >= 2 and emitted + 2 <= dest.len) {
                std.mem.writeInt(u16, dest[emitted..][0..2], @truncate(entry), .little);
                self.reader.skip(first + second);
                emitted += 2;
                self.produced += 2;
            } else {
                dest[emitted] = @truncate(entry);
                self.reader.skip(first);
                emitted += 1;
                self.produced += 1;
            }
        }
    }

    pub fn finished(self: *const Cursor) bool {
        if (self.produced != self.total) return false;
        if (self.reader.remaining() != 0) return false;
        var index = self.index;
        while (index + 1 < self.count) {
            index += 1;
            const rest = bits.Reader.init(self.streams[index]) catch return false;
            if (rest.remaining() != 0) return false;
        }
        return true;
    }
};

fn rawHeaderSize(size: usize) usize {
    return if (size <= 31) 1 else if (size <= 4095) 2 else 3;
}

fn writeRawHeader(out: []u8, size: usize) void {
    if (size <= 31) {
        out[0] = @intCast(size << 3);
    } else if (size <= 4095) {
        out[0] = @intCast(((size & 0b1111) << 4) | 0b0100);
        out[1] = @intCast(size >> 4);
    } else {
        out[0] = @intCast(((size & 0b1111) << 4) | 0b1100);
        out[1] = @intCast((size >> 4) & 0xFF);
        out[2] = @intCast((size >> 12) & 0xFF);
    }
}

fn writeRleHeader(out: []u8, size: usize) void {
    if (size <= 31) {
        out[0] = @intCast((size << 3) | 0b01);
    } else if (size <= 4095) {
        out[0] = @intCast(((size & 0b1111) << 4) | 0b0101);
        out[1] = @intCast(size >> 4);
    } else {
        out[0] = @intCast(((size & 0b1111) << 4) | 0b1101);
        out[1] = @intCast((size >> 4) & 0xFF);
        out[2] = @intCast((size >> 12) & 0xFF);
    }
}

fn writeCompressedHeader(out: []u8, regenerated: usize, compressed: usize) void {
    if (out.len == 3) {
        out[0] = @intCast(((regenerated & 0b1111) << 4) | 0b0010);
        out[1] = @intCast(((regenerated >> 4) & 0b00111111) | ((compressed & 0b11) << 6));
        out[2] = @intCast(compressed >> 2);
    } else if (out.len == 4) {
        out[0] = @intCast(((regenerated & 0b1111) << 4) | 0b1010);
        out[1] = @intCast((regenerated >> 4) & 0xFF);
        out[2] = @intCast(((regenerated >> 12) & 0b11) | ((compressed & 0b111111) << 2));
        out[3] = @intCast(compressed >> 6);
    } else {
        out[0] = @intCast(((regenerated & 0b1111) << 4) | 0b1110);
        out[1] = @intCast((regenerated >> 4) & 0xFF);
        out[2] = @intCast(((regenerated >> 12) & 0b111111) | ((compressed & 0b11) << 6));
        out[3] = @intCast((compressed >> 2) & 0xFF);
        out[4] = @intCast(compressed >> 10);
    }
}

fn buildRaw(data: []const u8, out: []u8, section: *[]const u8) bool {
    if (data.len == 0) {
        if (out.len < 1) return false;
        out[0] = 0;
        section.* = out[0..1];
        return true;
    }
    const header = rawHeaderSize(data.len);
    if (out.len < header + data.len) return false;
    writeRawHeader(out[0..header], data.len);
    @memcpy(out[header..][0..data.len], data);
    section.* = out[0 .. header + data.len];
    return true;
}

fn buildCompressed(data: []const u8, freq: *[256]u32, out: []u8, section: *[]const u8) bool {
    const count = data.len;
    var lengths: [256]u8 = undefined;
    @import("../../../common/primitive/huffman.zig").limitedLengths(freq, &lengths, 11);
    var max_symbol: usize = 0;
    for (0..256) |i| {
        if (freq[i] > 0) max_symbol = i;
    }
    const symbol_count = max_symbol + 1;
    var max_bits: u4 = 0;
    for (lengths[0..symbol_count]) |len| {
        if (len > max_bits) max_bits = @intCast(len);
    }
    var weights: [256]u4 = undefined;
    for (0..symbol_count) |i| {
        weights[i] = if (lengths[i] == 0) 0 else @intCast(max_bits + 1 - lengths[i]);
    }
    const implied = huffman.implied(weights[0..max_symbol]) catch return false;
    if (weights[max_symbol] != implied.last) return false;
    weights[max_symbol] = implied.last;
    const assigned = huffman.codes(weights[0..symbol_count], symbol_count) catch return false;

    var tree_buffer: [256]u8 = undefined;
    const tree = huffman.writeTree(weights[0..symbol_count], &tree_buffer) orelse return false;
    const tree_size = tree.len;
    if (count < 1024) {
        if (out.len < 3 + tree_size + (count + 7) / 8) return false;
        var writer = bits.Forward.init(out[3 + tree_size ..]);
        for (data) |byte| {
            const code = assigned.codes[byte];
            writer.write(code.prefix, code.bits) catch return false;
        }
        const stream = writer.finish() catch return false;
        const compressed = tree_size + stream.len;
        if (compressed > 1023) return false;
        if (3 + tree_size + stream.len > out.len) return false;
        writeCompressedHeader(out[0..3], count, compressed);
        @memcpy(out[3..][0..tree_size], tree);
        section.* = out[0 .. 3 + tree_size + stream.len];
        return true;
    }
    const size_format: u2 = if (count < 16384) 2 else 3;
    const header_len: usize = if (size_format == 2) 4 else 5;
    const sizes_offset = header_len + tree_size;
    const streams_offset = sizes_offset + 6;
    if (out.len < streams_offset) return false;
    var stream_pos = streams_offset;
    var stream_sizes: [4]usize = undefined;
    const segment = (count + 3) / 4;
    for (0..3) |k| {
        const start = segment * k;
        const end = segment * (k + 1);
        var writer = bits.Forward.init(out[stream_pos..]);
        for (data[start..end]) |byte| {
            const code = assigned.codes[byte];
            writer.write(code.prefix, code.bits) catch return false;
        }
        const stream = writer.finish() catch return false;
        stream_sizes[k] = stream.len;
        stream_pos += stream.len;
    }
    {
        var writer = bits.Forward.init(out[stream_pos..]);
        for (data[segment * 3 ..]) |byte| {
            const code = assigned.codes[byte];
            writer.write(code.prefix, code.bits) catch return false;
        }
        const stream = writer.finish() catch return false;
        stream_sizes[3] = stream.len;
        stream_pos += stream.len;
    }
    const compressed = tree_size + 6 + (stream_pos - streams_offset);
    const max_compressed: usize = if (size_format == 2) 16383 else 262143;
    if (compressed > max_compressed or stream_sizes[0] > 0xFFFF or stream_sizes[1] > 0xFFFF or stream_sizes[2] > 0xFFFF) return false;
    if (stream_pos > out.len) return false;
    writeCompressedHeader(out[0..header_len], count, compressed);
    @memcpy(out[header_len..][0..tree_size], tree);
    std.mem.writeInt(u16, out[sizes_offset..][0..2], @intCast(stream_sizes[0]), .little);
    std.mem.writeInt(u16, out[sizes_offset + 2 ..][0..2], @intCast(stream_sizes[1]), .little);
    std.mem.writeInt(u16, out[sizes_offset + 4 ..][0..2], @intCast(stream_sizes[2]), .little);
    section.* = out[0..stream_pos];
    return true;
}

pub fn build(data: []const u8, freq: *[256]u32, compressed_out: []u8, raw_out: []u8, section: *[]const u8) bool {
    if (data.len == 0) {
        if (compressed_out.len < 1) return false;
        compressed_out[0] = 0;
        section.* = compressed_out[0..1];
        return true;
    }
    const first = data[0];
    var is_all_same = true;
    for (data) |byte| {
        if (byte != first) {
            is_all_same = false;
            break;
        }
    }
    if (is_all_same) {
        const header = rawHeaderSize(data.len);
        if (compressed_out.len < header + 1) return false;
        writeRleHeader(compressed_out[0..header], data.len);
        compressed_out[header] = first;
        section.* = compressed_out[0 .. header + 1];
        return true;
    }
    var compressed_section: []const u8 = undefined;
    const compressed_ok = buildCompressed(data, freq, compressed_out, &compressed_section);
    if (!compressed_ok or compressed_section.len >= data.len + 1) {
        var raw_section: []const u8 = undefined;
        if (buildRaw(data, raw_out, &raw_section)) {
            if (!compressed_ok or raw_section.len <= compressed_section.len) {
                section.* = raw_section;
                return true;
            }
        }
    }
    if (compressed_ok) {
        section.* = compressed_section;
        return true;
    }
    return false;
}
