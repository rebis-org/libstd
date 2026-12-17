const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const errors = @import("errors.zig");
const huffman = @import("huffman.zig");
const sequences = @import("sequences.zig");
const spec = @import("spec.zig");

const ReadCursor = binary.ReadCursor;
const DecodeError = errors.DecodeError;

pub const Parsed = struct {
    formatted: bool = false,
    id: u32 = 0,
    content: []const u8,
    repcodes: [3]u32 = spec.repeat_offsets_start,
    tables: sequences.Tables = .{},
    tree: huffman.Tree = undefined,
};

pub fn parse(dictionary: []const u8) DecodeError!Parsed {
    if (dictionary.len < 8 or std.mem.readInt(u32, dictionary[0..4], .little) != spec.dictionary_magic) {
        return .{ .content = dictionary };
    }
    var parsed = Parsed{ .formatted = true, .id = std.mem.readInt(u32, dictionary[4..8], .little), .content = &.{} };
    var cursor = ReadCursor.init(dictionary[8..]);
    try huffman.decode(&cursor, &parsed.tree);
    try sequences.prepare(&parsed.tables, &parsed.tables, false, .offset, .fse, &cursor);
    try sequences.prepare(&parsed.tables, &parsed.tables, false, .match, .fse, &cursor);
    try sequences.prepare(&parsed.tables, &parsed.tables, false, .literal, .fse, &cursor);
    const recent_1 = try cursor.readU32Le();
    const recent_2 = try cursor.readU32Le();
    const recent_3 = try cursor.readU32Le();
    parsed.content = cursor.remainingSlice();
    if (recent_1 == 0 or recent_2 == 0 or recent_3 == 0) return error.DataException;
    if (recent_1 > parsed.content.len or recent_2 > parsed.content.len or recent_3 > parsed.content.len) return error.DataException;
    parsed.repcodes = .{ recent_1, recent_2, recent_3 };
    return parsed;
}

pub fn content(dictionary: []const u8) DecodeError![]const u8 {
    return (try parse(dictionary)).content;
}

pub fn idFor(samples: []const []const u8, provider: checksum.Provider) u32 {
    var hasher = checksum.XxHash64.bind(provider, 0);
    for (samples) |sample| hasher.update(sample);
    const span: u64 = spec.dictionary_id_max - spec.dictionary_id_min;
    return spec.dictionary_id_min + @as(u32, @truncate(hasher.final({}) % span));
}

pub fn writeHeaderWithId(output: []u8, content_len: usize, id: u32) usize {
    std.mem.writeInt(u32, output[0..4], spec.dictionary_magic, .little);
    std.mem.writeInt(u32, output[4..8], id, .little);
    var position: usize = 8;
    output[position] = 128;
    output[position + 1] = 0x10;
    position += 2;
    const minimal_ncount = [2]u8{ 0xE0, 0x03 };
    for (0..3) |i| {
        output[position + 2 * i] = minimal_ncount[0];
        output[position + 1 + 2 * i] = minimal_ncount[1];
    }
    position += 6;
    const recent: [3]u32 = if (content_len >= 8) .{ 1, 4, 8 } else .{ 1, 1, 1 };
    for (recent) |offset| {
        std.mem.writeInt(u32, output[position..][0..4], offset, .little);
        position += 4;
    }
    return spec.dictionary_header_size + content_len;
}

pub fn writeHeader(samples: []const []const u8, output: []u8, content_len: usize, provider: checksum.Provider) usize {
    return writeHeaderWithId(output, content_len, idFor(samples, provider));
}
