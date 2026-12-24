const std = @import("std");

const binary = @import("substrate").binary;
const kernels = @import("substrate").kernels;

const bits = @import("bits.zig");
const bytes = @import("bytes.zig");
const errors = @import("errors.zig");
const fse = @import("fse.zig");
const huffman = @import("huffman.zig");
const literals = @import("literals.zig");
const reps = @import("reps.zig");
const sequences = @import("sequences.zig");
const spec = @import("spec.zig");
const window_mod = @import("window.zig");

const ReadCursor = binary.ReadCursor;
const DecodeError = errors.DecodeError;
const EncodeError = errors.EncodeError;

pub const Header = struct {
    last: bool,
    type: spec.BlockType,
    size: usize,
};

pub fn readHeader(reader: *std.Io.Reader) DecodeError!Header {
    var storage: [3]u8 = undefined;
    try bytes.readExact(reader, &storage);
    const value = @as(u24, storage[0]) | (@as(u24, storage[1]) << 8) | (@as(u24, storage[2]) << 16);
    const header: Header = .{
        .last = (value & 1) != 0,
        .type = @fromBackingInt(@intCast((value >> 1) & 0b11)),
        .size = value >> 3,
    };
    if (header.size > spec.block_size_max) return error.UnsupportedException;
    if (header.type == .reserved) return error.DataException;
    return header;
}

pub fn skipPayload(reader: *std.Io.Reader, header: Header) DecodeError!void {
    switch (header.type) {
        .raw, .compressed => try bytes.skip(reader, header.size),
        .rle => try bytes.skip(reader, 1),
        .reserved => return error.DataException,
    }
}

pub fn writeHeader(writer: *std.Io.Writer, block_type: spec.BlockType, size: usize, is_last: bool) EncodeError!void {
    const last: u24 = if (is_last) 1 else 0;
    const type_bits: u24 = @backingInt(block_type);
    const value: u24 = last | (type_bits << 1) | (@as(u24, @intCast(size)) << 3);
    const storage = [3]u8{ @truncate(value), @truncate(value >> 8), @truncate(value >> 16) };
    try bytes.writeAll(writer, &storage);
}

pub const State = struct {
    tables: sequences.Tables = .{},
    previous: sequences.Tables = .{},
    previous_valid: bool = false,
    tree: ?huffman.Tree = null,
    reps: [3]u32 = spec.repeat_offsets_start,

    pub fn reset(self: *State) void {
        self.reps = spec.repeat_offsets_start;
        self.tree = null;
        self.previous_valid = false;
    }

    pub fn adoptEntropy(self: *State, tables: sequences.Tables, tree: huffman.Tree, repeat_offsets: [3]u32) void {
        self.tables = tables;
        self.previous = tables;
        self.previous_valid = true;
        self.tree = tree;
        self.reps = repeat_offsets;
    }
};

const LiteralSource = struct {
    section: literals.Section,
    cursor: literals.Cursor = undefined,
    has_cursor: bool = false,
    written: usize = 0,

    fn init(section: literals.Section) DecodeError!LiteralSource {
        var self = LiteralSource{ .section = section };
        if (section.split() != null) {
            self.cursor = try literals.Cursor.init(section);
            self.has_cursor = true;
        }
        return self;
    }

    fn copy(self: *LiteralSource, target: *window_mod.Window, produced: usize, tree: ?*const huffman.Tree, length: usize) DecodeError!void {
        if (self.written + length > self.section.size()) return error.DataException;
        const dest = try target.reserve(produced, length);
        switch (self.section) {
            .raw => |raw| {
                const data = raw.data[self.written..][0..length];
                if (comptime kernels.vector_match_copy) {
                    if (length > 512) @memcpy(dest, data) else kernels.copyShort16(dest, data);
                } else {
                    @memcpy(dest, data);
                }
            },
            .rle => |rle| {
                if (comptime kernels.vector_match_copy) kernels.splatShort(dest, rle.byte) else @memset(dest, rle.byte);
            },
            .compressed, .treeless => try self.cursor.read(tree orelse return error.DataException, dest),
        }
        self.written += length;
    }

    fn finished(self: *const LiteralSource) bool {
        if (self.written != self.section.size()) return false;
        return !self.has_cursor or self.cursor.finished();
    }
};

pub fn decodeCompressed(body: []const u8, state: *State, target: *window_mod.Window) DecodeError!usize {
    var cursor = ReadCursor.init(body);
    const section = try literals.parse(&cursor, &state.tree);
    const header = try sequences.parseHeader(&cursor);
    if (header.count > 0) {
        try sequences.prepare(&state.tables, &state.previous, state.previous_valid, .literal, header.literal_mode, &cursor);
        try sequences.prepare(&state.tables, &state.previous, state.previous_valid, .offset, header.offset_mode, &cursor);
        try sequences.prepare(&state.tables, &state.previous, state.previous_valid, .match, header.match_mode, &cursor);
    }
    var sequence_bits = try bits.Reader.init(body[cursor.pos..]);
    var source = try LiteralSource.init(section);
    const tree: ?*const huffman.Tree = if (state.tree != null) &state.tree.? else null;
    var literal_state: u16 = 0;
    var offset_state: u16 = 0;
    var match_state: u16 = 0;
    if (header.count > 0) {
        literal_state = @intCast(try sequence_bits.read(state.tables.literal.log));
        offset_state = @intCast(try sequence_bits.read(state.tables.offset.log));
        match_state = @intCast(try sequence_bits.read(state.tables.match.log));
    }

    var held = state.reps;
    var decoded: usize = 0;
    for (0..header.count) |sequence_index| {
        const last_sequence = sequence_index + 1 == header.count;
        const offset_entry = state.tables.offset.slice()[offset_state];
        const match_entry = state.tables.match.slice()[match_state];
        const literal_entry = state.tables.literal.slice()[literal_state];
        if (offset_entry.extra_bits == spec.invalid_extra or match_entry.extra_bits == spec.invalid_extra or literal_entry.extra_bits == spec.invalid_extra) return error.DataException;

        const offset_extra: u32 = @intCast(try sequence_bits.read(@intCast(offset_entry.extra_bits)));
        const offset_value = offset_entry.base_value + offset_extra;
        const match_extra: u32 = @intCast(try sequence_bits.read(@intCast(match_entry.extra_bits)));
        const match_length = match_entry.base_value + match_extra;
        const literal_extra: u32 = @intCast(try sequence_bits.read(@intCast(literal_entry.extra_bits)));
        const literal_length = literal_entry.base_value + literal_extra;

        const offset = reps.apply(offset_value, literal_length, &held);
        if (offset == 0) return error.DataException;
        target.prefetchMatch(decoded, offset);
        if (literal_length > 0) {
            if (decoded + literal_length > spec.block_size_max) return error.DataException;
            try source.copy(target, decoded, tree, literal_length);
            decoded += literal_length;
        }
        if (match_length > 0) {
            if (decoded + match_length > spec.block_size_max) return error.DataException;
            try target.copyMatch(decoded, offset, match_length);
            decoded += match_length;
        }

        if (!last_sequence) {
            const literal_next: u16 = @intCast(try sequence_bits.read(@intCast(literal_entry.bits)));
            literal_state = literal_entry.baseline + literal_next;
            const match_next: u16 = @intCast(try sequence_bits.read(@intCast(match_entry.bits)));
            match_state = match_entry.baseline + match_next;
            const offset_next: u16 = @intCast(try sequence_bits.read(@intCast(offset_entry.bits)));
            offset_state = offset_entry.baseline + offset_next;
        }
    }
    state.reps = held;

    if (source.written < section.size()) {
        const remaining = section.size() - source.written;
        if (decoded + remaining > spec.block_size_max) return error.DataException;
        try source.copy(target, decoded, tree, remaining);
        decoded += remaining;
    }
    if (!source.finished()) return error.DataException;
    if (sequence_bits.remaining() != 0) return error.DataException;
    if (header.count > 0) {
        sequences.save(&state.previous, &state.tables);
        state.previous_valid = true;
    }
    return decoded;
}

pub fn storeOnly(writer: *std.Io.Writer, src: []const u8, is_last: bool) EncodeError!bool {
    if (src.len == 0) {
        try writeHeader(writer, .raw, 0, is_last);
        return true;
    }
    const first = src[0];
    for (src) |byte| {
        if (byte != first) return false;
    }
    try writeHeader(writer, .rle, src.len, is_last);
    try bytes.writeByte(writer, first);
    return true;
}

pub const DefaultTables = struct {
    literal: [64]fse.EncodeEntry,
    match: [64]fse.EncodeEntry,
    offset: [32]fse.EncodeEntry,
};

pub fn buildDefaultTables() error{DataException}!DefaultTables {
    var tables: DefaultTables = undefined;
    try fse.encodeTable(spec.defaultProbabilities(.literal), &tables.literal);
    try fse.encodeTable(spec.defaultProbabilities(.match), &tables.match);
    try fse.encodeTable(spec.defaultProbabilities(.offset), &tables.offset);
    return tables;
}

pub const Sections = struct {
    literal: []u8,
    raw_literal: []u8,
    sequence: []u8,
    sequence_scratch: sequences.BuildScratch,
};

pub fn emit(writer: *std.Io.Writer, src: []const u8, literal_data: []const u8, sequence_data: []const sequences.Sequence, literal_freq: *[256]u32, tables: *const DefaultTables, previous: *sequences.Prev, entropy: u32, is_last: bool, sections: Sections) EncodeError!void {
    const raw_size = 3 + src.len;
    var literal_section: []const u8 = undefined;
    var sequence_section: []const u8 = undefined;
    const literal_ok = literals.build(literal_data, literal_freq, sections.literal, sections.raw_literal, &literal_section);
    const saved = previous.*;
    const sequence_ok = sequences.build(sequence_data, &tables.literal, &tables.match, &tables.offset, previous, entropy, sections.sequence_scratch, sections.sequence, &sequence_section);
    const compressed_size = if (literal_ok and sequence_ok) 3 + literal_section.len + sequence_section.len else raw_size;
    const compressed_wins = literal_ok and sequence_ok and compressed_size < raw_size;
    if (!compressed_wins) previous.* = saved;
    if (compressed_wins) {
        try writeHeader(writer, .compressed, literal_section.len + sequence_section.len, is_last);
        try bytes.writeAll(writer, literal_section);
        try bytes.writeAll(writer, sequence_section);
    } else {
        try writeHeader(writer, .raw, src.len, is_last);
        try bytes.writeAll(writer, src);
    }
}
