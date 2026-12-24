const std = @import("std");

const binary = @import("substrate").binary;

const bits = @import("bits.zig");
const errors = @import("errors.zig");
const fse = @import("fse.zig");
const spec = @import("spec.zig");

const ReadCursor = binary.ReadCursor;
const DecodeError = errors.DecodeError;

pub const Sequence = struct {
    literal_length: u32,
    match_length: u32,
    offset_value: u32,
};

pub const Header = struct {
    count: usize,
    literal_mode: spec.SequenceMode,
    offset_mode: spec.SequenceMode,
    match_mode: spec.SequenceMode,
};

pub fn parseHeader(cursor: *ReadCursor) DecodeError!Header {
    const first = try cursor.readU8();
    if (first == 0) {
        return .{
            .count = 0,
            .literal_mode = .predefined,
            .offset_mode = .predefined,
            .match_mode = .predefined,
        };
    }
    var count: usize = 0;
    if (first < 128) {
        count = first;
    } else if (first < 255) {
        const second = try cursor.readU8();
        count = ((@as(usize, first) - 128) << 8) + second;
    } else {
        const second = try cursor.readU8();
        const third = try cursor.readU8();
        count = @as(usize, second) + (@as(usize, third) << 8) + 0x7F00;
    }
    const modes = try cursor.readU8();
    if ((modes & 0b11) != 0) return error.DataException;
    return .{
        .count = count,
        .match_mode = @fromBackingInt(@intCast((modes >> 2) & 0b11)),
        .offset_mode = @fromBackingInt(@intCast((modes >> 4) & 0b11)),
        .literal_mode = @fromBackingInt(@intCast((modes >> 6) & 0b11)),
    };
}

pub const Table = struct {
    entries: [512]fse.DecodeEntry = undefined,
    count: u16 = 0,
    log: u4 = 0,
    rle: bool = false,

    pub fn slice(self: *const Table) []const fse.DecodeEntry {
        return self.entries[0..self.count];
    }
};

pub const Tables = struct { literal: Table = .{}, match: Table = .{}, offset: Table = .{} };

fn tableOf(tables: *Tables, choice: spec.FseChoice) *Table {
    return switch (choice) {
        .literal => &tables.literal,
        .match => &tables.match,
        .offset => &tables.offset,
    };
}

fn tableOfConst(tables: *const Tables, choice: spec.FseChoice) *const Table {
    return switch (choice) {
        .literal => &tables.literal,
        .match => &tables.match,
        .offset => &tables.offset,
    };
}

pub fn prepare(tables: *Tables, previous: *const Tables, previous_valid: bool, choice: spec.FseChoice, mode: spec.SequenceMode, cursor: *ReadCursor) DecodeError!void {
    const table = tableOf(tables, choice);
    switch (mode) {
        .predefined => {
            const log = spec.defaultAccuracyLog(choice);
            const size = @as(usize, 1) << log;
            try fse.decodeTable(spec.defaultProbabilities(choice), table.entries[0..size], spec.kind(choice));
            table.count = @intCast(size);
            table.log = @intCast(log);
            table.rle = false;
        },
        .rle => {
            const symbol = try cursor.readU8();
            const fields = spec.fields(spec.kind(choice), symbol);
            table.entries[0] = .{ .baseline = 0, .bits = 0, .extra_bits = fields.extra, .base_value = fields.base };
            table.count = 1;
            table.log = 0;
            table.rle = true;
        },
        .fse => {
            const parsed = try fse.readCounts(cursor.remainingSlice(), spec.maxSymbols(choice), spec.maxLog(choice));
            try fse.decodeTable(parsed.norm[0..parsed.len], table.entries[0..parsed.table_size], spec.kind(choice));
            cursor.pos += parsed.consumed;
            table.count = @intCast(parsed.table_size);
            table.log = @intCast(parsed.log);
            table.rle = false;
        },
        .repeat => {
            if (!previous_valid) return error.DataException;
            table.* = tableOfConst(previous, choice).*;
        },
    }
}

pub fn save(previous: *Tables, tables: *const Tables) void {
    previous.* = tables.*;
}

pub fn headerSize(n: usize) usize {
    return if (n < 128) 2 else if (n < 0x7F00) 3 else 4;
}

fn writeHeader(out: []u8, n: usize, modes: u8) void {
    if (n < 128) {
        out[0] = @intCast(n);
        out[1] = modes;
    } else if (n < 0x7F00) {
        out[0] = @intCast(128 + (n >> 8));
        out[1] = @intCast(n & 0xff);
        out[2] = modes;
    } else {
        out[0] = 0xFF;
        out[1] = @intCast(n & 0xff);
        out[2] = @intCast(n >> 8);
        out[3] = modes;
    }
}

pub const Prev = struct {
    literal: [512]fse.EncodeEntry = undefined,
    match: [512]fse.EncodeEntry = undefined,
    offset: [256]fse.EncodeEntry = undefined,
    literal_log: u5 = 0,
    match_log: u5 = 0,
    offset_log: u5 = 0,
    literal_valid: bool = false,
    match_valid: bool = false,
    offset_valid: bool = false,
};

pub const build_scratch_bytes = spec.encoder_block_size_max * 10;

pub const BuildScratch = struct {
    symbols: []u8,
    lit_values: []u16,
    lit_counts: []u8,
    match_values: []u16,
    match_counts: []u8,
    offset_values: []u16,
    offset_counts: []u8,

    pub fn carve(bytes: []u8) BuildScratch {
        std.debug.assert(bytes.len >= build_scratch_bytes);
        const aligned: []align(2) u8 = @alignCast(bytes);
        const size = spec.encoder_block_size_max;
        return .{
            .symbols = aligned[0..size],
            .lit_values = std.mem.bytesAsSlice(u16, aligned[size..][0 .. 2 * size]),
            .lit_counts = aligned[3 * size ..][0..size],
            .match_values = std.mem.bytesAsSlice(u16, aligned[4 * size ..][0 .. 2 * size]),
            .match_counts = aligned[6 * size ..][0..size],
            .offset_values = std.mem.bytesAsSlice(u16, aligned[7 * size ..][0 .. 2 * size]),
            .offset_counts = aligned[9 * size ..][0..size],
        };
    }
};

const Plan = struct {
    kind: spec.SequenceMode = .predefined,
    valid: bool = true,
    rle_symbol: u8 = 0,
    log: u5 = 0,
    table: []const fse.EncodeEntry = &.{},
    values: []u16 = &.{},
    counts: []u8 = &.{},
    initial: usize = 0,
    ncount: []const u8 = &.{},
};

fn planMode(n: usize, symbols: []const u8, freq: *const [256]u32, symbol_count: usize, max_log: u5, default_table: []const fse.EncodeEntry, previous: ?[]const fse.EncodeEntry, previous_log: u5, values: []u16, counts: []u8, table_buffer: []fse.EncodeEntry, ncount_buffer: []u8, entropy: u32) Plan {
    var distinct: usize = 0;
    for (freq[0..symbol_count]) |f| {
        if (f > 0) distinct += 1;
    }
    if (distinct == 1) {
        for (0..symbol_count) |i| {
            if (freq[i] > 0) return .{ .kind = .rle, .rle_symbol = @intCast(i) };
        }
    }
    var best = Plan{ .valid = false };
    var best_bits: u64 = std.math.maxInt(u64);
    if (previous) |table| {
        if (fse.estimateBits(table, freq, symbol_count, previous_log)) |estimate| {
            best = .{ .kind = .repeat, .log = previous_log, .table = table };
            best_bits = estimate;
        }
    }
    if (entropy == 1 and best.valid and n < 32) {
        var initial: usize = undefined;
        var total: u64 = undefined;
        if (fse.evaluate(best.table, symbols, n, values, counts, &initial, &total)) {
            best.values = values;
            best.counts = counts;
            best.initial = initial;
            return best;
        }
        return .{ .kind = .predefined, .valid = false, .log = 5 };
    }
    const default_log: u5 = @intCast(std.math.log2_int(usize, default_table.len));
    const default_bits = fse.estimateBits(default_table, freq, symbol_count, default_log);
    if (default_bits != null and default_bits.? < best_bits) {
        best = .{ .kind = .predefined, .log = default_log, .table = default_table };
        best_bits = default_bits.?;
    }
    var start_log: u5 = 5;
    if (n > 2) {
        const high_bit = std.math.log2_int(usize, n - 1);
        start_log = @intCast(@min(@as(usize, max_log), @max(5, high_bit -| 2)));
    }
    var normalized: [256]i16 = undefined;
    if (fse.normalize(freq, symbol_count, max_log, start_log, &normalized)) |norm| {
        const size = @as(usize, 1) << norm.log;
        if (size <= table_buffer.len) candidate: {
            fse.encodeTable(normalized[0..norm.count], table_buffer[0..size]) catch break :candidate;
            if (fse.estimateBits(table_buffer[0..size], freq, symbol_count, norm.log)) |estimate| {
                if (fse.writeCounts(ncount_buffer, normalized[0..norm.count], norm.log)) |ncount| {
                    const total = estimate + @as(u64, ncount.len) * 8;
                    if (total < best_bits) {
                        best = .{ .kind = .fse, .log = norm.log, .table = table_buffer[0..size], .ncount = ncount_buffer[0..ncount.len] };
                        best_bits = total;
                    }
                }
            }
        }
    }
    if (!best.valid) return best;
    var initial: usize = undefined;
    var total: u64 = 0;
    if (!fse.evaluate(best.table, symbols, n, values, counts, &initial, &total)) return .{ .kind = .predefined, .valid = false, .log = default_log };
    best.values = values;
    best.counts = counts;
    best.initial = initial;
    return best;
}

pub fn build(seqs: []const Sequence, literal_table: []const fse.EncodeEntry, match_table: []const fse.EncodeEntry, offset_table: []const fse.EncodeEntry, previous: *Prev, entropy: u32, scratch: BuildScratch, out: []u8, section: *[]const u8) bool {
    const n = seqs.len;
    if (n == 0) {
        if (out.len < 1) return false;
        out[0] = 0;
        section.* = out[0..1];
        return true;
    }
    if (n > scratch.symbols.len) return false;
    var lit_freq: [256]u32 = @splat(0);
    var match_freq: [256]u32 = @splat(0);
    var offset_freq: [256]u32 = @splat(0);
    for (seqs) |sequence| {
        lit_freq[spec.literalLength(sequence.literal_length).code] += 1;
        match_freq[spec.matchLength(sequence.match_length).code] += 1;
        offset_freq[spec.offsetValue(sequence.offset_value).code] += 1;
    }
    const symbols = scratch.symbols;
    const lit_values = scratch.lit_values;
    const lit_counts = scratch.lit_counts;
    const match_values = scratch.match_values;
    const match_counts = scratch.match_counts;
    const offset_values = scratch.offset_values;
    const offset_counts = scratch.offset_counts;
    var lit_table_buffer: [512]fse.EncodeEntry = undefined;
    var match_table_buffer: [512]fse.EncodeEntry = undefined;
    var offset_table_buffer: [256]fse.EncodeEntry = undefined;
    var lit_ncount: [256]u8 = undefined;
    var match_ncount: [256]u8 = undefined;
    var offset_ncount: [256]u8 = undefined;

    for (seqs, 0..) |sequence, i| symbols[i] = spec.literalLength(sequence.literal_length).code;
    const lit_plan = planMode(n, symbols, &lit_freq, spec.maxSymbols(.literal), spec.maxLog(.literal), literal_table, if (previous.literal_valid) previous.literal[0 .. @as(usize, 1) << previous.literal_log] else null, previous.literal_log, lit_values, lit_counts, &lit_table_buffer, &lit_ncount, entropy);
    for (seqs, 0..) |sequence, i| symbols[i] = spec.matchLength(sequence.match_length).code;
    const match_plan = planMode(n, symbols, &match_freq, spec.maxSymbols(.match), spec.maxLog(.match), match_table, if (previous.match_valid) previous.match[0 .. @as(usize, 1) << previous.match_log] else null, previous.match_log, match_values, match_counts, &match_table_buffer, &match_ncount, entropy);
    for (seqs, 0..) |sequence, i| symbols[i] = spec.offsetValue(sequence.offset_value).code;
    const offset_plan = planMode(n, symbols, &offset_freq, spec.maxSymbols(.offset), spec.maxLog(.offset), offset_table, if (previous.offset_valid) previous.offset[0 .. @as(usize, 1) << previous.offset_log] else null, previous.offset_log, offset_values, offset_counts, &offset_table_buffer, &offset_ncount, entropy);
    if (!lit_plan.valid or !match_plan.valid or !offset_plan.valid) return false;
    previous.literal_valid = lit_plan.kind != .rle;
    previous.match_valid = match_plan.kind != .rle;
    previous.offset_valid = offset_plan.kind != .rle;
    if (previous.literal_valid and lit_plan.kind != .repeat) {
        @memcpy(previous.literal[0..lit_plan.table.len], lit_plan.table);
        previous.literal_log = lit_plan.log;
    }
    if (previous.match_valid and match_plan.kind != .repeat) {
        @memcpy(previous.match[0..match_plan.table.len], match_plan.table);
        previous.match_log = match_plan.log;
    }
    if (previous.offset_valid and offset_plan.kind != .repeat) {
        @memcpy(previous.offset[0..offset_plan.table.len], offset_plan.table);
        previous.offset_log = offset_plan.log;
    }

    const header_len = headerSize(n);
    const modes: u8 = (@as(u8, @backingInt(lit_plan.kind)) << 6) | (@as(u8, @backingInt(offset_plan.kind)) << 4) | (@as(u8, @backingInt(match_plan.kind)) << 2);
    writeHeader(out[0..header_len], n, modes);
    var tables_len: usize = 0;
    for ([_]*const Plan{ &lit_plan, &offset_plan, &match_plan }) |plan| {
        switch (plan.kind) {
            .fse => {
                @memcpy(out[header_len + tables_len ..][0..plan.ncount.len], plan.ncount);
                tables_len += plan.ncount.len;
            },
            .rle => {
                out[header_len + tables_len] = plan.rle_symbol;
                tables_len += 1;
            },
            .predefined, .repeat => {},
        }
    }
    var writer = bits.Backward.init(out[header_len + tables_len ..]);
    var j = n;
    while (j > 0) {
        j -= 1;
        if (j + 1 < n) {
            if (offset_plan.kind != .rle) writer.write(offset_values[j], @intCast(offset_counts[j])) catch return false;
            if (match_plan.kind != .rle) writer.write(match_values[j], @intCast(match_counts[j])) catch return false;
            if (lit_plan.kind != .rle) writer.write(lit_values[j], @intCast(lit_counts[j])) catch return false;
        }
        const lit_code = spec.literalLength(seqs[j].literal_length);
        const match_code = spec.matchLength(seqs[j].match_length);
        const offset_code = spec.offsetValue(seqs[j].offset_value);
        writer.write(lit_code.extra, lit_code.bits) catch return false;
        writer.write(match_code.extra, match_code.bits) catch return false;
        writer.write(offset_code.extra, offset_code.bits) catch return false;
    }
    if (match_plan.kind != .rle) writer.write(match_plan.initial, match_plan.log) catch return false;
    if (offset_plan.kind != .rle) writer.write(offset_plan.initial, offset_plan.log) catch return false;
    if (lit_plan.kind != .rle) writer.write(lit_plan.initial, lit_plan.log) catch return false;
    const bitstream = writer.finish() catch return false;
    section.* = out[0 .. header_len + tables_len + bitstream.len];
    return true;
}
