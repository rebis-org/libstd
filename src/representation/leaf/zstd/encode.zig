const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const tee = @import("../../../common/primitive/tee.zig");
const blocks = @import("blocks.zig");
const bytes = @import("bytes.zig");
const dictionary = @import("dictionary.zig");
const errors = @import("errors.zig");
const frame = @import("frame.zig");
const match = @import("match.zig");
const options_mod = @import("options.zig");
const parse = @import("parse.zig");
const sequences = @import("sequences.zig");
const spec = @import("spec.zig");
const workspace = @import("workspace.zig");

const EncodeError = errors.EncodeError;
const Options = options_mod.Options;

pub fn bound(input_len: usize, options: Options) usize {
    const frame_cap = @max(@min(@as(usize, spec.windowFloor(options.window_size)), spec.encoder_frame_size_max), 1);
    const frames = input_len / frame_cap + 1;
    return input_len +| 3 *| (input_len / spec.encoder_block_size_max + frames) +| 18 *| frames +| 8;
}

pub const EncodePlan = struct {
    dictionary_content_len: usize,
    frame_cap: usize,
    history_len: usize,
    workspace_u32_count: usize,
};

fn frameCapForHistory(history_len: usize, dictionary_content_len: usize, options: Options) usize {
    const window = spec.windowFloor(options.window_size);
    return if (options_mod.usesFixedTables(options))
        @min(history_len - dictionary_content_len - spec.block_size_max, spec.encoder_frame_size_max)
    else
        @min(@as(usize, window), spec.encoder_frame_size_max);
}

fn planForContent(dictionary_content_len: usize, input_len: usize, options: Options) EncodePlan {
    const window = spec.windowFloor(options.window_size);
    const capped_window = @min(@as(usize, window), spec.encoder_frame_size_max);
    const fixed_cap = @max(@min(@max(input_len, 1), spec.encoder_frame_size_max), capped_window);
    const history_budget = if (options_mod.usesFixedTables(options)) @max(fixed_cap, @as(usize, window)) else @as(usize, window);
    const history_len = dictionary_content_len + history_budget + spec.block_size_max;
    const frame_cap = frameCapForHistory(history_len, dictionary_content_len, options);
    return .{
        .dictionary_content_len = dictionary_content_len,
        .frame_cap = frame_cap,
        .history_len = history_len,
        .workspace_u32_count = workspace.needed(dictionary_content_len, frame_cap, options),
    };
}

pub fn encodePlan(dictionary_bytes: []const u8, input_len: usize, options: Options) EncodeError!EncodePlan {
    try options_mod.validateEncode(options);
    const content_len = if (dictionary_bytes.len == 0) 0 else (dictionary.parse(dictionary_bytes) catch return error.DataException).content.len;
    return planForContent(content_len, input_len, options);
}

pub fn encodePlanForDictionaryLen(dictionary_len: usize, input_len: usize, options: Options) EncodePlan {
    return planForContent(dictionary_len, input_len, options);
}

pub fn stream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, scratch: []u32, options: Options) EncodeError!usize {
    try options_mod.validateEncode(options);
    var effective = options;
    effective.window_size = spec.windowFloor(options.window_size);
    var parsed_dictionary: dictionary.Parsed = undefined;
    var parsed_ptr: ?*const dictionary.Parsed = null;
    var dict_content: []const u8 = &.{};
    if (effective.dictionary) |dict| {
        parsed_dictionary = dictionary.parse(dict) catch return error.DataException;
        parsed_ptr = &parsed_dictionary;
        dict_content = parsed_dictionary.content;
    }
    const needed_history = @as(usize, effective.window_size) + spec.block_size_max + dict_content.len;
    if (history.len < needed_history) return error.CapacityException;
    const frame_cap = frameCapForHistory(history.len, dict_content.len, effective);
    if (scratch.len < workspace.needed(dict_content.len, frame_cap, effective)) return error.CapacityException;
    const tables = blocks.buildDefaultTables() catch return error.DataException;
    var total_encoded: u64 = 0;
    var total_input: u64 = 0;
    var is_empty = true;
    @memcpy(history[0..dict_content.len], dict_content);
    while (true) {
        const frame_len = try readFrame(input, history[dict_content.len..], frame_cap, effective.max_decoded_bytes, &total_input);
        if (frame_len == 0) {
            if (is_empty) {
                const written = try writeFrameParsed(output, history[dict_content.len..][0..0], scratch, effective, 0, parsed_ptr, &tables);
                total_encoded = try checkedAdd(total_encoded, written, effective.max_encoded_bytes);
            }
            break;
        }
        is_empty = false;
        const written = try writeFrameParsed(output, history[0 .. dict_content.len + frame_len], scratch, effective, dict_content.len, parsed_ptr, &tables);
        total_encoded = try checkedAdd(total_encoded, written, effective.max_encoded_bytes);
    }
    if (total_input > options.max_decoded_bytes) return error.ResourceException;
    if (total_encoded > options.max_encoded_bytes) return error.ResourceException;
    return std.math.cast(usize, total_encoded) orelse error.ResourceException;
}

fn readFrame(input: *std.Io.Reader, buffer: []u8, max_len: usize, max_total: u64, total: *u64) EncodeError!usize {
    var len: usize = 0;
    const target_max = @min(max_len, buffer.len);
    while (len < target_max) {
        const chunk = @min(target_max - len, 65536);
        var target = std.Io.Writer.fixed(buffer[len..][0..chunk]);
        const count = input.stream(&target, .limited(chunk)) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed, error.WriteFailed => return error.IoException,
        };
        if (count == 0) break;
        len += count;
    }
    total.* = std.math.add(u64, total.*, len) catch return error.ResourceException;
    if (total.* > max_total) return error.ResourceException;
    return len;
}

fn checkedAdd(a: u64, b: u64, limit: u64) EncodeError!u64 {
    const sum = std.math.add(u64, a, b) catch return error.ResourceException;
    if (sum > limit) return error.ResourceException;
    return sum;
}

pub fn writeFrame(output: *std.Io.Writer, content: []const u8, scratch: []u32, options: Options, content_start: usize) EncodeError!usize {
    try options_mod.validateEncode(options);
    var effective = options;
    effective.window_size = spec.windowFloor(options.window_size);
    if (content_start > content.len) return error.CallException;
    var parsed_storage: dictionary.Parsed = undefined;
    var parsed_ptr: ?*const dictionary.Parsed = null;
    var dict_content_len: usize = 0;
    if (effective.dictionary) |dict| {
        parsed_storage = dictionary.parse(dict) catch return error.DataException;
        parsed_ptr = &parsed_storage;
        dict_content_len = parsed_storage.content.len;
    }
    const frame_len = content.len - content_start;
    const chain_budget = if (content_start > dict_content_len) frame_len + (content_start - dict_content_len) else frame_len;
    if (scratch.len < workspace.needed(dict_content_len, chain_budget, effective)) return error.CapacityException;
    return writeFrameParsed(output, content, scratch, effective, content_start, parsed_ptr, null);
}

fn writeFrameParsed(output: *std.Io.Writer, content: []const u8, scratch: []u32, options: Options, content_start: usize, parsed_dictionary: ?*const dictionary.Parsed, tables: ?*const blocks.DefaultTables) EncodeError!usize {
    var counted = tee.CountingTee(.{}).init(output);
    try bytes.writeU32(&counted.writer, spec.frame_magic);
    const frame_len = content.len - content_start;
    var dictionary_id: u32 = 0;
    if (options.dictionary) |dict| {
        if (dict.len >= 8 and std.mem.readInt(u32, dict[0..4], .little) == spec.dictionary_magic)
            dictionary_id = std.mem.readInt(u32, dict[4..8], .little);
    }
    try frame.writeHeader(&counted.writer, frame_len, options.window_size, dictionary_id);
    var hasher = checksum.XxHash64.bind(options.provider, 0);
    try encodeBlocks(&counted.writer, content, content_start, scratch, options, &hasher, tables, parsed_dictionary);
    try bytes.writeU32(&counted.writer, @truncate(hasher.final({})));
    return std.math.cast(usize, counted.written() catch return error.CapacityException) orelse error.ResourceException;
}

fn encodeBlocks(output: *std.Io.Writer, content: []const u8, content_start: usize, scratch: []u32, options: Options, hasher: *checksum.XxHash64, tables: ?*const blocks.DefaultTables, parsed_dictionary: ?*const dictionary.Parsed) EncodeError!void {
    var default_tables: blocks.DefaultTables = undefined;
    const active_tables = if (tables) |value| value else blk: {
        default_tables = blocks.buildDefaultTables() catch return error.DataException;
        break :blk &default_tables;
    };
    const frame_len = content.len - content_start;
    const layout = workspace.Layout.carve(scratch, content.len, options);
    const block_space = workspace.Block.carve(layout.block, options);
    @memset(layout.head, match.none_position);
    if (options_mod.isDfast(options)) @memset(layout.chain, match.none_position);
    if (content_start > 0 and !options_mod.isRowMatch(options)) {
        if (options_mod.isDfast(options)) {
            const long_bits = options.hash_bits;
            const short_bits = long_bits - 1;
            var seed: usize = 0;
            while (seed + 8 <= content.len and seed < content_start) : (seed += 1) {
                layout.head[match.hash8(content, seed, long_bits)] = @intCast(seed);
                layout.chain[match.hash5(content, seed, short_bits)] = @intCast(seed);
            }
        } else {
            var seed: usize = 0;
            while (seed < content_start) : (seed += 1) {
                match.insert(content, seed, content.len, layout.head, layout.chain, options);
            }
        }
    }
    var held = spec.repeat_offsets_start;
    if (parsed_dictionary) |parsed| {
        if (parsed.formatted) held = parsed.repcodes;
    }
    var previous = sequences.Prev{};
    var offset: usize = 0;
    while (offset < frame_len) {
        const end = @min(offset + spec.encoder_block_size_max, frame_len);
        const is_last = end == frame_len;
        hasher.update(content[content_start + offset .. content_start + end]);
        const src = content[content_start + offset .. content_start + end];
        if (try blocks.storeOnly(output, src, is_last)) {
            offset = end;
            continue;
        }
        var product = parse.Output{ .sequences = block_space.sequences, .literals = block_space.literals };
        parse.run(content, content_start + offset, content_start + end, layout.head, layout.chain, options, &product, &held, block_space.price);
        try blocks.emit(output, src, product.literals[0..product.literal_count], product.sequences[0..product.sequence_count], &product.freq, active_tables, &previous, options.entropy, is_last, block_space.sections);
        offset = end;
    }
    if (frame_len == 0) try blocks.writeHeader(output, .raw, 0, true);
}
