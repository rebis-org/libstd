const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bits = @import("bits.zig");
const errors = @import("errors.zig");
const fse = @import("fse.zig");
const spec = @import("spec.zig");

const ReadCursor = binary.ReadCursor;
const DecodeError = errors.DecodeError;

pub const Code = struct { prefix: u16, bits: u4 };

pub const Tree = struct {
    max_bits: u4 = 0,
    lookup: [4096]u16 = undefined,
    lookup_two: [4096]u32 = undefined,
};

pub const Assigned = struct { codes: [256]Code = @splat(.{ .prefix = 0, .bits = 0 }), max_bits: u4 = 0 };

pub const Implied = struct { last: u4, max_bits: u4 };

pub fn implied(weights: []const u4) error{DataException}!Implied {
    var weight_power_sum: u32 = 0;
    for (weights) |value| {
        weight_power_sum += (@as(u16, 1) << @intCast(value)) >> 1;
    }
    if (weight_power_sum == 0 or weight_power_sum >= @as(u32, 1) << spec.huffman_log_max) return error.DataException;
    const max_bits: u4 = @intCast(std.math.log2_int(u32, weight_power_sum) + 1);
    const next_power = @as(u32, 1) << max_bits;
    const last_weight_value = next_power - weight_power_sum;
    if (!std.math.isPowerOfTwo(last_weight_value)) return error.DataException;
    return .{ .last = @intCast(std.math.log2_int(u32, last_weight_value) + 1), .max_bits = max_bits };
}

fn canonize(weights: []const u4, symbol_count: usize) error{DataException}!Assigned {
    const result_implied = try implied(weights[0 .. symbol_count - 1]);
    const max_bits = result_implied.max_bits;
    var local: [256]u4 = undefined;
    @memcpy(local[0..symbol_count], weights[0..symbol_count]);
    local[symbol_count - 1] = result_implied.last;
    var weight_one_count: usize = 0;
    for (local[0..symbol_count]) |value| {
        if (value == 1) weight_one_count += 1;
    }
    if (weight_one_count < 2) return error.DataException;

    const Node = struct { symbol: u8, weight: u4 };
    var nodes: [256]Node = undefined;
    for (0..symbol_count) |i| nodes[i] = .{ .symbol = @intCast(i), .weight = local[i] };
    for (1..symbol_count) |i| {
        const key = nodes[i];
        var j = i;
        while (j > 0 and nodes[j - 1].weight > key.weight) {
            nodes[j] = nodes[j - 1];
            j -= 1;
        }
        nodes[j] = key;
    }

    var result = Assigned{ .max_bits = max_bits };
    var prefix: u16 = 0;
    var assigned: usize = 0;
    var index: usize = 0;
    while (index < symbol_count) {
        const weight = nodes[index].weight;
        if (weight == 0) {
            index += 1;
            continue;
        }
        while (index < symbol_count and nodes[index].weight == weight) : ({
            index += 1;
            assigned += 1;
            prefix += 1;
        }) {
            const symbol = nodes[index].symbol;
            nodes[assigned] = nodes[index];
            result.codes[symbol] = .{ .prefix = prefix, .bits = @intCast(max_bits + 1 - weight) };
        }
        if (index < symbol_count) {
            const next_weight = nodes[index].weight;
            prefix = ((prefix - 1) >> (next_weight - weight)) + 1;
        }
    }
    return result;
}

pub fn codes(weights: []const u4, symbol_count: usize) error{DataException}!Assigned {
    return canonize(weights, symbol_count);
}

pub fn build(weights: []const u4, symbol_count: usize, tree: *Tree) error{DataException}!void {
    const assigned = try canonize(weights, symbol_count);
    const max_bits = assigned.max_bits;
    const table_size = @as(usize, 1) << max_bits;
    for (0..table_size) |i| tree.lookup[i] = 0xFFFF;
    for (assigned.codes, 0..) |code, symbol| {
        if (code.bits == 0) continue;
        const shift = max_bits - code.bits;
        const entry: u16 = @intCast(symbol | (@as(u16, code.bits) << 8));
        const base = @as(usize, code.prefix) << @intCast(shift);
        const span = @as(usize, 1) << @intCast(shift);
        for (0..span) |j| tree.lookup[base + j] = entry;
    }
    for (0..table_size) |i| {
        const single = tree.lookup[i];
        const len1: u32 = single >> 8;
        var pair: u32 = 0;
        if (len1 >= 1 and len1 <= max_bits) {
            pair = @as(u32, single & 0xFF) | (len1 << 16);
            if (len1 < max_bits) {
                const second = tree.lookup[(i << @intCast(len1)) & (table_size - 1)];
                const len2: u32 = second >> 8;
                if (len2 >= 1 and len1 + len2 <= max_bits) {
                    pair = @as(u32, single & 0xFF) | (@as(u32, second & 0xFF) << 8) | (len1 << 16) | (len2 << 21);
                }
            }
        }
        tree.lookup_two[i] = pair;
    }
    tree.max_bits = max_bits;
}

pub fn decode(cursor: *ReadCursor, tree: *Tree) DecodeError!void {
    const header = try cursor.readU8();
    var weights: [256]u4 = undefined;
    var symbol_count: usize = 0;
    if (header < 128) {
        const compressed = try cursor.readSlice(header);
        const parsed = try fse.readCounts(compressed, 256, spec.weight_fse_log_max);
        var entries: [1 << 6]fse.DecodeEntry = undefined;
        try fse.decodeTable(parsed.norm[0..parsed.len], entries[0..parsed.table_size], .weight);
        symbol_count = try assignWeights(compressed[parsed.consumed..], parsed.log, entries[0..parsed.table_size], &weights);
    } else {
        const weight_count = header - 127;
        symbol_count = weight_count + 1;
        const byte_count = (weight_count + 1) / 2;
        const data = try cursor.readSlice(byte_count);
        var i: usize = 0;
        while (i < byte_count) : (i += 1) {
            weights[2 * i] = @intCast(data[i] >> 4);
            if (2 * i + 1 < weight_count) weights[2 * i + 1] = @intCast(data[i] & 0xF);
        }
    }
    try build(&weights, symbol_count, tree);
}

fn assignWeights(buffer: []const u8, accuracy_log: u5, entries: []const fse.DecodeEntry, weights: *[256]u4) DecodeError!usize {
    var reader = try bits.Reader.init(buffer);
    var i: usize = 0;
    var even_state: u16 = @intCast(try reader.read(accuracy_log));
    var odd_state: u16 = @intCast(try reader.read(accuracy_log));
    while (i < 254) {
        const even = entries[even_state];
        const even_bits = reader.readAny(u32, even.bits);
        weights[i] = std.math.cast(u4, even.base_value) orelse return error.DataException;
        i += 1;
        if (even_bits.count < even.bits) {
            weights[i] = std.math.cast(u4, entries[odd_state].base_value) orelse return error.DataException;
            i += 1;
            break;
        }
        even_state = even.baseline + @as(u16, @intCast(even_bits.value));
        const odd = entries[odd_state];
        const odd_bits = reader.readAny(u32, odd.bits);
        weights[i] = std.math.cast(u4, odd.base_value) orelse return error.DataException;
        i += 1;
        if (odd_bits.count < odd.bits) {
            if (i == 255) return error.DataException;
            weights[i] = std.math.cast(u4, entries[even_state].base_value) orelse return error.DataException;
            i += 1;
            break;
        }
        odd_state = odd.baseline + @as(u16, @intCast(odd_bits.value));
    } else return error.DataException;
    if (!reader.isEmpty()) return error.DataException;
    return i + 1;
}

pub fn encodeWeights(weights: []const u4, out: []u8) ?[]const u8 {
    var freq: [256]u32 = @splat(0);
    for (weights) |weight| freq[weight] += 1;
    var normalized: [256]i16 = undefined;
    const norm = fse.normalize(&freq, 12, spec.weight_fse_log_max, spec.weight_fse_log_max, &normalized) orelse return null;
    const table_size: usize = @as(usize, 1) << norm.log;
    var table: [64]fse.EncodeEntry = undefined;
    fse.encodeTable(normalized[0..norm.count], table[0..table_size]) catch return null;
    var ncount_buffer: [128]u8 = undefined;
    const ncount = fse.writeCounts(&ncount_buffer, normalized[0..norm.count], norm.log) orelse return null;

    var stream_buffer: [512]u8 = undefined;
    var writer = bits.Backward.init(&stream_buffer);
    const encoder = fse.Encoder.init(table[0..table_size]);
    var index = weights.len;
    var state1: u16 = undefined;
    var state2: u16 = undefined;
    if (index % 2 == 1) {
        index -= 1;
        state1 = encoder.start(@intCast(weights[index]));
        index -= 1;
        state2 = encoder.start(@intCast(weights[index]));
        index -= 1;
        if (!writeSymbol(&writer, &state1, @intCast(weights[index]), &encoder)) return null;
    } else {
        index -= 1;
        state2 = encoder.start(@intCast(weights[index]));
        index -= 1;
        state1 = encoder.start(@intCast(weights[index]));
    }
    if ((weights.len - 2) & 2 != 0) {
        index -= 1;
        if (!writeSymbol(&writer, &state2, @intCast(weights[index]), &encoder)) return null;
        index -= 1;
        if (!writeSymbol(&writer, &state1, @intCast(weights[index]), &encoder)) return null;
    }
    while (index > 0) {
        index -= 1;
        if (!writeSymbol(&writer, &state2, @intCast(weights[index]), &encoder)) return null;
        index -= 1;
        if (!writeSymbol(&writer, &state1, @intCast(weights[index]), &encoder)) return null;
        index -= 1;
        if (!writeSymbol(&writer, &state2, @intCast(weights[index]), &encoder)) return null;
        index -= 1;
        if (!writeSymbol(&writer, &state1, @intCast(weights[index]), &encoder)) return null;
    }
    writer.write(state2, norm.log) catch return null;
    writer.write(state1, norm.log) catch return null;
    const stream = writer.finish() catch return null;

    const compressed = ncount.len + stream.len;
    if (compressed > 127 or out.len < 1 + compressed) return null;
    out[0] = @intCast(compressed);
    @memcpy(out[1..][0..ncount.len], ncount);
    @memcpy(out[1 + ncount.len ..][0..stream.len], stream);
    return out[0 .. 1 + compressed];
}

fn writeSymbol(writer: *bits.Backward, state: *u16, symbol: u8, encoder: *const fse.Encoder) bool {
    const transition = encoder.step(state.*, symbol);
    writer.write(transition.value, transition.bits) catch return false;
    state.* = transition.state;
    return true;
}

pub fn writeTree(weights: []const u4, out: []u8) ?[]const u8 {
    const stored_count = weights.len - 1;
    var fse_scratch: [256]u8 = undefined;
    const compressed = encodeWeights(weights[0..stored_count], &fse_scratch);
    if (stored_count <= 128) {
        const direct_size = 1 + (stored_count + 1) / 2;
        const direct_fits = out.len >= direct_size;
        if (compressed) |section| {
            if (direct_fits and direct_size <= section.len) return writeDirect(out, weights, stored_count, direct_size);
            if (out.len < section.len) return null;
            @memcpy(out[0..section.len], section);
            return out[0..section.len];
        }
        if (!direct_fits) return null;
        return writeDirect(out, weights, stored_count, direct_size);
    }
    if (compressed) |section| {
        if (out.len < section.len) return null;
        @memcpy(out[0..section.len], section);
        return out[0..section.len];
    }
    return null;
}

fn writeDirect(out: []u8, weights: []const u4, stored_count: usize, byte_len: usize) ?[]const u8 {
    out[0] = @intCast(127 + stored_count);
    for (0..stored_count / 2) |i| {
        const high: u8 = weights[2 * i];
        const low: u8 = weights[2 * i + 1];
        out[1 + i] = (high << 4) | low;
    }
    if (stored_count % 2 == 1) {
        const last: u8 = weights[stored_count - 1];
        out[1 + stored_count / 2] = last << 4;
    }
    return out[0..byte_len];
}
