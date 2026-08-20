const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const huffman_prim = @import("../../../common/primitive/huffman.zig");
const bits = @import("bit.zig");

const Exception = exception.Exception;
const BitReader = bits.BitReader;

pub const max_code_length: u5 = 15;
pub const max_quick_bits: u5 = 9;
pub const quick_table_size: usize = 1 << max_quick_bits;

pub const QuickEntry = struct {
    symbol: u16 = 0,
    length: u5 = 0,
};

pub const DecodeTable = struct {
    quick_table: [quick_table_size]QuickEntry = @splat(.{}),
    decode_len: [max_code_length + 2]u32 = @splat(0),
    decode_pos: [max_code_length + 2]u32 = @splat(0),
    decode_num: []u16 = &.{},
    max_num: u16 = 0,
    quick_bits: u5 = max_quick_bits,
    valid: bool = false,
};

pub const RunKind = enum { repeat, zero };

pub const Run = struct {
    kind: RunKind = .zero,
    base: u8 = 0,
    bits: u5 = 0,
};

pub const LengthPlan = struct {
    delta: bool,
    runs: [4]Run,
    run_count: u8,
};

pub const rar20 = LengthPlan{
    .delta = true,
    .runs = .{
        .{ .kind = .repeat, .base = 3, .bits = 2 },
        .{ .kind = .zero, .base = 3, .bits = 3 },
        .{ .kind = .zero, .base = 11, .bits = 7 },
        .{},
    },
    .run_count = 3,
};

pub const rar29 = LengthPlan{
    .delta = true,
    .runs = .{
        .{ .kind = .repeat, .base = 3, .bits = 3 },
        .{ .kind = .repeat, .base = 11, .bits = 7 },
        .{ .kind = .zero, .base = 3, .bits = 3 },
        .{ .kind = .zero, .base = 11, .bits = 7 },
    },
    .run_count = 4,
};

pub const rar50 = LengthPlan{
    .delta = false,
    .runs = rar29.runs,
    .run_count = 4,
};

pub fn readCodeLengthAlphabet(br: *BitReader, count: usize, escaped: bool, storage: []u16) Exception!DecodeTable {
    var lengths: [20]u8 = @splat(0);
    var i: usize = 0;
    while (i < count) {
        const length: u8 = @intCast(try br.readBits(4));
        if (escaped and length == 15) {
            const zero_count: u8 = @intCast(try br.readBits(4));
            if (zero_count == 0) {
                lengths[i] = 15;
            } else {
                var remaining: u32 = @as(u32, zero_count) + 2;
                while (remaining > 0 and i < count) : (remaining -= 1) {
                    lengths[i] = 0;
                    i += 1;
                }
                i -|= 1;
            }
        } else {
            lengths[i] = length;
        }
        i += 1;
    }
    return makeDecodeTables(lengths[0..count], storage);
}

pub fn readCodeLengths(br: *BitReader, cl: *const DecodeTable, plan: LengthPlan, old: []const u8, out: []u8) Exception!void {
    if (plan.delta) std.debug.assert(old.len == out.len);
    var i: usize = 0;
    while (i < out.len) {
        const symbol = try decodeNumber(br, cl);
        if (symbol < 16) {
            const delta: u8 = if (plan.delta) old[i] else 0;
            out[i] = @intCast((symbol + delta) & 0x0f);
            i += 1;
            continue;
        }
        const index = symbol - 16;
        if (index >= plan.run_count) return error.DataException;
        const run = plan.runs[index];
        const count = @as(u32, run.base) + try br.readBits(run.bits);
        switch (run.kind) {
            .repeat => {
                if (i == 0) return error.DataException;
                const previous = out[i - 1];
                var remaining = count;
                while (remaining > 0 and i < out.len) : (remaining -= 1) {
                    out[i] = previous;
                    i += 1;
                }
            },
            .zero => {
                var remaining = count;
                while (remaining > 0 and i < out.len) : (remaining -= 1) {
                    out[i] = 0;
                    i += 1;
                }
            },
        }
    }
}

pub fn makeDecodeTables(code_lengths: []const u8, storage: []u16) Exception!DecodeTable {
    var table = DecodeTable{};
    table.max_num = @intCast(code_lengths.len);

    var len_count: [max_code_length + 2]u32 = @splat(0);
    for (code_lengths) |cl| {
        if (cl > 0 and cl <= max_code_length) len_count[cl] += 1;
    }

    table.decode_len[0] = 0;
    table.decode_pos[0] = 0;
    var total_symbols: u32 = 0;
    for (1..max_code_length + 1) |len| {
        table.decode_len[len] = table.decode_len[len - 1] + (len_count[len] << @intCast(16 - len));
        table.decode_pos[len] = total_symbols;
        total_symbols += len_count[len];
    }
    table.decode_len[max_code_length + 1] = 0x10000;
    table.decode_pos[max_code_length + 1] = total_symbols;

    if (total_symbols == 0) return table;
    if (total_symbols > storage.len) return error.InternalException;

    table.decode_num = storage[0..total_symbols];
    var tmp_pos: [max_code_length + 2]u32 = undefined;
    for (0..max_code_length + 2) |i| tmp_pos[i] = table.decode_pos[i];
    for (code_lengths, 0..) |cl, i| {
        if (cl > 0 and cl <= max_code_length) {
            const pos = tmp_pos[cl];
            if (pos < total_symbols) table.decode_num[pos] = @intCast(i);
            tmp_pos[cl] += 1;
        }
    }

    table.quick_bits = if (code_lengths.len > 256) max_quick_bits else max_quick_bits - 3;

    const quick_data_size: usize = @as(usize, 1) << table.quick_bits;
    var cur_bit_length: usize = 1;
    for (0..quick_data_size) |quick_val| {
        const bit_field: u32 = @as(u32, @intCast(quick_val)) << @intCast(16 - table.quick_bits);
        while (cur_bit_length < max_code_length + 1 and bit_field >= table.decode_len[cur_bit_length]) {
            cur_bit_length += 1;
        }
        table.quick_table[quick_val].length = @intCast(cur_bit_length);
        const prev_boundary = if (cur_bit_length > 0) table.decode_len[cur_bit_length - 1] else 0;
        const dist = (bit_field -| prev_boundary) >> @intCast(16 - cur_bit_length);
        const pos = table.decode_pos[cur_bit_length] + dist;
        if (cur_bit_length < max_code_length + 1 and pos < code_lengths.len) {
            table.quick_table[quick_val].symbol = table.decode_num[pos];
        } else {
            table.quick_table[quick_val].symbol = 0;
        }
    }

    table.valid = true;
    return table;
}

pub fn decodeNumber(br: *BitReader, table: *const DecodeTable) Exception!u16 {
    if (!table.valid) return error.DataException;

    const bits_available = br.remainingBits();
    if (bits_available == 0) return error.DataException;

    const peek_count: u5 = if (bits_available >= 16) 16 else @intCast(bits_available);
    const peeked = try br.peekBits(peek_count);
    const bit_field: u32 = if (peek_count < 16)
        peeked << @intCast(16 - peek_count)
    else
        peeked;

    const qb = table.quick_bits;
    if (bit_field < table.decode_len[qb]) {
        const quick_idx: u32 = bit_field >> @intCast(16 - qb);
        const quick = table.quick_table[@intCast(quick_idx)];
        if (quick.length > 0 and quick.length <= peek_count) {
            br.skipBits(quick.length);
            return quick.symbol;
        }
    }

    var code_len: u5 = max_code_length;
    {
        var len: usize = @as(usize, qb) + 1;
        while (len < max_code_length) : (len += 1) {
            if (bit_field < table.decode_len[len]) {
                code_len = @intCast(len);
                break;
            }
        }
    }

    if (code_len <= peek_count) {
        br.skipBits(code_len);
    } else {
        br.skipBits(peek_count);
    }

    const prev_boundary = if (code_len > 0) table.decode_len[code_len - 1] else 0;
    var n: u32 = table.decode_pos[code_len] + ((bit_field -| prev_boundary) >> @intCast(16 - code_len));
    if (n >= table.max_num or n >= table.decode_num.len) n = 0;

    return table.decode_num[@intCast(n)];
}

pub fn computeCodes(lengths: []const u8, codes: []u32) void {
    std.debug.assert(lengths.len == codes.len);
    huffman_prim.canonicalCodewords(15, lengths.len, lengths, codes);
}
