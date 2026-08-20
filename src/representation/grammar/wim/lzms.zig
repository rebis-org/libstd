const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const bits = @import("bits.zig");
const huffman = @import("huffman.zig");
const match = @import("match.zig");

const Exception = exception_prim.Exception;

const num_literal_syms: usize = 256;
const num_length_syms: usize = 54;
const num_delta_power_syms: usize = 8;
const max_num_offset_syms: usize = 799;
const max_num_syms: usize = 799;
const max_codeword_len: usize = 15;
const prob_denom_bits: u5 = 6;
const initial_probability: u32 = 48;
const initial_recent_bits: u64 = 0x0000000055555555;
const num_main_probs: u32 = 16;
const num_match_probs: u32 = 32;
const num_lz_probs: u32 = 64;
const num_lz_rep_probs: u32 = 64;
const num_delta_probs: u32 = 64;
const num_delta_rep_probs: u32 = 64;
const num_lz_rep_decisions: usize = 2;
const num_delta_rep_decisions: usize = 2;
const literal_rebuild_freq: u32 = 1024;
const lz_offset_rebuild_freq: u32 = 1024;
const length_rebuild_freq: u32 = 512;
const delta_offset_rebuild_freq: u32 = 1024;
const delta_power_rebuild_freq: u32 = 512;
const x86_id_window_size: i32 = 65535;
const x86_max_translation_offset: i32 = 1023;

const Decoder = huffman.Decoder(max_codeword_len, max_num_syms);
const Finder = match.Finder(.{
    .hash_bits = 16,
    .min_len = 3,
    .max_match = 1 << 30,
    .max_depth = 32,
    .nice_len = 64,
});

const ProbEntry = struct {
    zeros: u32,
    recent: u64,

    fn update(self: *ProbEntry, bit: u32) void {
        const delta: i32 = @as(i32, @intCast(self.recent >> 63)) - @as(i32, @intCast(bit));
        self.zeros = @as(u32, @bitCast(@as(i32, @bitCast(self.zeros)) + delta));
        self.recent = (self.recent << 1) | bit;
    }

    fn get(self: *const ProbEntry) u32 {
        var prob = self.zeros;
        prob +%= (prob -% 1) >> 31;
        prob -%= prob >> prob_denom_bits;
        return prob;
    }
};

fn resetProbs(group: anytype) void {
    for (group) |*e| {
        e.zeros = initial_probability;
        e.recent = initial_recent_bits;
    }
}

const Probabilities = struct {
    main: [num_main_probs]ProbEntry,
    match: [num_match_probs]ProbEntry,
    lz: [num_lz_probs]ProbEntry,
    delta: [num_delta_probs]ProbEntry,
    lz_rep: [num_lz_rep_decisions][num_lz_rep_probs]ProbEntry,
    delta_rep: [num_delta_rep_decisions][num_delta_rep_probs]ProbEntry,

    fn init(self: *Probabilities) void {
        resetProbs(&self.main);
        resetProbs(&self.match);
        resetProbs(&self.lz);
        resetProbs(&self.delta);
        for (&self.lz_rep) |*g| resetProbs(g);
        for (&self.delta_rep) |*g| resetProbs(g);
    }
};

const RangeDecoder = struct {
    range: u32,
    code: u32,
    next: usize,
    data: []const u8,

    fn init(data: []const u8) Exception!RangeDecoder {
        if (data.len < 4) return error.DataException;
        const hi: u32 = std.mem.readInt(u16, data[0..2], .little);
        const lo: u32 = std.mem.readInt(u16, data[2..4], .little);
        return .{
            .range = 0xffffffff,
            .code = (hi << 16) | lo,
            .next = 4,
            .data = data,
        };
    }

    fn decodeBit(self: *RangeDecoder, state: *u32, comptime num_states: u32, probs: []ProbEntry) u32 {
        const entry = &probs[state.*];
        state.* = (state.* << 1) & (num_states - 1);
        const prob = entry.get();
        if (self.range & 0xFFFF0000 == 0) {
            self.range <<= 16;
            self.code <<= 16;
            if (self.next != self.data.len) {
                self.code |= std.mem.readInt(u16, self.data[self.next..][0..2], .little);
                self.next += 2;
            }
        }
        const bound = (self.range >> prob_denom_bits) * prob;
        if (self.code < bound) {
            self.range = bound;
            entry.update(0);
            return 0;
        }
        self.range -= bound;
        self.code -= bound;
        entry.update(1);
        state.* |= 1;
        return 1;
    }
};

const AdaptiveCode = struct {
    num_syms: usize,
    until_rebuild: u32,
    rebuild_freq: u32,
    freqs: []u32,
    lens: [max_num_syms]u8 = @splat(0),
    code: Decoder,

    fn init(self: *AdaptiveCode, num_syms: usize, rebuild_freq: u32, freqs: []u32) void {
        self.num_syms = num_syms;
        self.rebuild_freq = rebuild_freq;
        self.freqs = freqs[0..num_syms];
        for (self.freqs) |*f| f.* = 1;
        self.rebuild();
    }

    fn rebuild(self: *AdaptiveCode) void {
        huffman.lengths(max_codeword_len, max_num_syms, self.freqs, self.lens[0..@max(self.num_syms, 2)]);
        self.code = Decoder.init(self.lens[0..self.num_syms]) catch unreachable;
        self.until_rebuild = self.rebuild_freq;
    }

    fn dilute(self: *AdaptiveCode) void {
        for (self.freqs) |*f| f.* = (f.* >> 1) + 1;
    }

    fn readSym(self: *AdaptiveCode, stream: *bits.Backward) Exception!u16 {
        const sym = try self.code.read(stream);
        self.freqs[sym] += 1;
        self.until_rebuild -= 1;
        if (self.until_rebuild == 0) {
            self.rebuild();
            self.dilute();
        }
        return sym;
    }
};

fn readMatchLen(length: *AdaptiveCode, stream: *bits.Backward) Exception!u32 {
    const slot: usize = try length.readSym(stream);
    var match_len: u32 = length_slot_base[slot];
    const extra = extra_length_bits[slot];
    if (extra != 0) match_len += @as(u32, @intCast(stream.read(@intCast(extra))));
    return match_len;
}

fn getSlot(value: u32, comptime base: []const u32) usize {
    var l: usize = 0;
    var r: usize = base.len - 2;
    while (true) {
        const slot = (l + r) / 2;
        if (value >= base[slot]) {
            if (value < base[slot + 1]) return slot;
            l = slot + 1;
        } else {
            r = slot - 1;
        }
    }
}

fn numOffsetSlots(uncompressed_size: usize) usize {
    if (uncompressed_size < 2) return 0;
    return 1 + getSlot(@intCast(uncompressed_size - 1), &offset_slot_base);
}

fn x86Filter(data: []u8, last_target_usages: *[65536]i32) void {
    x86FilterDirected(data, last_target_usages, true);
}

fn x86FilterDirected(data: []u8, last_target_usages: *[65536]i32, comptime undo: bool) void {
    const size: usize = data.len;
    if (size <= 17) return;
    var last_x86_pos: i32 = -x86_max_translation_offset - 1;
    for (last_target_usages) |*u| u.* = -x86_id_window_size - 1;
    const tail: usize = size - 16;
    var p: usize = 1;
    while (true) {
        while (p < tail and
            data[p] != 0x48 and data[p] != 0x4C and data[p] != 0xE8 and
            data[p] != 0xE9 and data[p] != 0xF0 and data[p] != 0xFF)
        {
            p += 1;
        }
        if (p >= tail) break;
        p = translateIfNeededDirected(data, p, &last_x86_pos, last_target_usages, undo);
    }
}

fn translateIfNeededDirected(data: []u8, pos: usize, last_x86_pos: *i32, last_target_usages: *[65536]i32, comptime undo: bool) usize {
    const b = data[pos];
    var max_trans_offset: i32 = x86_max_translation_offset;
    var opcode_nbytes: usize = undefined;
    if (b >= 0xF0) {
        if (b & 0x0F != 0) {
            if (data[pos + 1] == 0x15) {
                opcode_nbytes = 2;
            } else {
                return pos + 1;
            }
        } else {
            if (data[pos + 1] == 0x83 and data[pos + 2] == 0x05) {
                opcode_nbytes = 3;
            } else {
                return pos + 1;
            }
        }
    } else if (b <= 0x4C) {
        if (data[pos + 2] & 0x07 == 0x05 and
            (data[pos + 1] == 0x8D or (data[pos + 1] == 0x8B and b & 0x04 == 0 and data[pos + 2] & 0xF0 == 0)))
        {
            opcode_nbytes = 3;
        } else {
            return pos + 1;
        }
    } else {
        if (b & 0x01 != 0) {
            return pos + 5;
        }
        opcode_nbytes = 1;
        max_trans_offset >>= 1;
    }
    const i: i32 = @intCast(pos);
    const target = pos + opcode_nbytes;
    var le16: u32 = undefined;
    if (undo) {
        if (i - last_x86_pos.* <= max_trans_offset) {
            const n = std.mem.readInt(u32, data[target..][0..4], .little);
            std.mem.writeInt(u32, data[target..][0..4], n -% @as(u32, @bitCast(i)), .little);
        }
        le16 = std.mem.readInt(u16, data[target..][0..2], .little);
    } else {
        le16 = std.mem.readInt(u16, data[target..][0..2], .little);
        if (i - last_x86_pos.* <= max_trans_offset) {
            const n = std.mem.readInt(u32, data[target..][0..4], .little);
            std.mem.writeInt(u32, data[target..][0..4], n +% @as(u32, @bitCast(i)), .little);
        }
    }
    const target16: usize = @as(u16, @truncate(@as(u32, @bitCast(i)) +% le16));
    const done: i32 = i + @as(i32, @intCast(opcode_nbytes)) + 3;
    if (done - last_target_usages[target16] <= x86_id_window_size) {
        last_x86_pos.* = done;
    }
    last_target_usages[target16] = done;
    return target + 4;
}

pub fn lzmsDecode(input: []const u8, output: []u8) Exception!void {
    if (input.len & 1 != 0 or input.len < 4) return error.DataException;
    var range = try RangeDecoder.init(input);
    var stream = bits.Backward.init(input);
    var probs: Probabilities = undefined;
    probs.init();

    var literal_freqs: [num_literal_syms]u32 = undefined;
    var lz_offset_freqs: [max_num_offset_syms]u32 = undefined;
    var length_freqs: [num_length_syms]u32 = undefined;
    var delta_offset_freqs: [max_num_offset_syms]u32 = undefined;
    var delta_power_freqs: [num_delta_power_syms]u32 = undefined;
    const num_offset_slots = numOffsetSlots(output.len);

    var literal: AdaptiveCode = undefined;
    literal.init(num_literal_syms, literal_rebuild_freq, &literal_freqs);
    var lz_offset: AdaptiveCode = undefined;
    lz_offset.init(num_offset_slots, lz_offset_rebuild_freq, &lz_offset_freqs);
    var length: AdaptiveCode = undefined;
    length.init(num_length_syms, length_rebuild_freq, &length_freqs);
    var delta_offset: AdaptiveCode = undefined;
    delta_offset.init(num_offset_slots, delta_offset_rebuild_freq, &delta_offset_freqs);
    var delta_power: AdaptiveCode = undefined;
    delta_power.init(num_delta_power_syms, delta_power_rebuild_freq, &delta_power_freqs);

    var recent_lz: [4]u32 = .{ 1, 2, 3, 4 };
    var recent_delta: [4]u64 = .{ 1, 2, 3, 4 };
    var prev_item_type: u32 = 0;
    var main_state: u32 = 0;
    var match_state: u32 = 0;
    var lz_state: u32 = 0;
    var delta_state: u32 = 0;
    var lz_rep_states: [num_lz_rep_decisions]u32 = .{ 0, 0 };
    var delta_rep_states: [num_delta_rep_decisions]u32 = .{ 0, 0 };

    var op: usize = 0;
    while (op < output.len) {
        if (range.decodeBit(&main_state, num_main_probs, &probs.main) == 0) {
            output[op] = @intCast(try literal.readSym(&stream));
            op += 1;
            prev_item_type = 0;
            continue;
        }
        if (range.decodeBit(&match_state, num_match_probs, &probs.match) == 0) {
            var offset: u32 = undefined;
            if (range.decodeBit(&lz_state, num_lz_probs, &probs.lz) == 0) {
                const slot: usize = try lz_offset.readSym(&stream);
                offset = offset_slot_base[slot] + @as(u32, @intCast(stream.read(@intCast(extra_offset_bits[slot]))));
                recent_lz[3] = recent_lz[2];
                recent_lz[2] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
            } else if (range.decodeBit(&lz_rep_states[0], num_lz_rep_probs, &probs.lz_rep[0]) == 0) {
                const idx = 0 + (prev_item_type & 1);
                offset = recent_lz[idx];
                recent_lz[idx] = recent_lz[0];
            } else if (range.decodeBit(&lz_rep_states[1], num_lz_rep_probs, &probs.lz_rep[1]) == 0) {
                const idx = 1 + (prev_item_type & 1);
                offset = recent_lz[idx];
                recent_lz[idx] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
            } else {
                const idx = 2 + (prev_item_type & 1);
                offset = recent_lz[idx];
                recent_lz[idx] = recent_lz[2];
                recent_lz[2] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
            }
            recent_lz[0] = offset;
            prev_item_type = 1;

            const match_len = try readMatchLen(&length, &stream);
            const off: usize = @intCast(offset);
            if (off > op or off == 0) return error.DataException;
            if (match_len > output.len - op) return error.DataException;
            kernels.copyMatch(output, op, @intCast(off), @intCast(match_len));
            op += match_len;
            continue;
        }
        var power: u32 = undefined;
        var raw_offset: u32 = undefined;
        if (range.decodeBit(&delta_state, num_delta_probs, &probs.delta) == 0) {
            power = @intCast(try delta_power.readSym(&stream));
            const slot: usize = try delta_offset.readSym(&stream);
            raw_offset = offset_slot_base[slot] + @as(u32, @intCast(stream.read(@intCast(extra_offset_bits[slot]))));
            recent_delta[3] = recent_delta[2];
            recent_delta[2] = recent_delta[1];
            recent_delta[1] = recent_delta[0];
        } else if (range.decodeBit(&delta_rep_states[0], num_delta_rep_probs, &probs.delta_rep[0]) == 0) {
            const idx = 0 + (prev_item_type >> 1);
            const pair = recent_delta[idx];
            recent_delta[idx] = recent_delta[0];
            power = @intCast(pair >> 32);
            raw_offset = @intCast(pair & 0xFFFFFFFF);
        } else if (range.decodeBit(&delta_rep_states[1], num_delta_rep_probs, &probs.delta_rep[1]) == 0) {
            const idx = 1 + (prev_item_type >> 1);
            const pair = recent_delta[idx];
            recent_delta[idx] = recent_delta[1];
            recent_delta[1] = recent_delta[0];
            power = @intCast(pair >> 32);
            raw_offset = @intCast(pair & 0xFFFFFFFF);
        } else {
            const idx = 2 + (prev_item_type >> 1);
            const pair = recent_delta[idx];
            recent_delta[idx] = recent_delta[2];
            recent_delta[2] = recent_delta[1];
            recent_delta[1] = recent_delta[0];
            power = @intCast(pair >> 32);
            raw_offset = @intCast(pair & 0xFFFFFFFF);
        }
        recent_delta[0] = (@as(u64, power) << 32) | raw_offset;
        prev_item_type = 2;

        const match_len = try readMatchLen(&length, &stream);

        const span: u32 = @as(u32, 1) << @intCast(power);
        const offset = std.math.mul(u32, raw_offset, span) catch return error.DataException;
        _ = std.math.add(u32, offset, span) catch return error.DataException;
        const total: u64 = @as(u64, offset) + span;
        if (total > op) return error.DataException;
        if (match_len > output.len - op) return error.DataException;
        const matchptr: usize = op - @as(usize, @intCast(offset));
        var i: usize = 0;
        while (i < match_len) : (i += 1) {
            output[op + i] = output[matchptr + i] +% output[op + i - @as(usize, @intCast(span))] -% output[matchptr + i - @as(usize, @intCast(span))];
        }
        op += match_len;
    }

    var last_target_usages: [65536]i32 = undefined;
    x86Filter(output, &last_target_usages);
}
pub const offset_slot_base = [801]u32{
    0x00000001, 0x00000002, 0x00000003, 0x00000004, 0x00000005, 0x00000006, 0x00000007, 0x00000008,
    0x00000009, 0x0000000d, 0x00000011, 0x00000015, 0x00000019, 0x0000001d, 0x00000021, 0x00000025,
    0x00000029, 0x0000002d, 0x00000035, 0x0000003d, 0x00000045, 0x0000004d, 0x00000055, 0x0000005d,
    0x00000065, 0x00000075, 0x00000085, 0x00000095, 0x000000a5, 0x000000b5, 0x000000c5, 0x000000d5,
    0x000000e5, 0x000000f5, 0x00000105, 0x00000125, 0x00000145, 0x00000165, 0x00000185, 0x000001a5,
    0x000001c5, 0x000001e5, 0x00000205, 0x00000225, 0x00000245, 0x00000265, 0x00000285, 0x000002a5,
    0x000002c5, 0x000002e5, 0x00000325, 0x00000365, 0x000003a5, 0x000003e5, 0x00000425, 0x00000465,
    0x000004a5, 0x000004e5, 0x00000525, 0x00000565, 0x000005a5, 0x000005e5, 0x00000625, 0x00000665,
    0x000006a5, 0x00000725, 0x000007a5, 0x00000825, 0x000008a5, 0x00000925, 0x000009a5, 0x00000a25,
    0x00000aa5, 0x00000b25, 0x00000ba5, 0x00000c25, 0x00000ca5, 0x00000d25, 0x00000da5, 0x00000e25,
    0x00000ea5, 0x00000f25, 0x00000fa5, 0x00001025, 0x000010a5, 0x000011a5, 0x000012a5, 0x000013a5,
    0x000014a5, 0x000015a5, 0x000016a5, 0x000017a5, 0x000018a5, 0x000019a5, 0x00001aa5, 0x00001ba5,
    0x00001ca5, 0x00001da5, 0x00001ea5, 0x00001fa5, 0x000020a5, 0x000021a5, 0x000022a5, 0x000023a5,
    0x000024a5, 0x000026a5, 0x000028a5, 0x00002aa5, 0x00002ca5, 0x00002ea5, 0x000030a5, 0x000032a5,
    0x000034a5, 0x000036a5, 0x000038a5, 0x00003aa5, 0x00003ca5, 0x00003ea5, 0x000040a5, 0x000042a5,
    0x000044a5, 0x000046a5, 0x000048a5, 0x00004aa5, 0x00004ca5, 0x00004ea5, 0x000050a5, 0x000052a5,
    0x000054a5, 0x000056a5, 0x000058a5, 0x00005aa5, 0x00005ca5, 0x00005ea5, 0x000060a5, 0x000064a5,
    0x000068a5, 0x00006ca5, 0x000070a5, 0x000074a5, 0x000078a5, 0x00007ca5, 0x000080a5, 0x000084a5,
    0x000088a5, 0x00008ca5, 0x000090a5, 0x000094a5, 0x000098a5, 0x00009ca5, 0x0000a0a5, 0x0000a4a5,
    0x0000a8a5, 0x0000aca5, 0x0000b0a5, 0x0000b4a5, 0x0000b8a5, 0x0000bca5, 0x0000c0a5, 0x0000c4a5,
    0x0000c8a5, 0x0000cca5, 0x0000d0a5, 0x0000d4a5, 0x0000d8a5, 0x0000dca5, 0x0000e0a5, 0x0000e4a5,
    0x0000eca5, 0x0000f4a5, 0x0000fca5, 0x000104a5, 0x00010ca5, 0x000114a5, 0x00011ca5, 0x000124a5,
    0x00012ca5, 0x000134a5, 0x00013ca5, 0x000144a5, 0x00014ca5, 0x000154a5, 0x00015ca5, 0x000164a5,
    0x00016ca5, 0x000174a5, 0x00017ca5, 0x000184a5, 0x00018ca5, 0x000194a5, 0x00019ca5, 0x0001a4a5,
    0x0001aca5, 0x0001b4a5, 0x0001bca5, 0x0001c4a5, 0x0001cca5, 0x0001d4a5, 0x0001dca5, 0x0001e4a5,
    0x0001eca5, 0x0001f4a5, 0x0001fca5, 0x000204a5, 0x00020ca5, 0x000214a5, 0x00021ca5, 0x000224a5,
    0x000234a5, 0x000244a5, 0x000254a5, 0x000264a5, 0x000274a5, 0x000284a5, 0x000294a5, 0x0002a4a5,
    0x0002b4a5, 0x0002c4a5, 0x0002d4a5, 0x0002e4a5, 0x0002f4a5, 0x000304a5, 0x000314a5, 0x000324a5,
    0x000334a5, 0x000344a5, 0x000354a5, 0x000364a5, 0x000374a5, 0x000384a5, 0x000394a5, 0x0003a4a5,
    0x0003b4a5, 0x0003c4a5, 0x0003d4a5, 0x0003e4a5, 0x0003f4a5, 0x000404a5, 0x000414a5, 0x000424a5,
    0x000434a5, 0x000444a5, 0x000454a5, 0x000464a5, 0x000474a5, 0x000484a5, 0x000494a5, 0x0004a4a5,
    0x0004b4a5, 0x0004c4a5, 0x0004e4a5, 0x000504a5, 0x000524a5, 0x000544a5, 0x000564a5, 0x000584a5,
    0x0005a4a5, 0x0005c4a5, 0x0005e4a5, 0x000604a5, 0x000624a5, 0x000644a5, 0x000664a5, 0x000684a5,
    0x0006a4a5, 0x0006c4a5, 0x0006e4a5, 0x000704a5, 0x000724a5, 0x000744a5, 0x000764a5, 0x000784a5,
    0x0007a4a5, 0x0007c4a5, 0x0007e4a5, 0x000804a5, 0x000824a5, 0x000844a5, 0x000864a5, 0x000884a5,
    0x0008a4a5, 0x0008c4a5, 0x0008e4a5, 0x000904a5, 0x000924a5, 0x000944a5, 0x000964a5, 0x000984a5,
    0x0009a4a5, 0x0009c4a5, 0x0009e4a5, 0x000a04a5, 0x000a24a5, 0x000a44a5, 0x000a64a5, 0x000aa4a5,
    0x000ae4a5, 0x000b24a5, 0x000b64a5, 0x000ba4a5, 0x000be4a5, 0x000c24a5, 0x000c64a5, 0x000ca4a5,
    0x000ce4a5, 0x000d24a5, 0x000d64a5, 0x000da4a5, 0x000de4a5, 0x000e24a5, 0x000e64a5, 0x000ea4a5,
    0x000ee4a5, 0x000f24a5, 0x000f64a5, 0x000fa4a5, 0x000fe4a5, 0x001024a5, 0x001064a5, 0x0010a4a5,
    0x0010e4a5, 0x001124a5, 0x001164a5, 0x0011a4a5, 0x0011e4a5, 0x001224a5, 0x001264a5, 0x0012a4a5,
    0x0012e4a5, 0x001324a5, 0x001364a5, 0x0013a4a5, 0x0013e4a5, 0x001424a5, 0x001464a5, 0x0014a4a5,
    0x0014e4a5, 0x001524a5, 0x001564a5, 0x0015a4a5, 0x0015e4a5, 0x001624a5, 0x001664a5, 0x0016a4a5,
    0x0016e4a5, 0x001724a5, 0x001764a5, 0x0017a4a5, 0x0017e4a5, 0x001824a5, 0x001864a5, 0x0018a4a5,
    0x0018e4a5, 0x001924a5, 0x001964a5, 0x0019e4a5, 0x001a64a5, 0x001ae4a5, 0x001b64a5, 0x001be4a5,
    0x001c64a5, 0x001ce4a5, 0x001d64a5, 0x001de4a5, 0x001e64a5, 0x001ee4a5, 0x001f64a5, 0x001fe4a5,
    0x002064a5, 0x0020e4a5, 0x002164a5, 0x0021e4a5, 0x002264a5, 0x0022e4a5, 0x002364a5, 0x0023e4a5,
    0x002464a5, 0x0024e4a5, 0x002564a5, 0x0025e4a5, 0x002664a5, 0x0026e4a5, 0x002764a5, 0x0027e4a5,
    0x002864a5, 0x0028e4a5, 0x002964a5, 0x0029e4a5, 0x002a64a5, 0x002ae4a5, 0x002b64a5, 0x002be4a5,
    0x002c64a5, 0x002ce4a5, 0x002d64a5, 0x002de4a5, 0x002e64a5, 0x002ee4a5, 0x002f64a5, 0x002fe4a5,
    0x003064a5, 0x0030e4a5, 0x003164a5, 0x0031e4a5, 0x003264a5, 0x0032e4a5, 0x003364a5, 0x0033e4a5,
    0x003464a5, 0x0034e4a5, 0x003564a5, 0x0035e4a5, 0x003664a5, 0x0036e4a5, 0x003764a5, 0x0037e4a5,
    0x003864a5, 0x0038e4a5, 0x003964a5, 0x0039e4a5, 0x003a64a5, 0x003ae4a5, 0x003b64a5, 0x003be4a5,
    0x003c64a5, 0x003ce4a5, 0x003d64a5, 0x003de4a5, 0x003ee4a5, 0x003fe4a5, 0x0040e4a5, 0x0041e4a5,
    0x0042e4a5, 0x0043e4a5, 0x0044e4a5, 0x0045e4a5, 0x0046e4a5, 0x0047e4a5, 0x0048e4a5, 0x0049e4a5,
    0x004ae4a5, 0x004be4a5, 0x004ce4a5, 0x004de4a5, 0x004ee4a5, 0x004fe4a5, 0x0050e4a5, 0x0051e4a5,
    0x0052e4a5, 0x0053e4a5, 0x0054e4a5, 0x0055e4a5, 0x0056e4a5, 0x0057e4a5, 0x0058e4a5, 0x0059e4a5,
    0x005ae4a5, 0x005be4a5, 0x005ce4a5, 0x005de4a5, 0x005ee4a5, 0x005fe4a5, 0x0060e4a5, 0x0061e4a5,
    0x0062e4a5, 0x0063e4a5, 0x0064e4a5, 0x0065e4a5, 0x0066e4a5, 0x0067e4a5, 0x0068e4a5, 0x0069e4a5,
    0x006ae4a5, 0x006be4a5, 0x006ce4a5, 0x006de4a5, 0x006ee4a5, 0x006fe4a5, 0x0070e4a5, 0x0071e4a5,
    0x0072e4a5, 0x0073e4a5, 0x0074e4a5, 0x0075e4a5, 0x0076e4a5, 0x0077e4a5, 0x0078e4a5, 0x0079e4a5,
    0x007ae4a5, 0x007be4a5, 0x007ce4a5, 0x007de4a5, 0x007ee4a5, 0x007fe4a5, 0x0080e4a5, 0x0081e4a5,
    0x0082e4a5, 0x0083e4a5, 0x0084e4a5, 0x0085e4a5, 0x0086e4a5, 0x0087e4a5, 0x0088e4a5, 0x0089e4a5,
    0x008ae4a5, 0x008be4a5, 0x008ce4a5, 0x008de4a5, 0x008fe4a5, 0x0091e4a5, 0x0093e4a5, 0x0095e4a5,
    0x0097e4a5, 0x0099e4a5, 0x009be4a5, 0x009de4a5, 0x009fe4a5, 0x00a1e4a5, 0x00a3e4a5, 0x00a5e4a5,
    0x00a7e4a5, 0x00a9e4a5, 0x00abe4a5, 0x00ade4a5, 0x00afe4a5, 0x00b1e4a5, 0x00b3e4a5, 0x00b5e4a5,
    0x00b7e4a5, 0x00b9e4a5, 0x00bbe4a5, 0x00bde4a5, 0x00bfe4a5, 0x00c1e4a5, 0x00c3e4a5, 0x00c5e4a5,
    0x00c7e4a5, 0x00c9e4a5, 0x00cbe4a5, 0x00cde4a5, 0x00cfe4a5, 0x00d1e4a5, 0x00d3e4a5, 0x00d5e4a5,
    0x00d7e4a5, 0x00d9e4a5, 0x00dbe4a5, 0x00dde4a5, 0x00dfe4a5, 0x00e1e4a5, 0x00e3e4a5, 0x00e5e4a5,
    0x00e7e4a5, 0x00e9e4a5, 0x00ebe4a5, 0x00ede4a5, 0x00efe4a5, 0x00f1e4a5, 0x00f3e4a5, 0x00f5e4a5,
    0x00f7e4a5, 0x00f9e4a5, 0x00fbe4a5, 0x00fde4a5, 0x00ffe4a5, 0x0101e4a5, 0x0103e4a5, 0x0105e4a5,
    0x0107e4a5, 0x0109e4a5, 0x010be4a5, 0x010de4a5, 0x010fe4a5, 0x0111e4a5, 0x0113e4a5, 0x0115e4a5,
    0x0117e4a5, 0x0119e4a5, 0x011be4a5, 0x011de4a5, 0x011fe4a5, 0x0121e4a5, 0x0123e4a5, 0x0125e4a5,
    0x0127e4a5, 0x0129e4a5, 0x012be4a5, 0x012de4a5, 0x012fe4a5, 0x0131e4a5, 0x0133e4a5, 0x0135e4a5,
    0x0137e4a5, 0x013be4a5, 0x013fe4a5, 0x0143e4a5, 0x0147e4a5, 0x014be4a5, 0x014fe4a5, 0x0153e4a5,
    0x0157e4a5, 0x015be4a5, 0x015fe4a5, 0x0163e4a5, 0x0167e4a5, 0x016be4a5, 0x016fe4a5, 0x0173e4a5,
    0x0177e4a5, 0x017be4a5, 0x017fe4a5, 0x0183e4a5, 0x0187e4a5, 0x018be4a5, 0x018fe4a5, 0x0193e4a5,
    0x0197e4a5, 0x019be4a5, 0x019fe4a5, 0x01a3e4a5, 0x01a7e4a5, 0x01abe4a5, 0x01afe4a5, 0x01b3e4a5,
    0x01b7e4a5, 0x01bbe4a5, 0x01bfe4a5, 0x01c3e4a5, 0x01c7e4a5, 0x01cbe4a5, 0x01cfe4a5, 0x01d3e4a5,
    0x01d7e4a5, 0x01dbe4a5, 0x01dfe4a5, 0x01e3e4a5, 0x01e7e4a5, 0x01ebe4a5, 0x01efe4a5, 0x01f3e4a5,
    0x01f7e4a5, 0x01fbe4a5, 0x01ffe4a5, 0x0203e4a5, 0x0207e4a5, 0x020be4a5, 0x020fe4a5, 0x0213e4a5,
    0x0217e4a5, 0x021be4a5, 0x021fe4a5, 0x0223e4a5, 0x0227e4a5, 0x022be4a5, 0x022fe4a5, 0x0233e4a5,
    0x0237e4a5, 0x023be4a5, 0x023fe4a5, 0x0243e4a5, 0x0247e4a5, 0x024be4a5, 0x024fe4a5, 0x0253e4a5,
    0x0257e4a5, 0x025be4a5, 0x025fe4a5, 0x0263e4a5, 0x0267e4a5, 0x026be4a5, 0x026fe4a5, 0x0273e4a5,
    0x0277e4a5, 0x027be4a5, 0x027fe4a5, 0x0283e4a5, 0x0287e4a5, 0x028be4a5, 0x028fe4a5, 0x0293e4a5,
    0x0297e4a5, 0x029be4a5, 0x029fe4a5, 0x02a3e4a5, 0x02a7e4a5, 0x02abe4a5, 0x02afe4a5, 0x02b3e4a5,
    0x02bbe4a5, 0x02c3e4a5, 0x02cbe4a5, 0x02d3e4a5, 0x02dbe4a5, 0x02e3e4a5, 0x02ebe4a5, 0x02f3e4a5,
    0x02fbe4a5, 0x0303e4a5, 0x030be4a5, 0x0313e4a5, 0x031be4a5, 0x0323e4a5, 0x032be4a5, 0x0333e4a5,
    0x033be4a5, 0x0343e4a5, 0x034be4a5, 0x0353e4a5, 0x035be4a5, 0x0363e4a5, 0x036be4a5, 0x0373e4a5,
    0x037be4a5, 0x0383e4a5, 0x038be4a5, 0x0393e4a5, 0x039be4a5, 0x03a3e4a5, 0x03abe4a5, 0x03b3e4a5,
    0x03bbe4a5, 0x03c3e4a5, 0x03cbe4a5, 0x03d3e4a5, 0x03dbe4a5, 0x03e3e4a5, 0x03ebe4a5, 0x03f3e4a5,
    0x03fbe4a5, 0x0403e4a5, 0x040be4a5, 0x0413e4a5, 0x041be4a5, 0x0423e4a5, 0x042be4a5, 0x0433e4a5,
    0x043be4a5, 0x0443e4a5, 0x044be4a5, 0x0453e4a5, 0x045be4a5, 0x0463e4a5, 0x046be4a5, 0x0473e4a5,
    0x047be4a5, 0x0483e4a5, 0x048be4a5, 0x0493e4a5, 0x049be4a5, 0x04a3e4a5, 0x04abe4a5, 0x04b3e4a5,
    0x04bbe4a5, 0x04c3e4a5, 0x04cbe4a5, 0x04d3e4a5, 0x04dbe4a5, 0x04e3e4a5, 0x04ebe4a5, 0x04f3e4a5,
    0x04fbe4a5, 0x0503e4a5, 0x050be4a5, 0x0513e4a5, 0x051be4a5, 0x0523e4a5, 0x052be4a5, 0x0533e4a5,
    0x053be4a5, 0x0543e4a5, 0x054be4a5, 0x0553e4a5, 0x055be4a5, 0x0563e4a5, 0x056be4a5, 0x0573e4a5,
    0x057be4a5, 0x0583e4a5, 0x058be4a5, 0x0593e4a5, 0x059be4a5, 0x05a3e4a5, 0x05abe4a5, 0x05b3e4a5,
    0x05bbe4a5, 0x05c3e4a5, 0x05cbe4a5, 0x05d3e4a5, 0x05dbe4a5, 0x05e3e4a5, 0x05ebe4a5, 0x05f3e4a5,
    0x05fbe4a5, 0x060be4a5, 0x061be4a5, 0x062be4a5, 0x063be4a5, 0x064be4a5, 0x065be4a5, 0x465be4a5,
    1,
};

pub const extra_offset_bits = [799]u8{
    0,  0,  0,  0,  0,  0,  0,  0,  2,  2,  2,  2,  2,  2,  2,  2,
    2,  3,  3,  3,  3,  3,  3,  3,  4,  4,  4,  4,  4,  4,  4,  4,
    4,  4,  5,  5,  5,  5,  5,  5,  5,  5,  5,  5,  5,  5,  5,  5,
    5,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,  6,
    7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
    7,  7,  7,  7,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,
    8,  8,  8,  8,  8,  8,  8,  8,  9,  9,  9,  9,  9,  9,  9,  9,
    9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,
    9,  9,  9,  9,  9,  9,  10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 11, 11, 11,
    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 12,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 13, 13, 13, 13, 13, 13, 13,
    13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
    13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
    13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 30,
};

pub const length_slot_base = [56]u32{
    0x00000001, 0x00000002, 0x00000003, 0x00000004, 0x00000005, 0x00000006, 0x00000007, 0x00000008,
    0x00000009, 0x0000000a, 0x0000000b, 0x0000000c, 0x0000000d, 0x0000000e, 0x0000000f, 0x00000010,
    0x00000011, 0x00000012, 0x00000013, 0x00000014, 0x00000015, 0x00000016, 0x00000017, 0x00000018,
    0x00000019, 0x0000001a, 0x0000001b, 0x0000001d, 0x0000001f, 0x00000021, 0x00000023, 0x00000027,
    0x0000002b, 0x0000002f, 0x00000033, 0x00000037, 0x0000003b, 0x00000043, 0x0000004b, 0x00000053,
    0x0000005b, 0x0000006b, 0x0000007b, 0x0000008b, 0x0000009b, 0x000000ab, 0x000000cb, 0x000000eb,
    0x0000012b, 0x000001ab, 0x000002ab, 0x000004ab, 0x000008ab, 0x000108ab, 0x400108ab, 1,
};

pub const extra_length_bits = [54]u8{
    0, 0, 0, 0,  0,  0,  0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,  0,  0,  0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
    2, 2, 2, 2,  3,  3,  3, 3, 4, 4, 4, 4, 4, 5, 5, 6,
    7, 8, 9, 10, 16, 30,
};

const lzms_window_bits: u5 = 21;
const lzms_window: usize = 1 << lzms_window_bits;

pub fn encodeWorkspaceSize(input_len: usize) usize {
    const aligned = (input_len + 7) & ~@as(usize, 7);
    return aligned + (1 << 16) * @sizeOf(u32) + lzms_window * @sizeOf(u32) + 7;
}

const RangeEnc = struct {
    lower: u64 = 0,
    range: u32 = 0xffffffff,
    cache: u16 = 0,
    cache_size: u32 = 1,
    buf: []u8,
    next: isize,
    end: usize,
    overflow: bool = false,

    fn init(buf: []u8) RangeEnc {
        return .{ .buf = buf, .next = -2, .end = buf.len & ~@as(usize, 1) };
    }

    fn shiftLow(self: *RangeEnc) void {
        const lo32: u32 = @truncate(self.lower);
        if (lo32 < 0xffff0000 or self.lower >> 32 != 0) {
            while (true) {
                if (self.next >= 0) {
                    if (self.next < @as(isize, @intCast(self.end))) {
                        std.mem.writeInt(u16, self.buf[@intCast(self.next)..][0..2], self.cache +% @as(u16, @truncate(self.lower >> 32)), .little);
                        self.next += 2;
                    } else {
                        self.overflow = true;
                    }
                } else {
                    self.next += 2;
                }
                self.cache = 0xffff;
                self.cache_size -= 1;
                if (self.cache_size == 0) break;
            }
            self.cache = @truncate(self.lower >> 16);
        }
        self.cache_size += 1;
        self.lower = (self.lower & 0xffff) << 16;
    }

    fn encodeBit(self: *RangeEnc, bit: u32, prob: u32) void {
        if (self.range <= 0xffff) {
            self.range <<= 16;
            self.shiftLow();
        }
        const bound = (self.range >> prob_denom_bits) * prob;
        if (bit == 0) {
            self.range = bound;
        } else {
            self.lower += bound;
            self.range -= bound;
        }
    }

    fn flushRc(self: *RangeEnc) void {
        for (0..4) |_| self.shiftLow();
    }
};

const EncCode = struct {
    num_syms: usize,
    until: u32,
    rebuild_freq: u32,
    freqs: []u32,
    lens: [max_num_syms]u8 = @splat(0),
    codes: [max_num_syms]u32 = @splat(0),

    fn init(self: *EncCode, num_syms: usize, rebuild_freq: u32, freqs: []u32) void {
        self.num_syms = num_syms;
        self.rebuild_freq = rebuild_freq;
        self.freqs = freqs[0..num_syms];
        for (self.freqs) |*f| f.* = 1;
        self.rebuild();
    }

    fn rebuild(self: *EncCode) void {
        huffman.build(max_codeword_len, max_num_syms, self.freqs, self.lens[0..@max(self.num_syms, 2)], self.codes[0..@max(self.num_syms, 2)]);
        self.until = self.rebuild_freq;
    }

    fn emit(self: *EncCode, sym: usize, os: *bits.BackWriter) void {
        os.write(self.codes[sym], @intCast(self.lens[sym]));
        self.freqs[sym] += 1;
        self.until -= 1;
        if (self.until == 0) {
            self.rebuild();
            for (self.freqs) |*f| f.* = (f.* >> 1) + 1;
        }
    }
};

fn encBit(rc: *RangeEnc, bit: u32, state: *u32, comptime num_states: u32, probs: []ProbEntry) void {
    const entry = &probs[state.*];
    state.* = ((state.* << 1) | bit) & (num_states - 1);
    const prob = entry.get();
    entry.update(bit);
    rc.encodeBit(bit, prob);
}

pub fn lzmsEncode(input: []const u8, output: []u8, scratch: []u8) Exception!usize {
    if (output.len < 16) return error.CapacityException;
    const start = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), 8) - @intFromPtr(scratch.ptr);
    if (scratch.len < start) return error.CapacityException;
    const base = scratch[start..];
    const aligned = (input.len + 7) & ~@as(usize, 7);
    if (base.len < aligned + (1 << 16) * @sizeOf(u32) + lzms_window * @sizeOf(u32)) return error.CapacityException;
    const filtered = base[0..input.len];
    @memcpy(filtered, input);
    var usages: [65536]i32 = undefined;
    x86FilterDirected(filtered, &usages, false);
    const head: []u32 = @alignCast(std.mem.bytesAsSlice(u32, base[aligned .. aligned + (1 << 16) * @sizeOf(u32)]));
    const chain_base = aligned + (1 << 16) * @sizeOf(u32);
    const chain: []u32 = @alignCast(std.mem.bytesAsSlice(u32, base[chain_base .. chain_base + lzms_window * @sizeOf(u32)]));
    @memset(head, std.math.maxInt(u32));

    var rc = RangeEnc.init(output);
    var os = bits.BackWriter.init(output);
    var probs: Probabilities = undefined;
    probs.init();

    var literal_freqs: [num_literal_syms]u32 = undefined;
    var lz_offset_freqs: [max_num_offset_syms]u32 = undefined;
    var length_freqs: [num_length_syms]u32 = undefined;
    const num_offset_slots = numOffsetSlots(input.len);

    var literal: EncCode = undefined;
    literal.init(num_literal_syms, literal_rebuild_freq, &literal_freqs);
    var lz_offset: EncCode = undefined;
    lz_offset.init(num_offset_slots, lz_offset_rebuild_freq, &lz_offset_freqs);
    var length: EncCode = undefined;
    length.init(num_length_syms, length_rebuild_freq, &length_freqs);

    var main_state: u32 = 0;
    var match_state: u32 = 0;
    var lz_state: u32 = 0;

    var finder = Finder.init(filtered, head, chain, lzms_window);
    var pos: usize = 0;
    while (pos < filtered.len) {
        switch (finder.choose(pos, filtered.len)) {
            .literal => |byte| {
                encBit(&rc, 0, &main_state, num_main_probs, &probs.main);
                literal.emit(byte, &os);
                pos += 1;
            },
            .match => |m| {
                encBit(&rc, 1, &main_state, num_main_probs, &probs.main);
                encBit(&rc, 0, &match_state, num_match_probs, &probs.match);
                encBit(&rc, 0, &lz_state, num_lz_probs, &probs.lz);
                const slot = getSlot(m.offset, offset_slot_base[0..800]);
                lz_offset.emit(slot, &os);
                const oextra = extra_offset_bits[slot];
                if (oextra != 0) os.write(m.offset - offset_slot_base[slot], @intCast(oextra));
                const lslot = getSlot(m.len, length_slot_base[0..55]);
                length.emit(lslot, &os);
                const lextra = extra_length_bits[lslot];
                if (lextra != 0) os.write(m.len - length_slot_base[lslot], @intCast(lextra));
                pos += m.len;
            },
        }
    }

    const back_start = try os.finish();
    rc.flushRc();
    if (rc.overflow) return error.CapacityException;
    if (rc.next < 0) return error.CapacityException;
    const fwd_end: usize = @intCast(rc.next);
    if (fwd_end > back_start) return error.CapacityException;
    const back_bytes = (output.len & ~@as(usize, 1)) - back_start;
    if (back_bytes > 0) {
        std.mem.copyForwards(u8, output[fwd_end..][0..back_bytes], output[back_start..][0..back_bytes]);
    }
    return fwd_end + back_bytes;
}
