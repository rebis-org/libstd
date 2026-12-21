const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");

pub const Exception = exception_prim.Exception;

pub fn Carved(comptime Arena: type, comptime T: type) type {
    return if (Arena == *io.Workspace) T else void;
}

pub fn markUsed(values: anytype) void {
    inline for (values) |value| _ = value;
}

pub const dictionary_min = 1 << 12;
pub const dictionary_max = 1 << 30;

pub fn dictionaryFromWire(raw: u32) u32 {
    return @max(raw, dictionary_min);
}

pub fn validateShape(lc: u32, lp: u32, pb: u32, dictionary_size: u32) Exception!void {
    const context_bits = std.math.add(u32, lc, lp) catch return error.UnsupportedException;
    if (context_bits > 4 or pb > 4) return error.UnsupportedException;
    if (dictionary_size < dictionary_min or dictionary_size > dictionary_max) return error.UnsupportedException;
}

pub const PackedShape = struct { lc: u4, lp: u4, pb: u4 };

pub fn packShape(lc: u4, lp: u4, pb: u4) u8 {
    return @intCast((@as(u32, pb) * 5 + lp) * 9 + lc);
}

pub fn unpackShape(byte: u8) ?PackedShape {
    if (byte >= 9 * 5 * 5) return null;
    return .{
        .lc = @intCast(byte % 9),
        .lp = @intCast((byte / 9) % 5),
        .pb = @intCast(byte / 45),
    };
}

pub const Properties = struct {
    lc: u4,
    lp: u4,
    pb: u4,
    dictionary_size: u32,

    pub fn encode(self: Properties) u8 {
        return packShape(self.lc, self.lp, self.pb);
    }

    pub fn decode(properties_byte: u8, dictionary_size: u32) Exception!Properties {
        const shape = unpackShape(properties_byte) orelse return error.DataException;
        const properties: Properties = .{
            .lc = shape.lc,
            .lp = shape.lp,
            .pb = shape.pb,
            .dictionary_size = dictionary_size,
        };
        try properties.validate();
        return properties;
    }

    pub fn validate(self: Properties) Exception!void {
        try validateShape(self.lc, self.lp, self.pb, self.dictionary_size);
    }

    pub fn literalContextCount(self: Properties) usize {
        return @as(usize, 1) << @intCast(self.lp + self.lc);
    }
};

pub const MatchFinder = enum { hash_chain, bt4 };

pub const Options = struct {
    properties: Properties,
    unpack_size: ?u64 = null,
    marker_required: bool = false,
    allow_eopm: bool = false,
    reject_trailing: bool = false,
    max_work: u64 = std.math.maxInt(u64),
    match_finder_depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: MatchFinder = .bt4,
};

pub const Prob = u16;
pub const prob_init: Prob = 1 << 10;
pub const prob_total_bits = 11;
pub const prob_move_bits = 5;
pub const top_value = 1 << 24;
pub const num_states = 12;
pub const num_pos_bits_max = 4;
pub const num_len_to_pos_states = 4;
pub const match_min_len = 2;
pub const max_match_len = 273;

pub const end_pos_model_index = 14;
pub const num_full_distances = 1 << (end_pos_model_index >> 1);
pub const num_align_bits = 4;
pub const align_size = 1 << num_align_bits;
pub const is_match_count = num_states << num_pos_bits_max;
pub const is_rep0_long_count = num_states << num_pos_bits_max;
pub const pos_slot_decoder_count = num_len_to_pos_states;
pub const pos_decoders_count = 1 + num_full_distances - end_pos_model_index;
pub const low_coder_count = 1 << num_pos_bits_max;
pub const mid_coder_count = 1 << num_pos_bits_max;
pub const literal_probs_count = 0x300;
pub const max_literal_context_count = 1 << 4;

pub inline fn updateProb(prob: *Prob, symbol: u1) void {
    const probability: u32 = prob.*;
    if (symbol == 0) {
        prob.* = @intCast(probability + (((@as(u32, 1) << prob_total_bits) - probability) >> prob_move_bits));
    } else {
        prob.* = @intCast(probability - (probability >> prob_move_bits));
    }
}

pub fn updateStateLiteral(state: u32) u32 {
    if (state < 4) return 0;
    if (state < 10) return state - 3;
    return state - 6;
}

pub fn updateStateMatch(state: u32) u32 {
    return if (state < 7) 7 else 10;
}

pub fn updateStateRep(state: u32) u32 {
    return if (state < 7) 8 else 11;
}

pub fn updateStateShortRep(state: u32) u32 {
    return if (state < 7) 9 else 11;
}

pub inline fn rotateReps(reps: *[4]u32, index: u2) void {
    const chosen = reps[index];
    var cursor: u2 = index;
    while (cursor > 0) : (cursor -= 1) reps[cursor] = reps[cursor - 1];
    reps[0] = chosen;
}

pub inline fn pushRep(reps: *[4]u32, distance: u32) void {
    reps[3] = reps[2];
    reps[2] = reps[1];
    reps[1] = reps[0];
    reps[0] = distance;
}

pub inline fn bitTreeDecode(coder: anytype, probs: []Prob, comptime num_bits: u5) u32 {
    var node: u32 = 1;
    inline for (0..num_bits) |_| {
        const bit = coder.decodeBit(&probs[node]);
        node = (node << 1) + bit;
    }
    return node - (@as(u32, 1) << num_bits);
}

pub inline fn bitTreeReverseDecode(coder: anytype, probs: []Prob, num_bits: u5) u32 {
    var node: u32 = 1;
    var symbol: u32 = 0;
    var i: u32 = 0;
    while (i < num_bits) : (i += 1) {
        const bit = coder.decodeBit(&probs[node]);
        node = (node << 1) + bit;
        symbol |= @as(u32, bit) << @intCast(i);
    }
    return symbol;
}

pub inline fn bitTreeEncode(coder: anytype, probs: []Prob, num_bits: u5, symbol: u32) Exception!void {
    var node: u32 = 1;
    var i = num_bits;
    while (i > 0) : (i -= 1) {
        const bit: u1 = @intCast((symbol >> @intCast(i - 1)) & 1);
        try coder.encodeBit(&probs[node], bit);
        node = (node << 1) + bit;
    }
}

pub inline fn bitTreeReverseEncode(coder: anytype, probs: []Prob, num_bits: u5, symbol: u32) Exception!void {
    var node: u32 = 1;
    var i: u32 = 0;
    while (i < num_bits) : (i += 1) {
        const bit: u1 = @intCast((symbol >> @intCast(i)) & 1);
        try coder.encodeBit(&probs[node], bit);
        node = (node << 1) + bit;
    }
}

pub const LengthModel = struct {
    choice: []Prob,
    low: []Prob,
    mid: []Prob,
    high: []Prob,

    pub inline fn decode(self: LengthModel, coder: anytype, position_state: u32) u32 {
        if (coder.decodeBit(&self.choice[0]) == 0) {
            return bitTreeDecode(coder, self.low[position_state * (1 << 3) ..][0..(1 << 3)], 3);
        }
        if (coder.decodeBit(&self.choice[1]) == 0) {
            return 8 + bitTreeDecode(coder, self.mid[position_state * (1 << 3) ..][0..(1 << 3)], 3);
        }
        return 16 + bitTreeDecode(coder, self.high, 8);
    }

    pub inline fn encode(self: LengthModel, coder: anytype, position_state: u32, length: u32) Exception!void {
        if (length < 8) {
            try coder.encodeBit(&self.choice[0], 0);
            try bitTreeEncode(coder, self.low[position_state * (1 << 3) ..][0..(1 << 3)], 3, length);
        } else if (length < 16) {
            try coder.encodeBit(&self.choice[0], 1);
            try coder.encodeBit(&self.choice[1], 0);
            try bitTreeEncode(coder, self.mid[position_state * (1 << 3) ..][0..(1 << 3)], 3, length - 8);
        } else {
            try coder.encodeBit(&self.choice[0], 1);
            try coder.encodeBit(&self.choice[1], 1);
            try bitTreeEncode(coder, self.high, 8, length - 16);
        }
    }
};

pub const Probabilities = struct {
    store: []Prob,

    const region_lengths = .{
        .literal = literal_probs_count * max_literal_context_count,
        .is_match = is_match_count,
        .is_rep = num_states,
        .is_rep_g0 = num_states,
        .is_rep_g1 = num_states,
        .is_rep_g2 = num_states,
        .is_rep0_long = is_rep0_long_count,
        .pos_slot_decoders = pos_slot_decoder_count * (1 << 6),
        .pos_decoders = pos_decoders_count,
        .align_decoder = align_size,
        .len_choice = 2,
        .len_low = low_coder_count * (1 << 3),
        .len_mid = mid_coder_count * (1 << 3),
        .len_high = 1 << 8,
        .rep_len_choice = 2,
        .rep_len_low = low_coder_count * (1 << 3),
        .rep_len_mid = mid_coder_count * (1 << 3),
        .rep_len_high = 1 << 8,
    };

    pub fn count() usize {
        var total: usize = 0;
        inline for (@typeInfo(@TypeOf(region_lengths)).@"struct".field_names) |name| {
            total += @field(region_lengths, name);
        }
        return total;
    }

    pub fn carve(arena: anytype) Exception!Carved(@TypeOf(arena), Probabilities) {
        const store = try arena.take(Prob, count());
        if (comptime @TypeOf(arena) == *io.Workspace) {
            return .{ .store = store };
        } else {
            markUsed(.{store});
            return;
        }
    }

    pub fn reset(self: *Probabilities) void {
        @memset(self.store, prob_init);
    }

    pub fn snapshot(self: *const Probabilities, destination: []Prob) void {
        @memcpy(destination[0..self.store.len], self.store);
    }

    pub fn restore(self: *Probabilities, source: []const Prob) void {
        @memcpy(self.store, source[0..self.store.len]);
    }

    pub inline fn table(self: *const Probabilities, comptime name: []const u8) []Prob {
        const start = comptime blk: {
            var offset: usize = 0;
            var found = false;
            for (@typeInfo(@TypeOf(region_lengths)).@"struct".field_names) |candidate| {
                if (std.mem.eql(u8, candidate, name)) {
                    found = true;
                    break;
                }
                offset += @field(region_lengths, candidate);
            }
            if (!found) @compileError("unknown probability region: " ++ name);
            break :blk offset;
        };
        return self.store[start..][0..@field(region_lengths, name)];
    }

    pub inline fn length(self: *const Probabilities, comptime repeat: bool) LengthModel {
        return .{
            .choice = self.table(if (repeat) "rep_len_choice" else "len_choice"),
            .low = self.table(if (repeat) "rep_len_low" else "len_low"),
            .mid = self.table(if (repeat) "rep_len_mid" else "len_mid"),
            .high = self.table(if (repeat) "rep_len_high" else "len_high"),
        };
    }
};

pub fn modelProbCount(properties: Properties) usize {
    _ = properties;
    return Probabilities.count();
}

pub fn modelSize(properties: Properties) usize {
    return modelProbCount(properties) * @sizeOf(Prob);
}
