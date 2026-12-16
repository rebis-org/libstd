const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const model = @import("model.zig");
const range = @import("range.zig");

const Exception = exception_prim.Exception;
const MatchFinder = model.MatchFinder;
const Options = model.Options;
const Prob = model.Prob;
const Properties = model.Properties;

const match_finder_hash_min_bits: u5 = 12;
const match_finder_hash_max_bits: u5 = 20;
const match_finder_hash2_bits: u5 = 16;
const match_finder_hash3_bits: u5 = 17;
const match_finder_hash3_shift: u5 = 32 - @as(u6, match_finder_hash3_bits);
const hash_multiplier = 0x9E3779B1;

const price_scale_shift = 10;
const price_scale = 1 << price_scale_shift;
const bit_price = blk: {
    @setEvalBranchQuota(10000);
    var table: [128]u16 = undefined;
    for (0..128) |i| {
        var probability = (i << 4) + 8;
        if (probability > 2047) probability = 2047;
        const cost = @log2(2048.0 / @as(f64, probability));
        table[i] = @intFromFloat(@round(cost * price_scale));
    }
    break :blk table;
};

const opt_window = 8192;

const distance_literal: u32 = 0xFFFFFFFF;
const distance_short_rep: u32 = 0xFFFFFFFE;
const distance_rep_base: u32 = 0xF0000000;

const Opt = struct {
    price: u32,
    previous_position: u16,
    distance: u32,
    state: u8,
    rep_distances: [4]u32,
};

const Decision = struct { distance: u32, length: u32 };
const MatchPair = struct { length: u16, distance: u32 };
const match_list_max = 64;

const PriceTables = struct {
    is_match: [model.is_match_count][2]u32,
    is_rep: [model.num_states][2]u32,
    is_rep_g0: [model.num_states][2]u32,
    is_rep_g1: [model.num_states][2]u32,
    is_rep_g2: [model.num_states][2]u32,
    is_rep0_long: [model.is_rep0_long_count][2]u32,
    length_prices: [model.low_coder_count][model.max_match_len + 1]u32,
    repeat_length_prices: [model.low_coder_count][model.max_match_len + 1]u32,
    slot: [model.num_len_to_pos_states][64]u32,
    distance_prices: [model.num_len_to_pos_states][model.num_full_distances]u32,
    align_prices: [model.align_size]u32,
};

const Finder = struct {
    head: []u32,
    chain: []u32,
    son: []u32,
    hash2: []u32,
    hash3: []u32,
    hash_mask: u32,
    chain_window: usize,

    fn carve(workspace: *io.Workspace, properties: Properties, kind: MatchFinder) Exception!Finder {
        const chain = try workspace.take(u32, matchFinderChainSize(properties.dictionary_size));
        const son = if (kind == .bt4) try workspace.take(u32, 2 * matchFinderChainSize(properties.dictionary_size)) else @constCast(&.{});
        const head = try workspace.take(u32, matchFinderHashSize(properties.dictionary_size));
        const hash2 = try workspace.take(u32, @as(usize, 1) << match_finder_hash2_bits);
        const hash3 = try workspace.take(u32, @as(usize, 1) << match_finder_hash3_bits);
        return .{
            .head = head,
            .chain = chain,
            .son = son,
            .hash2 = hash2,
            .hash3 = hash3,
            .hash_mask = @intCast(matchFinderHashSize(properties.dictionary_size) - 1),
            .chain_window = matchFinderChainSize(properties.dictionary_size),
        };
    }

    fn plan(workspace_plan: *io.WorkspacePlan, properties: Properties, kind: MatchFinder) Exception!void {
        try workspace_plan.take(u32, matchFinderChainSize(properties.dictionary_size));
        if (kind == .bt4) try workspace_plan.take(u32, 2 * matchFinderChainSize(properties.dictionary_size));
        try workspace_plan.take(u32, matchFinderHashSize(properties.dictionary_size));
        try workspace_plan.take(u32, @as(usize, 1) << match_finder_hash2_bits);
        try workspace_plan.take(u32, @as(usize, 1) << match_finder_hash3_bits);
    }

    fn reset(self: *Finder) void {
        @memset(self.head, 0);
        @memset(self.hash2, 0);
        @memset(self.hash3, 0);
    }
};

pub fn encodedSizeBound(input_len: usize) usize {
    return input_len +| (input_len / 4) +| 64;
}

fn matchFinderHashBits(dictionary_size: u32) u5 {
    var bits: u5 = 0;
    var window_size: u32 = dictionary_size;
    while (window_size > 1) : (window_size >>= 1) bits += 1;
    if (bits > 0) bits -= 1;
    if (bits < match_finder_hash_min_bits) bits = match_finder_hash_min_bits;
    if (bits > match_finder_hash_max_bits) bits = match_finder_hash_max_bits;
    return bits;
}

fn matchFinderHashSize(dictionary_size: u32) usize {
    return @as(usize, 1) << matchFinderHashBits(dictionary_size);
}

fn matchFinderChainSize(dictionary_size: u32) usize {
    return @as(usize, dictionary_size) + 1;
}

pub fn workspaceSize(properties: Properties) usize {
    return workspaceSizeFor(properties, .hash_chain);
}

pub fn workspaceSizeBt(properties: Properties) usize {
    return workspaceSizeFor(properties, .bt4);
}

fn workspaceSizeFor(properties: Properties, kind: MatchFinder) usize {
    var plan = io.WorkspacePlan.init(null);
    plan.take(u8, properties.dictionary_size) catch return 0;
    Finder.plan(&plan, properties, kind) catch return 0;
    model.Probabilities.plan(&plan) catch return 0;
    plan.take(Opt, opt_window + 1) catch return 0;
    plan.take(Decision, opt_window) catch return 0;
    plan.take(PriceTables, 1) catch return 0;
    plan.take(u32, properties.literalContextCount() << 8) catch return 0;
    return std.mem.alignForward(usize, plan.required() + (@alignOf(u32) - 1) + (@alignOf(u16) - 1), @alignOf(u64));
}

inline fn bitPrice(prob: Prob, bit: u1) u32 {
    const index = prob >> 4;
    if (bit == 0) return bit_price[index];
    const complement = 2048 - @as(u32, prob);
    return bit_price[if (complement > 2047) 127 else complement >> 4];
}

inline fn bitTreePrice(comptime num_bits: u5, probs: []const Prob, symbol: u32) u32 {
    var price: u32 = 0;
    var node: u32 = 1;
    inline for (0..num_bits) |i| {
        const bit = (symbol >> @intCast(num_bits - 1 - i)) & 1;
        price += bitPrice(probs[node], @intCast(bit));
        node = (node << 1) | bit;
    }
    return price;
}

inline fn bitTreeReversePrice(num_bits: u5, probs: []const Prob, symbol: u32) u32 {
    var price: u32 = 0;
    var node: u32 = 1;
    var i: u5 = 0;
    while (i < num_bits) : (i += 1) {
        const bit = (symbol >> i) & 1;
        price += bitPrice(probs[node], @intCast(bit));
        node = (node << 1) | bit;
    }
    return price;
}

inline fn literalPrice(probs: []const Prob, byte: u8) u32 {
    var price: u32 = 0;
    var symbol: u32 = 1;
    var literal: u32 = byte;
    inline for (0..8) |_| {
        const bit: u1 = @intCast((literal >> 7) & 1);
        literal <<= 1;
        price += bitPrice(probs[symbol], bit);
        symbol = (symbol << 1) | bit;
    }
    return price;
}

inline fn matchedLiteralPrice(probs: []const Prob, literal: u8, match_byte: u8) u32 {
    var price: u32 = 0;
    var symbol: u32 = 1;
    var literal_bits: u32 = literal;
    var match_bits: u32 = match_byte;
    var use_match = true;
    inline for (0..8) |_| {
        if (symbol >= 0x100) break;
        const match_bit = (match_bits >> 7) & 1;
        match_bits <<= 1;
        const bit = (literal_bits >> 7) & 1;
        literal_bits <<= 1;
        const index = if (use_match) ((1 + match_bit) << 8) + symbol else symbol;
        price += bitPrice(probs[index], @intCast(bit));
        symbol = (symbol << 1) | bit;
        if (match_bit != bit) use_match = false;
    }
    return price;
}

inline fn fillTreePrices(comptime num_bits: u5, probs: []const Prob, out: []u32) void {
    var node_price: [512]u32 = undefined;
    node_price[1] = 0;
    const internal: usize = @as(usize, 1) << num_bits;
    for (1..internal) |node| {
        node_price[2 * node] = node_price[node] + bitPrice(probs[node], 0);
        node_price[2 * node + 1] = node_price[node] + bitPrice(probs[node], 1);
    }
    for (0..internal) |symbol| out[symbol] = node_price[internal + symbol];
}

fn fillLengthPrices(model_: model.LengthModel, position_state: u32, out: []u32) void {
    var low_prices: [8]u32 = undefined;
    fillTreePrices(3, model_.low[position_state * (1 << 3) ..][0..(1 << 3)], &low_prices);
    var mid_prices: [8]u32 = undefined;
    fillTreePrices(3, model_.mid[position_state * (1 << 3) ..][0..(1 << 3)], &mid_prices);
    var high_prices: [256]u32 = undefined;
    fillTreePrices(8, model_.high[0..256], &high_prices);
    const choice0_zero = bitPrice(model_.choice[0], 0);
    const choice0_one = bitPrice(model_.choice[0], 1);
    const choice1_zero = bitPrice(model_.choice[1], 0);
    const choice1_one = bitPrice(model_.choice[1], 1);
    var raw: u32 = 0;
    while (raw <= model.max_match_len - model.match_min_len) : (raw += 1) {
        const length = raw + model.match_min_len;
        out[length] = if (raw < 8)
            choice0_zero + low_prices[raw]
        else if (raw < 16)
            choice0_one + choice1_zero + mid_prices[raw - 8]
        else
            choice0_one + choice1_one + high_prices[raw - 16];
    }
}

fn lengthPrice(model_: model.LengthModel, position_state: u32, raw_length: u32) u32 {
    if (raw_length < 8) {
        return bitPrice(model_.choice[0], 0) + bitTreePrice(3, model_.low[position_state * (1 << 3) ..][0..(1 << 3)], raw_length);
    }
    if (raw_length < 16) {
        return bitPrice(model_.choice[0], 1) + bitPrice(model_.choice[1], 0) +
            bitTreePrice(3, model_.mid[position_state * (1 << 3) ..][0..(1 << 3)], raw_length - 8);
    }
    return bitPrice(model_.choice[0], 1) + bitPrice(model_.choice[1], 1) + bitTreePrice(8, model_.high, raw_length - 16);
}

fn encodePosSlot(distance: u32) u32 {
    const wide_distance: u64 = distance;
    if (wide_distance < 4) return distance;
    const bit_index = 63 - @clz(wide_distance);
    const slot_offset = (wide_distance - (@as(u64, 1) << @intCast(bit_index))) >> @intCast(bit_index - 1);
    return 2 * @as(u32, @intCast(bit_index)) + @as(u32, @intCast(slot_offset));
}

const PriceCounter = struct {
    price: u64 = 0,

    pub inline fn encodeBit(self: *PriceCounter, prob: *Prob, symbol: u1) Exception!void {
        self.price += bitPrice(prob.*, symbol);
        model.updateProb(prob, symbol);
    }

    pub inline fn encodeDirectBits(self: *PriceCounter, value: u32, num_bits: u5) Exception!void {
        _ = value;
        self.price += @as(u64, num_bits) << price_scale_shift;
    }
};

pub const Encoder = struct {
    properties: Properties,
    dictionary: []u8,
    dictionary_pos: u32 = 0,
    dictionary_full: bool = false,
    total_pos: u32 = 0,
    finder: Finder,
    range_coder: range.Encoder,
    probabilities: model.Probabilities,
    match_finder_depth: u32,
    nice_len: u32,
    match_finder: MatchFinder,
    reps: [4]u32 = .{ 0, 0, 0, 0 },
    state: u32 = 0,
    input: []const u8 = &.{},
    input_base: usize = 0,
    opt: []Opt,
    decisions: []Decision,
    prices: *PriceTables,
    literal_prices: []u32,
    dictionary_mask: u32,

    pub fn init(properties: Properties, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!Encoder {
        try properties.validate();
        var workspace = try io.Workspace.init(scratch.ptr, scratch.len);
        const dictionary = try workspace.take(u8, properties.dictionary_size);
        const finder = try Finder.carve(&workspace, properties, options.match_finder);
        const probabilities = try model.Probabilities.carve(&workspace);
        const opt = try workspace.take(Opt, opt_window + 1);
        const decisions = try workspace.take(Decision, opt_window);
        const prices = &(try workspace.take(PriceTables, 1))[0];
        const literal_prices = try workspace.take(u32, properties.literalContextCount() << 8);
        var self = Encoder{
            .properties = properties,
            .dictionary = dictionary,
            .finder = finder,
            .range_coder = range.Encoder.init(writer),
            .probabilities = probabilities,
            .match_finder_depth = options.match_finder_depth,
            .nice_len = options.nice_len,
            .match_finder = options.match_finder,
            .opt = opt,
            .decisions = decisions,
            .prices = prices,
            .literal_prices = literal_prices,
            .dictionary_mask = if (properties.dictionary_size & (properties.dictionary_size - 1) == 0) properties.dictionary_size - 1 else 0,
        };
        self.probabilities.reset();
        self.finder.reset();
        return self;
    }

    pub fn setRangeEncoder(self: *Encoder, range_coder: range.Encoder) void {
        self.range_coder = range_coder;
    }

    pub fn putByte(self: *Encoder, byte: u8) void {
        self.dictionary[self.dictionary_pos] = byte;
        self.dictionary_pos += 1;
        self.total_pos +%= 1;
        if (self.dictionary_pos == self.dictionary.len) {
            self.dictionary_pos = 0;
            self.dictionary_full = true;
        }
    }

    pub fn resetModelKeepDictionary(self: *Encoder) void {
        self.probabilities.reset();
        self.state = 0;
        self.reps = .{ 0, 0, 0, 0 };
    }

    pub fn snapshotModel(self: *const Encoder, probabilities: []Prob) void {
        self.probabilities.snapshot(probabilities);
    }

    pub fn restoreModel(self: *Encoder, probabilities: []const Prob) void {
        self.probabilities.restore(probabilities);
    }

    pub fn encodeInput(self: *Encoder, input: []const u8, marker_required: bool) Exception!void {
        self.input = input;
        self.input_base = self.total_pos;
        var position: usize = 0;
        while (position < input.len) {
            const window_length = @min(opt_window, input.len - position);
            self.buildPrices();
            const decision_count = self.planWindow(position, window_length);
            try self.encodeWindow(position, decision_count);
            position += window_length;
        }
        if (marker_required) {
            const position_state = self.total_pos & ((@as(u32, 1) << @intCast(self.properties.pb)) - 1);
            const state2 = (self.state << model.num_pos_bits_max) + position_state;
            try self.range_coder.encodeBit(&self.probabilities.table("is_match")[state2], 1);
            try self.range_coder.encodeBit(&self.probabilities.table("is_rep")[self.state], 0);
            self.reps = .{ self.reps[0], self.reps[0], self.reps[1], self.reps[2] };
            self.state = model.updateStateMatch(self.state);
            try self.encodeLength(&self.range_coder, position_state, 0);
            try self.encodeEndMarker(&self.range_coder);
        }
        try self.range_coder.finish();
        self.input = &.{};
    }

    pub fn estimateInput(self: *Encoder, input: []const u8) Exception!u64 {
        return self.estimateInputCapped(input, std.math.maxInt(u64));
    }

    pub fn estimateInputCapped(self: *Encoder, input: []const u8, price_limit: u64) Exception!u64 {
        self.input = input;
        self.input_base = self.total_pos;
        var price_counter = PriceCounter{};
        const pb_mask = (@as(u32, 1) << @intCast(self.properties.pb)) - 1;
        var matches: [match_list_max]MatchPair = undefined;
        var position: usize = 0;
        while (position < input.len) {
            const abs_pos = self.input_base + position;
            const position_state = @as(u32, @truncate(abs_pos)) & pb_mask;
            const state2 = (self.state << model.num_pos_bits_max) + position_state;
            const max_length = @min(model.max_match_len, input.len - position);
            var rep_lengths: [4]usize = .{ 0, 0, 0, 0 };
            var best_rep_index: usize = 0;
            var best_rep_length: usize = 0;
            if (abs_pos > 0) {
                for (0..4) |rep_index| {
                    const distance = @as(usize, self.reps[rep_index]) + 1;
                    if (distance > abs_pos) continue;
                    const match_length = self.matchLen(abs_pos - distance, abs_pos, max_length);
                    rep_lengths[rep_index] = match_length;
                    if (match_length > best_rep_length) {
                        best_rep_length = match_length;
                        best_rep_index = rep_index;
                    }
                }
            }
            const count = self.findMatches(position, &matches);
            const found_length: usize = if (count > 0) matches[count - 1].length else 0;
            const lit_price = bitPrice(self.probabilities.table("is_match")[state2], 0) + self.literalLivePrice(input[position]);
            const rep_ok = best_rep_length >= model.match_min_len and
                self.repLivePrice(state2, position_state, best_rep_index, best_rep_length) < best_rep_length * lit_price;
            const match_ok = found_length >= model.match_min_len and
                self.matchLivePrice(state2, position_state, matches[count - 1].distance, found_length) < found_length * lit_price;
            const decision: Decision = if ((rep_ok and best_rep_length >= found_length) or (rep_ok and !match_ok))
                .{ .distance = distance_rep_base | @as(u32, @intCast(best_rep_index)), .length = @intCast(best_rep_length) }
            else if (match_ok)
                .{ .distance = matches[count - 1].distance - 1, .length = @intCast(found_length) }
            else if (rep_lengths[0] >= 1 and bitPrice(self.probabilities.table("is_match")[state2], 1) +
                bitPrice(self.probabilities.table("is_rep")[self.state], 1) +
                bitPrice(self.probabilities.table("is_rep_g0")[self.state], 0) +
                bitPrice(self.probabilities.table("is_rep0_long")[state2], 0) < lit_price)
                .{ .distance = distance_short_rep, .length = 1 }
            else
                .{ .distance = distance_literal, .length = 1 };
            position = try self.emit(&price_counter, position, decision, true);
            if (price_counter.price > price_limit) break;
        }
        self.input = &.{};
        return price_counter.price;
    }

    fn emit(self: *Encoder, coder: anytype, position: usize, decision: Decision, comptime insert_covered: bool) Exception!usize {
        const position_state = self.total_pos & ((@as(u32, 1) << @intCast(self.properties.pb)) - 1);
        const state2 = (self.state << model.num_pos_bits_max) + position_state;
        var next = position;
        if (decision.distance == distance_literal) {
            try coder.encodeBit(&self.probabilities.table("is_match")[state2], 0);
            try self.encodeLiteral(coder, self.input[position]);
            self.state = model.updateStateLiteral(self.state);
            self.putByte(self.input[position]);
            next += 1;
        } else if (decision.distance == distance_short_rep) {
            try coder.encodeBit(&self.probabilities.table("is_match")[state2], 1);
            try coder.encodeBit(&self.probabilities.table("is_rep")[self.state], 1);
            try coder.encodeBit(&self.probabilities.table("is_rep_g0")[self.state], 0);
            try coder.encodeBit(&self.probabilities.table("is_rep0_long")[state2], 0);
            self.state = model.updateStateShortRep(self.state);
            self.putByte(self.getByte(self.reps[0] + 1));
            next += 1;
        } else if (decision.distance >= distance_rep_base) {
            const index: u2 = @intCast(decision.distance - distance_rep_base);
            try coder.encodeBit(&self.probabilities.table("is_match")[state2], 1);
            try coder.encodeBit(&self.probabilities.table("is_rep")[self.state], 1);
            try self.encodeRepIndex(coder, state2, index);
            model.rotateReps(&self.reps, index);
            try self.encodeRepLength(coder, position_state, decision.length - model.match_min_len);
            self.state = model.updateStateRep(self.state);
            self.copyBytes(position, decision.length);
            next += decision.length;
            if (comptime insert_covered) self.insertSkipped(position, decision.length);
        } else {
            const distance = decision.distance + 1;
            try coder.encodeBit(&self.probabilities.table("is_match")[state2], 1);
            try coder.encodeBit(&self.probabilities.table("is_rep")[self.state], 0);
            model.pushRep(&self.reps, distance - 1);
            self.state = model.updateStateMatch(self.state);
            const raw_length = decision.length - model.match_min_len;
            try self.encodeLength(coder, position_state, raw_length);
            try self.encodeDistance(coder, raw_length, distance - 1);
            self.copyBytes(position, decision.length);
            next += decision.length;
            if (comptime insert_covered) self.insertSkipped(position, decision.length);
        }
        return next;
    }

    fn encodeWindow(self: *Encoder, window_start: usize, decision_count: usize) Exception!void {
        var pending_decisions = decision_count;
        var position = window_start;
        while (pending_decisions > 0) {
            pending_decisions -= 1;
            position = try self.emit(&self.range_coder, position, self.decisions[pending_decisions], false);
        }
    }

    fn encodeRepIndex(self: *Encoder, coder: anytype, state2: u32, index: u2) Exception!void {
        try coder.encodeBit(&self.probabilities.table("is_rep_g0")[self.state], @intFromBool(index != 0));
        if (index == 0) {
            try coder.encodeBit(&self.probabilities.table("is_rep0_long")[state2], 1);
            return;
        }
        try coder.encodeBit(&self.probabilities.table("is_rep_g1")[self.state], @intFromBool(index != 1));
        if (index == 1) return;
        try coder.encodeBit(&self.probabilities.table("is_rep_g2")[self.state], @intFromBool(index != 2));
    }

    fn encodeLiteral(self: *Encoder, coder: anytype, byte: u8) Exception!void {
        const prev_byte: u32 = if (self.dictionary_pos == 0 and !self.dictionary_full) 0 else self.getByte(1);
        const literal_state = ((self.total_pos & ((@as(u32, 1) << @intCast(self.properties.lp)) - 1)) << @intCast(self.properties.lc)) +
            (prev_byte >> @intCast(8 - self.properties.lc));
        const probs = self.probabilities.table("literal")[literal_state * model.literal_probs_count ..][0..model.literal_probs_count];
        var symbol: u32 = 1;
        var literal_byte = byte;
        if (self.state >= 7) {
            var match_byte = self.getByte(self.reps[0] + 1);
            while (symbol < 0x100) {
                const match_bit: u1 = @intCast((match_byte >> 7) & 1);
                match_byte <<= 1;
                const bit: u1 = @intCast((literal_byte >> 7) & 1);
                literal_byte <<= 1;
                try coder.encodeBit(&probs[((@as(u32, 1) + match_bit) << 8) + symbol], bit);
                symbol = (symbol << 1) | bit;
                if (match_bit != bit) break;
            }
        }
        while (symbol < 0x100) {
            const bit: u1 = @intCast((literal_byte >> 7) & 1);
            literal_byte <<= 1;
            try coder.encodeBit(&probs[symbol], bit);
            symbol = (symbol << 1) | bit;
        }
    }

    fn encodeLength(self: *Encoder, coder: anytype, position_state: u32, length: u32) Exception!void {
        try self.probabilities.length(false).encode(coder, position_state, length);
    }

    fn encodeRepLength(self: *Encoder, coder: anytype, position_state: u32, length: u32) Exception!void {
        try self.probabilities.length(true).encode(coder, position_state, length);
    }

    fn encodeDistance(self: *Encoder, coder: anytype, raw_length: u32, distance: u32) Exception!void {
        const pos_slot = encodePosSlot(distance);
        var length_state = raw_length;
        if (length_state > model.num_len_to_pos_states - 1) length_state = model.num_len_to_pos_states - 1;
        try model.bitTreeEncode(coder, self.probabilities.table("pos_slot_decoders")[length_state * (1 << 6) ..][0..(1 << 6)], 6, pos_slot);
        if (pos_slot < 4) return;
        const num_direct_bits = (pos_slot >> 1) - 1;
        const base_distance = (@as(u32, 2) | (pos_slot & 1)) << @intCast(num_direct_bits);
        const offset = distance - base_distance;
        if (pos_slot < model.end_pos_model_index) {
            try model.bitTreeReverseEncode(coder, self.probabilities.table("pos_decoders")[base_distance - pos_slot ..], @intCast(num_direct_bits), offset);
        } else {
            try coder.encodeDirectBits(offset >> model.num_align_bits, @intCast(num_direct_bits - model.num_align_bits));
            try model.bitTreeReverseEncode(coder, self.probabilities.table("align_decoder"), model.num_align_bits, offset & ((@as(u32, 1) << model.num_align_bits) - 1));
        }
    }

    fn encodeEndMarker(self: *Encoder, coder: anytype) Exception!void {
        const pos_slot: u32 = 63;
        const length_state: u32 = 0;
        try model.bitTreeEncode(coder, self.probabilities.table("pos_slot_decoders")[length_state * (1 << 6) ..][0..(1 << 6)], 6, pos_slot);
        const num_direct_bits = (pos_slot >> 1) - 1;
        const base_distance: u32 = (@as(u32, 2) | (pos_slot & 1)) << @intCast(num_direct_bits);
        const offset: u32 = 0xFFFFFFFF - base_distance;
        try coder.encodeDirectBits(offset >> model.num_align_bits, @intCast(num_direct_bits - model.num_align_bits));
        try model.bitTreeReverseEncode(coder, self.probabilities.table("align_decoder"), model.num_align_bits, offset & ((@as(u32, 1) << model.num_align_bits) - 1));
    }

    fn buildPrices(self: *Encoder) void {
        const prices = self.prices;
        inline for (.{ "is_match", "is_rep", "is_rep_g0", "is_rep_g1", "is_rep_g2", "is_rep0_long" }) |name| {
            const probs = self.probabilities.table(name);
            const rows = &@field(prices.*, name);
            for (probs, 0..) |probability, index| {
                rows[index][0] = bitPrice(probability, 0);
                rows[index][1] = bitPrice(probability, 1);
            }
        }
        const position_states: usize = @as(usize, 1) << @intCast(self.properties.pb);
        const length_model = self.probabilities.length(false);
        const repeat_length_model = self.probabilities.length(true);
        for (0..position_states) |position_state| {
            fillLengthPrices(length_model, @intCast(position_state), &prices.length_prices[position_state]);
            fillLengthPrices(repeat_length_model, @intCast(position_state), &prices.repeat_length_prices[position_state]);
        }
        for (0..model.num_len_to_pos_states) |length_state| {
            const slot_probs = self.probabilities.table("pos_slot_decoders")[length_state * (1 << 6) ..][0..(1 << 6)];
            fillTreePrices(6, slot_probs, &prices.slot[length_state]);
            var distance: u32 = 0;
            while (distance < model.num_full_distances) : (distance += 1) {
                if (distance < 4) {
                    prices.distance_prices[length_state][distance] = prices.slot[length_state][distance];
                    continue;
                }
                const pos_slot = encodePosSlot(distance);
                const direct_count: u5 = @intCast((pos_slot >> 1) - 1);
                const base_distance = (@as(u32, 2) | (pos_slot & 1)) << direct_count;
                prices.distance_prices[length_state][distance] = prices.slot[length_state][pos_slot] +
                    bitTreeReversePrice(direct_count, self.probabilities.table("pos_decoders")[base_distance - pos_slot ..], distance - base_distance);
            }
        }
        {
            var align_tmp: [model.align_size]u32 = undefined;
            fillTreePrices(model.num_align_bits, self.probabilities.table("align_decoder")[0..model.align_size], &align_tmp);
            for (0..model.align_size) |align_index| {
                const reversed: u32 = @bitReverse(@as(u16, @intCast(align_index))) >> @intCast(16 - model.num_align_bits);
                prices.align_prices[align_index] = align_tmp[reversed];
            }
        }
        const contexts = self.properties.literalContextCount();
        for (0..contexts) |context| {
            const probs = self.probabilities.table("literal")[context * model.literal_probs_count ..][0..model.literal_probs_count];
            fillTreePrices(8, probs[0..256], self.literal_prices[context * 256 ..][0..256]);
        }
    }

    inline fn distancePrice(self: *const Encoder, length_state: u32, distance: u32) u32 {
        if (distance < model.num_full_distances) return self.prices.distance_prices[length_state][distance];
        const slot = encodePosSlot(distance);
        const direct_count = (slot >> 1) - 1;
        return self.prices.slot[length_state][slot] +
            (direct_count - model.num_align_bits) * price_scale +
            self.prices.align_prices[distance & (model.align_size - 1)];
    }

    fn literalLivePrice(self: *const Encoder, byte: u8) u32 {
        const prev_byte: u32 = if (self.dictionary_pos == 0 and !self.dictionary_full) 0 else self.getByte(1);
        const literal_state = ((self.total_pos & ((@as(u32, 1) << @intCast(self.properties.lp)) - 1)) << @intCast(self.properties.lc)) +
            (prev_byte >> @intCast(8 - self.properties.lc));
        const probs = self.probabilities.table("literal")[literal_state * model.literal_probs_count ..][0..model.literal_probs_count];
        if (self.state >= 7) return matchedLiteralPrice(probs, byte, self.getByte(self.reps[0] + 1));
        return literalPrice(probs, byte);
    }

    fn distanceLivePrice(self: *const Encoder, raw_length: u32, distance: u32) u32 {
        const pos_slot = encodePosSlot(distance);
        const length_state: u32 = @min(raw_length, model.num_len_to_pos_states - 1);
        const price = bitTreePrice(6, self.probabilities.table("pos_slot_decoders")[length_state * (1 << 6) ..][0..(1 << 6)], pos_slot);
        if (pos_slot < 4) return price;
        const num_direct_bits: u5 = @intCast((pos_slot >> 1) - 1);
        const base_distance = (@as(u32, 2) | (pos_slot & 1)) << num_direct_bits;
        const offset = distance - base_distance;
        if (pos_slot < model.end_pos_model_index) {
            return price + bitTreeReversePrice(num_direct_bits, self.probabilities.table("pos_decoders")[base_distance - pos_slot ..], offset);
        }
        return price + @as(u32, num_direct_bits - model.num_align_bits) * price_scale +
            bitTreeReversePrice(model.num_align_bits, self.probabilities.table("align_decoder"), offset & (model.align_size - 1));
    }

    fn matchLivePrice(self: *const Encoder, state2: u32, position_state: u32, distance: u32, length: usize) u32 {
        const raw_length: u32 = @intCast(length - model.match_min_len);
        return bitPrice(self.probabilities.table("is_match")[state2], 1) + bitPrice(self.probabilities.table("is_rep")[self.state], 0) +
            lengthPrice(self.probabilities.length(false), position_state, raw_length) +
            self.distanceLivePrice(raw_length, distance - 1);
    }

    fn repLivePrice(self: *const Encoder, state2: u32, position_state: u32, rep_index: usize, length: usize) u32 {
        var price = bitPrice(self.probabilities.table("is_match")[state2], 1) + bitPrice(self.probabilities.table("is_rep")[self.state], 1);
        price += switch (rep_index) {
            0 => bitPrice(self.probabilities.table("is_rep_g0")[self.state], 0) + bitPrice(self.probabilities.table("is_rep0_long")[state2], 1),
            1 => bitPrice(self.probabilities.table("is_rep_g0")[self.state], 1) + bitPrice(self.probabilities.table("is_rep_g1")[self.state], 0),
            2 => bitPrice(self.probabilities.table("is_rep_g0")[self.state], 1) + bitPrice(self.probabilities.table("is_rep_g1")[self.state], 1) + bitPrice(self.probabilities.table("is_rep_g2")[self.state], 0),
            else => bitPrice(self.probabilities.table("is_rep_g0")[self.state], 1) + bitPrice(self.probabilities.table("is_rep_g1")[self.state], 1) + bitPrice(self.probabilities.table("is_rep_g2")[self.state], 1),
        };
        const raw_length: u32 = @intCast(length - model.match_min_len);
        return price + lengthPrice(self.probabilities.length(true), position_state, raw_length);
    }

    inline fn relax(self: *Encoder, node_index: usize, price: u32, previous_position: u16, distance: u32, state: u32, rep_distances: *const [4]u32) void {
        const node = &self.opt[node_index];
        if (price < node.price) {
            node.price = price;
            node.previous_position = previous_position;
            node.distance = distance;
            node.state = @intCast(state);
            node.rep_distances = rep_distances.*;
        }
    }

    fn planWindow(self: *Encoder, window_start: usize, window_length: usize) usize {
        const opt = self.opt;
        const prices = self.prices;
        const pb_mask = (@as(u32, 1) << @intCast(self.properties.pb)) - 1;
        const lp_mask = (@as(u32, 1) << @intCast(self.properties.lp)) - 1;
        const lc_shift: u5 = @intCast(8 - self.properties.lc);
        opt[0] = .{
            .price = 0,
            .previous_position = 0,
            .distance = distance_literal,
            .state = @intCast(self.state),
            .rep_distances = self.reps,
        };
        for (opt[1 .. window_length + 1]) |*opt_entry| opt_entry.price = std.math.maxInt(u32);
        var matches: [match_list_max]MatchPair = undefined;
        var i: usize = 0;
        while (i < window_length) : (i += 1) {
            const node = opt[i];
            const base_price = node.price;
            const abs_pos = self.input_base + window_start + i;
            const abs32: u32 = @truncate(abs_pos);
            const position_state = abs32 & pb_mask;
            const state = node.state;
            const state2 = (@as(u32, state) << model.num_pos_bits_max) + position_state;
            const prev_byte: u32 = if (abs_pos == 0) 0 else self.byteAt(abs_pos - 1);
            const literal_state = ((abs32 & lp_mask) << @intCast(self.properties.lc)) + (prev_byte >> lc_shift);
            const lit_row = self.probabilities.table("literal")[literal_state * model.literal_probs_count ..][0..model.literal_probs_count];
            var literal_cost = prices.is_match[state2][0];
            if (state < 7) {
                literal_cost += self.literal_prices[literal_state * 256 + self.input[window_start + i]];
            } else {
                literal_cost += matchedLiteralPrice(lit_row, self.input[window_start + i], self.byteAt(abs_pos - node.rep_distances[0] - 1));
            }
            self.relax(i + 1, base_price + literal_cost, @intCast(i), distance_literal, model.updateStateLiteral(state), &node.rep_distances);
            if (abs_pos > 0) {
                const rep_distance = node.rep_distances[0];
                if (rep_distance < abs_pos) {
                    if (self.byteAt(abs_pos) == self.byteAt(abs_pos - rep_distance - 1)) {
                        const price = base_price + prices.is_match[state2][1] + prices.is_rep[state][1] +
                            prices.is_rep_g0[state][0] + prices.is_rep0_long[state2][0];
                        self.relax(i + 1, price, @intCast(i), distance_short_rep, model.updateStateShortRep(state), &node.rep_distances);
                    }
                    const rep_base = base_price + prices.is_match[state2][1] + prices.is_rep[state][1];
                    const max_length = @min(model.max_match_len, window_length - i);
                    for (0..4) |rep_index| {
                        const distance = node.rep_distances[rep_index] +% 1;
                        if (rep_index > 0 and node.rep_distances[rep_index] == node.rep_distances[rep_index - 1]) continue;
                        if (distance <= abs_pos) {
                            const rep_length = self.matchLen(abs_pos - distance, abs_pos, max_length);
                            if (rep_length >= model.match_min_len) {
                                const rep_price = rep_base + switch (rep_index) {
                                    0 => prices.is_rep_g0[state][0] + prices.is_rep0_long[state2][1],
                                    1 => prices.is_rep_g0[state][1] + prices.is_rep_g1[state][0],
                                    2 => prices.is_rep_g0[state][1] + prices.is_rep_g1[state][1] + prices.is_rep_g2[state][0],
                                    else => prices.is_rep_g0[state][1] + prices.is_rep_g1[state][1] + prices.is_rep_g2[state][1],
                                };
                                var next_distances = node.rep_distances;
                                model.rotateReps(&next_distances, @intCast(rep_index));
                                const rep_state = model.updateStateRep(state);
                                var candidate_length: usize = model.match_min_len;
                                while (candidate_length <= rep_length) : (candidate_length += 1) {
                                    self.relax(i + candidate_length, rep_price + prices.repeat_length_prices[position_state][candidate_length], @intCast(i), distance_rep_base | @as(u32, @intCast(rep_index)), rep_state, &next_distances);
                                }
                            }
                        }
                    }
                }
            }
            const count = self.findMatches(window_start + i, &matches);
            if (count > 0) {
                const match_base = base_price + prices.is_match[state2][1] + prices.is_rep[state][0];
                const match_state = model.updateStateMatch(state);
                var previous_length: u32 = model.match_min_len - 1;
                for (matches[0..count]) |match_pair| {
                    const clipped_length = @min(@as(usize, match_pair.length), window_length - i);
                    if (clipped_length < model.match_min_len) continue;
                    if (clipped_length <= previous_length) break;
                    const next_distances: [4]u32 = .{ match_pair.distance - 1, node.rep_distances[0], node.rep_distances[1], node.rep_distances[2] };
                    var candidate_length: usize = previous_length + 1;
                    while (candidate_length <= clipped_length) : (candidate_length += 1) {
                        const length_state = @min(@as(u32, @intCast(candidate_length - model.match_min_len)), model.num_len_to_pos_states - 1);
                        self.relax(i + candidate_length, match_base + prices.length_prices[position_state][candidate_length] + self.distancePrice(length_state, match_pair.distance - 1), @intCast(i), match_pair.distance - 1, match_state, &next_distances);
                    }
                    previous_length = @intCast(clipped_length);
                }
            }
        }
        var end_position: usize = window_length;
        var decision_count: usize = 0;
        while (end_position > 0) {
            const node = opt[end_position];
            self.decisions[decision_count] = .{ .distance = node.distance, .length = @intCast(end_position - node.previous_position) };
            end_position = node.previous_position;
            decision_count += 1;
        }
        return decision_count;
    }

    fn insertSkipped(self: *Encoder, position: usize, length: usize) void {
        var cursor = position + 1;
        const span_end = position + length;
        while (cursor < span_end) : (cursor += 1) {
            if (cursor + 4 > self.input.len) return;
            if (self.input_base + cursor >= std.math.maxInt(u32)) return;
            if (self.match_finder == .bt4) {
                _ = self.btWalk(cursor, &.{}, false);
                continue;
            }
            if (self.match_finder != .hash_chain) continue;
            _ = self.insertChain(cursor);
            _ = self.insertShort(cursor);
        }
    }

    fn insertShort(self: *Encoder, position: usize) struct { second: u32, third: u32 } {
        const abs_pos = self.input_base + position;
        const key_bytes = self.input[position..];
        const word2 = @as(u32, key_bytes[0]) | (@as(u32, key_bytes[1]) << 8);
        const second = self.finder.hash2[word2];
        self.finder.hash2[word2] = @intCast(abs_pos + 1);
        const word3 = word2 | (@as(u32, key_bytes[2]) << 16);
        const hash3_index = hash3Index(word3);
        const third = self.finder.hash3[hash3_index];
        self.finder.hash3[hash3_index] = @intCast(abs_pos + 1);
        return .{ .second = second, .third = third };
    }

    fn insertChain(self: *Encoder, position: usize) u32 {
        const abs_pos = self.input_base + position;
        const hash = self.hash4(position);
        const slot = abs_pos % self.finder.chain_window;
        const previous = self.finder.head[hash];
        self.finder.chain[slot] = previous;
        self.finder.head[hash] = @intCast(abs_pos + 1);
        return previous;
    }

    fn shortMatches(self: *Encoder, position: usize, matches: []MatchPair) usize {
        const abs_pos = self.input_base + position;
        if (abs_pos >= std.math.maxInt(u32)) return 0;
        const candidates = self.insertShort(position);
        var count: usize = 0;
        if (candidates.second != 0) {
            const distance = abs_pos - (candidates.second - 1);
            if (distance < self.finder.chain_window) {
                matches[count] = .{ .length = 2, .distance = @intCast(distance) };
                count += 1;
            }
        }
        if (candidates.third != 0) {
            const previous_position = candidates.third - 1;
            const distance = abs_pos - previous_position;
            if (distance < self.finder.chain_window) {
                var verify_length: u32 = 0;
                while (verify_length < 3 and self.byteAt(previous_position + verify_length) == self.byteAt(abs_pos + verify_length)) verify_length += 1;
                if (verify_length >= model.match_min_len and (count == 0 or verify_length > matches[0].length)) {
                    matches[count] = .{ .length = @intCast(verify_length), .distance = @intCast(distance) };
                    count += 1;
                }
            }
        }
        return count;
    }

    fn btWalk(self: *Encoder, position: usize, matches: []MatchPair, comptime collect: bool) usize {
        const abs_pos = self.input_base + position;
        if (abs_pos >= std.math.maxInt(u32)) {
            if (comptime collect) return self.tailMatches(position, matches);
            return 0;
        }
        if (position + model.max_match_len >= self.input.len) {
            if (comptime collect) return self.tailMatches(position, matches);
            return 0;
        }
        const length_limit: usize = @min(self.input.len - position, model.max_match_len);
        const hash = self.hash4(position);
        const slot = abs_pos % self.finder.chain_window;
        var ptr0: *u32 = &self.finder.son[slot * 2 + 1];
        var ptr1: *u32 = &self.finder.son[slot * 2];
        ptr0.* = 0;
        ptr1.* = 0;
        var cur = self.finder.head[hash];
        self.finder.head[hash] = @intCast(abs_pos + 1);
        var length0: usize = 0;
        var length1: usize = 0;
        var count: usize = if (comptime collect) self.shortMatches(position, matches) else 0;
        var best_length: usize = if (comptime collect) (if (count > 0) matches[count - 1].length else 0) else 0;
        const oldest_entry: u32 = if (abs_pos < self.finder.chain_window) 1 else @intCast(abs_pos - self.finder.chain_window + 2);
        var depth: u32 = if (comptime collect) self.match_finder_depth else self.match_finder_depth *% 4;
        const input = self.input;
        const input_base = self.input_base;
        while (cur >= oldest_entry and depth != 0) : (depth -= 1) {
            if (cur - 1 == abs_pos) break;
            const distance = abs_pos - (cur - 1);
            const pair_slot = if (slot >= distance) slot - distance else self.finder.chain_window + slot - distance;
            const pair = pair_slot * 2;
            const candidate_position = cur - 1;
            var length = @min(length0, length1);
            var candidate_before: bool = undefined;
            if (candidate_position >= input_base) {
                const candidate_offset = @as(usize, candidate_position) - input_base;
                if (input[candidate_offset + length] == input[position + length]) {
                    length += 1;
                    if (length != length_limit and input[candidate_offset + length] == input[position + length]) {
                        length = self.matchLen(candidate_position, abs_pos, length_limit);
                    }
                }
                candidate_before = input[candidate_offset + length] < input[position + length];
            } else {
                const input_byte = input[position + length];
                if (self.byteAt(candidate_position + length) == input_byte) {
                    length += 1;
                    if (length != length_limit) {
                        const next_input_byte = input[position + length];
                        if (self.byteAt(candidate_position + length) == next_input_byte) {
                            length = self.matchLen(candidate_position, abs_pos, length_limit);
                        }
                    }
                }
                candidate_before = self.byteAt(candidate_position + length) < input[position + length];
            }
            if (comptime collect) {
                if (best_length < length) {
                    best_length = length;
                    if (count < matches.len) {
                        matches[count] = .{ .length = @intCast(length), .distance = @intCast(distance) };
                        count += 1;
                    }
                    if (length == length_limit or length >= self.nice_len) {
                        ptr1.* = self.finder.son[pair];
                        ptr0.* = self.finder.son[pair + 1];
                        return count;
                    }
                }
            }
            if (candidate_before) {
                ptr1.* = cur;
                cur = self.finder.son[pair + 1];
                ptr1 = &self.finder.son[pair + 1];
                length1 = length;
            } else {
                ptr0.* = cur;
                cur = self.finder.son[pair];
                ptr0 = &self.finder.son[pair];
                length0 = length;
            }
        }
        ptr0.* = 0;
        ptr1.* = 0;
        return count;
    }

    fn hcFindMatches(self: *Encoder, position: usize, matches: []MatchPair) usize {
        if (position + 4 > self.input.len) return self.tailMatches(position, matches);
        const abs_pos = self.input_base + position;
        if (abs_pos >= std.math.maxInt(u32)) return 0;
        const max_length: usize = @min(self.input.len - position, model.max_match_len);
        const window = self.finder.chain_window;
        const slot = abs_pos % window;
        var head_entry = self.insertChain(position);
        var count: usize = self.shortMatches(position, matches);
        var best_length: usize = if (count > 0) matches[count - 1].length else 0;
        var depth: u32 = self.match_finder_depth;
        while (head_entry != 0 and depth != 0) : (depth -= 1) {
            const previous_position: usize = head_entry - 1;
            const distance = abs_pos - previous_position;
            if (distance >= window) break;
            const length = self.matchLen(previous_position, abs_pos, max_length);
            if (length > best_length) {
                best_length = length;
                if (count < matches.len) {
                    matches[count] = .{ .length = @intCast(length), .distance = @intCast(distance) };
                    count += 1;
                }
                if (length == max_length or length >= self.nice_len) break;
            }
            const prev_slot = if (slot >= distance) slot - distance else window + slot - distance;
            head_entry = self.finder.chain[prev_slot];
        }
        return count;
    }

    fn tailMatches(self: *const Encoder, position: usize, matches: []MatchPair) usize {
        if (position + 2 > self.input.len) return 0;
        const abs_pos = self.input_base + position;
        const max_distance = @min(@min(@as(usize, abs_pos), @as(usize, self.properties.dictionary_size)), 1 << 12);
        const max_length: usize = @min(self.input.len - position, model.max_match_len);
        var best_length: usize = 0;
        var count: usize = 0;
        var distance: usize = 1;
        while (distance <= max_distance) : (distance += 1) {
            const previous_position = abs_pos - distance;
            if (self.byteAt(abs_pos) != self.byteAt(previous_position)) continue;
            const length = self.matchLen(previous_position, abs_pos, max_length);
            if (length > best_length) {
                best_length = length;
                matches[count] = .{ .length = @intCast(length), .distance = @intCast(distance) };
                count += 1;
                if (length >= max_length or count == matches.len) break;
            }
        }
        return count;
    }

    fn findMatches(self: *Encoder, position: usize, matches: []MatchPair) usize {
        if (self.match_finder == .bt4) return self.btWalk(position, matches, true);
        return self.hcFindMatches(position, matches);
    }

    fn hash4(self: *const Encoder, position: usize) u32 {
        const key_bytes = self.input[position..][0..4];
        const word = @as(u32, key_bytes[0]) | (@as(u32, key_bytes[1]) << 8) | (@as(u32, key_bytes[2]) << 16) | (@as(u32, key_bytes[3]) << 24);
        var hash = word *% hash_multiplier;
        hash ^= hash >> 16;
        return hash & self.finder.hash_mask;
    }

    fn hash3Index(word: u32) u32 {
        return (word *% hash_multiplier) >> match_finder_hash3_shift;
    }

    fn copyBytes(self: *Encoder, position: usize, length: u32) void {
        var cursor: usize = position;
        var remaining: usize = length;
        while (remaining > 0) {
            const batch = @min(remaining, self.dictionary.len - self.dictionary_pos);
            @memcpy(self.dictionary[self.dictionary_pos..][0..batch], self.input[cursor..][0..batch]);
            self.dictionary_pos += @intCast(batch);
            self.total_pos +%= @intCast(batch);
            if (self.dictionary_pos == self.dictionary.len) {
                self.dictionary_pos = 0;
                self.dictionary_full = true;
            }
            cursor += batch;
            remaining -= batch;
        }
    }

    inline fn byteAt(self: *const Encoder, abs_pos: usize) u8 {
        if (abs_pos >= self.input_base) return self.input[abs_pos - self.input_base];
        return self.dictionary[if (self.dictionary_mask != 0) abs_pos & self.dictionary_mask else abs_pos % self.dictionary.len];
    }

    inline fn matchLen(self: *const Encoder, first_position: usize, second_position: usize, max_length: usize) usize {
        if (first_position >= self.input_base) {
            return kernels.matchLen8(self.input, first_position - self.input_base, second_position - self.input_base, max_length);
        }
        var length: usize = 0;
        const dictionary_index = if (self.dictionary_mask != 0) first_position & self.dictionary_mask else first_position % self.dictionary.len;
        const first_span = @min(@min(self.input_base - first_position, max_length), self.dictionary.len - dictionary_index);
        if (first_span > 0) {
            const input_offset = second_position - self.input_base;
            var offset: usize = 0;
            while (offset + 8 <= first_span and std.mem.readInt(u64, self.dictionary[dictionary_index + offset ..][0..8], .little) == std.mem.readInt(u64, self.input[input_offset + offset ..][0..8], .little)) offset += 8;
            while (offset < first_span and self.dictionary[dictionary_index + offset] == self.input[input_offset + offset]) offset += 1;
            length += offset;
            if (offset < first_span) return length;
        }
        if (length < max_length) {
            const position = first_position + length;
            if (position >= self.input_base) {
                return length + kernels.matchLen8(self.input, position - self.input_base, second_position - self.input_base + length, max_length - length);
            }
            while (length < max_length and self.byteAt(first_position + length) == self.byteAt(second_position + length)) length += 1;
        }
        return length;
    }

    fn getByte(self: *const Encoder, distance: u32) u8 {
        const position = if (distance <= self.dictionary_pos)
            self.dictionary_pos - distance
        else
            @as(u32, @intCast(self.dictionary.len)) - distance + self.dictionary_pos;
        return self.dictionary[position];
    }
};

fn encodeInner(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    const needed = if (options.match_finder == .bt4) workspaceSizeBt(options.properties) else workspaceSize(options.properties);
    if (scratch.len < needed) return error.CapacityException;
    var encoder = try Encoder.init(options.properties, writer, scratch, options);
    try encoder.encodeInput(input, options.marker_required);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    try options.properties.validate();
    var counter = measurement.Counter.init(null);
    try encodeInner(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

pub fn estimatedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    return estimatedSizeCapped(input, scratch, options, std.math.maxInt(usize));
}

pub fn estimatedSizeCapped(input: []const u8, scratch: []u8, options: Options, byte_limit: usize) Exception!usize {
    try options.properties.validate();
    var properties = options.properties;
    if (input.len < properties.dictionary_size) {
        var clamp: u32 = model.dictionary_min;
        while (clamp < input.len) clamp <<= 1;
        if (clamp < properties.dictionary_size) properties.dictionary_size = clamp;
    }
    const needed = if (options.match_finder == .bt4) workspaceSizeBt(properties) else workspaceSize(properties);
    if (scratch.len < needed) return error.CapacityException;
    var probe_options = options;
    probe_options.properties = properties;
    var drain = std.Io.Writer.fixed(&.{});
    var encoder = try Encoder.init(properties, &drain, scratch, probe_options);
    const payload_limit: u64 = if (byte_limit >= 6)
        @min(@as(u64, @intCast(byte_limit - 6)), std.math.maxInt(u64) >> 13)
    else
        0;
    const price = try encoder.estimateInputCapped(input, payload_limit << 13);
    const payload = std.math.cast(usize, (price + (1 << 13) - 1) >> 13) orelse return error.ResourceException;
    return payload + 6;
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    try options.properties.validate();
    if (input.len + output.len > options.max_work) return error.ResourceException;
    var destination = std.Io.Writer.fixed(output);
    encodeInner(input, &destination, scratch, options) catch |err| switch (err) {
        error.IoException => return error.CapacityException,
        else => return err,
    };
    return destination.end;
}

pub fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    try options.properties.validate();
    if (input.len > options.max_work) return error.ResourceException;
    try encodeInner(input, writer, scratch, options);
}
