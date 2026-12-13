const std = @import("std");

const bits = @import("bits.zig");
const spec = @import("spec.zig");

pub const DecodeEntry = struct {
    baseline: u16,
    bits: u8,
    extra_bits: u8,
    base_value: u32,
};

pub const EncodeEntry = struct {
    symbol: u8,
    baseline: u16,
    bits: u8,
};

const Slot = struct { symbol: u8, baseline: u16, bits: u8 };

const max_table_size = 512;

pub const Parsed = struct {
    norm: [256]i16 = @splat(0),
    len: usize = 0,
    log: u5 = 0,
    table_size: usize = 0,
    consumed: usize = 0,
};

fn layout(values: []const i16, slots: []Slot) error{DataException}!void {
    const table_size: u16 = @intCast(slots.len);
    const accuracy_log = std.math.log2_int(u16, table_size);
    const table_mask = slots.len - 1;
    const step = (slots.len >> 1) + (slots.len >> 3) + 3;
    var symbol_next: [256]u16 = undefined;
    var high_threshold = slots.len;
    for (values, 0..) |value, symbol| {
        if (value == -1) {
            if (high_threshold == 0) return error.DataException;
            high_threshold -= 1;
            slots[high_threshold] = .{ .symbol = @intCast(symbol), .baseline = 0, .bits = accuracy_log };
            symbol_next[symbol] = 1;
        } else if (value == 0) {
            symbol_next[symbol] = 0;
        } else {
            symbol_next[symbol] = @intCast(value);
        }
    }
    var position: usize = 0;
    for (values, 0..) |value, symbol| {
        if (value <= 0) continue;
        for (0..@as(usize, @intCast(value))) |_| {
            slots[position].symbol = @intCast(symbol);
            position = (position + step) & table_mask;
            while (position >= high_threshold) {
                position = (position + step) & table_mask;
            }
        }
    }
    if (position != 0) return error.DataException;
    for (slots) |*slot| {
        const next_state = symbol_next[slot.symbol];
        symbol_next[slot.symbol] = next_state + 1;
        const width = accuracy_log - std.math.log2_int(u16, next_state);
        slot.bits = width;
        slot.baseline = (@as(u16, next_state) << @intCast(width)) - table_size;
    }
}

pub fn decodeTable(values: []const i16, entries: []DecodeEntry, kind: spec.TableKind) error{DataException}!void {
    var slots: [max_table_size]Slot = undefined;
    try layout(values, slots[0..entries.len]);
    for (slots[0..entries.len], entries) |slot, *entry| {
        const fields = spec.fields(kind, slot.symbol);
        entry.* = .{
            .baseline = slot.baseline,
            .bits = slot.bits,
            .extra_bits = fields.extra,
            .base_value = fields.base,
        };
    }
}

pub fn encodeTable(values: []const i16, entries: []EncodeEntry) error{DataException}!void {
    var slots: [max_table_size]Slot = undefined;
    try layout(values, slots[0..entries.len]);
    for (slots[0..entries.len], entries) |slot, *entry| {
        entry.* = .{ .symbol = slot.symbol, .baseline = slot.baseline, .bits = slot.bits };
    }
}

const CountWindow = struct {
    bytes: []const u8,
    pos: usize = 0,
    window: u32 = 0,
    bit_count: u6 = 0,
    total: usize = 0,

    fn refill(self: *CountWindow) void {
        while (self.bit_count <= 24 and self.pos < self.bytes.len) {
            self.window |= @as(u32, self.bytes[self.pos]) << @as(u5, @intCast(self.bit_count));
            self.bit_count += 8;
            self.pos += 1;
        }
    }

    fn peek(self: *CountWindow, count: u5) error{DataException}!u32 {
        self.refill();
        if (self.bit_count < count) return error.DataException;
        return self.window & ((@as(u32, 1) << count) - 1);
    }

    fn consume(self: *CountWindow, count: u5) void {
        self.window >>= count;
        self.bit_count -= count;
        self.total += count;
    }
};

pub fn readCounts(bytes: []const u8, expected: usize, max_log: u4) error{DataException}!Parsed {
    var window = CountWindow{ .bytes = bytes };
    const biased = try window.peek(4);
    window.consume(4);
    if (biased > max_log -| 5) return error.DataException;
    const accuracy_log: u4 = @intCast(biased + 5);
    var result = Parsed{ .log = accuracy_log };
    var remaining: i32 = (@as(i32, 1) << accuracy_log) + 1;
    var threshold: i32 = @as(i32, 1) << accuracy_log;
    var nb_bits: u5 = accuracy_log + 1;
    var charnum: usize = 0;
    var previous0 = false;
    while (true) {
        if (previous0) {
            while (true) {
                const repeat = try window.peek(2);
                window.consume(2);
                charnum += repeat;
                if (repeat < 3) break;
            }
            if (charnum >= expected) break;
        }
        if (charnum >= expected) break;
        const max = (2 * threshold - 1) - remaining;
        const low = try window.peek(nb_bits - 1);
        var count: i32 = undefined;
        if (low < max) {
            count = @intCast(low);
            window.consume(nb_bits - 1);
        } else {
            count = @intCast(try window.peek(nb_bits));
            window.consume(nb_bits);
            if (count >= threshold) count -= max;
        }
        count -= 1;
        if (count >= 0) remaining -= count else remaining += count;
        result.norm[charnum] = @intCast(count);
        charnum += 1;
        previous0 = count == 0;
        if (charnum >= expected) break;
        if (remaining < threshold) {
            if (remaining <= 1) break;
            const next: u5 = @intCast(std.math.log2_int(u32, @intCast(remaining)) + 1);
            nb_bits = next;
            threshold = @as(i32, 1) << (next - 1);
        }
    }
    if (remaining != 1) return error.DataException;
    if (charnum > expected) return error.DataException;
    result.len = charnum;
    result.table_size = @as(usize, 1) << accuracy_log;
    result.consumed = (window.total + 7) / 8;
    return result;
}

pub fn writeCounts(out: []u8, norm: []const i16, log: u5) ?[]const u8 {
    var writer = bits.Backward.init(out);
    writer.write(log - 5, 4) catch return null;
    const table_size: i32 = @as(i32, 1) << log;
    var remaining: i32 = table_size + 1;
    var threshold: i32 = table_size;
    var nb_bits: u5 = log + 1;
    var previous0 = false;
    var i: usize = 0;
    while (i < norm.len) {
        if (previous0) {
            const start = i;
            while (i < norm.len and norm[i] == 0) i += 1;
            var extra = i - start;
            while (extra >= 3) {
                writer.write(3, 2) catch return null;
                extra -= 3;
            }
            writer.write(extra, 2) catch return null;
            previous0 = false;
            if (i >= norm.len) break;
        }
        const raw = norm[i];
        i += 1;
        const max = (2 * threshold - 1) - remaining;
        var count: i32 = raw;
        remaining -= if (count < 0) -count else count;
        count += 1;
        if (count >= threshold) count += max;
        const width: u5 = if (count < max) nb_bits - 1 else nb_bits;
        writer.write(@intCast(count), width) catch return null;
        previous0 = count == 1;
        if (remaining < 1) break;
        while (remaining < threshold) {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
    return writer.finishRaw() catch null;
}

pub const Normalized = struct { log: u5, count: usize };

pub fn normalize(freq: *const [256]u32, symbol_count: usize, max_log: u5, start_log: u5, norm: *[256]i16) ?Normalized {
    var total: u64 = 0;
    var present: usize = 0;
    for (freq[0..symbol_count]) |f| {
        if (f > 0) present += 1;
        total += f;
    }
    if (present < 2 or total == 0) return null;
    const fit_log: u5 = @intCast(std.math.log2_int(usize, present - 1) + 1);
    var table_log: u5 = @min(max_log, @max(5, @max(start_log, fit_log)));
    while (true) {
        const table_size: u64 = @as(u64, 1) << table_log;
        var counts: [256]i16 = @splat(0);
        const scale: u6 = @as(u6, 62) - table_log;
        const step = (@as(u64, 1) << 62) / total;
        const v_step = @as(u64, 1) << @intCast(scale - 20);
        const rest_to_beat_table = [8]u64{ 0, 473195, 504333, 520860, 550000, 700000, 750000, 830000 };
        var still_to_distribute: i64 = @intCast(table_size);
        var largest: usize = 0;
        var largest_probability: i64 = 0;
        const low_threshold: u32 = @intCast(total >> table_log);
        for (freq[0..symbol_count], 0..) |f, s| {
            if (f == 0) continue;
            if (f <= low_threshold) {
                counts[s] = -1;
                still_to_distribute -= 1;
            } else {
                var probability: i64 = @intCast((@as(u64, f) * step) >> @intCast(scale));
                if (probability < 8) {
                    const rest_to_beat = v_step * rest_to_beat_table[@intCast(probability)];
                    const is_bigger = (@as(u64, f) * step) - (@as(u64, @intCast(probability)) << @intCast(scale)) > rest_to_beat;
                    probability += @intFromBool(is_bigger);
                }
                if (probability > largest_probability) {
                    largest_probability = probability;
                    largest = s;
                }
                counts[s] = @intCast(probability);
                still_to_distribute -= probability;
            }
        }
        if (-still_to_distribute >= @as(i64, counts[largest]) >> 1) {
            if (!normalizeM2(freq, symbol_count, table_log, &counts)) {
                if (table_log >= max_log) return null;
                table_log += 1;
                continue;
            }
        } else {
            counts[largest] += @intCast(still_to_distribute);
        }
        var last_present: usize = 0;
        for (0..symbol_count) |s| {
            if (counts[s] != 0) last_present = s;
        }
        var check: u64 = 0;
        for (0..last_present + 1) |s| {
            check += if (counts[s] < 0) 1 else @intCast(counts[s]);
        }
        if (check != table_size) {
            if (table_log >= max_log) return null;
            table_log += 1;
            continue;
        }
        @memcpy(norm[0..symbol_count], counts[0..symbol_count]);
        return .{ .log = table_log, .count = last_present + 1 };
    }
}

fn normalizeM2(freq: *const [256]u32, symbol_count: usize, table_log: u5, counts: *[256]i16) bool {
    const not_yet_assigned: i16 = -2;
    var total: u64 = 0;
    for (freq[0..symbol_count]) |f| total += f;
    var remaining_total = total;
    @memset(counts[0..symbol_count], 0);
    var distributed: u32 = 0;
    const low_threshold: u32 = @intCast(total >> table_log);
    var low_one: u32 = @intCast((total * 3) >> (table_log + 1));
    for (freq[0..symbol_count], 0..) |f, s| {
        if (f == 0) {
            counts[s] = 0;
        } else if (f <= low_threshold or f <= low_one) {
            counts[s] = 1;
            distributed += 1;
            remaining_total -= f;
        } else {
            counts[s] = not_yet_assigned;
        }
    }
    const table_size: u64 = @as(u64, 1) << table_log;
    var to_distribute: u64 = table_size - distributed;
    if (to_distribute != 0) {
        if (remaining_total / to_distribute > low_one) {
            low_one = @intCast((remaining_total * 3) / (to_distribute * 2));
            for (freq[0..symbol_count], 0..) |f, s| {
                if (counts[s] == not_yet_assigned and f <= low_one) {
                    counts[s] = 1;
                    distributed += 1;
                    remaining_total -= f;
                }
            }
            to_distribute = table_size - distributed;
        }
        if (distributed == symbol_count) {
            var largest_symbol: usize = 0;
            var largest_freq: u64 = 0;
            for (freq[0..symbol_count], 0..) |f, s| {
                if (f > largest_freq) {
                    largest_symbol = s;
                    largest_freq = f;
                }
            }
            counts[largest_symbol] += @intCast(to_distribute);
        } else if (remaining_total == 0) {
            var left = to_distribute;
            var s: usize = 0;
            while (left > 0) {
                if (counts[s] > 0) {
                    counts[s] += 1;
                    left -= 1;
                }
                s = (s + 1) % symbol_count;
            }
        } else {
            const v_step_log: u6 = @as(u6, 62) - table_log;
            const mid = (@as(u64, 1) << (v_step_log - 1)) - 1;
            const r_step = (((@as(u64, 1) << v_step_log) * to_distribute) + mid) / remaining_total;
            var tmp_total = mid;
            for (freq[0..symbol_count], 0..) |f, s| {
                if (counts[s] != not_yet_assigned) continue;
                const end = tmp_total + @as(u64, f) * r_step;
                const s_start: u32 = @intCast(tmp_total >> v_step_log);
                const s_end: u32 = @intCast(end >> v_step_log);
                const weight = s_end - s_start;
                if (weight < 1) return false;
                counts[s] = @intCast(weight);
                tmp_total = end;
            }
        }
    }
    return true;
}

pub const Encoder = struct {
    state_values: [max_table_size]u16,
    delta_bits: [256]u32,
    delta_state: [256]i32,
    cells: [256]u16,
    log: u5,

    pub fn init(table: []const EncodeEntry) Encoder {
        var self: Encoder = .{
            .state_values = undefined,
            .delta_bits = undefined,
            .delta_state = undefined,
            .cells = @splat(0),
            .log = @intCast(std.math.log2_int(usize, table.len)),
        };
        var first: [256]u16 = @splat(0);
        for (table) |entry| self.cells[entry.symbol] += 1;
        var running: u16 = 0;
        for (0..256) |symbol| {
            first[symbol] = running;
            running += self.cells[symbol];
        }
        var next = first;
        for (table, 0..) |entry, state| {
            const slot = next[entry.symbol];
            next[entry.symbol] = slot + 1;
            self.state_values[slot] = @intCast(table.len + state);
        }
        var total: i32 = 0;
        for (0..256) |symbol| {
            const count = self.cells[symbol];
            if (count == 0) {
                self.delta_bits[symbol] = ((@as(u32, self.log) + 1) << 16) - @as(u32, @intCast(table.len));
                self.delta_state[symbol] = 0;
                continue;
            }
            if (count == 1) {
                self.delta_bits[symbol] = (@as(u32, self.log) << 16) - @as(u32, @intCast(table.len));
                self.delta_state[symbol] = total - 1;
                total += 1;
            } else {
                const max_bits_out: u5 = self.log - std.math.log2_int(u16, count - 1);
                const min_state_plus = @as(u32, count) << max_bits_out;
                self.delta_bits[symbol] = (@as(u32, max_bits_out) << 16) -% min_state_plus;
                self.delta_state[symbol] = total - @as(i32, count);
                total += count;
            }
        }
        return self;
    }

    pub const Transition = struct { state: u16, bits: u5, value: u16 };

    pub fn start(self: *const Encoder, symbol: u8) u16 {
        const count_bits: u32 = (self.delta_bits[symbol] + (1 << 15)) >> 16;
        const value: u32 = (count_bits << 16) -% self.delta_bits[symbol];
        const index = @as(i32, @intCast(value >> @as(u5, @intCast(count_bits)))) + self.delta_state[symbol];
        return self.state_values[@intCast(index)];
    }

    pub fn step(self: *const Encoder, state_value: u16, symbol: u8) Transition {
        const state: u32 = state_value;
        const count_bits: u32 = (state + self.delta_bits[symbol]) >> 16;
        const value: u16 = @intCast(state & ((@as(u32, 1) << @as(u5, @intCast(count_bits))) - 1));
        const index = @as(i32, @intCast(state >> @as(u5, @intCast(count_bits)))) + self.delta_state[symbol];
        return .{ .state = self.state_values[@intCast(index)], .bits = @intCast(count_bits), .value = value };
    }

    pub fn encode(self: *const Encoder, symbols: []const u8, count: usize, values: []u16, counts: []u8, initial: *usize, total_bits: *u64) bool {
        if (count == 0) return true;
        const last_symbol: usize = symbols[count - 1];
        if (self.cells[last_symbol] == 0) return false;
        var state: u16 = self.start(symbols[count - 1]);
        var total: u64 = self.log;
        var j = count - 1;
        while (j > 0) {
            j -= 1;
            const symbol: usize = symbols[j];
            if (self.cells[symbol] == 0) return false;
            const transition = self.step(state, @intCast(symbol));
            total += transition.bits;
            values[j] = transition.value;
            counts[j] = @intCast(transition.bits);
            state = transition.state;
        }
        initial.* = @as(usize, state) - (@as(u32, 1) << self.log);
        total_bits.* = total;
        return true;
    }
};

pub fn evaluate(table: []const EncodeEntry, symbols: []const u8, count: usize, values: []u16, counts: []u8, initial: *usize, total_bits: *u64) bool {
    const encoder = Encoder.init(table);
    return encoder.encode(symbols, count, values, counts, initial, total_bits);
}

pub fn estimateBits(table: []const EncodeEntry, freq: *const [256]u32, symbol_count: usize, log: u5) ?u64 {
    var cost: [256]u32 = @splat(0);
    var cells: [256]u16 = @splat(0);
    for (table) |entry| {
        cost[entry.symbol] += (@as(u32, 1) << @as(u4, @intCast(entry.bits))) * entry.bits;
        cells[entry.symbol] += 1;
    }
    var total: u64 = log;
    for (freq[0..symbol_count], 0..) |f, s| {
        if (f == 0) continue;
        if (cells[s] == 0) return null;
        total += (@as(u64, f) * cost[s]) >> log;
    }
    return total;
}
