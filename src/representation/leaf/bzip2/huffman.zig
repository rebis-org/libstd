const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const bits = @import("bits.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub const Lengths = [spec.max_groups][spec.max_alpha_size]u8;
pub const Codes = [spec.max_groups][spec.max_alpha_size]u32;

pub const Selection = struct {
    groups: u32,
    selectors: u32,
};

pub fn buildCode(freq: []const u32, alpha_size: u32, lens: []u8, codes: []u32) void {
    var weight: [spec.max_alpha_size * 2]u32 = undefined;
    var parent: [spec.max_alpha_size * 2]i32 = undefined;
    var heap: [spec.max_alpha_size + 2]u32 = undefined;
    for (freq[0..alpha_size], 0..) |value, index| {
        weight[index + 1] = (if (value == 0) 1 else value) << 8;
    }
    while (true) {
        weight[0] = 0;
        parent[0] = -2;
        heap[0] = 0;
        var n_heap: u32 = 0;
        for (1..alpha_size + 1) |index| {
            parent[index] = -1;
            n_heap += 1;
            heap[n_heap] = @intCast(index);
            upHeap(&heap, &weight, n_heap);
        }
        var n_nodes: u32 = alpha_size;
        while (n_heap > 1) {
            const first = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downHeap(&heap, &weight, n_heap, 1);
            const second = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downHeap(&heap, &weight, n_heap, 1);
            n_nodes += 1;
            parent[first] = @intCast(n_nodes);
            parent[second] = @intCast(n_nodes);
            weight[n_nodes] = addWeights(weight[first], weight[second]);
            parent[n_nodes] = -1;
            n_heap += 1;
            heap[n_heap] = n_nodes;
            upHeap(&heap, &weight, n_heap);
        }
        var too_long = false;
        for (0..alpha_size) |index| {
            var depth: u32 = 0;
            var node: u32 = @intCast(index + 1);
            while (parent[node] >= 0) {
                node = @intCast(parent[node]);
                depth += 1;
            }
            lens[index] = @intCast(depth);
            if (depth > spec.max_code_len) too_long = true;
        }
        if (!too_long) break;
        for (1..alpha_size + 1) |index| {
            weight[index] = ((1 + (weight[index] >> 8) / 2) << 8) | (weight[index] & 0xff);
        }
    }
    assignCodes(lens, alpha_size, codes);
}

fn assignCodes(lens: []const u8, alpha_size: u32, codes: []u32) void {
    var min_len: u32 = spec.max_code_len;
    for (lens[0..alpha_size]) |len| {
        if (len < min_len) min_len = len;
    }
    var vector: u32 = 0;
    var len = min_len;
    while (len <= spec.max_code_len) : (len += 1) {
        for (0..alpha_size) |index| {
            if (lens[index] == len) {
                codes[index] = vector;
                vector += 1;
            }
        }
        vector <<= 1;
    }
}

fn addWeights(left: u32, right: u32) u32 {
    const left_freq = left & 0xffffff00;
    const right_freq = right & 0xffffff00;
    const left_depth = left & 0xff;
    const right_depth = right & 0xff;
    return (left_freq + right_freq) | (1 + @max(left_depth, right_depth));
}

fn upHeap(heap: *[spec.max_alpha_size + 2]u32, weight: *const [spec.max_alpha_size * 2]u32, start: u32) void {
    var node = start;
    const value = heap[node];
    while (weight[value] < weight[heap[node >> 1]]) {
        heap[node] = heap[node >> 1];
        node >>= 1;
    }
    heap[node] = value;
}

fn downHeap(heap: *[spec.max_alpha_size + 2]u32, weight: *const [spec.max_alpha_size * 2]u32, n_heap: u32, start: u32) void {
    var node = start;
    const value = heap[node];
    while (true) {
        var child = node << 1;
        if (child > n_heap) break;
        if (child < n_heap and weight[heap[child + 1]] < weight[heap[child]]) child += 1;
        if (weight[value] < weight[heap[child]]) break;
        heap[node] = heap[child];
        node = child;
    }
    heap[node] = value;
}

const root_bits = 10;
const root_size = 1 << root_bits;
const len_shift = 10;
const symbol_mask = (1 << len_shift) - 1;

pub const Table = struct {
    min_len: u8,
    max_len: u8,
    limit: [spec.max_code_len + 1]u32,
    base: [spec.max_code_len + 2]u32,
    perm: [spec.max_alpha_size]u16,
    root: [root_size]u16,
};

pub fn buildTable(lens: []const u8, alpha_size: u32) Exception!Table {
    var table: Table = undefined;
    @memset(&table.limit, 0);
    @memset(&table.base, 0);
    @memset(&table.perm, 0);
    table.min_len = spec.max_code_len;
    table.max_len = 0;
    var symbol: u32 = 0;
    while (symbol < alpha_size) : (symbol += 1) {
        const len = lens[symbol];
        if (len < 1 or len > spec.max_code_len) return error.DataException;
        if (len < table.min_len) table.min_len = len;
        if (len > table.max_len) table.max_len = len;
    }
    if (table.min_len > table.max_len) return error.DataException;
    var count: [spec.max_code_len + 2]u32 = undefined;
    @memset(&count, 0);
    symbol = 0;
    while (symbol < alpha_size) : (symbol += 1) count[lens[symbol] + 1] += 1;
    var len: u32 = 1;
    while (len <= spec.max_code_len + 1) : (len += 1) count[len] += count[len - 1];
    var place: u32 = 0;
    len = table.min_len;
    while (len <= table.max_len) : (len += 1) {
        symbol = 0;
        while (symbol < alpha_size) : (symbol += 1) {
            if (lens[symbol] != len) continue;
            if (place >= spec.max_alpha_size) return error.DataException;
            table.perm[place] = @intCast(symbol);
            place += 1;
        }
    }
    if (place != alpha_size) return error.DataException;
    @memset(&table.base, 0);
    symbol = 0;
    while (symbol < alpha_size) : (symbol += 1) table.base[lens[symbol] + 1] += 1;
    len = 1;
    while (len <= spec.max_code_len + 1) : (len += 1) table.base[len] += table.base[len - 1];
    @memset(&table.limit, 0);
    var vector: u32 = 0;
    len = table.min_len;
    while (len <= table.max_len) : (len += 1) {
        vector += table.base[len + 1] - table.base[len];
        table.limit[len] = vector - 1;
        vector <<= 1;
    }
    len = table.min_len + 1;
    while (len <= table.max_len) : (len += 1) {
        table.base[len] = ((table.limit[len - 1] + 1) << 1) - table.base[len];
    }
    @memset(&table.root, 0);
    {
        var codes: [spec.max_alpha_size]u32 = undefined;
        assignCodes(lens, alpha_size, &codes);
        symbol = 0;
        while (symbol < alpha_size) : (symbol += 1) {
            const code = codes[symbol];
            if (code >= (@as(u32, 1) << @intCast(lens[symbol]))) continue;
            if (lens[symbol] > root_bits) continue;
            const entry: u16 = (@as(u16, @intCast(lens[symbol])) << len_shift) | @as(u16, @intCast(symbol));
            const spread: u5 = @intCast(root_bits - lens[symbol]);
            const start: usize = @as(usize, code) << spread;
            const end: usize = @intCast(@min((@as(u64, code) + 1) << spread, root_size));
            var slot = start;
            while (slot < end) : (slot += 1) table.root[slot] = entry;
        }
    }
    return table;
}

pub fn decodeSymbol(reader: *bits.Reader, table: *const Table) Exception!u32 {
    while (reader.bit_count < root_bits and reader.byte_pos < reader.bytes.len) try reader.refill();
    if (reader.bit_count >= root_bits) {
        const peek: u32 = @intCast((reader.bits >> @intCast(reader.bit_count - root_bits)) & (root_size - 1));
        const entry = table.root[peek];
        if (entry != 0) {
            reader.bit_count -= @as(u8, @intCast(entry >> len_shift));
            return entry & symbol_mask;
        }
    }
    while (reader.bit_count < 15 and reader.byte_pos < reader.bytes.len) try reader.refill();
    if (reader.bit_count >= 15 and table.min_len <= 15) {
        const peek15: u32 = @intCast((reader.bits >> @intCast(reader.bit_count - 15)) & 0x7FFF);
        var width: u6 = @intCast(table.min_len);
        while (width < 15 and (peek15 >> @intCast(15 - width)) > table.limit[width]) width += 1;
        if ((peek15 >> @intCast(15 - width)) <= table.limit[width]) {
            reader.bit_count -= width;
            const index = (peek15 >> @intCast(15 - width)) - table.base[width];
            if (index >= spec.max_alpha_size) return error.DataException;
            return table.perm[index];
        }
        if (width >= table.max_len) return error.DataException;
        reader.bit_count -= 15;
        var vector: u32 = peek15;
        while (width < table.max_len and vector > table.limit[width]) {
            width += 1;
            vector = (vector << 1) | try reader.readBit();
        }
        if (vector > table.limit[width]) return error.DataException;
        const index = vector - table.base[width];
        if (index >= spec.max_alpha_size) return error.DataException;
        return table.perm[index];
    }
    var width: u6 = @intCast(table.min_len);
    var vector = try reader.readBits(width);
    while (vector > table.limit[width]) {
        if (width >= table.max_len) return error.DataException;
        width += 1;
        vector = (vector << 1) | try reader.readBit();
    }
    const index = vector - table.base[width];
    if (index >= spec.max_alpha_size) return error.DataException;
    return table.perm[@intCast(index)];
}

pub fn readLengths(reader: *bits.Reader, lens: []u8, alpha_size: u32) Exception!void {
    var current: u32 = std.math.cast(u32, try reader.readBits(5)) orelse return error.DataException;
    if (current < 1 or current > spec.max_code_len) return error.DataException;
    for (0..alpha_size) |symbol| {
        while (true) {
            if (try reader.readBit() == 0) break;
            if (try reader.readBit() == 0) {
                current += 1;
            } else {
                current -%= 1;
            }
            if (current < 1 or current > spec.max_code_len) return error.DataException;
        }
        lens[symbol] = @intCast(current);
    }
}

pub fn writeLengths(writer: *bits.Writer, lens: []const u8, alpha_size: u32) Exception!void {
    var current: i32 = lens[0];
    try writer.writeBits(5, @intCast(current));
    for (0..alpha_size) |symbol| {
        const target: i32 = lens[symbol];
        while (current < target) {
            try writer.writeBits(2, 2);
            current += 1;
        }
        while (current > target) {
            try writer.writeBits(2, 3);
            current -= 1;
        }
        try writer.writeBit(0);
    }
}

pub fn readSelectors(reader: *bits.Reader, n_groups: u32, selectors: []u8) Exception!u32 {
    const raw = std.math.cast(u32, try reader.readBits(15)) orelse return error.DataException;
    if (raw == 0) return error.DataException;
    var positions: [spec.max_groups]u8 = undefined;
    var group: u32 = 0;
    while (group < n_groups) : (group += 1) positions[group] = @intCast(group);
    var index: u32 = 0;
    while (index < raw) : (index += 1) {
        var rank: u32 = 0;
        while (true) {
            if (try reader.readBit() == 0) break;
            rank += 1;
            if (rank >= n_groups) return error.DataException;
        }
        const selected = positions[rank];
        var move = rank;
        while (move > 0) : (move -= 1) positions[move] = positions[move - 1];
        positions[0] = selected;
        if (index < spec.max_selectors) selectors[index] = selected;
    }
    return @min(raw, spec.max_selectors);
}

pub fn writeSelectors(writer: *bits.Writer, selectors: []const u8, n_groups: u32) Exception!void {
    try writer.writeBits(15, selectors.len);
    var positions: [spec.max_groups]u8 = undefined;
    var group: u32 = 0;
    while (group < n_groups) : (group += 1) positions[group] = @intCast(group);
    for (selectors) |selector| {
        var rank: usize = 0;
        while (positions[rank] != selector) rank += 1;
        for (0..rank) |_| try writer.writeBit(1);
        try writer.writeBit(0);
        const moved = positions[rank];
        var index = rank;
        while (index > 0) : (index -= 1) positions[index] = positions[index - 1];
        positions[0] = moved;
    }
}

pub fn selectGroups(mtfv: []const u16, alpha_size: u32, lens: *Lengths, codes: *Codes, selectors: *[spec.max_selectors]u8) Selection {
    const n_mtf = mtfv.len;
    const n_selectors: usize = @divCeil(n_mtf, spec.group_size);
    const n_groups: u32 = if (n_mtf < 200) 2 else if (n_mtf < 600) 3 else if (n_mtf < 1200) 4 else if (n_mtf < 2400) 5 else 6;
    var group_freq: [spec.max_groups][spec.max_alpha_size]u32 = undefined;
    for (0..n_groups) |group| {
        for (0..alpha_size) |symbol| group_freq[group][symbol] = 1;
    }
    for (0..n_selectors) |selector| {
        const group: usize = selector % @as(usize, n_groups);
        const chunk = mtfv[selector * spec.group_size .. @min((selector + 1) * spec.group_size, n_mtf)];
        for (chunk) |symbol| group_freq[group][symbol] += 1;
    }
    for (0..4) |_| {
        for (0..n_groups) |group| {
            buildCode(group_freq[group][0..alpha_size], alpha_size, lens[group][0..alpha_size], codes[group][0..alpha_size]);
        }
        for (0..n_groups) |group| {
            for (0..alpha_size) |symbol| group_freq[group][symbol] = 1;
        }
        var len_pack: [spec.max_alpha_size][3]u32 = undefined;
        if (n_groups == spec.max_groups) {
            for (0..alpha_size) |symbol| {
                len_pack[symbol][0] = (@as(u32, lens[1][symbol]) << 16) | lens[0][symbol];
                len_pack[symbol][1] = (@as(u32, lens[3][symbol]) << 16) | lens[2][symbol];
                len_pack[symbol][2] = (@as(u32, lens[5][symbol]) << 16) | lens[4][symbol];
            }
        }
        for (0..n_selectors) |selector| {
            const chunk = mtfv[selector * spec.group_size .. @min((selector + 1) * spec.group_size, n_mtf)];
            var costs: [spec.max_groups]u32 = @splat(0);
            if (n_groups == spec.max_groups and chunk.len == spec.group_size) {
                var cost01: u32 = 0;
                var cost23: u32 = 0;
                var cost45: u32 = 0;
                for (chunk) |symbol| {
                    cost01 += len_pack[symbol][0];
                    cost23 += len_pack[symbol][1];
                    cost45 += len_pack[symbol][2];
                }
                costs[0] = cost01 & 0xffff;
                costs[1] = cost01 >> 16;
                costs[2] = cost23 & 0xffff;
                costs[3] = cost23 >> 16;
                costs[4] = cost45 & 0xffff;
                costs[5] = cost45 >> 16;
            } else {
                for (chunk) |symbol| {
                    var group: usize = 0;
                    while (group < n_groups) : (group += 1) costs[group] += lens[group][symbol];
                }
            }
            var best_group: usize = 0;
            var best_cost: u32 = std.math.maxInt(u32);
            for (0..n_groups) |group| {
                if (costs[group] < best_cost) {
                    best_cost = costs[group];
                    best_group = group;
                }
            }
            selectors[selector] = @intCast(best_group);
            for (chunk) |symbol| group_freq[best_group][symbol] += 1;
        }
    }
    for (0..n_groups) |group| {
        buildCode(group_freq[group][0..alpha_size], alpha_size, lens[group][0..alpha_size], codes[group][0..alpha_size]);
    }
    return .{ .groups = n_groups, .selectors = @intCast(n_selectors) };
}
