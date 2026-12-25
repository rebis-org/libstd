const std = @import("std");

const kernels = @import("substrate").kernels;
const price_prim = @import("substrate").primitive.price;

const match = @import("match.zig");
const options_mod = @import("options.zig");
const reps = @import("reps.zig");
const sequences = @import("sequences.zig");
const spec = @import("spec.zig");
const workspace = @import("workspace.zig");

pub const Output = struct {
    sequences: []sequences.Sequence,
    literals: []u8,
    sequence_count: usize = 0,
    literal_count: usize = 0,
    freq: [256]u32 = @splat(0),
};

const Parse = struct {
    content: []const u8,
    src: []const u8,
    block_start: usize,
    block_end: usize,
    head: []u32,
    chain: []u32,
    options: options_mod.Options,
    output: *Output,
    anchor: usize = 0,
    pos: usize = 0,
    insert_pos: usize,

    fn take(self: *Parse, pos: usize, length: usize, offset: u32, held: *[3]u32) void {
        const run_bytes = self.src[self.anchor..pos];
        const target = self.output.literals[self.output.literal_count..];
        var copied: usize = 0;
        while (copied + 8 <= run_bytes.len) : (copied += 8) target[copied..][0..8].* = run_bytes[copied..][0..8].*;
        while (copied < run_bytes.len) : (copied += 1) target[copied] = run_bytes[copied];
        self.output.literal_count += run_bytes.len;
        self.output.sequences[self.output.sequence_count] = .{
            .literal_length = @intCast(run_bytes.len),
            .match_length = @intCast(length),
            .offset_value = reps.resolve(offset, @intCast(run_bytes.len), held),
        };
        self.output.sequence_count += 1;
        self.anchor = pos + length;
    }

    fn insertAbsolute(self: *Parse, absolute: usize) void {
        match.insert(self.content, absolute, self.block_end, self.head, self.chain, self.options);
    }

    fn insertUpTo(self: *Parse) void {
        while (self.insert_pos < self.block_start + self.pos) : (self.insert_pos += 1) self.insertAbsolute(self.insert_pos);
    }

    fn finish(self: *Parse) void {
        while (self.insert_pos < self.block_end) : (self.insert_pos += 1) self.insertAbsolute(self.insert_pos);
        const tail = self.src[self.anchor..];
        @memcpy(self.output.literals[self.output.literal_count..][0..tail.len], tail);
        self.output.literal_count += tail.len;
        countFrequencies(self.output.literals[0..self.output.literal_count], &self.output.freq);
    }
};

fn countFrequencies(literals: []const u8, freq: *[256]u32) void {
    var lanes: [4][256]u32 = @splat(@splat(0));
    var i: usize = 0;
    while (i + 4 <= literals.len) : (i += 4) {
        lanes[0][literals[i]] += 1;
        lanes[1][literals[i + 1]] += 1;
        lanes[2][literals[i + 2]] += 1;
        lanes[3][literals[i + 3]] += 1;
    }
    while (i < literals.len) : (i += 1) lanes[0][literals[i]] += 1;
    for (0..256) |symbol| freq[symbol] = lanes[0][symbol] + lanes[1][symbol] + lanes[2][symbol] + lanes[3][symbol];
}

fn greedy(parse: *Parse, held: *[3]u32) void {
    while (parse.pos < parse.src.len) {
        parse.insertUpTo();
        const found = match.best(parse.content, parse.block_start, parse.block_end, parse.pos, parse.head, parse.chain, parse.options, held);
        if (found.len >= options_mod.min_take_len) {
            parse.take(parse.pos, found.len, @intCast(found.offset), held);
            parse.pos += found.len;
        } else {
            parse.pos += 1;
        }
    }
}

fn chainParse(parse: *Parse, held: *[3]u32) void {
    var pending: ?match.Match = null;
    while (parse.pos < parse.src.len) {
        parse.insertUpTo();
        var chosen: match.Match = undefined;
        if (pending) |deferred| {
            chosen = deferred;
            pending = null;
        } else {
            chosen = match.best(parse.content, parse.block_start, parse.block_end, parse.pos, parse.head, parse.chain, parse.options, held);
            if (parse.options.lazy and chosen.len < parse.options.nice_len and parse.pos + 1 < parse.src.len) {
                parse.insertAbsolute(parse.insert_pos);
                parse.insert_pos += 1;
                const next = match.best(parse.content, parse.block_start, parse.block_end, parse.pos + 1, parse.head, parse.chain, parse.options, held);
                if (next.len > chosen.len) {
                    pending = next;
                    parse.pos += 1;
                    continue;
                }
            }
        }
        if (chosen.len >= options_mod.min_take_len) {
            parse.take(parse.pos, chosen.len, @intCast(chosen.offset), held);
            parse.pos += chosen.len;
            if (parse.options.skip_interior_insert) parse.insert_pos = parse.block_start + parse.pos;
        } else {
            parse.pos += 1;
        }
    }
}

fn lazy2(parse: *Parse, held: *[3]u32) void {
    while (parse.pos < parse.src.len) {
        parse.insertUpTo();
        const first = match.best(parse.content, parse.block_start, parse.block_end, parse.pos, parse.head, parse.chain, parse.options, held);
        var chosen = first;
        if (first.len < parse.options.nice_len and parse.pos + 1 < parse.src.len) {
            parse.insertAbsolute(parse.insert_pos);
            parse.insert_pos += 1;
            const second = match.best(parse.content, parse.block_start, parse.block_end, parse.pos + 1, parse.head, parse.chain, parse.options, held);
            if (second.len > first.len) {
                parse.pos += 1;
                chosen = second;
                if (second.len < parse.options.nice_len and parse.pos + 1 < parse.src.len) {
                    parse.insertAbsolute(parse.insert_pos);
                    parse.insert_pos += 1;
                    const third = match.best(parse.content, parse.block_start, parse.block_end, parse.pos + 1, parse.head, parse.chain, parse.options, held);
                    if (third.len > second.len) {
                        parse.pos += 1;
                        chosen = third;
                    }
                }
            }
        }
        if (chosen.len >= options_mod.min_take_len) {
            parse.take(parse.pos, chosen.len, @intCast(chosen.offset), held);
            parse.pos += chosen.len;
        } else {
            parse.pos += 1;
        }
    }
}

const row_log = 4;
const row_size = 1 << row_log;

const RowProbe = struct { base: u32, tag: u16 };

fn rowProbeAt(content: []const u8, pos: usize, row_bits: u5) RowProbe {
    const word = match.at64(content, pos);
    const product = (word << 24) *% 889523592379;
    const shift: u6 = @intCast(64 - @as(u7, row_bits));
    const tag_shift: u6 = @intCast(64 - @as(u7, row_bits) - 16);
    return .{
        .base = @as(u32, @truncate(product >> shift)) << row_log,
        .tag = @truncate(product >> tag_shift),
    };
}

fn rowTagMask(tag_table: []const u16, base: u32, tag: u16) u16 {
    if (comptime kernels.vector_match_copy) {
        const tags: @Vector(row_size, u16) = tag_table[base..][0..row_size].*;
        return @bitCast(tags == @as(@Vector(row_size, u16), @splat(tag)));
    }
    var mask: u16 = 0;
    for (0..row_size) |index| {
        mask |= @as(u16, @intFromBool(tag_table[base + index] == tag)) << @intCast(index);
    }
    return mask;
}

fn rowInsert(pos_table: []u32, tag_table: []u16, probe: RowProbe, absolute: usize) void {
    const slot = probe.base + @as(u32, @truncate(absolute & (row_size - 1)));
    tag_table[slot] = probe.tag;
    pos_table[slot] = @intCast(absolute);
}

fn rowScan(content: []const u8, pos_table: []const u32, base: u32, mask: u16, absolute: usize, block_end: usize, min_abs: usize, options: options_mod.Options) struct { len: usize, candidate: usize } {
    const current_word = match.at32(content, absolute);
    var best_len: usize = options_mod.min_take_len - 1;
    var best_candidate: usize = 0;
    var best_offset: usize = 0;
    var depth: u32 = 0;
    var rest = mask;
    while (rest != 0 and depth < options.max_chain) {
        const slot: u4 = @intCast(@ctz(rest));
        rest &= rest - 1;
        const candidate: usize = pos_table[base + slot];
        if (candidate == match.none_position or candidate < min_abs or candidate >= absolute) continue;
        depth += 1;
        if (match.at32(content, candidate) != current_word) continue;
        const len = 4 + match.length(content, candidate + 4, absolute + 4, block_end);
        const offset = absolute - candidate;
        if (len > best_len or (len == best_len and offset < best_offset)) {
            best_len = len;
            best_candidate = candidate;
            best_offset = offset;
            if (best_len >= options.nice_len) break;
        }
    }
    return .{ .len = best_len, .candidate = best_candidate };
}

fn row(parse: *Parse, held: *[3]u32) void {
    var ip: usize = 0;
    const row_bits: u5 = parse.options.hash_bits - row_log;
    const pos_table = parse.head;
    const tag_table = std.mem.bytesAsSlice(u16, std.mem.sliceAsBytes(parse.chain));
    const step_incr: usize = 1 << 8;
    const min_abs: usize = if (parse.block_end > parse.options.window_size) parse.block_end - parse.options.window_size else 0;
    if (parse.src.len >= 8) {
        const limit = parse.src.len - 8;
        outer: while (true) {
            var step: usize = 1;
            var next_step: usize = ip + step_incr;
            const ahead = ip + step;
            if (ahead > limit) break;
            var probe0 = rowProbeAt(parse.content, parse.block_start + ip, row_bits);
            var ip1 = ahead;
            inner: while (true) {
                const absolute = parse.block_start + ip;
                const current: u32 = @intCast(absolute);
                @prefetch(parse.content.ptr + parse.block_start + ip + 128, .{ .rw = .read, .locality = 3, .cache = .data });
                @prefetch(parse.content.ptr + parse.block_start + ip + 256, .{ .rw = .read, .locality = 3, .cache = .data });
                var stored = false;
                var probe1: RowProbe = undefined;
                if (held[0] != 0 and absolute + 1 >= held[0] and absolute + 1 - held[0] >= min_abs and ip + 5 <= parse.src.len and match.at32(parse.content, absolute + 1 - held[0]) == match.at32(parse.content, absolute + 1)) {
                    const len = 4 + match.length(parse.content, absolute + 5 - held[0], absolute + 5, parse.block_end);
                    const start = ip + 1;
                    parse.take(start, len, held[0], held);
                    ip = start + len;
                    parse.anchor = ip;
                    stored = true;
                    rowInsert(pos_table, tag_table, probe0, absolute);
                }
                if (!stored) {
                    probe1 = rowProbeAt(parse.content, parse.block_start + ip1, row_bits);
                    const best = rowScan(parse.content, pos_table, probe0.base, rowTagMask(tag_table, probe0.base, probe0.tag), absolute, parse.block_end, min_abs, parse.options);
                    rowInsert(pos_table, tag_table, probe0, absolute);
                    if (best.len >= options_mod.min_take_len) {
                        var len = best.len;
                        var start = ip;
                        var candidate = best.candidate;
                        const ahead_absolute = parse.block_start + ip1;
                        if (best.len < 8) {
                            const next = rowScan(parse.content, pos_table, probe1.base, rowTagMask(tag_table, probe1.base, probe1.tag), ahead_absolute, parse.block_end, min_abs, parse.options);
                            if (next.len > len) {
                                start = ip1;
                                len = next.len;
                                candidate = next.candidate;
                            }
                        }
                        if (step < 4) rowInsert(pos_table, tag_table, probe1, ahead_absolute);
                        while (start > parse.anchor and candidate > min_abs and parse.content[parse.block_start + start - 1] == parse.content[candidate - 1]) {
                            start -= 1;
                            candidate -= 1;
                            len += 1;
                        }
                        parse.take(start, len, @intCast((parse.block_start + start) - candidate), held);
                        ip = start + len;
                        parse.anchor = ip;
                        stored = true;
                    }
                }
                if (stored) {
                    if (ip <= limit) {
                        var after = parse.block_start + ip;
                        if (absolute + 10 <= parse.content.len) {
                            rowInsert(pos_table, tag_table, rowProbeAt(parse.content, current + 2, row_bits), current + 2);
                        }
                        rowInsert(pos_table, tag_table, rowProbeAt(parse.content, after - 2, row_bits), after - 2);
                        rowInsert(pos_table, tag_table, rowProbeAt(parse.content, after - 1, row_bits), after - 1);
                        while (ip <= limit and held[1] != 0 and after >= held[1] and after - held[1] >= min_abs and match.at32(parse.content, after - held[1]) == match.at32(parse.content, after)) {
                            const len = 4 + match.length(parse.content, after + 4 - held[1], after + 4, parse.block_end);
                            rowInsert(pos_table, tag_table, rowProbeAt(parse.content, after, row_bits), after);
                            parse.take(parse.anchor, len, held[1], held);
                            ip += len;
                            after = parse.block_start + ip;
                            parse.anchor = ip;
                        }
                    }
                    continue :outer;
                }
                if (ip1 >= next_step) {
                    step += 1;
                    next_step += step_incr;
                }
                ip = ip1;
                ip1 += step;
                probe0 = probe1;
                if (ip1 > limit) break :inner;
            }
        }
    }
    parse.insert_pos = parse.block_end;
}

fn dfast(parse: *Parse, held: *[3]u32) void {
    var ip: usize = 0;
    const long_bits = parse.options.hash_bits;
    const short_bits = long_bits - 1;
    const step_incr: usize = 1 << 8;
    const min_abs: usize = if (parse.block_end > parse.options.window_size) parse.block_end - parse.options.window_size else 0;
    if (parse.src.len >= 8) {
        const limit = parse.src.len - 8;
        outer: while (true) {
            var step: usize = 1;
            var next_step: usize = ip + step_incr;
            const ahead = ip + step;
            if (ahead > limit) break;
            var long_hash = match.hash8(parse.content, parse.block_start + ip, long_bits);
            var long_candidate = parse.head[long_hash];
            var ip1 = ahead;
            inner: while (true) {
                const absolute = parse.block_start + ip;
                const short_hash = match.hash5(parse.content, absolute, short_bits);
                @prefetch(parse.content.ptr + parse.block_start + ip + 128, .{ .rw = .read, .locality = 3, .cache = .data });
                @prefetch(parse.content.ptr + parse.block_start + ip + 256, .{ .rw = .read, .locality = 3, .cache = .data });
                const short_candidate = parse.chain[short_hash];
                parse.head[long_hash] = @intCast(absolute);
                parse.chain[short_hash] = @intCast(absolute);
                const current: u32 = @intCast(absolute);
                var stored = false;
                var next_long_hash: u32 = undefined;
                var next_long_candidate: u32 = undefined;
                if (held[0] != 0 and absolute + 1 >= held[0] and absolute + 1 - held[0] >= min_abs and ip + 5 <= parse.src.len and match.at32(parse.content, absolute + 1 - held[0]) == match.at32(parse.content, absolute + 1)) {
                    const len = 4 + match.length(parse.content, absolute + 5 - held[0], absolute + 5, parse.block_end);
                    const start = ip + 1;
                    parse.take(start, len, held[0], held);
                    ip = start + len;
                    parse.anchor = ip;
                    stored = true;
                }
                if (!stored) {
                    next_long_hash = match.hash8(parse.content, parse.block_start + ip1, long_bits);
                    if (long_candidate != match.none_position and long_candidate >= min_abs and long_candidate < absolute and match.at64(parse.content, long_candidate) == match.at64(parse.content, absolute)) {
                        var len = 8 + match.length(parse.content, long_candidate + 8, absolute + 8, parse.block_end);
                        var start = ip;
                        var candidate = long_candidate;
                        while (start > parse.anchor and candidate > min_abs and parse.content[parse.block_start + start - 1] == parse.content[candidate - 1]) {
                            start -= 1;
                            candidate -= 1;
                            len += 1;
                        }
                        if (step < 4) parse.head[next_long_hash] = @intCast(parse.block_start + ip1);
                        parse.take(start, len, @intCast((parse.block_start + start) - candidate), held);
                        ip = start + len;
                        parse.anchor = ip;
                        stored = true;
                    } else {
                        next_long_candidate = parse.head[next_long_hash];
                        if (short_candidate != match.none_position and short_candidate >= min_abs and short_candidate < absolute and match.at32(parse.content, short_candidate) == match.at32(parse.content, absolute)) {
                            var len = 4 + match.length(parse.content, short_candidate + 4, absolute + 4, parse.block_end);
                            var start = ip;
                            var candidate = short_candidate;
                            const ahead_absolute = parse.block_start + ip1;
                            if (next_long_candidate != match.none_position and next_long_candidate >= min_abs and next_long_candidate < ahead_absolute and match.at64(parse.content, next_long_candidate) == match.at64(parse.content, ahead_absolute)) {
                                const next_len = 8 + match.length(parse.content, next_long_candidate + 8, ahead_absolute + 8, parse.block_end);
                                if (next_len > len) {
                                    start = ip1;
                                    len = next_len;
                                    candidate = next_long_candidate;
                                }
                            }
                            while (start > parse.anchor and candidate > min_abs and parse.content[parse.block_start + start - 1] == parse.content[candidate - 1]) {
                                start -= 1;
                                candidate -= 1;
                                len += 1;
                            }
                            if (step < 4) parse.head[next_long_hash] = @intCast(parse.block_start + ip1);
                            parse.take(start, len, @intCast((parse.block_start + start) - candidate), held);
                            ip = start + len;
                            parse.anchor = ip;
                            stored = true;
                        }
                    }
                }
                if (stored) {
                    if (ip <= limit) {
                        var after = parse.block_start + ip;
                        if (absolute + 10 <= parse.content.len) {
                            const insert = current + 2;
                            parse.head[match.hash8(parse.content, @intCast(insert), long_bits)] = insert;
                            parse.chain[match.hash5(parse.content, @intCast(insert), short_bits)] = insert;
                        }
                        parse.head[match.hash8(parse.content, after - 2, long_bits)] = @intCast(after - 2);
                        parse.chain[match.hash5(parse.content, after - 1, short_bits)] = @intCast(after - 1);
                        while (ip <= limit and held[1] != 0 and after >= held[1] and after - held[1] >= min_abs and match.at32(parse.content, after - held[1]) == match.at32(parse.content, after)) {
                            const len = 4 + match.length(parse.content, after + 4 - held[1], after + 4, parse.block_end);
                            parse.head[match.hash8(parse.content, after, long_bits)] = @intCast(after);
                            parse.chain[match.hash5(parse.content, after, short_bits)] = @intCast(after);
                            parse.take(parse.anchor, len, held[1], held);
                            ip += len;
                            after = parse.block_start + ip;
                            parse.anchor = ip;
                        }
                    }
                    continue :outer;
                }
                if (ip1 >= next_step) {
                    step += 1;
                    next_step += step_incr;
                }
                ip = ip1;
                ip1 += step;
                long_hash = next_long_hash;
                long_candidate = next_long_candidate;
                if (ip1 > limit) break :inner;
            }
        }
    }
    parse.insert_pos = parse.block_end;
}

fn price(parse: *Parse, held: *[3]u32, layout: workspace.PriceLayout) void {
    const span = parse.src.len;
    const head3 = layout.head3;

    var lit_freq: [256]u32 = @splat(0);
    var lit_total: u32 = 0;
    var match_freq: [256]u32 = @splat(0);
    var match_total: u32 = 0;
    var offset_freq: [64]u32 = @splat(0);
    var offset_total: u32 = 0;
    match_freq[1] = 1;
    match_total = 1;

    @memset(head3, match.none_position);
    var replay = held.*;
    var replay_pos: usize = 0;
    var replay_anchor: usize = 0;
    for (0..span) |pos| {
        const candidates = layout.candidates[pos * workspace.dp_stride * 2 ..][0 .. workspace.dp_stride * 2];
        const count = collect(parse, pos, &replay, head3, candidates);
        layout.counts[pos] = @intCast(count);
        parse.insertAbsolute(parse.block_start + pos);
        if (pos != replay_pos) continue;
        var best_len: usize = 0;
        var best_index: usize = 0;
        for (candidates[0 .. count * 2], 0..) |word, index| {
            const len: usize = @intCast(word & 0x3FFFFFFF);
            if (len > best_len) {
                best_len = len;
                best_index = index / 2;
            }
        }
        if (best_len >= options_mod.min_take_len) {
            for (parse.src[replay_anchor..pos]) |byte| lit_freq[byte] += 1;
            lit_total += @intCast(pos - replay_anchor);
            const raw_offset = candidates[best_index * 2 + 1];
            const value = reps.resolve(raw_offset, @intCast(pos - replay_anchor), &replay);
            offset_freq[std.math.log2_int(u32, value)] += 1;
            offset_total += 1;
            const code = spec.matchLength(@intCast(best_len));
            match_freq[code.code] += 1;
            match_total += 1;
            replay_pos = pos + best_len;
            replay_anchor = replay_pos;
        } else {
            lit_freq[parse.src[pos]] += 1;
            lit_total += 1;
            replay_anchor = pos + 1;
            replay_pos = pos + 1;
        }
    }
    if (replay_anchor < span) {
        for (parse.src[replay_anchor..span]) |byte| lit_freq[byte] += 1;
        lit_total += @intCast(span - replay_anchor);
    }

    var prices: Prices = undefined;
    fillPrices(&lit_freq, lit_total, &match_freq, match_total, &offset_freq, offset_total, &prices);
    solve(parse.src, span, layout, &prices);

    var pos: usize = 0;
    var anchor: usize = 0;
    while (pos < span) {
        const choice = layout.choices[pos];
        if (choice == 0) {
            pos += 1;
            continue;
        }
        const len: usize = @intCast(choice >> 4);
        const index: usize = @intCast(choice & 0xF);
        const candidates = layout.candidates[pos * workspace.dp_stride * 2 ..][0 .. workspace.dp_stride * 2];
        const raw_offset = candidates[index * 2 - 2 + 1];
        parse.take(pos, len, raw_offset, held);
        pos += len;
        anchor = pos;
    }
    parse.anchor = anchor;
    parse.insert_pos = parse.block_end;
}

const Prices = struct {
    lit: [256]u32,
    match: [256]u32,
    offset: [64]u32,
    overhead: u32,
};

fn fillPrices(lit_freq: *const [256]u32, lit_total: u32, match_freq: *const [256]u32, match_total: u32, offset_freq: *const [64]u32, offset_total: u32, prices: *Prices) void {
    for (0..256) |symbol| prices.lit[symbol] = dp_price.ceilingBits(lit_freq[symbol], lit_total, 11);
    for (0..256) |symbol| prices.match[symbol] = dp_price.ceilingBits(match_freq[symbol], match_total, 9);
    for (0..64) |symbol| prices.offset[symbol] = dp_price.ceilingBits(offset_freq[symbol], offset_total, 8);
    var lit_distinct: u32 = 0;
    for (lit_freq) |count| {
        if (count != 0) lit_distinct += 1;
    }
    var match_distinct: u32 = 0;
    for (match_freq[0..spec.maxSymbols(.match)]) |count| {
        if (count != 0) match_distinct += 1;
    }
    var offset_distinct: u32 = 0;
    for (offset_freq[0..spec.maxSymbols(.offset)]) |count| {
        if (count != 0) offset_distinct += 1;
    }
    const header_bytes = header_literal_section_bytes + header_literal_tree_base_bytes +
        lit_distinct / header_literal_tree_symbol_divisor + header_sequence_section_bytes +
        match_distinct + offset_distinct + header_sequence_litlen_allowance_bytes;
    const sequence_count = if (match_total > 1) match_total - 1 else 0;
    const tokens = @max(@as(u64, 1), @as(u64, lit_total) + sequence_count);
    prices.overhead = dp_price.headerOverhead(@as(u64, header_bytes * 8), tokens);
}

const header_literal_section_bytes = 4;
const header_literal_tree_base_bytes = 2;
const header_literal_tree_symbol_divisor = 2;
const header_sequence_section_bytes = 3;
const header_sequence_litlen_allowance_bytes = 16;

fn solve(src: []const u8, span: usize, layout: workspace.PriceLayout, prices: *const Prices) void {
    layout.costs[span] = 0;
    var i = span;
    while (i > 0) {
        i -= 1;
        var best_price = prices.lit[src[i]] + prices.overhead + layout.costs[i + 1];
        var best_choice: u32 = 0;
        const count: usize = @intCast(layout.counts[i]);
        if (count != 0) {
            const candidates = layout.candidates[i * workspace.dp_stride * 2 ..][0 .. workspace.dp_stride * 2];
            for (0..count) |index| {
                const candidate_len: usize = @intCast(candidates[index * 2] & 0x3FFFFFFF);
                var slot_len: usize = 3;
                while (slot_len <= candidate_len) {
                    const code = spec.matchLength(@intCast(slot_len));
                    const sequence_cost = sequencePrice(slot_len, candidates[index * 2], candidates[index * 2 + 1], prices);
                    const value = sequence_cost + layout.costs[i + slot_len];
                    if (value < best_price) {
                        best_price = value;
                        best_choice = (@as(u32, @intCast(slot_len)) << 4) | @as(u32, @intCast(index + 1));
                    }
                    if (code.code + 1 >= spec.maxSymbols(.match)) break;
                    slot_len = spec.matchBase(code.code + 1);
                }
            }
        }
        layout.costs[i] = best_price;
        layout.choices[i] = best_choice;
    }
}

const dp_price = price_prim.Scale(6);
const dp_sequence_overhead = dp_price.fromBits(12);

fn sequencePrice(length: usize, word0: u32, raw_offset: u32, prices: *const Prices) u32 {
    const code = spec.matchLength(@intCast(length));
    var total = prices.match[code.code] + dp_price.fromBits(code.bits) + dp_sequence_overhead + prices.overhead;
    const rep_index: u32 = word0 >> 30;
    if (rep_index != 0) {
        const offset_code: u32 = if (rep_index == 1) 0 else 1;
        total += prices.offset[offset_code];
        if (rep_index == 3) total += dp_price.fromBits(1);
    } else {
        const value = raw_offset + 3;
        const offset_code = std.math.log2_int(u32, value);
        total += prices.offset[offset_code] + dp_price.fromBits(@intCast(offset_code));
    }
    return total;
}

fn pushCandidate(candidates: []u32, count: *usize, len: usize, offset: u32, rep_index: u2) bool {
    if (count.* >= workspace.dp_stride) return false;
    candidates[count.* * 2] = @as(u32, @intCast(len)) | (@as(u32, rep_index) << 30);
    candidates[count.* * 2 + 1] = offset;
    count.* += 1;
    return true;
}

inline fn hash3(content: []const u8, pos: usize) u32 {
    const word = @as(u32, content[pos]) | (@as(u32, content[pos + 1]) << 8) | (@as(u32, content[pos + 2]) << 16);
    var h = word *% 0x9E37_79B1;
    h ^= h >> 15;
    return h >> @intCast(32 - workspace.dp_head3_bits);
}

fn collect(parse: *Parse, pos: usize, held: *const [3]u32, head3: []u32, candidates: []u32) usize {
    var count: usize = 0;
    const src_len = parse.src.len;
    const absolute = parse.block_start + pos;
    const window_limit = @min(parse.options.window_size, parse.options.search_window);
    const min_abs = absolute - @min(absolute, window_limit);
    if (pos + 3 <= src_len) {
        const h3 = hash3(parse.content, absolute);
        const previous = head3[h3];
        head3[h3] = @intCast(absolute);
        if (previous != match.none_position and previous >= min_abs and previous < absolute) {
            if (std.mem.eql(u8, parse.content[absolute..][0..3], parse.content[previous..][0..3])) {
                const end = @min(parse.block_end, absolute + match.extension_cap);
                const len = 3 + match.length(parse.content, previous + 3, absolute + 3, end);
                _ = pushCandidate(candidates, &count, len, @intCast(absolute - previous), 0);
            }
        }
    }
    if (pos + options_mod.min_take_len > src_len) return count;
    var best_len: usize = 0;
    const max_len = @min(src_len - pos, match.extension_cap);
    inline for (0..3) |index| {
        const offset = held[index];
        if (offset != 0 and absolute >= offset and absolute - offset >= min_abs and best_len < max_len and parse.content[absolute - offset + best_len] == parse.content[absolute + best_len] and match.at32(parse.content, absolute - offset) == match.at32(parse.content, absolute)) {
            const len = options_mod.min_take_len + match.length(parse.content, absolute - offset + options_mod.min_take_len, absolute + options_mod.min_take_len, parse.block_end);
            best_len = @max(best_len, len);
            _ = pushCandidate(candidates, &count, len, offset, @intCast(index + 1));
        }
    }
    const mask = (@as(u32, 1) << parse.options.hash_bits) - 1;
    var candidate = parse.head[match.hash4(parse.content, absolute, mask)];
    var steps: usize = 0;
    while (candidate != match.none_position and candidate >= min_abs and candidate < absolute and steps < parse.options.max_chain) : (steps += 1) {
        if (best_len < max_len and parse.content[candidate + best_len] == parse.content[absolute + best_len] and match.at32(parse.content, candidate) == match.at32(parse.content, absolute)) {
            const len = kernels.matchLen8(parse.content, candidate, absolute, max_len);
            if (len > best_len) {
                best_len = len;
                if (!pushCandidate(candidates, &count, len, @intCast(absolute - candidate), 0)) break;
                if (len >= parse.options.nice_len) break;
            }
        }
        candidate = parse.chain[candidate];
    }
    return count;
}

pub fn run(content: []const u8, block_start: usize, block_end: usize, head: []u32, chain: []u32, options: options_mod.Options, output: *Output, held: *[3]u32, price_layout: workspace.PriceLayout) void {
    var parse = Parse{
        .content = content,
        .src = content[block_start..block_end],
        .block_start = block_start,
        .block_end = block_end,
        .head = head,
        .chain = chain,
        .options = options,
        .output = output,
        .insert_pos = block_start,
    };
    if (options_mod.isRowMatch(options)) {
        row(&parse, held);
    } else if (options.strategy == options_mod.strategy.greedy) {
        greedy(&parse, held);
    } else if (options.strategy == options_mod.strategy.lazy2) {
        lazy2(&parse, held);
    } else if (options.strategy == options_mod.strategy.price) {
        price(&parse, held, price_layout);
    } else if (options_mod.isDfast(options)) {
        dfast(&parse, held);
    } else {
        chainParse(&parse, held);
    }
    parse.finish();
}
