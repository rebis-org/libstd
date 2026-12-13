const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const weighted = @import("../../../common/primitive/huffman.zig");
const bits = @import("bits.zig");
const huffman = @import("huffman.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;
const OptimalScratch = spec.OptimalScratch;
const Options = spec.Options;
pub const optimal_workspace_size = spec.optimal_workspace_size;

pub fn CompressOf(comptime variant: spec.Variant) type {
    return struct {
        const format = spec.formatOf(variant);
        const Self = @This();

        inline fn slotFor(position: u32) usize {
            return @intCast(position & @as(u32, @intCast(format.window_size - 1)));
        }

        writer: std.Io.Writer,
        bits: bits.Writer,
        options: Options,
        history: []u8,
        base: u64,
        end: usize,
        cursor: usize,
        finalized: usize,
        block_start: usize,
        pending_len: usize,
        pending_dist: u32,
        deferred: bool,
        tokens_len: usize,
        head: [spec.hash_size]u32,
        prev: [format.window_size]u32,
        tokens: [spec.block_tokens]u64,
        head3: [spec.hash3_size]u32,
        failed: bool,
        finished: bool,
        optimal: ?*OptimalScratch,
        opt_pending_len: usize,

        pub fn init(downstream: *std.Io.Writer, history: []u8, options: Options) error{ CallException, CapacityException }!Self {
            if (history.len < format.encode_history_size) return error.CapacityException;
            if (options.good < spec.min_match or options.good > format.max_match) return error.CallException;
            if (options.nice < spec.min_match or options.nice > format.max_match) return error.CallException;
            if (options.lazy > options.nice) return error.CallException;
            if (options.chain == 0) return error.CallException;
            if (options.optimal and options.strategy != .default) return error.CallException;
            if (options.iterations > 1 and !options.optimal) return error.CallException;
            var optimal: ?*OptimalScratch = null;
            if (options.optimal) {
                const base = @intFromPtr(history.ptr) + format.encode_history_size;
                const aligned = std.mem.alignForward(usize, base, @alignOf(OptimalScratch));
                const start = aligned - @intFromPtr(history.ptr);
                const needed = std.math.add(usize, start, @sizeOf(OptimalScratch)) catch return error.CapacityException;
                if (history.len < needed) return error.CapacityException;
                optimal = @ptrFromInt(aligned);
            }
            return .{
                .writer = .{ .buffer = history[0..format.encode_history_size], .vtable = &.{ .drain = drain, .flush = flush, .rebase = writerRebase } },
                .bits = bits.Writer.init(downstream),
                .options = options,
                .history = history[0..format.encode_history_size],
                .base = 0,
                .end = 0,
                .cursor = 0,
                .finalized = 0,
                .block_start = 0,
                .pending_len = spec.min_match - 1,
                .pending_dist = 0,
                .deferred = false,
                .tokens_len = 0,
                .head = @splat(spec.no_position),
                .prev = undefined,
                .tokens = undefined,
                .head3 = if (options.optimal) @splat(spec.no_position) else undefined,
                .failed = false,
                .finished = false,
                .optimal = optimal,
                .opt_pending_len = 0,
            };
        }

        pub fn deinit(c: *Self) void {
            _ = c;
        }

        pub fn isBound(c: *const Self) bool {
            _ = c;
            return false;
        }

        pub fn failureHint(c: *const Self) ?Exception {
            _ = c;
            return null;
        }

        pub fn finish(c: *Self) std.Io.Writer.Error!void {
            if (c.failed or c.finished) return error.WriteFailed;
            errdefer {
                c.failed = true;
                c.writer = .failing;
            }
            c.end = c.writer.end;
            try c.tokenize(true);
            if (c.options.optimal) {
                if (c.opt_pending_len != 0) {
                    try c.emitBlock(true, c.optimal.?.tokens[0..c.opt_pending_len]);
                    c.opt_pending_len = 0;
                } else {
                    c.finalized = c.cursor;
                    try c.emitBlock(true, c.tokens[0..0]);
                }
            } else {
                if (c.pending_len >= spec.min_match) {
                    c.tallyMatch(c.pending_len, c.pending_dist);
                } else if (c.deferred) {
                    c.tallyLiteral(c.history[c.cursor - 1]);
                }
                c.pending_len = spec.min_match - 1;
                c.finalized = c.cursor;
                try c.emitBlock(true, c.tokens[0..c.tokens_len]);
            }
            const pad: u6 = @intCast((8 - c.bits.bit_count % 8) % 8);
            try c.bits.writeBits(0, pad);
            try c.bits.flush();
            c.finished = true;
        }

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const c: *Self = @alignCast(@fieldParentPtr("writer", w));
            if (c.failed or c.finished) return error.WriteFailed;
            if (data.len == 0) return 0;
            var total: usize = 0;
            for (data[0 .. data.len - 1]) |part| {
                total = std.math.add(usize, total, part.len) catch return error.WriteFailed;
            }
            const tail = std.math.mul(usize, data[data.len - 1].len, splat) catch return error.WriteFailed;
            total = std.math.add(usize, total, tail) catch return error.WriteFailed;
            errdefer {
                c.failed = true;
                c.writer = .failing;
            }
            c.end = w.end;
            try c.tokenize(false);
            for (data[0 .. data.len - 1]) |part| try c.consume(part);
            const last = data[data.len - 1];
            for (0..splat) |_| try c.consume(last);
            w.end = c.end;
            return total;
        }

        fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
            const c: *Self = @alignCast(@fieldParentPtr("writer", w));
            if (c.failed or c.finished) return error.WriteFailed;
            errdefer {
                c.failed = true;
                c.writer = .failing;
            }
            c.end = w.end;
            try c.tokenize(true);
            try c.bits.flush();
            w.end = c.end;
        }

        fn writerRebase(w: *std.Io.Writer, preserve: usize, capacity: usize) std.Io.Writer.Error!void {
            const c: *Self = @alignCast(@fieldParentPtr("writer", w));
            if (c.failed or c.finished) return error.WriteFailed;
            errdefer {
                c.failed = true;
                c.writer = .failing;
            }
            c.end = w.end;
            try c.tokenize(false);
            const wanted = std.math.add(usize, c.end, capacity) catch return error.WriteFailed;
            const need = wanted -| w.buffer.len;
            const history_limit = c.cursor -| format.window_size;
            const preserve_limit = c.end -| preserve;
            if (need > history_limit or need > preserve_limit) return error.WriteFailed;
            if (need > c.block_start) return error.WriteFailed;
            c.slide(need);
            w.end = c.end;
        }

        fn consume(c: *Self, bytes: []const u8) std.Io.Writer.Error!void {
            var rest = bytes;
            while (rest.len != 0) {
                if (c.end == c.history.len) c.slide(c.cursor -| format.window_size);
                const count = @min(rest.len, c.history.len - c.end);
                if (count == 0) return error.WriteFailed;
                @memcpy(c.history[c.end..][0..count], rest[0..count]);
                c.end += count;
                rest = rest[count..];
                try c.tokenize(false);
            }
        }

        fn slide(c: *Self, keep_from: usize) void {
            if (keep_from == 0) return;
            var from = keep_from;
            while ((c.tokens_len != 0 or c.opt_pending_len != 0) and c.block_start < from) from = c.block_start;
            if (from == 0) return;
            std.debug.assert(from <= c.cursor and from <= c.finalized and from <= c.block_start);
            const kept = c.end - from;
            @memmove(c.history[0..kept], c.history[from..c.end]);
            c.end = kept;
            c.cursor -= from;
            c.finalized -= from;
            c.block_start -= from;
            c.base += from;
        }

        fn tokenize(c: *Self, finishing: bool) std.Io.Writer.Error!void {
            if (c.options.optimal) return c.tokenizeOptimal(finishing);
            while (c.cursor < c.end) {
                if (!finishing and c.end - c.cursor < format.min_lookahead) break;
                try c.step();
                const span_cap = if (format.window_size > format.min_lookahead) format.window_size - format.min_lookahead else format.window_size;
                if (c.tokens_len == spec.block_tokens or c.finalized - c.block_start >= span_cap) try c.emitBlock(false, c.tokens[0..c.tokens_len]);
            }
        }

        fn tokenizeOptimal(c: *Self, finishing: bool) std.Io.Writer.Error!void {
            if (c.opt_pending_len != 0) {
                try c.emitBlock(false, c.optimal.?.tokens[0..c.opt_pending_len]);
                c.opt_pending_len = 0;
            }
            while (c.cursor < c.end) {
                if (!finishing and c.end - c.cursor < format.min_lookahead) break;
                const limit = if (finishing) c.end - c.cursor else c.end - c.cursor - format.min_lookahead + 1;
                if (!finishing and limit < 4096) break;
                const span = @min(spec.optimal_span, limit);
                try c.encodeBlockOptimal(c.cursor + span, finishing);
            }
        }

        fn encodeBlockOptimal(c: *Self, span_end: usize, finishing: bool) std.Io.Writer.Error!void {
            const scratch = c.optimal.?;
            const start = c.block_start;
            const span = span_end - start;
            var lit_freq: [spec.lit_alphabet]u32 = @splat(0);
            var dist_freq: [spec.dist_alphabet]u32 = @splat(0);
            lit_freq[256] = 1;
            var stats_tokens: u64 = 0;
            var stats_at = start;
            var stats_pending_len: usize = spec.min_match - 1;
            var stats_pending_dist: u32 = 0;
            var stats_deferred = false;
            var prev_best: usize = 0;
            var pos = start;
            while (pos < span_end) : (pos += 1) {
                var best_length: usize = spec.min_match - 1;
                var best_distance: u32 = 0;
                var count: u8 = 0;
                const candidates = scratch.candidates[(pos - start) * spec.optimal_stride ..][0..spec.optimal_stride];
                if (c.end - pos >= spec.min_match + 1) {
                    const head = c.insert(pos);
                    var chain_list: [spec.optimal_stride]u32 = undefined;
                    var chain_count: u8 = 0;
                    if (head != spec.no_position and prev_best < 32) {
                        const found = c.searchImproving(pos, head, span_end, &chain_list);
                        chain_count = found.count;
                        best_length = found.length;
                        best_distance = found.distance;
                    }
                    const position: u32 = @truncate(c.base + pos);
                    var side_length: usize = 0;
                    var side_distance: u32 = 0;
                    if (position != spec.no_position) {
                        const h3 = hash3(c.history[pos..]);
                        const cand3 = c.head3[h3];
                        c.head3[h3] = position;
                        if (cand3 != spec.no_position) {
                            const distance = position -% cand3;
                            if (distance != 0 and distance <= format.window_size) {
                                const matched = matchLength(c.history, pos - distance, pos, @min(@min(format.max_match, c.end - pos), span_end - pos));
                                if (matched >= spec.min_match) {
                                    side_length = matched;
                                    side_distance = distance;
                                }
                            }
                        }
                    }
                    count = mergeCandidates(candidates, chain_list[0..chain_count], side_length, side_distance);
                    if (side_length > best_length and side_length >= spec.min_match) {
                        best_length = side_length;
                        best_distance = side_distance;
                    }
                }
                prev_best = best_length;
                scratch.candidate_count[pos - start] = count;
                if (pos != stats_at) continue;
                var current_length = best_length;
                const current_distance = best_distance;
                if (stats_pending_len >= c.options.lazy and stats_pending_len >= spec.min_match) current_length = spec.min_match - 1;
                if (current_length == spec.min_match and current_distance > spec.too_far) current_length = spec.min_match - 1;
                if (stats_pending_len >= spec.min_match and current_length <= stats_pending_len) {
                    lit_freq[257 + @as(usize, lengthIndexFor(stats_pending_len))] += 1;
                    dist_freq[distIndexFor(stats_pending_dist)] += 1;
                    stats_tokens += 1;
                    stats_at = pos + stats_pending_len - 1;
                    stats_pending_len = spec.min_match - 1;
                    stats_deferred = false;
                } else {
                    if (stats_deferred) {
                        lit_freq[c.history[pos - 1]] += 1;
                        stats_tokens += 1;
                    }
                    stats_deferred = true;
                    stats_pending_len = current_length;
                    stats_pending_dist = current_distance;
                    stats_at = pos + 1;
                }
            }
            if (stats_pending_len >= spec.min_match) {
                lit_freq[257 + @as(usize, lengthIndexFor(stats_pending_len))] += 1;
                dist_freq[distIndexFor(stats_pending_dist)] += 1;
                stats_tokens += 1;
            } else if (stats_deferred) {
                lit_freq[c.history[span_end - 1]] += 1;
                stats_tokens += 1;
            }
            var token_count = c.planBlock(span, &lit_freq, &dist_freq, stats_tokens);
            if (c.options.iterations > 1) {
                @memcpy(scratch.tokens_best[0..token_count], scratch.tokens[0..token_count]);
                var best_cost = scratch.cost[0];
                var best_count = token_count;
                var run: u16 = 1;
                while (run < c.options.iterations) : (run += 1) {
                    const iter_tokens = countTokenStats(scratch.tokens_best[0..best_count], &lit_freq, &dist_freq);
                    const next_count = c.planBlock(span, &lit_freq, &dist_freq, iter_tokens);
                    if (scratch.cost[0] < best_cost) {
                        best_cost = scratch.cost[0];
                        @memcpy(scratch.tokens_best[0..next_count], scratch.tokens[0..next_count]);
                        best_count = next_count;
                    } else break;
                }
                @memcpy(scratch.tokens[0..best_count], scratch.tokens_best[0..best_count]);
                token_count = best_count;
            }
            c.cursor = span_end;
            c.finalized = span_end;
            if (finishing and span_end == c.end) {
                c.opt_pending_len = token_count;
                return;
            }
            try c.emitBlock(false, scratch.tokens[0..token_count]);
        }

        fn countTokenStats(tokens: []const u64, lit_freq: *[spec.lit_alphabet]u32, dist_freq: *[spec.dist_alphabet]u32) u64 {
            lit_freq.* = @splat(0);
            dist_freq.* = @splat(0);
            lit_freq[256] = 1;
            var count: u64 = 0;
            for (tokens) |token| {
                if (token & spec.token_literal != 0) {
                    lit_freq[@as(usize, @intCast(token & 0xFF))] += 1;
                } else {
                    const len: usize = spec.min_match + @as(usize, @intCast(token >> 16));
                    const dist: u32 = @as(u32, @intCast(token & 0xFFFF)) + 1;
                    lit_freq[257 + @as(usize, lengthIndexFor(@intCast(len)))] += 1;
                    dist_freq[distIndexFor(@intCast(dist))] += 1;
                }
                count += 1;
            }
            return count;
        }

        fn planBlock(c: *Self, span: usize, lit_freq: *[spec.lit_alphabet]u32, dist_freq: *[spec.dist_alphabet]u32, stats_tokens: u64) usize {
            var lit_lengths: [spec.lit_alphabet]u8 = undefined;
            var dist_lengths: [spec.dist_alphabet]u8 = undefined;
            weighted.limitedLengths(lit_freq, &lit_lengths, spec.max_code_bits);
            weighted.limitedLengths(dist_freq, &dist_lengths, spec.max_code_bits);
            huffman.completeTree(lit_freq, &lit_lengths);
            huffman.completeTree(dist_freq, &dist_lengths);
            const header_bits = huffman.dynamicHeaderBits(&lit_lengths, &dist_lengths);
            const overhead: u32 = @intCast((header_bits << spec.optimal_price_shift) / @max(1, stats_tokens));
            var lit_price: [256]u32 = undefined;
            for (0..256) |symbol| lit_price[symbol] = priceOf(lit_lengths[symbol], 0);
            return c.optimalParse(span, &lit_price, &lit_lengths, &dist_lengths, overhead);
        }

        const Improving = struct { count: u8, length: usize, distance: u32 };

        fn searchImproving(c: *Self, pos: usize, head_candidate: u32, span_end: usize, output: []u32) Improving {
            const position: u32 = @truncate(c.base + pos);
            const available = @min(format.max_match, c.end - pos);
            const clip = @min(available, span_end - pos);
            const nice = @min(c.options.nice, available);
            var budget: u32 = c.options.chain;
            const good_budget: u32 = @max(1, c.options.chain / 4);
            var best_length: usize = spec.min_match - 1;
            var best_distance: u32 = 0;
            var count: u8 = 0;
            var candidate = head_candidate;
            const history = c.history;
            const prev: []const u32 = c.prev[0..];
            const good = c.options.good;
            while (candidate != spec.no_position and budget > 0) : (budget -= 1) {
                const distance = position -% candidate;
                if (distance == 0 or distance > format.window_size) break;
                const cand = pos - distance;
                if (best_length < available and history[cand + best_length] == history[pos + best_length] and history[cand + best_length - 1] == history[pos + best_length - 1]) {
                    const len = matchLength(history, cand, pos, available);
                    if (len > best_length) {
                        best_length = len;
                        best_distance = distance;
                        if (best_length >= good and budget > good_budget) budget = good_budget;
                        const clipped = @min(len, clip);
                        if (clipped >= spec.min_match) {
                            const entry = (@as(u32, @intCast(clipped - 1)) << 16) | (distance - 1);
                            if (count < spec.optimal_stride) {
                                output[count] = entry;
                                count += 1;
                            } else {
                                output[spec.optimal_stride - 1] = entry;
                            }
                        }
                        if (best_length >= nice) break;
                    }
                }
                candidate = prev[slotFor(candidate)];
            }
            return .{ .count = count, .length = @min(best_length, clip), .distance = best_distance };
        }

        fn optimalParse(c: *Self, span: usize, lit_price: []const u32, lit_lengths: []const u8, dist_lengths: []const u8, overhead: u32) usize {
            const scratch = c.optimal.?;
            const history = c.history[c.block_start..][0..span];
            scratch.cost[span] = 0;
            var i = span;
            while (i > 0) {
                i -= 1;
                var best_price = lit_price[history[i]] + overhead + scratch.cost[i + 1];
                var choice: u32 = 0;
                const count = scratch.candidate_count[i];
                if (count != 0) {
                    const entries = scratch.candidates[i * spec.optimal_stride ..][0..count];
                    var sfx_price: [spec.optimal_stride]u32 = undefined;
                    var sfx_dist: [spec.optimal_stride]u32 = undefined;
                    var j: usize = count;
                    var suffix_price: u32 = std.math.maxInt(u32);
                    var suffix_distance: u32 = 0;
                    while (j > 0) {
                        j -= 1;
                        const dist: u32 = (entries[j] & 0xFFFF) + 1;
                        const di = distIndexFor(dist);
                        const dist_price = priceOf(dist_lengths[di], format.dist_extra[di]);
                        if (dist_price < suffix_price) {
                            suffix_price = dist_price;
                            suffix_distance = dist;
                        }
                        sfx_price[j] = suffix_price;
                        sfx_dist[j] = suffix_distance;
                    }
                    const lmax: usize = @as(usize, entries[count - 1] >> 16) + 1;
                    var seg: usize = 0;
                    var len: usize = spec.min_match;
                    while (true) {
                        while (@as(usize, entries[seg] >> 16) + 1 < len) seg += 1;
                        const li = lengthIndexFor(len);
                        const price = priceOf(lit_lengths[257 + @as(usize, li)], format.length_extra[li]) + sfx_price[seg] + overhead + scratch.cost[i + len];
                        if (price < best_price) {
                            best_price = price;
                            choice = (@as(u32, @intCast(len - 1)) << 16) | (sfx_dist[seg] - 1);
                        }
                        if (len >= lmax) break;
                        len = @min(format.length_base[li] + (@as(usize, 1) << format.length_extra[li]), lmax);
                    }
                }
                scratch.cost[i] = best_price;
                scratch.choice[i] = choice;
            }
            var token_count: usize = 0;
            var pos: usize = 0;
            while (pos < span) {
                const entry = scratch.choice[pos];
                const elen: usize = @as(usize, entry >> 16) + 1;
                if (elen == 1) {
                    scratch.tokens[token_count] = spec.token_literal | history[pos];
                    pos += 1;
                } else {
                    scratch.tokens[token_count] = @as(u64, @intCast(elen - spec.min_match)) << 16 | (entry & 0xFFFF);
                    pos += elen;
                }
                token_count += 1;
            }
            return token_count;
        }

        fn step(c: *Self) std.Io.Writer.Error!void {
            const pos = c.cursor;
            const find_matches = c.options.strategy != .stored and c.options.strategy != .huffman_only;
            var head_candidate: u32 = spec.no_position;
            if (find_matches and c.end - pos >= spec.min_match + 1) head_candidate = c.insert(pos);
            var current_length: usize = spec.min_match - 1;
            var current_distance: u32 = 0;
            if (head_candidate != spec.no_position and (c.pending_len < c.options.lazy or c.pending_len < spec.min_match)) {
                const found = c.search(pos, head_candidate);
                current_length = found.length;
                current_distance = found.distance;
                if ((c.options.strategy == .filtered and current_length >= spec.min_match and current_length <= spec.filtered_max_match) or
                    (current_length == spec.min_match and current_distance > spec.too_far))
                {
                    current_length = spec.min_match - 1;
                    current_distance = 0;
                }
            }
            if (c.pending_len >= spec.min_match and current_length <= c.pending_len) {
                c.tallyMatch(c.pending_len, c.pending_dist);
                var p = pos + 1;
                const last = pos + c.pending_len - 1;
                while (p < last) : (p += 1) {
                    if (c.end - p >= spec.min_match + 1) _ = c.insert(p);
                }
                c.cursor = last;
                c.finalized = c.cursor;
                c.pending_len = spec.min_match - 1;
                c.deferred = false;
            } else {
                if (c.deferred) c.tallyLiteral(c.history[pos - 1]);
                c.deferred = true;
                c.pending_len = current_length;
                c.pending_dist = current_distance;
                c.finalized = pos;
                c.cursor = pos + 1;
            }
        }

        fn insert(c: *Self, pos: usize) u32 {
            const position: u32 = @truncate(c.base + pos);
            if (position == spec.no_position) return spec.no_position;
            const h = hash4(c.history[pos..]);
            const candidate = c.head[h];
            c.prev[slotFor(position)] = candidate;
            c.head[h] = position;
            return candidate;
        }

        fn search(c: *Self, pos: usize, head_candidate: u32) Match {
            const position: u32 = @truncate(c.base + pos);
            const available = @min(format.max_match, c.end - pos);
            const nice = @min(c.options.nice, available);
            var budget: u32 = c.options.chain;
            if (c.pending_len >= c.options.good) budget >>= 2;
            var best_length: usize = spec.min_match - 1;
            var best_distance: u32 = 0;
            var candidate = head_candidate;
            const history = c.history;
            const prev: []const u32 = c.prev[0..];
            while (candidate != spec.no_position and budget > 0) : (budget -= 1) {
                const distance = position -% candidate;
                if (distance == 0 or distance > format.window_size) break;
                if (c.options.strategy == .rle and distance != 1) {
                    candidate = prev[slotFor(candidate)];
                    continue;
                }
                const cand = pos - distance;
                if (best_length < available and history[cand + best_length] == history[pos + best_length] and history[cand + best_length - 1] == history[pos + best_length - 1]) {
                    const match_length = matchLength(history, cand, pos, available);
                    if (match_length > best_length) {
                        best_length = match_length;
                        best_distance = distance;
                        if (best_length >= nice) break;
                    }
                }
                candidate = prev[slotFor(candidate)];
            }
            return .{ .length = best_length, .distance = best_distance };
        }

        fn tallyLiteral(c: *Self, byte: u8) void {
            c.tokens[c.tokens_len] = spec.token_literal | byte;
            c.tokens_len += 1;
        }

        fn tallyMatch(c: *Self, length: usize, distance: u32) void {
            c.tokens[c.tokens_len] = @as(u64, @intCast(length - spec.min_match)) << 16 | (distance - 1);
            c.tokens_len += 1;
        }

        fn lengthIndexFor(length: usize) u5 {
            if (variant == .deflate64) {
                if (length >= 258) return 28;
            } else if (length == 258) {
                return 28;
            }
            const value: u32 = @intCast(length - spec.min_match);
            if (value < 8) return @intCast(value);
            const top: u5 = @intCast(31 - @clz(value));
            return 4 * top - 8 + @as(u5, @intCast(value >> @intCast(top - 2)));
        }

        fn distIndexFor(distance: usize) u5 {
            if (distance <= 2) return @intCast(distance - 1);
            const value: u32 = @intCast(distance - 1);
            const top: u5 = @intCast(31 - @clz(value));
            return 2 * top - 2 + @as(u5, @intCast(value >> @intCast(top - 1)));
        }

        fn emitBlock(c: *Self, final: bool, tokens: []const u64) std.Io.Writer.Error!void {
            const span = c.finalized - c.block_start;
            var lit_freq: [spec.lit_alphabet]u32 = @splat(0);
            var dist_freq: [spec.dist_alphabet]u32 = @splat(0);
            var extra_sum: u64 = 0;
            lit_freq[256] = 1;
            for (tokens) |token| {
                if (token & spec.token_literal != 0) {
                    lit_freq[@as(usize, @intCast(token & 0xFF))] += 1;
                } else {
                    const li = lengthIndexFor(@as(usize, @intCast((token >> 16) & 0xFFFF)) + spec.min_match);
                    const di = distIndexFor(@as(usize, @intCast(token & 0xFFFF)) + 1);
                    lit_freq[257 + @as(usize, li)] += 1;
                    dist_freq[di] += 1;
                    extra_sum += format.length_extra[li] + format.dist_extra[di];
                }
            }
            var lit_lengths: [spec.lit_alphabet]u8 = undefined;
            var dist_lengths: [spec.dist_alphabet]u8 = undefined;
            weighted.limitedLengths(&lit_freq, &lit_lengths, spec.max_code_bits);
            weighted.limitedLengths(&dist_freq, &dist_lengths, spec.max_code_bits);
            huffman.completeTree(&lit_freq, &lit_lengths);
            huffman.completeTree(&dist_freq, &dist_lengths);
            var hlit: usize = spec.lit_alphabet;
            while (hlit > 257 and lit_lengths[hlit - 1] == 0) hlit -= 1;
            var hdist: usize = spec.dist_alphabet;
            while (hdist > 1 and dist_lengths[hdist - 1] == 0) hdist -= 1;
            var combined: [286 + spec.dist_alphabet]u8 = undefined;
            @memcpy(combined[0..hlit], lit_lengths[0..hlit]);
            @memcpy(combined[hlit..][0..hdist], dist_lengths[0..hdist]);
            var rle_symbol: [combined.len]u8 = undefined;
            var rle_value: [combined.len]u8 = undefined;
            var cl_freq: [spec.cl_alphabet]u32 = @splat(0);
            var cl_extra: u64 = 0;
            const rle_count = huffman.runLengthEncode(combined[0 .. hlit + hdist], &rle_symbol, &rle_value, &cl_freq, &cl_extra);
            var cl_lengths: [spec.cl_alphabet]u8 = undefined;
            weighted.limitedLengths(&cl_freq, &cl_lengths, 7);
            huffman.completeTree(&cl_freq, &cl_lengths);
            var hclen: usize = spec.cl_alphabet;
            while (hclen > 4 and cl_lengths[spec.codegen_order[hclen - 1]] == 0) hclen -= 1;
            var fixed_bits: u64 = 3 + extra_sum;
            for (0..286) |symbol| fixed_bits += lit_freq[symbol] * huffman.fixed_lit_lengths[symbol];
            for (0..format.hdist_max) |symbol| fixed_bits += dist_freq[symbol] * 5;
            var dynamic_bits: u64 = 3 + 14 + 3 * hclen + cl_extra + extra_sum;
            for (0..spec.lit_alphabet) |symbol| dynamic_bits += lit_freq[symbol] * lit_lengths[symbol];
            for (0..spec.dist_alphabet) |symbol| dynamic_bits += dist_freq[symbol] * dist_lengths[symbol];
            for (0..spec.cl_alphabet) |symbol| dynamic_bits += cl_freq[symbol] * cl_lengths[symbol];
            const stored_bits = 3 + (8 - (c.bits.bit_count + 3) % 8) % 8 + 32 + 8 * span;
            if (c.options.strategy == .stored or (stored_bits < fixed_bits and stored_bits < dynamic_bits)) {
                var stored_off = c.block_start;
                const stored_end = c.finalized;
                while (true) {
                    const chunk = @min(stored_end - stored_off, 65535);
                    const is_last = stored_off + chunk == stored_end;
                    try c.bits.writeBits(@intFromBool(final and is_last), 1);
                    try c.bits.writeBits(0, 2);
                    const pad: u6 = @intCast((8 - c.bits.bit_count % 8) % 8);
                    try c.bits.writeBits(0, pad);
                    try c.bits.writeBits(@intCast(chunk), 16);
                    try c.bits.writeBits(~@as(u32, @intCast(chunk)) & 0xFFFF, 16);
                    try c.bits.writeRaw(c.history[stored_off..][0..chunk]);
                    stored_off += chunk;
                    if (is_last) break;
                }
            } else if (c.options.strategy == .fixed or fixed_bits <= dynamic_bits) {
                try c.bits.writeBits(@intFromBool(final), 1);
                try c.bits.writeBits(1, 2);
                try c.emitTokens(tokens, &huffman.fixed_lit_codes, &huffman.fixed_lit_lengths, &huffman.fixed_dist_codes, &huffman.fixed_dist_lengths);
            } else {
                var lit_codes: [spec.lit_alphabet]u16 = undefined;
                var dist_codes: [spec.dist_alphabet]u16 = undefined;
                var cl_codes: [spec.cl_alphabet]u16 = undefined;
                huffman.canonicalCodes(&lit_lengths, &lit_codes);
                huffman.canonicalCodes(&dist_lengths, &dist_codes);
                huffman.canonicalCodes(&cl_lengths, &cl_codes);
                try c.bits.writeBits(@intFromBool(final), 1);
                try c.bits.writeBits(2, 2);
                try c.bits.writeBits(@intCast(hlit - 257), 5);
                try c.bits.writeBits(@intCast(hdist - 1), 5);
                try c.bits.writeBits(@intCast(hclen - 4), 4);
                for (0..hclen) |i| try c.bits.writeBits(cl_lengths[spec.codegen_order[i]], 3);
                for (rle_symbol[0..rle_count], rle_value[0..rle_count]) |symbol, value| {
                    try c.bits.writeBits(cl_codes[symbol], cl_lengths[symbol]);
                    switch (symbol) {
                        16 => try c.bits.writeBits(value, 2),
                        17 => try c.bits.writeBits(value, 3),
                        18 => try c.bits.writeBits(value, 7),
                        else => {},
                    }
                }
                try c.emitTokens(tokens, &lit_codes, &lit_lengths, &dist_codes, &dist_lengths);
            }
            c.tokens_len = 0;
            c.block_start = c.finalized;
        }

        fn emitTokens(c: *Self, tokens: []const u64, lit_codes: []const u16, lit_lengths: []const u8, dist_codes: []const u16, dist_lengths: []const u8) std.Io.Writer.Error!void {
            for (tokens) |token| {
                if (token & spec.token_literal != 0) {
                    const symbol: usize = @intCast(token & 0xFF);
                    try c.bits.writeBits(lit_codes[symbol], lit_lengths[symbol]);
                } else {
                    const length: usize = @intCast(((token >> 16) & 0xFFFF) + spec.min_match);
                    const distance: usize = @intCast((token & 0xFFFF) + 1);
                    const li = lengthIndexFor(length);
                    const di = distIndexFor(distance);
                    try c.bits.writeBits(lit_codes[257 + @as(usize, li)], lit_lengths[257 + @as(usize, li)]);
                    try c.bits.writeBits(@intCast(length - format.length_base[li]), format.length_extra[li]);
                    try c.bits.writeBits(dist_codes[di], dist_lengths[di]);
                    try c.bits.writeBits(@intCast(distance - format.dist_base[di]), format.dist_extra[di]);
                }
            }
            try c.bits.writeBits(lit_codes[256], lit_lengths[256]);
        }
    };
}

pub const Compress = CompressOf(.deflate);
pub const Compress64 = CompressOf(.deflate64);

const Match = struct { length: usize, distance: u32 };

inline fn priceOf(length: u8, extra: u5) u32 {
    const code_bits: u32 = if (length == 0) spec.max_code_bits else length;
    return (code_bits + extra) << spec.optimal_price_shift;
}

fn hash4(bytes: []const u8) u32 {
    const word = std.mem.readInt(u32, bytes[0..4], .little);
    var h = word *% 0x9E37_79B1;
    h ^= h >> 16;
    return h & (spec.hash_size - 1);
}

fn hash3(bytes: []const u8) u32 {
    const word = @as(u32, bytes[0]) | (@as(u32, bytes[1]) << 8) | (@as(u32, bytes[2]) << 16);
    var h = word *% 0x9E37_79B1;
    h ^= h >> 16;
    return h & (spec.hash3_size - 1);
}

fn mergeCandidates(output: []u32, chain: []const u32, side_length: usize, side_distance: u32) u8 {
    if (side_length < spec.min_match) {
        @memcpy(output[0..chain.len], chain);
        return @intCast(chain.len);
    }
    var merged: [spec.optimal_stride + 1]u32 = undefined;
    var count: usize = 0;
    var side_taken = false;
    for (chain) |entry| {
        const entry_length: usize = @as(usize, entry >> 16) + 1;
        if (!side_taken and side_length <= entry_length) {
            side_taken = true;
            if (side_length == entry_length) {
                const entry_distance = (entry & 0xFFFF) + 1;
                merged[count] = (@as(u32, @intCast(entry_length - 1)) << 16) | (@min(side_distance, entry_distance) - 1);
                count += 1;
                continue;
            }
            merged[count] = (@as(u32, @intCast(side_length - 1)) << 16) | (side_distance - 1);
            count += 1;
        }
        merged[count] = entry;
        count += 1;
    }
    if (!side_taken) {
        merged[count] = (@as(u32, @intCast(side_length - 1)) << 16) | (side_distance - 1);
        count += 1;
    }
    if (count > spec.optimal_stride) {
        @memcpy(output[0 .. spec.optimal_stride - 1], merged[0 .. spec.optimal_stride - 1]);
        output[spec.optimal_stride - 1] = merged[count - 1];
        return spec.optimal_stride;
    }
    @memcpy(output[0..count], merged[0..count]);
    return @intCast(count);
}

inline fn matchLength(history: []const u8, cand: usize, pos: usize, available: usize) usize {
    return kernels.matchLen8(history, cand, pos, available);
}
