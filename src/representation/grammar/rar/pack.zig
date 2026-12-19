const std = @import("std");

const exception = @import("../../../common/primitive/exception.zig");
const primitive_huffman = @import("../../../common/primitive/huffman.zig");
const bit = @import("bit.zig");
const code = @import("code.zig");
const finder_mod = @import("finder.zig");
const huffman = @import("huffman.zig");
const unpack50 = @import("unpack50.zig");

const Exception = exception.Exception;
const BitWriter = bit.BitWriter;
const LzToken = finder_mod.LzToken;
const MatchFinder = finder_mod.MatchFinder;
const dc: u16 = unpack50.dc_rar5;
const ldc: u16 = unpack50.ldc;
const nc: u16 = unpack50.nc;
const rc: u16 = unpack50.rc;

const code_length_symbols: u16 = 20;
const total_symbols: usize = nc + dc + ldc + rc;

pub const max_expansion = 2;
pub const output_slack = 8192;
pub const max_block_bytes: usize = 0xFFFFFF;
const block_input_bytes: usize = 4 << 20;

pub fn maxBlockInput() usize {
    return (max_block_bytes - output_slack) / max_expansion;
}

pub fn blockInput() usize {
    return @min(block_input_bytes, maxBlockInput());
}

pub const Workspaces = struct {
    hash: []u32,
    hash2: []u32,
    hash3: []u32,
    bt_left: []u32,
    bt_right: []u32,
    tokens: []LzToken,
    staging: []u8,
};

pub const WorkspacesSizes = struct {
    hash_words: usize,
    hash2_words: usize,
    hash3_words: usize,
    bt_words: usize,
    token_count: usize,
    staging_bytes: usize,
};

pub fn workspacesFor(input_len: usize) Exception!WorkspacesSizes {
    const block_input = @min(input_len, blockInput());
    const staging_expanded = std.math.mul(usize, block_input, max_expansion) catch return error.ResourceException;
    const staging_bytes = std.math.add(usize, staging_expanded, output_slack) catch return error.ResourceException;
    return .{
        .hash_words = MatchFinder.hash_size,
        .hash2_words = MatchFinder.hash2_size,
        .hash3_words = MatchFinder.hash3_size,
        .bt_words = block_input,
        .token_count = @max(block_input, 1),
        .staging_bytes = staging_bytes,
    };
}

const CLSymbol = struct {
    symbol: u8,
    extra: u32,
    extra_bits: u5,
};

const Coded = union(enum) {
    literal: u8,
    demoted: struct { start: usize, length: usize },
    rep: struct { index: usize, length: code.LengthEncoding },
    new: struct { length: code.LengthEncoding, distance: code.DistanceEncoding },
};

const Classifier = struct {
    prev_distances: [4]u32 = .{ 0, 0, 0, 0 },
    pos: usize = 0,

    fn next(self: *Classifier, token: LzToken) Coded {
        switch (token) {
            .literal => |byte| {
                self.pos += 1;
                return .{ .literal = byte };
            },
            .match => |match| {
                const adjusted = code.adjustLengthForDistance(match.length, match.distance);
                if (adjusted < 2) {
                    const result: Coded = .{ .demoted = .{ .start = self.pos, .length = match.length } };
                    self.pos += match.length;
                    return result;
                }
                if (findRepeatDistance(self.prev_distances, match.distance)) |index| {
                    rotatePrevDistances(&self.prev_distances, index);
                    const result: Coded = .{ .rep = .{
                        .index = index,
                        .length = code.encodeLength(match.length),
                    } };
                    self.pos += match.length;
                    return result;
                }
                const result: Coded = .{ .new = .{
                    .length = code.encodeLength(adjusted),
                    .distance = code.encodeDistance(match.distance),
                } };
                self.prev_distances[3] = self.prev_distances[2];
                self.prev_distances[2] = self.prev_distances[1];
                self.prev_distances[1] = self.prev_distances[0];
                self.prev_distances[0] = match.distance;
                self.pos += match.length;
                return result;
            },
        }
    }
};

const BlockResult = struct {
    written: usize,
    classifier: Classifier,
};

fn compressChunk(
    input: []const u8,
    level: u3,
    is_last_block: bool,
    start: Classifier,
    ws: Workspaces,
    out: []u8,
) Exception!BlockResult {
    if (input.len == 0) return error.CallException;

    var finder = try MatchFinder.init(ws.hash, ws.hash2, ws.hash3, MatchFinder.dictionary_window, level);
    const tokens = try finder.compress(input, ws.tokens, ws.bt_left, ws.bt_right);

    var ld_freq: [nc]u32 = @splat(0);
    var dd_freq: [dc]u32 = @splat(0);
    var ldd_freq: [ldc]u32 = @splat(0);
    var rd_freq: [rc]u32 = @splat(0);

    var classify = start;
    classify.pos = 0;
    for (tokens) |token| {
        switch (classify.next(token)) {
            .literal => |byte| ld_freq[byte] += 1,
            .demoted => |run| {
                for (0..run.length) |i| ld_freq[input[run.start + i]] += 1;
            },
            .rep => |repeat| {
                ld_freq[258 + repeat.index] += 1;
                rd_freq[repeat.length.slot] += 1;
            },
            .new => |match| {
                ld_freq[262 + match.length.slot] += 1;
                dd_freq[match.distance.dd_slot] += 1;
                if (match.distance.use_ldd) {
                    ldd_freq[match.distance.ldd_value] += 1;
                }
            },
        }
    }
    std.debug.assert(classify.pos == input.len);

    ensureNonZeroFreq(&ld_freq);
    ensureNonZeroFreq(&dd_freq);
    ensureNonZeroFreq(&ldd_freq);
    ensureNonZeroFreq(&rd_freq);

    var ld_lengths: [nc]u8 = undefined;
    var dd_lengths: [dc]u8 = undefined;
    var ldd_lengths: [ldc]u8 = undefined;
    var rd_lengths: [rc]u8 = undefined;

    primitive_huffman.limitedLengths(&ld_freq, &ld_lengths, 15);
    primitive_huffman.limitedLengths(&dd_freq, &dd_lengths, 15);
    primitive_huffman.limitedLengths(&ldd_freq, &ldd_lengths, 15);
    primitive_huffman.limitedLengths(&rd_freq, &rd_lengths, 15);

    var ld_codes: [nc]u32 = undefined;
    var dd_codes: [dc]u32 = undefined;
    var ldd_codes: [ldc]u32 = undefined;
    var rd_codes: [rc]u32 = undefined;

    huffman.computeCodes(&ld_lengths, &ld_codes);
    huffman.computeCodes(&dd_lengths, &dd_codes);
    huffman.computeCodes(&ldd_lengths, &ldd_codes);
    huffman.computeCodes(&rd_lengths, &rd_codes);

    const staging_expanded = std.math.mul(usize, input.len, max_expansion) catch return error.ResourceException;
    const staging_bound = std.math.add(usize, staging_expanded, output_slack) catch return error.ResourceException;
    if (ws.staging.len < staging_bound) return error.InternalException;
    var bw = BitWriter.init(ws.staging);

    var cl_symbols: [total_symbols * 2]CLSymbol = undefined;
    var cl_count: usize = 0;
    encodeCLSymbols(&ld_lengths, &dd_lengths, &ldd_lengths, &rd_lengths, &cl_symbols, &cl_count);

    var cl_freq: [code_length_symbols]u32 = @splat(0);
    for (cl_symbols[0..cl_count]) |cl_symbol| {
        cl_freq[cl_symbol.symbol] += 1;
    }
    if (isAllZero(&cl_freq)) cl_freq[0] = 1;

    var cl_lengths: [code_length_symbols]u8 = undefined;
    primitive_huffman.limitedLengths(&cl_freq, &cl_lengths, 15);
    var cl_codes: [code_length_symbols]u32 = undefined;
    huffman.computeCodes(&cl_lengths, &cl_codes);

    {
        var i: usize = 0;
        while (i < code_length_symbols) {
            const code_length = cl_lengths[i];
            if (code_length == 15) {
                try bw.writeBits(15, 4);
                try bw.writeBits(0, 4);
                i += 1;
            } else if (code_length == 0) {
                var run: usize = 0;
                while (i + run < code_length_symbols and cl_lengths[i + run] == 0) : (run += 1) {}
                if (run >= 3) {
                    try bw.writeBits(15, 4);
                    const count_raw: u8 = @intCast(@min(run, 17) - 2);
                    try bw.writeBits(count_raw, 4);
                    i += @min(run, 17);
                } else {
                    try bw.writeBits(0, 4);
                    i += 1;
                }
            } else {
                try bw.writeBits(code_length, 4);
                i += 1;
            }
        }
    }

    for (cl_symbols[0..cl_count]) |cl_symbol| {
        try bw.writeBits(cl_codes[cl_symbol.symbol], @intCast(cl_lengths[cl_symbol.symbol]));
        if (cl_symbol.extra_bits > 0) {
            try bw.writeBits(cl_symbol.extra, cl_symbol.extra_bits);
        }
    }

    var emit = start;
    emit.pos = 0;
    for (tokens) |token| {
        switch (emit.next(token)) {
            .literal => |byte| {
                try bw.writeBits(ld_codes[byte], @intCast(ld_lengths[byte]));
            },
            .demoted => |run| {
                for (0..run.length) |i| {
                    const byte = input[run.start + i];
                    try bw.writeBits(ld_codes[byte], @intCast(ld_lengths[byte]));
                }
            },
            .rep => |repeat| {
                const symbol: usize = 258 + repeat.index;
                try bw.writeBits(ld_codes[symbol], @intCast(ld_lengths[symbol]));
                try bw.writeBits(rd_codes[repeat.length.slot], @intCast(rd_lengths[repeat.length.slot]));
                if (repeat.length.extra_bits > 0) {
                    try bw.writeBits(repeat.length.extra, repeat.length.extra_bits);
                }
            },
            .new => |match| {
                const symbol: usize = 262 + match.length.slot;
                try bw.writeBits(ld_codes[symbol], @intCast(ld_lengths[symbol]));
                if (match.length.extra_bits > 0) {
                    try bw.writeBits(match.length.extra, match.length.extra_bits);
                }

                try bw.writeBits(dd_codes[match.distance.dd_slot], @intCast(dd_lengths[match.distance.dd_slot]));
                if (match.distance.dd_extra_bits > 0) {
                    try bw.writeBits(match.distance.dd_extra, match.distance.dd_extra_bits);
                }
                if (match.distance.use_ldd) {
                    try bw.writeBits(ldd_codes[match.distance.ldd_value], @intCast(ldd_lengths[match.distance.ldd_value]));
                }
            },
        }
    }
    std.debug.assert(emit.pos == input.len);

    const block_total_bits = bw.totalBits();
    const block_bytes = try bw.flush();
    const written = try wrapBlockHeader(ws.staging[0..block_bytes], block_total_bits, is_last_block, out);
    return .{ .written = written, .classifier = emit };
}

pub fn compressBlocks(
    input: []const u8,
    level: u3,
    ws: Workspaces,
    out: []u8,
) Exception!usize {
    if (input.len == 0) return error.CallException;

    var start = Classifier{};
    var input_offset: usize = 0;
    var out_offset: usize = 0;
    while (input_offset < input.len) {
        const remaining = input.len - input_offset;
        const chunk_len = @min(remaining, blockInput());
        const is_last_block = input_offset + chunk_len == input.len;
        const chunk = input[input_offset..][0..chunk_len];
        const result = try compressChunk(chunk, level, is_last_block, start, ws, out[out_offset..]);
        start = .{ .prev_distances = result.classifier.prev_distances };
        input_offset += chunk_len;
        out_offset += result.written;
    }
    return out_offset;
}

pub fn compressBlock(
    input: []const u8,
    level: u3,
    is_last_block: bool,
    ws: Workspaces,
    out: []u8,
) Exception!usize {
    if (input.len == 0) return error.CallException;
    if (input.len > blockInput()) return error.ResourceException;
    const result = try compressChunk(input, level, is_last_block, .{}, ws, out);
    return result.written;
}

fn encodeCLSymbols(
    ld_lengths: *const [nc]u8,
    dd_lengths: *const [dc]u8,
    ldd_lengths: *const [ldc]u8,
    rd_lengths: *const [rc]u8,
    symbols: []CLSymbol,
    count: *usize,
) void {
    count.* = 0;
    var combined_lengths: [total_symbols]u8 = undefined;
    @memcpy(combined_lengths[0..nc], ld_lengths);
    @memcpy(combined_lengths[nc .. nc + dc], dd_lengths);
    @memcpy(combined_lengths[nc + dc .. nc + dc + ldc], ldd_lengths);
    @memcpy(combined_lengths[nc + dc + ldc .. total_symbols], rd_lengths);

    var i: usize = 0;
    while (i < combined_lengths.len) {
        const code_length = combined_lengths[i];

        if (code_length == 0) {
            var run: usize = 0;
            while (i + run < combined_lengths.len and combined_lengths[i + run] == 0) : (run += 1) {}
            while (run > 0) {
                if (run >= 11) {
                    const emit_count = @min(run, 138);
                    symbols[count.*] = .{ .symbol = 19, .extra = @intCast(emit_count - 11), .extra_bits = 7 };
                    count.* += 1;
                    run -= emit_count;
                    i += emit_count;
                } else if (run >= 3) {
                    const emit_count = @min(run, 10);
                    symbols[count.*] = .{ .symbol = 18, .extra = @intCast(emit_count - 3), .extra_bits = 3 };
                    count.* += 1;
                    run -= emit_count;
                    i += emit_count;
                } else {
                    symbols[count.*] = .{ .symbol = 0, .extra = 0, .extra_bits = 0 };
                    count.* += 1;
                    run -= 1;
                    i += 1;
                }
            }
        } else {
            symbols[count.*] = .{ .symbol = code_length, .extra = 0, .extra_bits = 0 };
            count.* += 1;
            i += 1;

            var run: usize = 0;
            while (i + run < combined_lengths.len and combined_lengths[i + run] == code_length) : (run += 1) {}
            while (run > 0) {
                if (run >= 11) {
                    const emit_count = @min(run, 138);
                    symbols[count.*] = .{ .symbol = 17, .extra = @intCast(emit_count - 11), .extra_bits = 7 };
                    count.* += 1;
                    run -= emit_count;
                    i += emit_count;
                } else if (run >= 3) {
                    const emit_count = @min(run, 10);
                    symbols[count.*] = .{ .symbol = 16, .extra = @intCast(emit_count - 3), .extra_bits = 3 };
                    count.* += 1;
                    run -= emit_count;
                    i += emit_count;
                } else {
                    symbols[count.*] = .{ .symbol = code_length, .extra = 0, .extra_bits = 0 };
                    count.* += 1;
                    run -= 1;
                    i += 1;
                }
            }
        }
    }
}

fn wrapBlockHeader(block_bytes: []const u8, total_bits: usize, is_last_block: bool, out: []u8) Exception!usize {
    if (block_bytes.len > 0xFFFFFF) return error.CallException;
    const block_size: u32 = @intCast(block_bytes.len);
    const last_byte_bits: u8 = @intCast(if (total_bits % 8 == 0) 8 else total_bits % 8);
    const byte_count: u8 = if (block_size <= 0xFF) 1 else if (block_size <= 0xFFFF) 2 else 3;

    var flags: u8 = (last_byte_bits - 1) & 0x07;
    flags |= (byte_count - 1) << 3;
    if (is_last_block) flags |= 0x40;
    flags |= 0x80;

    var checksum: u8 = 0x5a ^ flags;
    checksum ^= @as(u8, @truncate(block_size));
    if (byte_count >= 2) checksum ^= @as(u8, @truncate(block_size >> 8));
    if (byte_count >= 3) checksum ^= @as(u8, @truncate(block_size >> 16));

    const header_size: usize = 2 + byte_count;
    const total_size = header_size + block_bytes.len;
    if (out.len < total_size) return error.CapacityException;

    out[0] = flags;
    out[1] = checksum;
    out[2] = @truncate(block_size);
    if (byte_count >= 2) out[3] = @truncate(block_size >> 8);
    if (byte_count >= 3) out[4] = @truncate(block_size >> 16);

    @memcpy(out[header_size..total_size], block_bytes);
    return total_size;
}

fn findRepeatDistance(prev_distances: [4]u32, distance: u32) ?usize {
    if (distance == 0) return null;
    for (prev_distances, 0..) |prev_distance, index| {
        if (prev_distance == distance) return index;
    }
    return null;
}

fn rotatePrevDistances(prev_distances: *[4]u32, index: usize) void {
    const distance = prev_distances[index];
    var i = index;
    while (i > 0) : (i -= 1) {
        prev_distances[i] = prev_distances[i - 1];
    }
    prev_distances[0] = distance;
}

fn ensureNonZeroFreq(freqs: anytype) void {
    for (freqs) |count| {
        if (count > 0) return;
    }
    freqs[0] = 1;
}

fn isAllZero(freqs: []const u32) bool {
    for (freqs) |count| {
        if (count > 0) return false;
    }
    return true;
}
