const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const huffman = @import("../../../common/primitive/huffman.zig");
const errors = @import("errors.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");

const EncodeError = errors.EncodeError;

const meta_block_cap = 1 << 20;

const BitWriter = struct {
    out: []u8,
    pos: usize = 0,
    acc: u64 = 0,
    nbits: u6 = 0,
    counted: usize = 0,
    count_only: bool = false,

    fn writeBit(self: *BitWriter, bit: u32) EncodeError!void {
        try self.writeBits(bit, 1);
    }

    fn writeBits(self: *BitWriter, value: u32, n: u6) EncodeError!void {
        if (self.count_only) {
            self.counted += n;
            return;
        }
        const masked: u64 = if (n >= 32) value else value & ((@as(u64, 1) << n) - 1);
        self.acc |= masked << self.nbits;
        self.nbits += n;
        while (self.nbits >= 8) {
            if (self.pos >= self.out.len) return error.CapacityException;
            self.out[self.pos] = @truncate(self.acc);
            self.pos += 1;
            self.acc >>= 8;
            self.nbits -= 8;
        }
        if (self.nbits != 0 and self.pos >= self.out.len) return error.CapacityException;
    }

    fn alignToByte(self: *BitWriter) void {
        if (self.count_only) return;
        if (self.nbits != 0) {
            std.debug.assert(self.pos < self.out.len);
            self.out[self.pos] = @truncate(self.acc);
            self.pos += 1;
            self.acc = 0;
            self.nbits = 0;
        }
    }

    fn finish(self: *BitWriter) usize {
        if (self.count_only) return (self.counted + 7) / 8;
        self.alignToByte();
        return self.pos;
    }
};

const Command = struct {
    icode: u16,
    ins_extra: u32,
    ins_bits: u8,
    copy_extra: u32,
    copy_bits: u8,
    dcode: u16,
    dextra: u32,
    d_bits: u8,
    lit_start: u32,
    ins_len: u32,
};

fn hash4At(src: []const u8, pos: usize) usize {
    const word = std.mem.readInt(u32, src[pos..][0..4], .little);
    return (word *% 0x9E37_79B1) >> (32 - 17);
}

fn parseCommands(src: []const u8, dict: []const u8, commands: []Command, head: []u32, ring: *[4]u32, dist_cap: u32) usize {
    @memset(head, 0);
    for (0..dict.len -| 3) |j| {
        head[hash4At(dict, j)] = @intCast(j + 1);
    }
    var count: usize = 0;
    var pos: usize = 0;
    var anchor: usize = 0;
    while (pos + 4 <= src.len) {
        const hash = hash4At(src, pos);
        const candidate_plus_one = head[hash];
        head[hash] = @intCast(pos + dict.len + 1);
        if (candidate_plus_one != 0) {
            const raw = candidate_plus_one - 1;
            const candidate: usize = if (raw < dict.len) raw else raw - dict.len;
            const distance: usize = if (raw < dict.len) pos + (dict.len - raw) else pos - candidate;
            if (distance <= dist_cap) {
                var length: usize = 0;
                if (raw < dict.len) {
                    while (length < src.len - pos) {
                        const byte = if (candidate + length < dict.len) dict[candidate + length] else src[candidate + length - dict.len];
                        if (byte != src[pos + length]) break;
                        length += 1;
                    }
                } else {
                    length = kernels.matchLen8(src, candidate, pos, src.len - pos);
                }
                if (length >= 4) {
                    const literals = src[anchor..pos];
                    var command = Command{
                        .icode = 0,
                        .ins_extra = 0,
                        .ins_bits = 0,
                        .copy_extra = 0,
                        .copy_bits = 0,
                        .dcode = 0xFFFF,
                        .dextra = 0,
                        .d_bits = 0,
                        .lit_start = @intCast(anchor),
                        .ins_len = @intCast(literals.len),
                    };
                    const ins_code = spec.lengthCode(@intCast(literals.len), &spec.insert_base);
                    const copy_code = spec.lengthCode(@intCast(length), &spec.copy_base);
                    const implicit = distance == ring[0] and ins_code < 8 and copy_code < 16;
                    command.icode = spec.icodeFor(literals.len, length, implicit);
                    command.ins_extra = @intCast(literals.len - spec.insert_base[ins_code]);
                    command.ins_bits = spec.insert_extra[ins_code];
                    command.copy_extra = @intCast(length - spec.copy_base[copy_code]);
                    command.copy_bits = spec.copy_extra[copy_code];
                    if (!implicit) {
                        if (distance == ring[0]) {
                            command.dcode = 0;
                        } else {
                            if (spec.specialDcode(@intCast(distance), ring)) |dcode| {
                                command.dcode = dcode;
                            } else {
                                const normal = spec.normalDistance(@intCast(distance));
                                command.dcode = normal.dcode;
                                command.dextra = normal.extra;
                                command.d_bits = normal.bits;
                            }
                            spec.pushRing(ring, @intCast(distance));
                        }
                    }
                    commands[count] = command;
                    count += 1;
                    pos += length;
                    anchor = pos;
                    continue;
                }
            }
        }
        pos += 1;
    }
    if (anchor < src.len or count == 0) {
        const literals = src[anchor..src.len];
        const ins_code = spec.lengthCode(@intCast(literals.len), &spec.insert_base);
        var command = Command{
            .icode = 0,
            .ins_extra = @intCast(literals.len - spec.insert_base[ins_code]),
            .ins_bits = spec.insert_extra[ins_code],
            .copy_extra = 0,
            .copy_bits = 0,
            .dcode = 0xFFFF,
            .dextra = 0,
            .d_bits = 0,
            .lit_start = @intCast(anchor),
            .ins_len = @intCast(literals.len),
        };
        command.icode = spec.icodeFor(literals.len, 2, true);
        commands[count] = command;
        count += 1;
    }
    return count;
}

const head_words = 1 << 17;
const command_cap = meta_block_cap / 4 + 64;

pub const workspace_size = head_words * 4 + command_cap * @sizeOf(Command) + @alignOf(Command) - 1;

pub fn workspaceSize(_: options_mod.Options) usize {
    return workspace_size;
}

const code_order = [18]u8{ 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

fn writeCodeLengthLen(writer: *BitWriter, len: u8) EncodeError!void {
    switch (len) {
        0 => try writer.writeBits(0b00, 2),
        1 => try writer.writeBits(0b0111, 4),
        2 => try writer.writeBits(0b011, 3),
        3 => try writer.writeBits(0b10, 2),
        4 => try writer.writeBits(0b01, 2),
        5 => try writer.writeBits(0b1111, 4),
        else => unreachable,
    }
}

fn canonicalCodes(lens: []const u8, codes: []u16) void {
    var count: [16]u32 = @splat(0);
    for (lens) |len| count[len] += 1;
    count[0] = 0;
    var next_code: [16]u32 = undefined;
    var code: u32 = 0;
    for (1..16) |len| {
        code = (code + count[len - 1]) << 1;
        next_code[len] = code;
    }
    for (lens, 0..) |len, symbol| {
        if (len != 0) {
            codes[symbol] = @intCast(next_code[len]);
            next_code[len] += 1;
        }
    }
}

fn writeSymbol(writer: *BitWriter, code: u16, len: u8) EncodeError!void {
    if (len == 0) return;
    const reversed: u32 = @bitReverse(code) >> @intCast(16 - len);
    try writer.writeBits(reversed, @intCast(len));
}

fn writePrefixCode(writer: *BitWriter, lens: []u8, alphabet: usize) EncodeError!bool {
    var nused: usize = 0;
    for (lens[0..alphabet]) |len| {
        if (len != 0) nused += 1;
    }
    const abits: u5 = @intCast(std.math.log2_int(usize, std.math.ceilPowerOfTwoAssert(usize, alphabet)));
    if (nused == 0) {
        try writer.writeBits(1, 2);
        try writer.writeBits(0, 2);
        try writer.writeBits(0, abits);
        return true;
    }
    if (nused <= 4) {
        var order: [4]u16 = undefined;
        var oi: usize = 0;
        for (1..16) |len| {
            for (lens[0..alphabet], 0..) |candidate, symbol| {
                if (candidate == len and oi < nused) {
                    order[oi] = @intCast(symbol);
                    oi += 1;
                }
            }
        }
        const shape: []const u8 = switch (nused) {
            1 => &.{1},
            2 => &.{ 1, 1 },
            3 => &.{ 1, 2, 2 },
            4 => &.{ 2, 2, 2, 2 },
            else => unreachable,
        };
        const all_two = nused == 4 and lens[order[0]] == 2 and lens[order[1]] == 2 and lens[order[2]] == 2 and lens[order[3]] == 2;
        const use_shape: []const u8 = if (nused == 4 and !all_two) &.{ 1, 2, 3, 3 } else shape;
        for (order[0..nused], 0..) |symbol, index| lens[symbol] = use_shape[index];
        try writer.writeBits(1, 2);
        try writer.writeBits(@intCast(nused - 1), 2);
        for (order[0..nused]) |symbol| try writer.writeBits(symbol, abits);
        if (nused == 4) try writer.writeBit(@intFromBool(!all_two));
        return nused == 1;
    }
    if (lens[alphabet - 1] == lens[0]) {
        const first = lens[0];
        const all_equal = for (lens[0..alphabet]) |len| {
            if (len != first) break false;
        } else true;
        if (all_equal) {
            lens[0] = first - 1;
            lens[1] = first + 1;
            lens[2] = first + 1;
        }
    }
    var cl_freq: [18]u32 = @splat(0);
    for (lens[0..alphabet]) |len| cl_freq[len] += 1;
    var cl_lens: [18]u8 = undefined;
    huffman.limitedLengths(&cl_freq, &cl_lens, 5);
    var cl_codes: [18]u16 = undefined;
    canonicalCodes(cl_lens[0..18], cl_codes[0..18]);
    try writer.writeBits(0, 2);
    var last_order: usize = 17;
    while (last_order > 0 and cl_lens[code_order[last_order]] == 0) last_order -= 1;
    for (0..last_order + 1) |index| try writeCodeLengthLen(writer, cl_lens[code_order[index]]);
    var last_symbol = alphabet - 1;
    while (last_symbol > 0 and lens[last_symbol] == 0) last_symbol -= 1;
    for (0..last_symbol + 1) |symbol| try writeSymbol(writer, cl_codes[lens[symbol]], cl_lens[lens[symbol]]);
    return false;
}

fn encodeMetaBlock(
    writer: *BitWriter,
    src: []const u8,
    is_last: bool,
    ring: *[4]u32,
    workspace: []u8,
    dict: []const u8,
    dist_cap: u32,
    dist_alphabet: usize,
) EncodeError!void {
    const head = std.mem.bytesAsSlice(u32, @as([]align(4) u8, @alignCast(workspace[0 .. head_words * 4])));
    const commands = std.mem.bytesAsSlice(Command, @as([]align(4) u8, @alignCast(workspace[head_words * 4 ..][0 .. command_cap * @sizeOf(Command)])));
    const command_count = parseCommands(src, dict, commands, head, ring, dist_cap);

    var lit_lens: [256]u8 = undefined;
    var icode_lens: [spec.max_alphabet]u8 = undefined;
    var dcode_lens: [140]u8 = @splat(0);
    var lit_freq: [256]u32 = @splat(0);
    var icode_freq: [spec.max_alphabet]u32 = @splat(0);
    var dcode_freq: [140]u32 = @splat(0);
    for (commands[0..command_count]) |command| {
        icode_freq[command.icode] += 1;
        if (command.dcode != 0xFFFF) dcode_freq[command.dcode] += 1;
        for (src[command.lit_start..][0..command.ins_len]) |byte| lit_freq[byte] += 1;
    }
    huffman.limitedLengths(&lit_freq, &lit_lens, 15);
    huffman.limitedLengths(&icode_freq, &icode_lens, 15);
    huffman.limitedLengths(&dcode_freq, &dcode_lens, 15);
    var lit_codes: [256]u16 = undefined;
    var icode_codes: [spec.max_alphabet]u16 = undefined;
    var dcode_codes: [140]u16 = undefined;

    try writer.writeBit(@intFromBool(is_last));
    if (is_last) try writer.writeBit(0);
    const mlen_minus_one: u64 = src.len - 1;
    const nibbles: u5 = if (mlen_minus_one <= 0xFFFF) 4 else if (mlen_minus_one <= 0xFFFFF) 5 else 6;
    try writer.writeBits(@intCast(nibbles - 4), 2);
    try writer.writeBits(@intCast(mlen_minus_one), @intCast(nibbles * 4));
    if (!is_last) try writer.writeBit(0);
    try writer.writeBit(0);
    try writer.writeBit(0);
    try writer.writeBit(0);
    try writer.writeBits(0, 2);
    try writer.writeBits(0, 4);
    try writer.writeBits(0, 2);
    try writer.writeBit(0);
    try writer.writeBit(0);
    const lit_single = try writePrefixCode(writer, lit_lens[0..256], 256);
    const icode_single = try writePrefixCode(writer, icode_lens[0..spec.max_alphabet], spec.max_alphabet);
    const dcode_single = try writePrefixCode(writer, dcode_lens[0..dist_alphabet], dist_alphabet);
    canonicalCodes(lit_lens[0..256], lit_codes[0..256]);
    canonicalCodes(icode_lens[0..spec.max_alphabet], icode_codes[0..spec.max_alphabet]);
    canonicalCodes(dcode_lens[0..dist_alphabet], dcode_codes[0..dist_alphabet]);

    for (commands[0..command_count]) |command| {
        if (!icode_single) try writeSymbol(writer, icode_codes[command.icode], icode_lens[command.icode]);
        try writer.writeBits(command.ins_extra, @intCast(command.ins_bits));
        try writer.writeBits(command.copy_extra, @intCast(command.copy_bits));
        for (src[command.lit_start..][0..command.ins_len]) |byte| {
            if (!lit_single) try writeSymbol(writer, lit_codes[byte], lit_lens[byte]);
        }
        if (command.dcode != 0xFFFF) {
            if (!dcode_single) try writeSymbol(writer, dcode_codes[command.dcode], dcode_lens[command.dcode]);
            try writer.writeBits(command.dextra, @intCast(command.d_bits));
        }
    }
}

fn writeWindowBits(writer: *BitWriter, wbits: u5, large_window: bool) EncodeError!void {
    if (large_window) {
        try writer.writeBits(0x11, 8);
        try writer.writeBits(wbits, 6);
    } else if (wbits == 16) {
        try writer.writeBits(0, 1);
    } else if (wbits == 17) {
        try writer.writeBits(1, 7);
    } else if (wbits > 17) {
        try writer.writeBits((@as(u32, wbits) - 17) << 1 | 1, 4);
    } else {
        try writer.writeBits((@as(u32, wbits) - 8) << 4 | 1, 7);
    }
}

fn pickWindow(input_len: usize, dict_len: usize, options: options_mod.Options) struct { wbits: u5, large: bool } {
    const hard_cap: u64 = if (options.window_size != 0)
        @min(@as(u64, options.window_size), spec.window_size_large_max)
    else if (options.large_window)
        spec.window_size_large_max
    else
        spec.window_size_max;
    const needed: u64 = @min(@as(u64, input_len) + dict_len, hard_cap);
    var wbits: u5 = 10;
    while (wbits < 30 and spec.windowSize(wbits) < needed) wbits += 1;
    if (spec.windowSize(wbits) > hard_cap or (wbits > 24 and !options.large_window)) {
        wbits = 24;
        while (wbits > 10 and spec.windowSize(wbits - 1) >= needed) wbits -= 1;
    }
    return .{ .wbits = wbits, .large = wbits > 24 };
}

fn encodeBits(input: []const u8, writer: *BitWriter, workspace: []u8, options: options_mod.Options) EncodeError!void {
    if (options.quality != 5) return error.UnsupportedException;
    const dict = options.custom_dictionary orelse &.{};
    const window = pickWindow(input.len, dict.len, options);
    const dist_cap: u32 = spec.windowSize(window.wbits);
    try writeWindowBits(writer, window.wbits, window.large);
    var ring = spec.distance_ring_init;
    if (input.len == 0) {
        try writer.writeBit(1);
        try writer.writeBit(1);
        return;
    }
    var offset: usize = 0;
    while (offset < input.len) {
        const chunk = @min(meta_block_cap, input.len - offset);
        const is_last = offset + chunk == input.len;
        try encodeMetaBlock(writer, input[offset..][0..chunk], is_last, &ring, workspace, dict, dist_cap, if (window.large) 140 else 64);
        offset += chunk;
    }
}

fn carve(scratch: []u8) EncodeError![]u8 {
    const base = @intFromPtr(scratch.ptr);
    const offset = std.mem.alignForward(usize, base, @alignOf(Command)) - base;
    if (scratch.len < offset + workspace_size) return error.ResourceException;
    return scratch[offset..];
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: options_mod.Options) EncodeError!usize {
    const workspace = try carve(scratch);
    var writer = BitWriter{ .out = output };
    try encodeBits(input, &writer, workspace, options);
    return writer.finish();
}

pub fn countedSize(input: []const u8, scratch: []u8, options: options_mod.Options) EncodeError!usize {
    const workspace = try carve(scratch);
    var writer = BitWriter{ .out = &.{}, .count_only = true };
    try encodeBits(input, &writer, workspace, options);
    return writer.finish();
}
