const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const bits = @import("bits.zig");
const huffman = @import("huffman.zig");
const match = @import("match.zig");

const Exception = exception_prim.Exception;

const num_symbols: usize = 512;
const num_chars: usize = 256;
const max_codeword_len: usize = 15;
const min_match_len: usize = 3;
const end_of_data: usize = 256;
const max_match_len: usize = 65538;
const head_bits: u5 = 14;
const chain_bits: u5 = 16;
const head_len: usize = 1 << head_bits;
const chain_len: usize = 1 << chain_bits;
const max_offset: usize = 65535;

const Decoder = huffman.Decoder(max_codeword_len, num_symbols);
const Finder = match.Finder(.{
    .hash_bits = head_bits,
    .min_len = min_match_len,
    .max_match = max_match_len,
    .max_depth = 24,
    .nice_len = 48,
});

const Item = union(enum) {
    literal: u8,
    match: match.Match,
};

pub fn encodeWorkspaceSize(input_len: usize) usize {
    const words = head_len * @sizeOf(u32) + chain_len * @sizeOf(u32);
    return std.mem.alignForward(usize, words, 8) + (input_len + 8) * @sizeOf(Item) + 4096;
}

const OutBits = struct {
    data: []u8,
    bitbuf: u32 = 0,
    bitcount: u6 = 0,
    next_bits: usize = 0,
    next_bits2: usize = 2,
    next_byte: usize = 4,
    overflow: bool = false,

    fn writeBits(self: *OutBits, value: u32, num_bits: u6) void {
        self.bitcount += num_bits;
        self.bitbuf = (self.bitbuf << @intCast(num_bits)) | value;
        if (self.bitcount > 16) {
            self.bitcount -= 16;
            if (self.next_byte + 2 <= self.data.len) {
                const flushed: u16 = @truncate(self.bitbuf >> @as(u5, @intCast(self.bitcount)));
                std.mem.writeInt(u16, self.data[self.next_bits..][0..2], flushed, .little);
                self.next_bits = self.next_bits2;
                self.next_bits2 = self.next_byte;
                self.next_byte += 2;
            } else {
                self.overflow = true;
            }
        }
    }

    fn writeByte(self: *OutBits, byte: u8) void {
        if (self.next_byte < self.data.len) {
            self.data[self.next_byte] = byte;
            self.next_byte += 1;
        } else {
            self.overflow = true;
        }
    }

    fn writeU16(self: *OutBits, value: u16) void {
        if (self.next_byte + 2 <= self.data.len) {
            std.mem.writeInt(u16, self.data[self.next_byte..][0..2], value, .little);
            self.next_byte += 2;
        } else {
            self.overflow = true;
        }
    }

    fn flush(self: *OutBits) Exception!usize {
        if (self.overflow or self.next_byte + 2 > self.data.len) return error.CapacityException;
        const last: u16 = @truncate(self.bitbuf << @as(u5, @intCast(16 - self.bitcount)));
        std.mem.writeInt(u16, self.data[self.next_bits..][0..2], last, .little);
        std.mem.writeInt(u16, self.data[self.next_bits2..][0..2], 0, .little);
        return self.next_byte;
    }
};

fn parse(input: []const u8, items: []Item, head: []u32, chain: []u32, freqs: []u32) usize {
    @memset(head, std.math.maxInt(u32));
    const len = input.len;
    var i: usize = 0;
    var count: usize = 0;
    var finder = Finder.init(input, head, chain, max_offset);
    while (i < len) {
        switch (finder.choose(i, len)) {
            .literal => |byte| {
                freqs[byte] += 1;
                items[count] = .{ .literal = byte };
                count += 1;
                i += 1;
            },
            .match => |m| {
                const adjusted = m.len - min_match_len;
                const log2_offset: u5 = @intCast(31 - @clz(m.offset));
                const len_hdr: u32 = @min(0xF, adjusted);
                freqs[num_chars + (@as(u32, log2_offset) << 4 | len_hdr)] += 1;
                items[count] = .{ .match = m };
                count += 1;
                i += m.len;
            },
        }
    }
    return count;
}

fn writeItem(os: *OutBits, item: Item, codewords: []const u32, lens: []const u8) void {
    switch (item) {
        .literal => |byte| os.writeBits(codewords[byte], @intCast(lens[byte])),
        .match => |m| {
            const adjusted = m.len - min_match_len;
            const log2_offset: u5 = @intCast(31 - @clz(m.offset));
            const len_hdr: u32 = @min(0xF, adjusted);
            const sym: usize = num_chars + (@as(usize, log2_offset) << 4 | len_hdr);
            os.writeBits(codewords[sym], @intCast(lens[sym]));
            if (adjusted >= 0xF) {
                const byte1: u32 = @min(adjusted - 0xF, 0xFF);
                os.writeByte(@intCast(byte1));
                if (byte1 == 0xFF) os.writeU16(@intCast(adjusted));
            }
            os.writeBits(m.offset - (@as(u32, 1) << log2_offset), log2_offset);
        },
    }
}

pub fn xpressEncode(input: []const u8, output: []u8, scratch: []u8) Exception!usize {
    if (input.len > 65536) return error.CallException;
    if (output.len < num_symbols / 2) return error.CapacityException;
    const start = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), 8) - @intFromPtr(scratch.ptr);
    if (scratch.len < start) return error.CapacityException;
    const base = scratch[start..];
    const head_bytes = head_len * @sizeOf(u32);
    const chain_bytes = chain_len * @sizeOf(u32);
    if (base.len < head_bytes + chain_bytes) return error.CapacityException;
    const head: []u32 = @alignCast(std.mem.bytesAsSlice(u32, base[0..head_bytes]));
    const chain: []u32 = @alignCast(std.mem.bytesAsSlice(u32, base[head_bytes..][0..chain_bytes]));
    const items_bytes = std.mem.alignForward(usize, head_bytes + chain_bytes, 8);
    if (base.len < items_bytes + (input.len + 1) * @sizeOf(Item)) return error.CapacityException;
    const items: []Item = @alignCast(std.mem.bytesAsSlice(Item, base[items_bytes..][0 .. (input.len + 1) * @sizeOf(Item)]));

    var freqs: [num_symbols]u32 = @splat(0);
    const count = parse(input, items, head, chain, &freqs);

    freqs[end_of_data] += 1;
    var lens: [num_symbols]u8 = undefined;
    var codewords: [num_symbols]u32 = undefined;
    huffman.build(max_codeword_len, num_symbols, &freqs, &lens, &codewords);

    for (0..num_symbols / 2) |i| {
        output[i] = (lens[2 * i + 1] << 4) | lens[2 * i];
    }
    var os = OutBits{ .data = output[num_symbols / 2 ..] };
    for (items[0..count]) |item| writeItem(&os, item, &codewords, &lens);
    os.writeBits(codewords[end_of_data], @intCast(lens[end_of_data]));
    const stream_len = try os.flush();
    return num_symbols / 2 + stream_len;
}

pub fn xpressDecode(input: []const u8, output: []u8) Exception!void {
    if (input.len < num_symbols / 2) return error.DataException;
    var lens: [num_symbols]u8 = undefined;
    for (0..num_symbols / 2) |i| {
        lens[2 * i] = input[i] & 0xf;
        lens[2 * i + 1] = input[i] >> 4;
    }
    const code = try Decoder.init(&lens);

    var stream = bits.Forward{ .data = input[num_symbols / 2 ..] };
    var op: usize = 0;
    while (op < output.len) {
        const sym = try code.read(&stream);
        if (sym < num_chars) {
            output[op] = @intCast(sym);
            op += 1;
            continue;
        }
        var length: u32 = sym & 0xf;
        const log2_offset: u5 = @intCast((sym >> 4) & 0xf);
        stream.ensure(16);
        const offset: u32 = (@as(u32, 1) << log2_offset) | stream.peek(log2_offset);
        stream.pop(log2_offset);
        if (length == 0xf) {
            length += stream.readByte();
            if (length == 0xf + 0xff) {
                length = stream.readU16();
            }
        }
        length += min_match_len;
        const off: usize = @intCast(offset);
        if (off > op or off == 0) return error.DataException;
        if (length > output.len - op) return error.DataException;
        kernels.copyMatch(output, op, @intCast(off), @intCast(length));
        op += length;
    }
}
