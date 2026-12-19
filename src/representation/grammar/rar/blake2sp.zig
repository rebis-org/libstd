const std = @import("std");

const math = std.math;
const mem = std.mem;

const iv = [8]u32{
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
};

const sigma = [10][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
};

const Node = struct {
    h: [8]u32,
    t: u64,
    buf: [64]u8,
    buf_len: u8,
    last_node: bool,

    fn initFromParams(param_block: [32]u8) Node {
        var state: Node = undefined;
        state.h = iv;
        for (&state.h, 0..) |*hword, i| {
            hword.* ^= mem.readInt(u32, param_block[i * 4 ..][0..4], .little);
        }
        state.t = 0;
        state.buf_len = 0;
        state.buf = @splat(0);
        state.last_node = false;
        return state;
    }

    fn makeParamBlock(digest_length: u8, fanout: u8, depth: u8, node_offset: u32, node_depth: u8, inner_length: u8) [32]u8 {
        var p: [32]u8 = @splat(0);
        p[0] = digest_length;
        p[2] = fanout;
        p[3] = depth;
        mem.writeInt(u32, p[8..12], node_offset, .little);
        p[14] = node_depth;
        p[15] = inner_length;
        return p;
    }

    fn update(self: *Node, data: []const u8) void {
        var off: usize = 0;
        if (self.buf_len != 0 and @as(usize, self.buf_len) + data.len > 64) {
            off = 64 - @as(usize, self.buf_len);
            @memcpy(self.buf[self.buf_len..][0..off], data[0..off]);
            self.t += 64;
            self.compress(&self.buf, false);
            self.buf_len = 0;
        }
        while (off + 64 < data.len) : (off += 64) {
            self.t += 64;
            self.compress(data[off..][0..64], false);
        }
        const remainder = data[off..];
        @memcpy(self.buf[self.buf_len..][0..remainder.len], remainder);
        self.buf_len += @as(u8, @intCast(remainder.len));
    }

    fn final(self: *Node, out: *[32]u8) void {
        @memset(self.buf[self.buf_len..], 0);
        self.t += self.buf_len;
        self.compress(&self.buf, true);
        for (self.h, 0..) |hword, i| {
            mem.writeInt(u32, out[i * 4 ..][0..4], hword, .little);
        }
    }

    fn compress(self: *Node, block: *const [64]u8, last: bool) void {
        var m: [16]u32 = undefined;
        var v: [16]u32 = undefined;
        for (&m, 0..) |*r, i| r.* = mem.readInt(u32, block[4 * i ..][0..4], .little);
        for (0..8) |k| {
            v[k] = self.h[k];
            v[k + 8] = iv[k];
        }
        v[12] ^= @as(u32, @truncate(self.t));
        v[13] ^= @as(u32, @intCast(self.t >> 32));
        if (last) {
            v[14] = ~v[14];
            if (self.last_node) v[15] = ~v[15];
        }
        comptime var j: usize = 0;
        inline while (j < 10) : (j += 1) {
            g(&v, &m, sigma[j], 0, 4, 8, 12, 0, 1);
            g(&v, &m, sigma[j], 1, 5, 9, 13, 2, 3);
            g(&v, &m, sigma[j], 2, 6, 10, 14, 4, 5);
            g(&v, &m, sigma[j], 3, 7, 11, 15, 6, 7);
            g(&v, &m, sigma[j], 0, 5, 10, 15, 8, 9);
            g(&v, &m, sigma[j], 1, 6, 11, 12, 10, 11);
            g(&v, &m, sigma[j], 2, 7, 8, 13, 12, 13);
            g(&v, &m, sigma[j], 3, 4, 9, 14, 14, 15);
        }
        for (&self.h, 0..) |*r, i| r.* ^= v[i] ^ v[i + 8];
    }
};

fn g(v: *[16]u32, m: *const [16]u32, sigma_row: [16]u8, a: usize, b: usize, c: usize, d: usize, x: usize, y: usize) void {
    v[a] = v[a] +% v[b] +% m[sigma_row[x]];
    v[d] = math.rotr(u32, v[d] ^ v[a], 16);
    v[c] = v[c] +% v[d];
    v[b] = math.rotr(u32, v[b] ^ v[c], 12);
    v[a] = v[a] +% v[b] +% m[sigma_row[y]];
    v[d] = math.rotr(u32, v[d] ^ v[a], 8);
    v[c] = v[c] +% v[d];
    v[b] = math.rotr(u32, v[b] ^ v[c], 7);
}

const parallelism: usize = 8;
const block_size: usize = 64;
const buf_size: usize = parallelism * block_size;

fn initLeaf(leaf_index: u32) Node {
    const param_block = Node.makeParamBlock(32, parallelism, 2, leaf_index, 0, 32);
    var state = Node.initFromParams(param_block);
    if (leaf_index == parallelism - 1) state.last_node = true;
    return state;
}

fn initRoot() Node {
    const param_block = Node.makeParamBlock(32, parallelism, 2, 0, 1, 32);
    var state = Node.initFromParams(param_block);
    state.last_node = true;
    return state;
}

pub fn blake2sp(data: []const u8, out: *[32]u8) void {
    var leaves: [parallelism]Node = undefined;
    for (&leaves, 0..) |*leaf, i| leaf.* = initLeaf(@intCast(i));

    var offset: usize = 0;
    while (offset + buf_size <= data.len) : (offset += buf_size) {
        for (&leaves, 0..) |*leaf, i| {
            leaf.update(data[offset + i * block_size ..][0..block_size]);
        }
    }
    const remaining = data[offset..];
    for (&leaves, 0..) |*leaf, i| {
        const block_start = i * block_size;
        if (block_start < remaining.len) {
            leaf.update(remaining[block_start..@min(block_start + block_size, remaining.len)]);
        }
    }

    var root = initRoot();
    var leaf_hash: [32]u8 = undefined;
    for (&leaves) |*leaf| {
        leaf.final(&leaf_hash);
        root.update(&leaf_hash);
    }
    root.final(out);
}
