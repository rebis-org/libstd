const std = @import("std");

pub const Match = struct {
    len: u32,
    offset: u32,
};

pub const Choice = union(enum) {
    literal: u8,
    match: Match,
};

pub const Config = struct {
    hash_bits: u5,
    min_len: u8,
    max_match: u32,
    max_depth: u8,
    nice_len: u32,
};

pub fn Finder(comptime cfg: Config) type {
    return struct {
        data: []const u8,
        head: []u32,
        chain: []u32,
        chain_mask: usize,
        max_offset: usize,
        inserted: usize = 0,

        const Self = @This();

        pub fn init(data: []const u8, head: []u32, chain: []u32, max_offset: usize) Self {
            std.debug.assert(chain.len != 0 and std.math.isPowerOfTwo(chain.len));
            std.debug.assert(head.len >= (@as(usize, 1) << cfg.hash_bits));
            return .{
                .data = data,
                .head = head,
                .chain = chain,
                .chain_mask = chain.len - 1,
                .max_offset = max_offset,
            };
        }

        fn hash(self: *const Self, pos: usize) usize {
            const v = std.mem.readInt(u32, self.data[pos..][0..4], .little);
            const shift: u6 = 32 - @as(u6, cfg.hash_bits);
            return (v *% 2654435761) >> @intCast(shift);
        }

        fn insertOne(self: *Self, pos: usize) void {
            if (pos + 4 > self.data.len) return;
            const h = self.hash(pos);
            self.chain[pos & self.chain_mask] = self.head[h];
            self.head[h] = @intCast(pos);
        }

        fn prepare(self: *Self, pos: usize) void {
            while (self.inserted < pos) : (self.inserted += 1) {
                self.insertOne(self.inserted);
            }
        }

        pub fn find(self: *Self, pos: usize, max_len: usize) ?Match {
            if (pos + 4 > self.data.len or max_len < cfg.min_len) return null;
            self.prepare(pos);
            var best_len: usize = cfg.min_len - 1;
            var best_offset: usize = 0;
            var candidate: u32 = self.head[self.hash(pos)];
            var depth: usize = cfg.max_depth;
            while (candidate != std.math.maxInt(u32) and depth != 0) : (depth -= 1) {
                const cand: usize = candidate;
                if (cand >= pos) break;
                const offset = pos - cand;
                if (offset > self.max_offset) break;
                if (self.data[cand + best_len] == self.data[pos + best_len]) {
                    var l: usize = 0;
                    while (l < max_len and self.data[cand + l] == self.data[pos + l]) l += 1;
                    if (l > best_len) {
                        best_len = l;
                        best_offset = offset;
                        if (l >= cfg.nice_len or l == max_len) break;
                    }
                }
                candidate = self.chain[cand & self.chain_mask];
            }
            if (best_offset == 0) return null;
            return .{ .len = @intCast(best_len), .offset = @intCast(best_offset) };
        }

        pub fn choose(self: *Self, pos: usize, end: usize) Choice {
            const cap: usize = cfg.max_match;
            const here = self.find(pos, @min(end - pos, cap)) orelse
                return .{ .literal = self.data[pos] };
            if (pos + 1 < end) {
                const next = self.find(pos + 1, @min(end - (pos + 1), cap));
                if (next) |n| {
                    if (n.len > here.len + 1) return .{ .literal = self.data[pos] };
                }
            }
            return .{ .match = here };
        }
    };
}
