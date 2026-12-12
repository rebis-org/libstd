const std = @import("std");

const kernels = @import("../../../common/kernels.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const bits = @import("bits.zig");
const huffman = @import("huffman.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

const InflateError = error{ DataException, Truncated, ReadFailed };

pub fn DecompressOf(comptime variant: spec.Variant) type {
    return struct {
        const format = spec.formatOf(variant);
        const Self = @This();

        reader: std.Io.Reader,
        input: Input,
        bits: bits.Reader,
        state: Phase,
        final: bool,
        fixed: bool,
        stored_remaining: u16,
        lit: huffman.Tree(10, 9216),
        distance_tree: huffman.Tree(8, 4096),
        failed: bool,

        const Phase = enum { header, stored_copy, tables, data, end };

        const Input = union(enum) {
            reader: *std.Io.Reader,
            slice: struct { data: []const u8, pos: usize },
        };

        pub fn init(input: *std.Io.Reader, history: []u8) Self {
            std.debug.assert(history.len >= format.decode_history_size);
            return .{
                .reader = .{ .buffer = history, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard, .rebase = readerRebase } },
                .input = .{ .reader = input },
                .bits = .{},
                .state = .header,
                .final = false,
                .fixed = false,
                .stored_remaining = 0,
                .lit = undefined,
                .distance_tree = undefined,
                .failed = false,
            };
        }

        pub fn initSlice(data: []const u8, history: []u8) Self {
            std.debug.assert(history.len >= format.decode_history_size);
            return .{
                .reader = .{ .buffer = history, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard, .rebase = readerRebase } },
                .input = .{ .slice = .{ .data = data, .pos = 0 } },
                .bits = .{},
                .state = .header,
                .final = false,
                .fixed = false,
                .stored_remaining = 0,
                .lit = undefined,
                .distance_tree = undefined,
                .failed = false,
            };
        }

        pub fn inputBitsConsumed(self: *const Self) usize {
            return switch (self.input) {
                .reader => |r| r.seek * 8 - self.bits.bit_count,
                .slice => |s| s.pos * 8 - self.bits.bit_count,
            };
        }

        pub fn initSliceInPlace(self: *Self, data: []const u8, history: []u8) void {
            self.* = initSlice(data, history);
        }

        pub fn initSliceBoundInPlace(self: *Self, provider: anytype, data: []const u8, history: []u8) error{ UnsupportedException, CapacityException }!void {
            if (provider != .onprem) return error.UnsupportedException;
            if (history.len < format.decode_history_size) return error.CapacityException;
            self.initSliceInPlace(data, history);
        }

        pub fn initBound(provider: anytype, input: *std.Io.Reader, history: []u8) error{ UnsupportedException, CapacityException }!Self {
            if (provider != .onprem) return error.UnsupportedException;
            if (history.len < format.decode_history_size) return error.CapacityException;
            return init(input, history);
        }

        pub fn initEmptyInPlace(self: *Self, provider: anytype, history: []u8) error{ UnsupportedException, CapacityException }!void {
            if (provider != .onprem) return error.UnsupportedException;
            if (history.len < format.decode_history_size) return error.CapacityException;
            self.* = initSlice(&.{}, history);
        }

        pub fn deinit(self: *Self) void {
            _ = self;
        }

        pub fn isBound(self: *const Self) bool {
            _ = self;
            return false;
        }

        pub fn failureHint(self: *const Self) ?Exception {
            _ = self;
            return null;
        }

        pub fn setFramePos(self: *Self, pos: usize) void {
            std.debug.assert(self.input == .slice);
            self.input.slice.pos = pos;
            self.bits.bits = 0;
            self.bits.bit_count = 0;
        }

        pub fn streamPosition(self: *const Self) usize {
            std.debug.assert(self.input == .slice);
            return self.input.slice.pos;
        }

        pub fn restage(self: *Self, data: []const u8, pos: usize) void {
            std.debug.assert(self.input == .slice);
            self.input.slice.data = data;
            self.input.slice.pos = pos;
        }

        pub fn atEnd(self: *const Self) bool {
            return self.state == .end;
        }

        pub fn clearFailure(self: *Self) void {
            self.failed = false;
        }

        pub fn isFailed(self: *const Self) bool {
            return self.failed;
        }

        pub fn readerPtr(self: *Self) *std.Io.Reader {
            return &self.reader;
        }

        pub fn streamTo(self: *Self, writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const reader = &self.reader;
            return reader.vtable.stream(reader, writer, limit);
        }

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const d: *Self = @alignCast(@fieldParentPtr("reader", r));
            if (d.failed) return error.ReadFailed;
            var remaining: usize = @backingInt(limit);
            var produced: usize = 0;
            while (remaining > 0) {
                if (d.state == .end) break;
                if (r.end + format.max_match > r.buffer.len) {
                    const keep = @min(format.window_size, r.end);
                    const flush_to = r.end - keep;
                    if (flush_to > r.seek) {
                        const count = @min(flush_to - r.seek, remaining);
                        w.writeAll(r.buffer[r.seek..][0..count]) catch return error.WriteFailed;
                        r.seek += count;
                        remaining -= count;
                        produced += count;
                        if (r.seek < flush_to) break;
                    }
                    @memmove(r.buffer[0..keep], r.buffer[flush_to..r.end]);
                    r.end = keep;
                    r.seek = 0;
                }
                if (r.end == r.buffer.len) break;
                d.step() catch |step_err| {
                    if (step_err != error.Truncated or d.input == .reader) {
                        d.failed = true;
                    }
                    return error.ReadFailed;
                };
            }
            if (d.state == .end and r.seek < r.end) {
                const count = @min(r.end - r.seek, remaining);
                if (count > 0) {
                    w.writeAll(r.buffer[r.seek..][0..count]) catch return error.WriteFailed;
                    r.seek += count;
                    remaining -= count;
                    produced += count;
                }
            }
            if (produced == 0 and d.state == .end) return error.EndOfStream;
            return produced;
        }

        fn discard(r: *std.Io.Reader, limit: std.Io.Limit) std.Io.Reader.Error!usize {
            var sink_buffer: [0]u8 = .{};
            var discarding: std.Io.Writer.Discarding = .init(&sink_buffer);
            return stream(r, &discarding.writer, limit) catch |exception| switch (exception) {
                error.WriteFailed => unreachable,
                else => |other_exception| return other_exception,
            };
        }

        fn readerRebase(r: *std.Io.Reader, capacity: usize) std.Io.Reader.RebaseError!void {
            const keep_floor = @min(format.window_size, r.end);
            const discard_n = @min(r.seek, r.end - keep_floor);
            const kept = r.end - discard_n;
            @memmove(r.buffer[0..kept], r.buffer[discard_n..r.end]);
            r.end = kept;
            r.seek -= discard_n;
            if (capacity > r.buffer.len - r.end) return error.EndOfStream;
        }

        fn step(d: *Self) InflateError!void {
            if (d.state == .stored_copy) return d.copyStored();
            const saved_bits = d.bits.bits;
            const saved_bit_count = d.bits.bit_count;
            const saved_end = d.reader.end;
            const saved_pos = switch (d.input) {
                .reader => |rd| rd.seek,
                .slice => |s| s.pos,
            };
            d.parseStep() catch |err| {
                if (err != error.Truncated) return err;
                d.bits.bits = saved_bits;
                d.bits.bit_count = saved_bit_count;
                d.reader.end = saved_end;
                switch (d.input) {
                    .reader => |rd| rd.seek = saved_pos,
                    .slice => |*s| s.pos = saved_pos,
                }
                return error.Truncated;
            };
        }

        fn parseStep(d: *Self) InflateError!void {
            switch (d.state) {
                .header => try d.readHeader(),
                .tables => try d.readTables(),
                .data => try d.decodeData(),
                .stored_copy => try d.copyStored(),
                .end => {},
            }
        }

        fn readHeader(d: *Self) InflateError!void {
            d.final = try d.take(1) != 0;
            switch (try d.take(2)) {
                0 => {
                    const pad = d.bits.bit_count % 8;
                    _ = try d.take(pad);
                    const len = try d.take(16);
                    const nlen = try d.take(16);
                    if (len + nlen != 0xFFFF) return error.DataException;
                    d.stored_remaining = @intCast(len);
                    d.state = .stored_copy;
                },
                1 => {
                    d.fixed = true;
                    d.state = .data;
                },
                2 => d.state = .tables,
                else => return error.DataException,
            }
        }

        fn readTables(d: *Self) InflateError!void {
            const hlit = (try d.take(5)) + 257;
            if (hlit > 286) return error.DataException;
            const hdist = (try d.take(5)) + 1;
            if (hdist > format.hdist_max) return error.DataException;
            const hclen = (try d.take(4)) + 4;
            var cl_lengths: [spec.cl_alphabet]u8 = @splat(0);
            for (0..hclen) |i| cl_lengths[spec.codegen_order[i]] = @intCast(try d.take(3));
            var cl_tree: huffman.Tree(7, 1) = undefined;
            try huffman.buildTree(&cl_lengths, &cl_tree, 7, false, false);
            var lengths: [286 + 32]u8 = undefined;
            const total = hlit + hdist;
            var i: usize = 0;
            while (i < total) {
                const symbol = try d.decodeSymbol(&cl_tree);
                if (symbol < 16) {
                    lengths[i] = @intCast(symbol);
                    i += 1;
                    continue;
                }
                const repeat = switch (symbol) {
                    16 => 3 + (try d.take(2)),
                    17 => 3 + (try d.take(3)),
                    else => 11 + (try d.take(7)),
                };
                if (symbol == 16 and i == 0) return error.DataException;
                if (i + repeat > total) return error.DataException;
                const fill: u8 = if (symbol == 16) lengths[i - 1] else 0;
                for (0..repeat) |_| {
                    lengths[i] = fill;
                    i += 1;
                }
            }
            try huffman.buildTree(lengths[0..hlit], &d.lit, 10, true, false);
            try huffman.buildTree(lengths[hlit..total], &d.distance_tree, 8, true, true);
            d.fixed = false;
            d.state = .data;
        }

        fn decodeData(d: *Self) InflateError!void {
            const r = &d.reader;
            const lit = if (d.fixed) &huffman.fixed_lit_tree else &d.lit;
            const distance_tree = if (d.fixed) &huffman.fixed_dist_tree else &d.distance_tree;
            if (d.input == .slice) return d.decodeDataSlice(lit, distance_tree);
            while (r.end + format.max_match <= r.buffer.len) {
                const symbol = try d.decodeSymbol(lit);
                if (symbol < 256) {
                    r.buffer[r.end] = @intCast(symbol);
                    r.end += 1;
                    continue;
                }
                if (symbol == 256) {
                    d.state = if (d.final) .end else .header;
                    return;
                }
                if (symbol > 285) return error.DataException;
                const li = symbol - 257;
                const length = format.length_base[li] + try d.take(format.length_extra[li]);
                const dsym = try d.decodeSymbol(distance_tree);
                if (dsym > format.dist_max) return error.DataException;
                const distance = format.dist_base[dsym] + try d.take(format.dist_extra[dsym]);
                if (distance > r.end) return error.DataException;
                r.end = copyMatchBuf(r.buffer, r.end, distance, length);
            }
        }

        fn decodeDataSlice(d: *Self, lit: anytype, distance_tree: anytype) InflateError!void {
            const r = &d.reader;
            if (lit.empty) return error.DataException;
            var slice = bits.Slice.init(d.input.slice.data);
            slice.pos = d.input.slice.pos;
            slice.bits = d.bits;
            var end = r.end;
            const buf = r.buffer;
            defer {
                d.input.slice.pos = slice.pos;
                d.bits = slice.bits;
                r.end = end;
            }
            while (end + format.max_match <= buf.len) {
                const symbol = try slice.decode(lit);
                if (symbol < 256) {
                    buf[end] = @intCast(symbol);
                    end += 1;
                    continue;
                }
                if (symbol == 256) {
                    d.state = if (d.final) .end else .header;
                    return;
                }
                if (symbol > 285) return error.DataException;
                const length_entry = format.length_packed[symbol - 257];
                const length = (length_entry & 0xFFFF) + try slice.take(@intCast(length_entry >> 16));
                if (distance_tree.empty) return error.DataException;
                const dsym = try slice.decode(distance_tree);
                if (dsym > format.dist_max) return error.DataException;
                const distance_entry = format.dist_packed[dsym];
                const distance = (distance_entry & 0xFFFF) + try slice.take(@intCast(distance_entry >> 16));
                if (distance > end) return error.DataException;
                end = copyMatchBuf(buf, end, distance, length);
            }
        }

        fn copyStored(d: *Self) InflateError!void {
            const r = &d.reader;
            while (d.stored_remaining != 0) {
                if (r.end == r.buffer.len) return;
                if (d.bits.bit_count >= 8) {
                    r.buffer[r.end] = @intCast(try d.take(8));
                    r.end += 1;
                    d.stored_remaining -= 1;
                    continue;
                }
                const available = switch (d.input) {
                    .reader => |rd| rd.peekGreedy(1) catch |err| switch (err) {
                        error.EndOfStream => return error.Truncated,
                        error.ReadFailed => return error.ReadFailed,
                    },
                    .slice => |*s| blk: {
                        if (s.pos >= s.data.len) return error.Truncated;
                        break :blk s.data[s.pos..];
                    },
                };
                const count = @min(@min(available.len, d.stored_remaining), r.buffer.len - r.end);
                @memcpy(r.buffer[r.end..][0..count], available[0..count]);
                switch (d.input) {
                    .reader => |rd| rd.seek += count,
                    .slice => |*s| s.pos += count,
                }
                r.end += count;
                d.stored_remaining -= @intCast(count);
            }
            if (d.stored_remaining == 0) d.state = if (d.final) .end else .header;
        }

        inline fn refill(d: *Self, need: u7) InflateError!void {
            while (d.bits.bit_count < need) {
                const before = d.bits.bit_count;
                try d.refillOnce();
                if (d.bits.bit_count == before) return;
            }
        }

        inline fn refillOnce(d: *Self) InflateError!void {
            switch (d.input) {
                .reader => |rd| {
                    const space = 64 - d.bits.bit_count;
                    if (space < 8) return;
                    const available = rd.peekGreedy(1) catch |err| switch (err) {
                        error.EndOfStream => return,
                        error.ReadFailed => return error.ReadFailed,
                    };
                    const want_bytes = @min(@as(usize, space >> 3), available.len);
                    if (want_bytes == 0) return;
                    var i: usize = 0;
                    while (i < want_bytes) : (i += 1) {
                        d.bits.bits |= @as(u64, available[i]) << @intCast(d.bits.bit_count);
                        d.bits.bit_count += 8;
                    }
                    rd.seek += want_bytes;
                },
                .slice => |*s| {
                    if (s.pos + 8 <= s.data.len) {
                        const word = std.mem.readInt(u64, s.data[s.pos..][0..8], .little);
                        const advance: u7 = @min((64 - d.bits.bit_count) >> 3, 8);
                        const mask = ~@as(u64, 0) >> @intCast(64 - @as(u8, advance) * 8);
                        d.bits.bits |= (word & mask) << @intCast(d.bits.bit_count);
                        s.pos += advance;
                        d.bits.bit_count += advance * 8;
                        return;
                    }
                    while (d.bits.bit_count <= 56 and s.pos < s.data.len) {
                        d.bits.bits |= @as(u64, s.data[s.pos]) << @intCast(d.bits.bit_count);
                        d.bits.bit_count += 8;
                        s.pos += 1;
                    }
                },
            }
        }

        inline fn take(d: *Self, count: u7) InflateError!u32 {
            if (count == 0) return 0;
            try d.refill(count);
            if (d.bits.bit_count < count) return error.Truncated;
            return d.bits.take(count);
        }

        inline fn decodeSymbol(d: *Self, tree: anytype) InflateError!u16 {
            try d.refill(spec.max_code_bits);
            return d.bits.decode(tree);
        }
    };
}

pub const Decompress = DecompressOf(.deflate);
pub const Decompress64 = DecompressOf(.deflate64);

inline fn copyMatchBuf(buf: []u8, end: usize, distance: u32, length: u32) usize {
    const len: usize = length;
    if (comptime kernels.vector_match_copy) {
        if (len <= 512) {
            return kernels.copyMatchCore(.{
                .Ret = usize,
                .short_one = .byte_widen,
            }, buf, end, distance, len);
        }
    }

    const src = end - distance;
    var rest = len;
    if (distance >= rest) {
        @memcpy(buf[end..][0..rest], buf[src..][0..rest]);
        return end + rest;
    }

    if (distance == 1) {
        @memset(buf[end..][0..rest], buf[src]);
        return end + rest;
    }

    var out = end;
    if (distance <= 16) {
        var pat: [16]u8 = undefined;
        @memcpy(pat[0..distance], buf[src..][0..distance]);
        while (rest >= distance) {
            @memcpy(buf[out..][0..distance], pat[0..distance]);
            out += distance;
            rest -= distance;
        }
        if (rest > 0) {
            @memcpy(buf[out..][0..rest], pat[0..rest]);
            out += rest;
        }
        return out;
    }

    var covered: usize = distance;
    while (rest > 0) {
        const chunk = @min(covered, rest);
        @memcpy(buf[out..][0..chunk], buf[out - covered ..][0..chunk]);
        out += chunk;
        rest -= chunk;
        covered += chunk;
    }
    return out;
}
