const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const seam = @import("../seam.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub fn DefaultAlloc(comptime c: type) type {
    return struct {
        const Pool = struct {
            bytes: [*]u8,
            len: usize,
            used: usize,
        };

        pub fn alloc(context: ?*anyopaque, items: c_uint, size: c_uint) callconv(.c) ?*anyopaque {
            const pool: *Pool = @ptrCast(@alignCast(context orelse return null));
            const total = std.math.mul(usize, @as(usize, items), @as(usize, size)) catch return null;
            const aligned = std.mem.alignForward(usize, pool.used, 16);
            const next = std.math.add(usize, aligned, total) catch return null;
            if (next > pool.len) return null;
            const pointer = pool.bytes + aligned;
            pool.used = next;
            return @ptrCast(pointer);
        }

        pub fn free(context: ?*anyopaque, address: ?*anyopaque) callconv(.c) void {
            _ = context;
            _ = address;
        }

        pub fn init(history: []u8, stream: *c.z_stream, pool_size: usize) error{CapacityException}!?*anyopaque {
            if (pool_size == 0) return null;
            const base = @intFromPtr(history.ptr);
            const stream_end = std.math.add(usize, @intFromPtr(stream), @sizeOf(c.z_stream)) catch return error.CapacityException;
            const pool_at = std.mem.alignForward(usize, stream_end, @alignOf(Pool));
            const pool_end = std.math.add(usize, pool_at, @sizeOf(Pool)) catch return error.CapacityException;
            const bytes_at = std.mem.alignForward(usize, pool_end, 16);
            const bytes_end = std.math.add(usize, bytes_at, pool_size) catch return error.CapacityException;
            const limit = std.math.add(usize, base, history.len) catch return error.CapacityException;
            if (bytes_end > limit) return error.CapacityException;
            const pool: *Pool = @ptrFromInt(pool_at);
            pool.* = .{ .bytes = @ptrFromInt(bytes_at), .len = pool_size, .used = 0 };
            return @ptrCast(pool);
        }
    };
}

pub fn Parts(comptime Config: type) type {
    const c = Config.c;
    const syms = Config.syms;
    const tag = Config.tag;
    const Alloc = Config.Alloc;
    return struct {
        pub const Options = @import("options.zig").Options;
        pub const Strategy = spec.Strategy;

        pub const history_size = spec.history_size;
        pub const measurement_buffer_size = spec.measurement_buffer_size;
        pub const optimal_workspace_size = spec.optimal_workspace_size;

        const output_chunk_size = 32 * 1024;
        const input_chunk_size = 64 * 1024;
        const inflate_pool_size = 48 * 1024;

        pub fn encodedSizeBound(input_len: usize) usize {
            return spec.encodedSizeBound(input_len);
        }

        fn placeStream(history: []u8) error{CapacityException}!*c.z_stream {
            const base = @intFromPtr(history.ptr);
            const stream_at = std.mem.alignForward(usize, base, @alignOf(c.z_stream));
            const stream_end = std.math.add(usize, stream_at, @sizeOf(c.z_stream)) catch return error.CapacityException;
            const limit = std.math.add(usize, base, history.len) catch return error.CapacityException;
            if (stream_end > limit) return error.CapacityException;
            const zstream: *c.z_stream = @ptrFromInt(stream_at);
            zstream.* = std.mem.zeroes(c.z_stream);
            return zstream;
        }

        fn bindStream(history: []u8, pool_size: usize) error{CapacityException}!*c.z_stream {
            const zstream = try placeStream(history);
            if (try Alloc.init(history, zstream, pool_size)) |context| {
                zstream.zalloc = Alloc.alloc;
                zstream.zfree = Alloc.free;
                zstream.@"opaque" = context;
            } else {
                zstream.zalloc = null;
                zstream.zfree = null;
                zstream.@"opaque" = null;
            }
            return zstream;
        }

        pub const Decompress = struct {
            reader: std.Io.Reader,
            zstream: *c.z_stream,
            input: union(enum) {
                reader: *std.Io.Reader,
                slice: []const u8,
            },
            handed: usize,
            in_buffer: [input_chunk_size]u8,
            failed: bool,
            ended: bool,
            started: bool,
            failure: ?Exception,

            pub fn init(input: *std.Io.Reader, history: []u8) @This() {
                const zstream = bindStream(history, inflate_pool_size) catch return inaccessible(history);
                return .{
                    .reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard } },
                    .zstream = zstream,
                    .input = .{ .reader = input },
                    .handed = 0,
                    .in_buffer = undefined,
                    .failed = false,
                    .ended = false,
                    .started = false,
                    .failure = null,
                };
            }

            pub fn initSlice(data: []const u8, history: []u8) @This() {
                const zstream = bindStream(history, inflate_pool_size) catch return inaccessible(history);
                return .{
                    .reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard } },
                    .zstream = zstream,
                    .input = .{ .slice = data },
                    .handed = 0,
                    .in_buffer = undefined,
                    .failed = false,
                    .ended = false,
                    .started = false,
                    .failure = null,
                };
            }

            pub fn initEmptyInPlace(self: *@This(), provider: anytype, history: []u8) error{ UnsupportedException, CapacityException }!void {
                if (provider != tag) return error.UnsupportedException;
                const zstream = try bindStream(history, inflate_pool_size);
                self.* = .{
                    .reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard } },
                    .zstream = zstream,
                    .input = .{ .slice = &.{} },
                    .handed = 0,
                    .in_buffer = undefined,
                    .failed = false,
                    .ended = false,
                    .started = false,
                    .failure = null,
                };
            }

            fn inaccessible(history: []u8) @This() {
                const fallback = @as(*c.z_stream, @ptrFromInt(std.mem.alignForward(usize, @intFromPtr(history.ptr), @alignOf(c.z_stream))));
                return .{
                    .reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = &.{ .stream = stream, .discard = discard } },
                    .zstream = fallback,
                    .input = .{ .slice = &.{} },
                    .handed = 0,
                    .in_buffer = undefined,
                    .failed = true,
                    .ended = false,
                    .started = false,
                    .failure = null,
                };
            }

            fn start(self: *@This(), history: []u8) error{ CapacityException, UnsupportedException, ResourceException }!void {
                self.zstream = try bindStream(history, inflate_pool_size);
                self.failure = null;
                if (syms.inflateInit2_(self.zstream, -15, c.ZLIB_VERSION, @sizeOf(c.z_stream)) != c.Z_OK) return error.CapacityException;
                self.started = true;
                switch (self.input) {
                    .slice => |data| {
                        if (data.len > std.math.maxInt(u32)) {
                            self.started = false;
                            self.failure = error.ResourceException;
                            self.failed = true;
                            _ = syms.inflateEnd(self.zstream);
                            return error.ResourceException;
                        }
                        self.zstream.next_in = @ptrCast(@constCast(data.ptr));
                        self.zstream.avail_in = @intCast(data.len);
                        self.handed = data.len;
                    },
                    .reader => {
                        self.zstream.next_in = null;
                        self.zstream.avail_in = 0;
                        self.handed = 0;
                    },
                }
            }

            fn release(self: *@This()) void {
                if (!self.started) return;
                _ = syms.inflateEnd(self.zstream);
                self.started = false;
            }

            pub fn deinit(self: *@This()) void {
                self.release();
            }

            pub fn isBound(self: *const @This()) bool {
                return self.started;
            }

            pub fn failureHint(self: *const @This()) ?Exception {
                return self.failure;
            }

            pub fn initSliceInPlace(self: *@This(), data: []const u8, history: []u8) void {
                self.* = initSlice(data, history);
                self.start(history) catch {
                    self.failed = true;
                    self.started = false;
                };
            }

            pub fn initSliceBoundInPlace(self: *@This(), provider: anytype, data: []const u8, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!void {
                if (provider != tag) return error.UnsupportedException;
                self.* = initSlice(data, history);
                try self.start(history);
            }

            pub fn initBound(provider: anytype, input: *std.Io.Reader, history: []u8) error{ UnsupportedException, CapacityException, ResourceException }!@This() {
                if (provider != tag) return error.UnsupportedException;
                var self = init(input, history);
                try self.start(history);
                return self;
            }

            fn consumed(self: *const @This()) usize {
                return self.handed - self.zstream.avail_in;
            }

            pub fn inputBitsConsumed(self: *const @This()) usize {
                return self.consumed() * 8;
            }

            pub fn setFramePos(self: *@This(), pos: usize) void {
                std.debug.assert(self.input == .slice);
                if (self.input.slice.len - pos > std.math.maxInt(u32)) {
                    self.failed = true;
                    self.failure = error.ResourceException;
                    self.zstream.avail_in = 0;
                    self.handed = 0;
                    return;
                }
                self.zstream.next_in = @ptrCast(@constCast(self.input.slice.ptr + pos));
                self.zstream.avail_in = @intCast(self.input.slice.len - pos);
                self.handed = self.input.slice.len;
            }

            pub fn streamPosition(self: *const @This()) usize {
                return self.consumed();
            }

            pub fn restage(self: *@This(), data: []const u8, pos: usize) void {
                std.debug.assert(self.input == .slice);
                self.input = .{ .slice = data };
                if (data.len - pos > std.math.maxInt(u32)) {
                    self.failed = true;
                    self.failure = error.ResourceException;
                    self.zstream.avail_in = 0;
                    self.handed = 0;
                    return;
                }
                self.zstream.next_in = @ptrCast(@constCast(data.ptr + pos));
                self.zstream.avail_in = @intCast(data.len - pos);
                self.handed = data.len;
            }

            pub fn atEnd(self: *const @This()) bool {
                return self.ended;
            }

            pub fn clearFailure(self: *@This()) void {
                self.failed = false;
            }

            pub fn isFailed(self: *const @This()) bool {
                return self.failed;
            }

            pub fn readerPtr(self: *@This()) *std.Io.Reader {
                return &self.reader;
            }

            pub fn streamTo(self: *@This(), writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                const reader = &self.reader;
                return reader.vtable.stream(reader, writer, limit);
            }

            fn refill(self: *@This()) bool {
                switch (self.input) {
                    .slice => return false,
                    .reader => |source| {
                        const count = source.readSliceShort(&self.in_buffer) catch return false;
                        if (count == 0) return false;
                        self.zstream.next_in = @ptrCast(&self.in_buffer);
                        self.zstream.avail_in = @intCast(count);
                        self.handed += count;
                        return true;
                    },
                }
            }

            fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("reader", r));
                if (self.failed) return error.ReadFailed;
                if (self.ended) return error.EndOfStream;
                var remaining: usize = @backingInt(limit);
                var produced: usize = 0;
                var out_buffer: [output_chunk_size]u8 = undefined;
                while (remaining > 0) {
                    if (self.zstream.avail_in == 0 and !self.refill()) {
                        self.failed = switch (self.input) {
                            .reader => true,
                            .slice => false,
                        };
                        if (produced > 0) return produced;
                        return error.ReadFailed;
                    }
                    const capacity = @min(remaining, out_buffer.len);
                    self.zstream.next_out = &out_buffer;
                    self.zstream.avail_out = @intCast(capacity);
                    const status = syms.inflate(self.zstream, c.Z_NO_FLUSH);
                    const count = capacity - self.zstream.avail_out;
                    if (count > 0) {
                        w.writeAll(out_buffer[0..count]) catch return error.WriteFailed;
                        produced += count;
                        remaining -= count;
                    }
                    switch (status) {
                        c.Z_OK => {
                            if (count == 0 and self.zstream.avail_in != 0) {
                                if (produced > 0) return produced;
                                self.failed = true;
                                return error.ReadFailed;
                            }
                        },
                        c.Z_BUF_ERROR => {
                            if (count == 0 and self.zstream.avail_in == 0) continue;
                        },
                        c.Z_STREAM_END => {
                            self.ended = true;
                            self.release();
                            if (produced == 0) return error.EndOfStream;
                            return produced;
                        },
                        else => {
                            self.failed = true;
                            if (status == c.Z_MEM_ERROR) self.failure = error.CapacityException;
                            return error.ReadFailed;
                        },
                    }
                }
                if (produced == 0) return error.ReadFailed;
                return produced;
            }

            fn discard(r: *std.Io.Reader, limit: std.Io.Limit) std.Io.Reader.Error!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("reader", r));
                if (self.failed) return error.ReadFailed;
                var remaining: usize = @backingInt(limit);
                var discarded: usize = 0;
                var out_buffer: [output_chunk_size]u8 = undefined;
                while (remaining > 0) {
                    if (self.zstream.avail_in == 0 and !self.refill()) return error.ReadFailed;
                    const capacity = @min(remaining, out_buffer.len);
                    self.zstream.next_out = &out_buffer;
                    self.zstream.avail_out = @intCast(capacity);
                    const status = syms.inflate(self.zstream, c.Z_NO_FLUSH);
                    const count = capacity - self.zstream.avail_out;
                    discarded += count;
                    remaining -= count;
                    if (status == c.Z_STREAM_END) {
                        self.ended = true;
                        self.release();
                        if (discarded == 0) return error.EndOfStream;
                        return discarded;
                    }
                    if (status != c.Z_OK and status != c.Z_BUF_ERROR) {
                        self.failed = true;
                        if (status == c.Z_MEM_ERROR) self.failure = error.CapacityException;
                        return error.ReadFailed;
                    }
                }
                if (discarded == 0) return error.ReadFailed;
                return discarded;
            }
        };

        fn levelFor(options: Options) c_int {
            const level: c_int = @intCast(1 + @min(@as(u32, options.good), 258) / 32);
            return @min(level, 9);
        }

        fn strategyFor(options: Options) Exception!c_int {
            return switch (options.strategy) {
                .default => c.Z_DEFAULT_STRATEGY,
                .filtered => c.Z_FILTERED,
                .huffman_only => c.Z_HUFFMAN_ONLY,
                .rle => c.Z_RLE,
                .fixed => c.Z_FIXED,
                .stored => error.UnsupportedException,
            };
        }

        pub const Compress = struct {
            writer: std.Io.Writer,
            downstream: *std.Io.Writer,
            zstream: *c.z_stream,
            options: Options,
            failed: bool,
            finished: bool,
            started: bool,
            failure: ?Exception,

            pub fn init(downstream: *std.Io.Writer, history: []u8, options: Options) Exception!@This() {
                if (options.good < 3 or options.good > 258) return error.CallException;
                if (options.nice < 3 or options.nice > 258) return error.CallException;
                if (options.lazy > options.nice) return error.CallException;
                if (options.chain == 0) return error.CallException;
                if (options.optimal or options.iterations > 1) return error.UnsupportedException;
                const strategy = try strategyFor(options);
                const zstream = try bindStream(history, 0);
                const stream_size: c_int = @intCast(@sizeOf(c.z_stream));
                const status = syms.deflateInit2_(zstream, levelFor(options), c.Z_DEFLATED, -15, 8, strategy, c.ZLIB_VERSION, stream_size);
                if (status != c.Z_OK) {
                    if (status == c.Z_MEM_ERROR) return error.CapacityException;
                    return error.CallException;
                }
                var self = @This(){
                    .writer = undefined,
                    .downstream = downstream,
                    .zstream = zstream,
                    .options = options,
                    .failed = false,
                    .finished = false,
                    .started = true,
                    .failure = null,
                };
                self.writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain, .flush = flush, .rebase = rebase } };
                const tune = syms.deflateTune(zstream, @intCast(@min(options.good, 258)), @intCast(@min(options.lazy, 258)), @intCast(@min(options.nice, 258)), @intCast(@min(options.chain, 4096)));
                if (tune != c.Z_OK) {
                    _ = syms.deflateEnd(zstream);
                    self.started = false;
                    return error.CallException;
                }
                return self;
            }

            pub fn deinit(self: *@This()) void {
                if (!self.started) return;
                _ = syms.deflateEnd(self.zstream);
                self.started = false;
            }

            pub fn isBound(self: *const @This()) bool {
                return self.started;
            }

            pub fn failureHint(self: *const @This()) ?Exception {
                return self.failure;
            }

            fn feed(self: *@This(), bytes: []const u8, final: bool) std.Io.Writer.Error!void {
                if (self.failed or self.finished) return error.WriteFailed;
                var context = CompressContext{ .compress = self, .final = final };
                var bridge = seam.Bridge(CompressContext).create(&context);
                defer bridge.destroy();
                _ = bridge.pump(bytes, self.downstream) catch |err| {
                    self.failed = true;
                    if (err == error.CapacityException) self.failure = error.CapacityException;
                    return error.WriteFailed;
                };
            }

            pub fn finish(self: *@This()) std.Io.Writer.Error!void {
                if (self.failed or self.finished) return error.WriteFailed;
                try self.feed(&.{}, true);
                self.finished = true;
                self.deinit();
            }

            fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
                if (data.len == 0) return 0;
                var consumed: usize = std.math.mul(usize, data[data.len - 1].len, splat) catch return error.WriteFailed;
                for (data[0 .. data.len - 1]) |slice| {
                    consumed = std.math.add(usize, consumed, slice.len) catch return error.WriteFailed;
                }
                for (data, 0..) |slice, index| {
                    const repeat = if (index + 1 == data.len) splat else 1;
                    var copy: usize = 0;
                    while (copy < repeat) : (copy += 1) {
                        try self.feed(slice, false);
                    }
                }
                return consumed;
            }

            fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
                const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
                if (self.failed or self.finished) return error.WriteFailed;
            }

            fn rebase(w: *std.Io.Writer, preserve: usize, capacity: usize) std.Io.Writer.Error!void {
                _ = preserve;
                _ = capacity;
                const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
                if (self.failed or self.finished) return error.WriteFailed;
            }
        };
        const CompressContext = struct {
            compress: *Compress,
            final: bool,
            pub const output_chunk_size: usize = 32 * 1024;

            pub fn finish(self: *CompressContext, out: []u8) Exception!seam.PumpStep {
                return self.feed(&.{}, out);
            }

            pub fn feed(self: *CompressContext, input: []const u8, out: []u8) Exception!seam.PumpStep {
                const compress = self.compress;
                if (input.len != 0) {
                    const take = @min(input.len, input_chunk_size);
                    compress.zstream.next_in = @ptrCast(@constCast(input.ptr));
                    compress.zstream.avail_in = @intCast(take);
                    compress.zstream.next_out = out.ptr;
                    compress.zstream.avail_out = @intCast(out.len);
                    const status = syms.deflate(compress.zstream, c.Z_NO_FLUSH);
                    const produced = out.len - compress.zstream.avail_out;
                    if (status == c.Z_STREAM_END) return .{ .consumed = take - compress.zstream.avail_in, .produced = produced, .done = true };
                    if (status != c.Z_OK and status != c.Z_BUF_ERROR) {
                        if (status == c.Z_MEM_ERROR) return error.CapacityException;
                        return error.DataException;
                    }
                    return .{ .consumed = take - compress.zstream.avail_in, .produced = produced };
                }
                compress.zstream.next_out = out.ptr;
                compress.zstream.avail_out = @intCast(out.len);
                const action: c_int = if (self.final) c.Z_FINISH else c.Z_NO_FLUSH;
                const status = syms.deflate(compress.zstream, action);
                const produced = out.len - compress.zstream.avail_out;
                if (status == c.Z_STREAM_END) return .{ .produced = produced, .done = true };
                if (status != c.Z_OK and status != c.Z_BUF_ERROR) {
                    if (status == c.Z_MEM_ERROR) return error.CapacityException;
                    return error.DataException;
                }
                if (compress.zstream.avail_out != 0) return .{ .produced = produced, .done = true };
                return .{ .produced = produced };
            }
        };
    };
}
