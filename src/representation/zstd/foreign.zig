const std = @import("std");

const seam = @import("../seam.zig");
const errors = @import("errors.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");

const Exception = seam.Exception;

pub fn Parts(comptime Config: type) type {
    const c = Config.c;
    return struct {
        pub const Options = options_mod.Options;
        pub const DecodeError = errors.DecodeError;
        pub const EncodeError = errors.EncodeError;

        const chunk_size = 128 * 1024;
        const contentsize_unknown = std.math.maxInt(c_ulonglong);
        const contentsize_error = std.math.maxInt(c_ulonglong) - 1;

        inline fn symbolName(comptime base: []const u8) []const u8 {
            return if (@hasDecl(c, "stdk_vendor_zstd_" ++ base)) "stdk_vendor_zstd_" ++ base else base;
        }

        const FrameHeader = if (@hasDecl(c, "ZSTD_FrameHeader")) c.ZSTD_FrameHeader else c.ZSTD_frameHeader;

        fn Function(comptime base: []const u8) type {
            return @TypeOf(@field(c, symbolName(base)));
        }

        inline fn pick(comptime base: []const u8) Function(base) {
            return @field(c, symbolName(base));
        }

        const ZSTD_compressBound = pick("ZSTD_compressBound");
        const ZSTD_isError = pick("ZSTD_isError");
        const ZSTD_getErrorName = pick("ZSTD_getErrorName");
        const ZSTD_createDCtx = pick("ZSTD_createDCtx");
        const ZSTD_freeDCtx = pick("ZSTD_freeDCtx");
        const ZSTD_DCtx_setParameter = pick("ZSTD_DCtx_setParameter");
        const ZSTD_DCtx_loadDictionary = pick("ZSTD_DCtx_loadDictionary");
        const ZSTD_decompressStream = pick("ZSTD_decompressStream");
        const ZSTD_createCCtx = pick("ZSTD_createCCtx");
        const ZSTD_freeCCtx = pick("ZSTD_freeCCtx");
        const ZSTD_CCtx_setParameter = pick("ZSTD_CCtx_setParameter");
        const ZSTD_CCtx_setPledgedSrcSize = pick("ZSTD_CCtx_setPledgedSrcSize");
        const ZSTD_CCtx_loadDictionary = pick("ZSTD_CCtx_loadDictionary");
        const ZSTD_compressStream2 = pick("ZSTD_compressStream2");
        const ZSTD_findFrameCompressedSize = pick("ZSTD_findFrameCompressedSize");
        const ZSTD_getFrameHeader = pick("ZSTD_getFrameHeader");
        const ZSTD_getFrameContentSize = pick("ZSTD_getFrameContentSize");
        const ZSTD_CCtx_refPrefix = pick("ZSTD_CCtx_refPrefix");

        pub fn encoderWorkspaceU32Count(dictionary_len: usize, frame_budget: usize, options: Options) usize {
            _ = dictionary_len;
            _ = frame_budget;
            _ = options;
            return 0;
        }

        pub fn encodedSizeBound(input_len: usize, options: Options) usize {
            _ = options;
            const bound = ZSTD_compressBound(input_len);
            return if (ZSTD_isError(bound) != 0) input_len else bound;
        }

        fn errorText(code: usize) []const u8 {
            const name = ZSTD_getErrorName(code);
            if (name == null) return "";
            return std.mem.span(name);
        }

        fn mapFailure(comptime E: type, code: usize) E {
            const text = errorText(code);
            if (std.mem.find(u8, text, "memory") != null or std.mem.find(u8, text, "Allocation") != null) return error.CapacityException;
            if (std.mem.find(u8, text, "window") != null) return error.UnsupportedException;
            return error.DataException;
        }

        fn windowLog(window_size: u32) c_int {
            const clamped = @max(window_size, spec.window_size_min);
            return @intCast(std.math.log2_int(u32, clamped));
        }

        fn checkWindow(options: Options) DecodeError!void {
            if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.UnsupportedException;
        }

        fn loadDecodeDictionary(dctx: *c.ZSTD_DCtx, options: Options) DecodeError!void {
            const dictionary = options.dictionary orelse return;
            const code = ZSTD_DCtx_loadDictionary(dctx, dictionary.ptr, dictionary.len);
            if (ZSTD_isError(code) != 0) return error.UnsupportedException;
        }

        fn writeSink(output: *std.Io.Writer, chunk: []const u8, capacity: bool) DecodeError!void {
            output.writeAll(chunk) catch return if (capacity) error.ResourceException else error.IoException;
        }

        const DecodeContext = struct {
            dctx: *c.ZSTD_DCtx,
            options: Options,
            encoded_total: u64 = 0,
            decoded_total: u64 = 0,
            at_frame_end: bool = true,
            pub const input_chunk_size: usize = chunk_size;
            pub const output_chunk_size: usize = chunk_size;

            pub fn feed(self: *DecodeContext, input: []const u8, out: []u8) Exception!seam.PumpStep {
                if (input.len == 0) {
                    if (self.at_frame_end) return .{ .done = true };
                    return error.DataException;
                }
                var source = c.ZSTD_inBuffer{ .src = input.ptr, .size = input.len, .pos = 0 };
                var sink = c.ZSTD_outBuffer{ .dst = out.ptr, .size = out.len, .pos = 0 };
                const hint = ZSTD_decompressStream(self.dctx, &sink, &source);
                if (ZSTD_isError(hint) != 0) return mapFailure(Exception, hint);
                self.at_frame_end = hint == 0;
                self.encoded_total = std.math.add(u64, self.encoded_total, source.pos) catch return error.ResourceException;
                if (self.encoded_total > self.options.max_encoded_bytes) return error.ResourceException;
                self.decoded_total = std.math.add(u64, self.decoded_total, sink.pos) catch return error.ResourceException;
                if (self.decoded_total > self.options.max_decoded_bytes) return error.ResourceException;
                return .{ .consumed = source.pos, .produced = sink.pos };
            }

            pub fn destroy(self: *DecodeContext) void {
                _ = ZSTD_freeDCtx(self.dctx);
            }
        };

        fn decodeInner(input: *std.Io.Reader, output: *std.Io.Writer, options: Options, capacity: bool) DecodeError!usize {
            try checkWindow(options);
            const dctx = ZSTD_createDCtx() orelse return error.CapacityException;
            var context = DecodeContext{ .dctx = dctx, .options = options };
            var bridge = seam.Bridge(DecodeContext).create(&context);
            defer bridge.destroy();
            const window_code = ZSTD_DCtx_setParameter(dctx, c.ZSTD_d_windowLogMax, windowLog(options.window_size));
            if (ZSTD_isError(window_code) != 0) return error.UnsupportedException;
            try loadDecodeDictionary(dctx, options);
            return bridge.pumpRead(input, output) catch |err| switch (err) {
                error.IoException => return if (capacity) error.ResourceException else error.IoException,
                error.CallException => return error.DataException,
                error.UnsupportedException => return error.UnsupportedException,
                error.CapacityException => return error.CapacityException,
                error.DataException => return error.DataException,
                error.IntegrityException => return error.IntegrityException,
                error.ResourceException => return error.ResourceException,
                error.InternalException => return error.DataException,
            };
        }

        pub fn decodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
            _ = history;
            return decodeInner(input, output, options, false);
        }

        pub fn decodeInPlace(input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
            if (options.dictionary != null) return error.UnsupportedException;
            if (output.len < @as(usize, options.window_size) + spec.block_size_max) return error.UnsupportedException;
            var fixed = std.Io.Writer.fixed(output);
            return decodeInner(input, &fixed, options, true);
        }

        pub fn decodedSize(input: []const u8, history: []u8, options: Options) DecodeError!usize {
            var source = std.Io.Reader.fixed(input);
            var counter = @import("substrate").primitive.measurement.Counter.init(null);
            return decodeStream(&source, &counter.writer, history, options);
        }

        pub fn frameWindowSize(input: []const u8, window_limit: u32) DecodeError!u32 {
            var source = std.Io.Reader.fixed(input);
            return @intCast(try @import("frame.zig").windowSize(&source, window_limit));
        }

        pub fn frameContentSize(input: []const u8, max_window: u32) DecodeError!usize {
            if (max_window < spec.window_size_min or max_window > spec.window_size_max) return error.UnsupportedException;
            var total: u64 = 0;
            var at: usize = 0;
            while (at < input.len) {
                const frame_size = ZSTD_findFrameCompressedSize(input.ptr + at, input.len - at);
                if (ZSTD_isError(frame_size) != 0) return mapFailure(DecodeError, frame_size);
                var header: FrameHeader = std.mem.zeroes(FrameHeader);
                const header_code = ZSTD_getFrameHeader(&header, input.ptr + at, input.len - at);
                if (ZSTD_isError(header_code) != 0) return mapFailure(DecodeError, header_code);
                if (header_code != 0) return error.DataException;
                if (header.windowSize > max_window) return error.UnsupportedException;
                const content_size = ZSTD_getFrameContentSize(input.ptr + at, input.len - at);
                if (content_size == contentsize_unknown) {
                    if (header.frameType != c.ZSTD_frame) {
                        at += frame_size;
                        continue;
                    }
                    return error.UnsupportedException;
                }
                if (content_size == contentsize_error) return error.DataException;
                total = std.math.add(u64, total, content_size) catch return error.ResourceException;
                at += frame_size;
            }
            return std.math.cast(usize, total) orelse error.ResourceException;
        }

        fn configureEncoder(cctx: *c.ZSTD_CCtx, options: Options, pledged: ?u64) EncodeError!void {
            const set = struct {
                fn one(context: *c.ZSTD_CCtx, param: c.ZSTD_cParameter, value: c_int) EncodeError!void {
                    const code = ZSTD_CCtx_setParameter(context, param, value);
                    if (ZSTD_isError(code) != 0) return error.CallException;
                }
            };
            try set.one(cctx, c.ZSTD_c_compressionLevel, c.ZSTD_CLEVEL_DEFAULT);
            try set.one(cctx, c.ZSTD_c_windowLog, windowLog(options.window_size));
            try set.one(cctx, c.ZSTD_c_checksumFlag, 0);
            if (pledged) |size| {
                const code = ZSTD_CCtx_setPledgedSrcSize(cctx, size);
                if (ZSTD_isError(code) != 0) return error.CallException;
            } else {
                try set.one(cctx, c.ZSTD_c_contentSizeFlag, 0);
            }
            try set.one(cctx, c.ZSTD_c_strategy, strategyFor(options));
            if (options.dictionary) |dictionary| {
                const code = ZSTD_CCtx_loadDictionary(cctx, dictionary.ptr, dictionary.len);
                if (ZSTD_isError(code) != 0) return error.UnsupportedException;
            }
        }

        fn strategyFor(options: Options) c_int {
            return switch (options.strategy) {
                1 => c.ZSTD_greedy,
                2 => c.ZSTD_lazy2,
                3 => c.ZSTD_btopt,
                else => c.ZSTD_lazy,
            };
        }

        const EncodeContext = struct {
            cctx: *c.ZSTD_CCtx,
            options: Options,
            encoded_total: u64 = 0,
            decoded_total: u64 = 0,
            pub const input_chunk_size: usize = chunk_size;
            pub const output_chunk_size: usize = chunk_size;

            pub fn feed(self: *EncodeContext, input: []const u8, out: []u8) Exception!seam.PumpStep {
                if (input.len == 0) {
                    var dummy: [1]u8 = .{0};
                    var empty = c.ZSTD_inBuffer{ .src = &dummy, .size = 0, .pos = 0 };
                    var sink = c.ZSTD_outBuffer{ .dst = out.ptr, .size = out.len, .pos = 0 };
                    const hint = ZSTD_compressStream2(self.cctx, &sink, &empty, c.ZSTD_e_end);
                    if (ZSTD_isError(hint) != 0) return mapFailure(Exception, hint);
                    self.encoded_total = std.math.add(u64, self.encoded_total, sink.pos) catch return error.ResourceException;
                    if (self.encoded_total > self.options.max_encoded_bytes) return error.ResourceException;
                    return .{ .produced = sink.pos, .done = hint == 0 };
                }
                var source = c.ZSTD_inBuffer{ .src = input.ptr, .size = input.len, .pos = 0 };
                var sink = c.ZSTD_outBuffer{ .dst = out.ptr, .size = out.len, .pos = 0 };
                const hint = ZSTD_compressStream2(self.cctx, &sink, &source, c.ZSTD_e_continue);
                if (ZSTD_isError(hint) != 0) return mapFailure(Exception, hint);
                self.decoded_total = std.math.add(u64, self.decoded_total, source.pos) catch return error.ResourceException;
                if (self.decoded_total > self.options.max_decoded_bytes) return error.ResourceException;
                self.encoded_total = std.math.add(u64, self.encoded_total, sink.pos) catch return error.ResourceException;
                if (self.encoded_total > self.options.max_encoded_bytes) return error.ResourceException;
                return .{ .consumed = source.pos, .produced = sink.pos };
            }

            pub fn destroy(self: *EncodeContext) void {
                _ = ZSTD_freeCCtx(self.cctx);
            }
        };

        fn pumpEncode(cctx: *c.ZSTD_CCtx, input: *std.Io.Reader, output: *std.Io.Writer, options: Options) EncodeError!usize {
            var context = EncodeContext{ .cctx = cctx, .options = options };
            var bridge = seam.Bridge(EncodeContext).create(&context);
            defer bridge.destroy();
            return bridge.pumpRead(input, output) catch |err| switch (err) {
                error.IoException => return error.IoException,
                error.CallException => return error.CallException,
                error.UnsupportedException => return error.UnsupportedException,
                error.CapacityException => return error.CapacityException,
                error.DataException => return error.DataException,
                error.IntegrityException => return error.DataException,
                error.ResourceException => return error.ResourceException,
                error.InternalException => return error.DataException,
            };
        }

        pub fn encodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, workspace: []u32, options: Options) EncodeError!usize {
            _ = history;
            _ = workspace;
            try options_mod.validateEncode(options);
            const cctx = ZSTD_createCCtx() orelse return error.CapacityException;
            configureEncoder(cctx, options, null) catch |err| {
                _ = ZSTD_freeCCtx(cctx);
                return err;
            };
            return pumpEncode(cctx, input, output, options);
        }

        pub fn encodeFrame(output: *std.Io.Writer, content: []const u8, workspace: []u32, options: Options, content_start: usize) EncodeError!usize {
            _ = workspace;
            if (content_start > content.len) return error.CallException;
            const cctx = ZSTD_createCCtx() orelse return error.CapacityException;
            const body = content[content_start..];
            configureEncoder(cctx, options, body.len) catch |err| {
                _ = ZSTD_freeCCtx(cctx);
                return err;
            };
            if (content_start != 0) {
                const code = ZSTD_CCtx_refPrefix(cctx, content.ptr, content_start);
                if (ZSTD_isError(code) != 0) {
                    _ = ZSTD_freeCCtx(cctx);
                    return error.UnsupportedException;
                }
            }
            var source = std.Io.Reader.fixed(body);
            return pumpEncode(cctx, &source, output, options);
        }
    };
}
