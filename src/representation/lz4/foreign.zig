const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;
const measurement = @import("substrate").primitive.measurement;

const seam = @import("../seam.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub fn Parts(comptime Config: type) type {
    const c = Config.c;
    const prefix = Config.prefix;
    return struct {
        pub const Options = @import("options.zig").Options;

        const output_chunk_size = 64 * 1024;
        const encode_chunk_size = 32 * 1024;

        inline fn sym(comptime name: []const u8) @TypeOf(@field(c, prefix ++ name)) {
            return @field(c, prefix ++ name);
        }

        pub fn decodeWorkspaceSize() usize {
            return 0;
        }

        pub fn encodeWorkspaceSize() usize {
            return 0;
        }

        pub const encodedSizeBound = spec.encodedSizeBound;
        pub const frameContentSize = spec.frameContentSize;

        fn blockSizeId(block_size: u32) Exception!c_uint {
            return switch (try spec.blockSizeCode(block_size)) {
                4 => c.LZ4F_max64KB,
                5 => c.LZ4F_max256KB,
                6 => c.LZ4F_max1MB,
                7 => c.LZ4F_max4MB,
                else => unreachable,
            };
        }

        fn preferences(options: Options, content_size: u64) Exception!c.LZ4F_preferences_t {
            var prefs: c.LZ4F_preferences_t = std.mem.zeroes(c.LZ4F_preferences_t);
            prefs.frameInfo.contentSize = content_size;
            prefs.frameInfo.blockSizeID = try blockSizeId(options.block_size);
            prefs.frameInfo.blockMode = c.LZ4F_blockIndependent;
            prefs.frameInfo.blockChecksumFlag = if (options.block_checksum) c.LZ4F_blockChecksumEnabled else c.LZ4F_noBlockChecksum;
            prefs.frameInfo.contentChecksumFlag = if (options.content_checksum) c.LZ4F_contentChecksumEnabled else c.LZ4F_noContentChecksum;
            if (options.search_depth != 0) {
                prefs.compressionLevel = @intCast(@min(options.search_depth, 12));
            } else if (options.acceleration > 1) {
                prefs.compressionLevel = -@as(c_int, @intCast(@min(options.acceleration, 65_536)));
            }
            return prefs;
        }

        fn mapDecodeError(code: usize) Exception {
            const name = sym("LZ4F_getErrorName")(code);
            if (name == null) return error.DataException;
            const text = std.mem.span(name);
            if (std.mem.find(u8, text, "Checksum_invalid") != null) return error.IntegrityException;
            if (std.mem.find(u8, text, "allocation_failed") != null) return error.CapacityException;
            if (std.mem.find(u8, text, "dstCapacity_tooSmall") != null) return error.CapacityException;
            if (std.mem.find(u8, text, "srcSize_tooLarge") != null) return error.ResourceException;
            return error.DataException;
        }

        const DecodeContext = struct {
            dctx: *c.LZ4F_dctx,
            input_len: usize,
            options: Options,
            consumed: usize = 0,
            produced_total: u64 = 0,
            frame_complete: bool = false,
            pub const output_chunk_size: usize = 64 * 1024;

            pub fn feed(self: *DecodeContext, input: []const u8, out: []u8) Exception!seam.PumpStep {
                if (self.consumed >= self.input_len) {
                    if (self.frame_complete) return .{ .done = true };
                    return error.DataException;
                }
                var src_size = input.len;
                var dst_size = out.len;
                const hint = sym("LZ4F_decompress")(self.dctx, out.ptr, &dst_size, input.ptr, &src_size, null);
                if (sym("LZ4F_isError")(hint) != 0) return mapDecodeError(hint);
                self.frame_complete = hint == 0;
                if (src_size == 0 and dst_size == 0) return error.DataException;
                self.consumed += src_size;
                self.produced_total = bounds.addU64(self.produced_total, @intCast(dst_size)) catch return error.ResourceException;
                const spent = bounds.addU64(@intCast(self.input_len), self.produced_total) catch return error.ResourceException;
                if (spent > self.options.max_work) return error.ResourceException;
                return .{ .consumed = src_size, .produced = dst_size, .done = self.consumed == self.input_len and self.frame_complete };
            }

            pub fn destroy(self: *DecodeContext) void {
                _ = sym("LZ4F_freeDecompressionContext")(self.dctx);
            }
        };

        fn decodeInner(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!usize {
            var dctx: ?*c.LZ4F_dctx = null;
            const created = sym("LZ4F_createDecompressionContext")(&dctx, c.LZ4F_VERSION);
            if (sym("LZ4F_isError")(created) != 0 or dctx == null) return error.CapacityException;
            var context = DecodeContext{ .dctx = dctx.?, .input_len = input.len, .options = options };
            var bridge = seam.Bridge(DecodeContext).create(&context);
            defer bridge.destroy();
            _ = try bridge.pump(input, writer);
            if (context.consumed != input.len or !context.frame_complete) return error.DataException;
            return std.math.cast(usize, context.produced_total) orelse error.ResourceException;
        }

        pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            _ = scratch;
            var fixed = std.Io.Writer.fixed(output);
            _ = decodeInner(input, &fixed, options) catch |err| switch (err) {
                error.IoException => return error.CapacityException,
                else => return err,
            };
            return fixed.end;
        }

        pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            return decode(input, output, scratch, options);
        }

        pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
            _ = scratch;
            _ = try decodeInner(input, writer, options);
        }

        pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
            _ = scratch;
            var counter = measurement.Counter.init(null);
            _ = try decodeInner(input, &counter.writer, options);
            return measurement.measuredLength(&counter);
        }

        fn writeStep(writer: *std.Io.Writer, buffer: []u8, written: usize) Exception!void {
            if (sym("LZ4F_isError")(written) != 0) return error.CapacityException;
            io.writeBytes(writer, buffer[0..written]) catch return error.IoException;
        }

        const EncodeState = enum { begin, update, flush, end, done };

        const EncodeContext = struct {
            cctx: *c.LZ4F_cctx,
            prefs: c.LZ4F_preferences_t,
            state: EncodeState = .begin,
            pub const output_chunk_size: usize = 32 * 1024 + 512;

            pub fn feed(self: *EncodeContext, input: []const u8, out: []u8) Exception!seam.PumpStep {
                while (true) {
                    switch (self.state) {
                        .begin => {
                            const produced = sym("LZ4F_compressBegin")(self.cctx, out.ptr, out.len, &self.prefs);
                            if (sym("LZ4F_isError")(produced) != 0) return error.CapacityException;
                            self.state = .update;
                            if (produced != 0) return .{ .produced = produced };
                        },
                        .update => {
                            if (input.len != 0) {
                                const take = @min(input.len, encode_chunk_size);
                                const produced = sym("LZ4F_compressUpdate")(self.cctx, out.ptr, out.len, input.ptr, take, null);
                                if (sym("LZ4F_isError")(produced) != 0) return error.CapacityException;
                                return .{ .consumed = take, .produced = produced };
                            }
                            self.state = .flush;
                        },
                        .flush => {
                            const flushed = sym("LZ4F_flush")(self.cctx, out.ptr, out.len, null);
                            if (sym("LZ4F_isError")(flushed) != 0) return error.CapacityException;
                            if (flushed < out.len) self.state = .end;
                            if (flushed != 0) return .{ .produced = flushed };
                        },
                        .end => {
                            const produced = sym("LZ4F_compressEnd")(self.cctx, out.ptr, out.len, null);
                            if (sym("LZ4F_isError")(produced) != 0) return error.CapacityException;
                            self.state = .done;
                            return .{ .produced = produced, .done = true };
                        },
                        .done => return .{ .done = true },
                    }
                }
            }

            pub fn destroy(self: *EncodeContext) void {
                _ = sym("LZ4F_freeCompressionContext")(self.cctx);
            }
        };

        fn encodeInner(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!void {
            const prefs = try preferences(options, input.len);
            var cctx: ?*c.LZ4F_cctx = null;
            const created = sym("LZ4F_createCompressionContext")(&cctx, c.LZ4F_VERSION);
            if (sym("LZ4F_isError")(created) != 0 or cctx == null) return error.CapacityException;
            var context = EncodeContext{ .cctx = cctx.?, .prefs = prefs };
            var bridge = seam.Bridge(EncodeContext).create(&context);
            defer bridge.destroy();
            _ = try bridge.pump(input, writer);
        }

        pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
            _ = scratch;
            var counter = measurement.Counter.init(null);
            try encodeInner(input, &counter.writer, options);
            return measurement.measuredLength(&counter);
        }

        pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
            _ = scratch;
            var fixed = std.Io.Writer.fixed(output);
            encodeInner(input, &fixed, options) catch |err| switch (err) {
                error.IoException => return error.CapacityException,
                else => return err,
            };
            return fixed.end;
        }
    };
}
