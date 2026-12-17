const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub fn Parts(comptime c: type, comptime prefix: []const u8) type {
    return struct {
        pub const Options = spec.Options;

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

        fn decodeInner(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!usize {
            var dctx: ?*c.LZ4F_dctx = null;
            const created = sym("LZ4F_createDecompressionContext")(&dctx, c.LZ4F_VERSION);
            if (sym("LZ4F_isError")(created) != 0 or dctx == null) return error.CapacityException;
            defer _ = sym("LZ4F_freeDecompressionContext")(dctx);
            var consumed: usize = 0;
            var produced_total: u64 = 0;
            var frame_complete = false;
            var out: [output_chunk_size]u8 = undefined;
            while (consumed < input.len) {
                const src = input[consumed..];
                var src_size = src.len;
                var dst_size = out.len;
                const hint = sym("LZ4F_decompress")(dctx, &out, &dst_size, src.ptr, &src_size, null);
                if (sym("LZ4F_isError")(hint) != 0) return mapDecodeError(hint);
                frame_complete = hint == 0;
                if (src_size == 0 and dst_size == 0) return error.DataException;
                consumed += src_size;
                produced_total = bounds.addU64(produced_total, @intCast(dst_size)) catch return error.ResourceException;
                const spent = bounds.addU64(@intCast(input.len), produced_total) catch return error.ResourceException;
                if (spent > options.max_work) return error.ResourceException;
                if (dst_size != 0) io.writeBytes(writer, out[0..dst_size]) catch return error.IoException;
            }
            if (consumed != input.len or !frame_complete) return error.DataException;
            return std.math.cast(usize, produced_total) orelse error.ResourceException;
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

        fn encodeInner(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!void {
            const prefs = try preferences(options, input.len);
            var cctx: ?*c.LZ4F_cctx = null;
            const created = sym("LZ4F_createCompressionContext")(&cctx, c.LZ4F_VERSION);
            if (sym("LZ4F_isError")(created) != 0 or cctx == null) return error.CapacityException;
            defer _ = sym("LZ4F_freeCompressionContext")(cctx);
            var out: [encode_chunk_size + 512]u8 = undefined;
            try writeStep(writer, &out, sym("LZ4F_compressBegin")(cctx, &out, out.len, &prefs));
            var at: usize = 0;
            while (at < input.len) {
                const take = @min(input.len - at, encode_chunk_size);
                const produced = sym("LZ4F_compressUpdate")(cctx, &out, out.len, input.ptr + at, take, null);
                try writeStep(writer, &out, produced);
                at += take;
            }
            while (true) {
                const produced = sym("LZ4F_compressEnd")(cctx, &out, out.len, null);
                try writeStep(writer, &out, produced);
                if (produced != out.len) return;
            }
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
