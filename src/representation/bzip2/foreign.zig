const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;
const io = @import("substrate").primitive.io;
const measurement = @import("substrate").primitive.measurement;

const seam = @import("../seam.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;

pub fn Parts(comptime Config: type) type {
    const library = Config.library;
    const prefix = Config.prefix;
    return struct {
        pub const Options = options_mod.Options;

        const decompress_init = @field(library, prefix ++ "BZ2_bzDecompressInit");
        const decompress = @field(library, prefix ++ "BZ2_bzDecompress");
        const decompress_end = @field(library, prefix ++ "BZ2_bzDecompressEnd");
        const compress_init = @field(library, prefix ++ "BZ2_bzCompressInit");
        const compress = @field(library, prefix ++ "BZ2_bzCompress");
        const compress_end = @field(library, prefix ++ "BZ2_bzCompressEnd");

        const output_chunk_size = 64 * 1024;
        const input_chunk_max = 1 << 30;

        const Mode = enum { decompress, compress };

        pub fn decodeWorkspaceSize(max_block: u32) usize {
            _ = max_block;
            return 0;
        }

        pub fn encodeWorkspaceSize(max_block: u32) usize {
            _ = max_block;
            return 0;
        }

        pub fn encodedSizeBound(input_len: usize) usize {
            return input_len +| input_len / 100 +| 600;
        }

        fn mapStatus(mode: Mode, status: c_int) Exception!void {
            switch (mode) {
                .decompress => switch (status) {
                    library.BZ_OK, library.BZ_STREAM_END => {},
                    library.BZ_MEM_ERROR => return error.CapacityException,
                    else => return error.DataException,
                },
                .compress => switch (status) {
                    library.BZ_OK, library.BZ_RUN_OK, library.BZ_FLUSH_OK, library.BZ_FINISH_OK, library.BZ_STREAM_END => {},
                    library.BZ_MEM_ERROR, library.BZ_OUTBUFF_FULL => return error.CapacityException,
                    else => return error.CallException,
                },
            }
        }

        const Stream = struct {
            mode: Mode,
            stream: *library.bz_stream,
            pending: usize = 0,
            pub const output_chunk_size: usize = 64 * 1024;

            pub fn feed(self: *Stream, input: []const u8, out: []u8) Exception!seam.PumpStep {
                if (self.stream.avail_in == 0 and input.len > 0) {
                    const take: c_uint = @intCast(@min(input.len, input_chunk_max));
                    self.stream.next_in = @ptrCast(@constCast(input.ptr));
                    self.stream.avail_in = take;
                    self.pending = take;
                }
                const finishing = self.mode == .compress and input.len == 0 and self.stream.avail_in == 0;
                self.stream.next_out = out.ptr;
                self.stream.avail_out = @intCast(out.len);
                const status = switch (self.mode) {
                    .decompress => decompress(self.stream),
                    .compress => compress(self.stream, if (finishing) library.BZ_FINISH else library.BZ_RUN),
                };
                try mapStatus(self.mode, status);
                const produced = out.len - self.stream.avail_out;
                const consumed = self.pending - self.stream.avail_in;
                self.pending = self.stream.avail_in;
                if (status == library.BZ_STREAM_END) return .{ .consumed = consumed, .produced = produced, .done = true };
                if (self.mode == .decompress) {
                    if (self.pending == 0 and consumed == input.len) return error.DataException;
                } else {
                    if (self.pending == 0 and consumed == input.len and status != library.BZ_FINISH_OK and status != library.BZ_RUN_OK) return error.CallException;
                }
                return .{ .consumed = consumed, .produced = produced };
            }

            pub fn destroy(self: *Stream) void {
                switch (self.mode) {
                    .decompress => _ = decompress_end(self.stream),
                    .compress => _ = compress_end(self.stream),
                }
            }
        };

        fn pump(comptime mode: Mode, stream: *library.bz_stream, input: []const u8, writer: *std.Io.Writer) Exception!usize {
            var context = Stream{ .mode = mode, .stream = stream };
            var bridge = seam.Bridge(Stream).create(&context);
            defer bridge.destroy();
            return bridge.pump(input, writer);
        }

        fn decodeAll(input: []const u8, writer: *std.Io.Writer) Exception!usize {
            var total: usize = 0;
            var at: usize = 0;
            var first = true;
            while (true) {
                if (!first) {
                    while (at < input.len and input[at] == 0) at += 1;
                    if (at == input.len) return total;
                }
                if (at >= input.len) return error.DataException;
                var stream: library.bz_stream = std.mem.zeroes(library.bz_stream);
                if (decompress_init(&stream, 0, 0) != library.BZ_OK) return error.CapacityException;
                const consumed = try pump(.decompress, &stream, input[at..], writer);
                if (consumed == 0) return error.DataException;
                total += consumed;
                at += consumed;
                first = false;
            }
        }

        fn encodeInner(input: []const u8, writer: *std.Io.Writer, options: options_mod.Options) Exception!void {
            const digit = try spec.blockSizeDigit(options.block_size);
            var stream: library.bz_stream = std.mem.zeroes(library.bz_stream);
            if (compress_init(&stream, digit, 0, 0) != library.BZ_OK) return error.CapacityException;
            _ = try pump(.compress, &stream, input, writer);
        }

        pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: options_mod.Options) Exception!usize {
            _ = scratch;
            _ = options;
            var fixed = std.Io.Writer.fixed(output);
            _ = decodeAll(input, &fixed) catch |failure| return if (failure == error.IoException) error.CapacityException else failure;
            return fixed.end;
        }

        pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: options_mod.Options) Exception!usize {
            return decode(input, output, scratch, options);
        }

        pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: options_mod.Options) Exception!void {
            _ = scratch;
            _ = options;
            _ = try decodeAll(input, writer);
        }

        pub fn decodedSize(input: []const u8, scratch: []u8, options: options_mod.Options) Exception!usize {
            _ = scratch;
            _ = options;
            var counter = measurement.Counter.init(null);
            _ = try decodeAll(input, &counter.writer);
            return measurement.measuredLength(&counter);
        }

        pub fn requiredSize(input: []const u8, scratch: []u8, options: options_mod.Options) Exception!usize {
            _ = scratch;
            var counter = measurement.Counter.init(null);
            try encodeInner(input, &counter.writer, options);
            return measurement.measuredLength(&counter);
        }

        pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: options_mod.Options) Exception!usize {
            _ = scratch;
            var fixed = std.Io.Writer.fixed(output);
            encodeInner(input, &fixed, options) catch |failure| return if (failure == error.IoException) error.CapacityException else failure;
            return fixed.end;
        }
    };
}
