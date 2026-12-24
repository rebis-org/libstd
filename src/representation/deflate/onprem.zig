const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const decode_mod = @import("decode.zig");
const encode_mod = @import("encode.zig");
const options_def = @import("options.zig");
const spec = @import("spec.zig");

const Exception = exception_prim.Exception;
pub const Decompress = decode_mod.Decompress;
pub const Decompress64 = decode_mod.Decompress64;
pub const DecompressOf = decode_mod.DecompressOf;
pub const Compress = encode_mod.Compress;
pub const Compress64 = encode_mod.Compress64;
pub const CompressOf = encode_mod.CompressOf;
pub const optimal_workspace_size = encode_mod.optimal_workspace_size;
pub const Options = options_def.Options;
pub const Strategy = spec.Strategy;
pub const default_options = spec.default_options;
pub const deflate64_decode_history_size = spec.deflate64_decode_history_size;
pub const deflate64_history_size = spec.deflate64_encode_history_size;
pub const history_size = spec.history_size;
pub const measurement_buffer_size = spec.measurement_buffer_size;

pub fn encodedSizeBound(input_len: usize) usize {
    return spec.encodedSizeBound(input_len);
}

pub fn feed(comptime Checksum: type, source: *std.Io.Reader, compressor: anytype, checksum: *Checksum) Exception!u64 {
    var buffer: [4096]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        var staging = std.Io.Writer.fixed(&buffer);
        const count = source.stream(&staging, std.Io.Limit.limited(buffer.len)) catch |err| {
            if (err == error.EndOfStream) break;
            return error.IoException;
        };
        if (count == 0) break;
        checksum.update(buffer[0..count]);
        total = std.math.add(u64, total, count) catch return error.ResourceException;
        compressor.writer.writeAll(buffer[0..count]) catch return compressor.failureHint() orelse error.IoException;
    }
    return total;
}
