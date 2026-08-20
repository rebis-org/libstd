const std = @import("std");

const measurement = @import("../../../common/primitive/measurement.zig");
const budget = @import("budget.zig");
const onprem = @import("onprem.zig");
const spec = @import("spec.zig");

pub const DecodeError = onprem.DecodeError;
pub const EncodeError = onprem.EncodeError;
pub const Options = onprem.Options;
pub const encodeFrame = onprem.encodeFrame;
pub const encodeStream = onprem.encodeStream;
pub const encodedSizeBound = onprem.encodedSizeBound;
pub const encoderWorkspaceU32Count = onprem.encoderWorkspaceU32Count;
pub const frameContentSize = onprem.frameContentSize;
pub const frameWindowSize = onprem.frameWindowSize;

fn preflight(options: Options) DecodeError!void {
    if (options.dictionary != null) return error.UnsupportedException;
    if (options.window_size < spec.window_size_min or options.window_size > spec.window_size_max) return error.UnsupportedException;
}

fn mapStreamError(err: std.Io.Reader.StreamError, capacity: bool, limited: *const budget.Reader, bounded: *const budget.Writer) DecodeError {
    if (limited.limit_reached or bounded.limit_reached) return error.ResourceException;
    return switch (err) {
        error.WriteFailed => if (capacity) error.ResourceException else error.IoException,
        error.ReadFailed, error.EndOfStream => error.DataException,
    };
}

pub fn decodeStream(input: *std.Io.Reader, output: *std.Io.Writer, history: []u8, options: Options) DecodeError!usize {
    try preflight(options);
    if (history.len < @as(usize, options.window_size) + spec.block_size_max) return error.UnsupportedException;
    var limited = budget.Reader.init(input, options.max_encoded_bytes);
    var bounded = budget.Writer.init(output, options.max_decoded_bytes);
    var decoder = std.compress.zstd.Decompress.init(limited.start(), history, .{ .window_len = options.window_size });
    return decoder.reader.streamRemaining(bounded.start()) catch |err| return mapStreamError(err, false, &limited, &bounded);
}

pub fn decodeInPlace(input: *std.Io.Reader, output: []u8, options: Options) DecodeError!usize {
    try preflight(options);
    if (output.len < @as(usize, options.window_size) + spec.block_size_max) return error.UnsupportedException;
    var limited = budget.Reader.init(input, options.max_encoded_bytes);
    const writable: usize = @intCast(@min(options.max_decoded_bytes, @as(u64, output.len)));
    var fixed = std.Io.Writer.fixed(output[0..writable]);
    var decoder = std.compress.zstd.Decompress.init(limited.start(), &.{}, .{ .window_len = options.window_size });
    return decoder.reader.streamRemaining(&fixed) catch |err| {
        if (limited.limit_reached) return error.ResourceException;
        return switch (err) {
            error.WriteFailed => error.ResourceException,
            error.ReadFailed => error.DataException,
        };
    };
}

pub fn decodedSize(input: []const u8, history: []u8, options: Options) DecodeError!usize {
    var source = std.Io.Reader.fixed(input);
    var counter = measurement.Counter.init(null);
    return decodeStream(&source, &counter.writer, history, options);
}
