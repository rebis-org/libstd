const std = @import("std");

const seam = @import("seam");
const interface = @import("substrate");
const exception = @import("substrate").primitive.exception;

const zstd = @import("../representation/zstd/onprem.zig");
const zstd_seam = @import("../representation/zstd/seam.zig");
const sizing = @import("sizing.zig");

pub const Exception = exception.Exception;
pub const Options = zstd.Options;
pub const historyLen = sizing.encodeHistoryLen;

pub fn encodeBound(input_len: usize, options: Options) usize {
    return zstd.encodedSizeBound(input_len, options);
}

fn leafTag(options: Options) seam.Provider {
    if (options.provider != seam.default_provider) return options.provider;
    return zstd_seam.default_provider;
}

pub fn encode(input: interface.span.ConstSpan, output: interface.span.Span, history: interface.span.Span, workspace: interface.span.Span, options: Options) Exception!usize {
    const bound = zstd.encodedSizeBound(input.len, options);
    if (output.len < bound) return error.CapacityException;
    var source = std.Io.Reader.fixed(input.bytes());
    var sink = std.Io.Writer.fixed(output.bytes());
    const aligned = try alignWorkspace(workspace);
    return zstd_seam.encodeStream(leafTag(options), &source, &sink, history.bytes(), aligned, options) catch |err| mapException(err);
}

pub fn decodeStream(input: interface.span.ConstSpan, output: interface.span.Span, history: interface.span.Span, options: Options) Exception!usize {
    var source = std.Io.Reader.fixed(input.bytes());
    var sink = std.Io.Writer.fixed(output.bytes());
    return zstd_seam.decodeStream(leafTag(options), &source, &sink, history.bytes(), options) catch |err| mapException(err);
}

fn mapException(err: anyerror) Exception {
    return switch (err) {
        error.CallException => error.CallException,
        error.UnsupportedException => error.UnsupportedException,
        error.InternalException => error.InternalException,
        error.ResourceException => error.ResourceException,
        error.CapacityException => error.CapacityException,
        error.DataException => error.DataException,
        error.IntegrityException => error.IntegrityException,
        error.IoException => error.IoException,
        else => error.DataException,
    };
}

fn alignWorkspace(workspace: interface.span.Span) Exception![]u32 {
    const base = @intFromPtr(workspace.ptr);
    const aligned = std.mem.alignForward(usize, base, @alignOf(u32));
    const gap = aligned - base;
    if (workspace.len < gap + @sizeOf(u32)) return error.CapacityException;
    const bytes = workspace.bytes()[gap..];
    const trimmed: []align(4) u8 = @alignCast(bytes[0 .. bytes.len - bytes.len % @sizeOf(u32)]);
    return std.mem.bytesAsSlice(u32, trimmed);
}
