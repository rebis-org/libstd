const std = @import("std");

const one_shot = @import("decode.zig");
const encoder = @import("encode.zig");
const errors = @import("errors.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const streaming = @import("stream.zig");
const table = @import("table.zig");

pub const decode_workspace_size = oneShotDecodeWorkspaceSize;
pub const decode = one_shot.decode;
pub const requiredSize = encoder.countedSize;
pub const encode = encoder.encode;
pub const encodeWorkspaceSize = encoder.workspaceSize;
pub const encode_workspace_size = encoder.workspace_size;
pub const DecodeError = errors.DecodeError;
pub const EncodeError = errors.EncodeError;
pub const Options = options_mod.Options;
pub const window_size_large_max = spec.window_size_large_max;
pub const window_size_max = spec.window_size_max;
pub const window_size_min = spec.window_size_min;
pub const IncRunResult = streaming.IncRunResult;
pub const Incremental = streaming.Incremental;
pub const incrementalInit = streaming.init;
pub const incrementalWorkspaceSize = streaming.workspaceSize;
pub const oneShotDecodeWorkspaceSize = table.Scratch.storage_reserve;

pub fn encodedSizeBound(input_len: usize) usize {
    return input_len +| (input_len >> 1) +| 1024;
}

pub fn incrementalDecodeWorkspaceSize(options: Options) usize {
    return streaming.workspaceSize(options);
}

pub const decodeWorkspaceSize = incrementalDecodeWorkspaceSize;

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) DecodeError!usize {
    return decode(input, output, scratch, options);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) DecodeError!usize {
    var incremental = try incrementalInit(scratch, options);
    var fed: usize = 0;
    var staging: [1 << 16]u8 = undefined;
    while (true) {
        const result = try incremental.run(input[fed..], &staging, true);
        fed += result.consumed;
        if (result.status == .done) return incremental.produced;
    }
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) DecodeError!void {
    var incremental = try incrementalInit(scratch, options);
    var fed: usize = 0;
    var staging: [1 << 16]u8 = undefined;
    while (true) {
        const result = try incremental.run(input[fed..], &staging, true);
        fed += result.consumed;
        if (result.produced > 0) writer.writeAll(staging[0..result.produced]) catch return error.IoException;
        if (result.status == .done) return;
    }
}
