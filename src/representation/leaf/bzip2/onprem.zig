const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const decode_mod = @import("decode.zig");
const encode_mod = @import("encode.zig");
const options_mod = @import("options.zig");
const spec = @import("spec.zig");
const workspace = @import("workspace.zig");

const Exception = exception_prim.Exception;
pub const Options = options_mod.Options;
pub const block_size_default = spec.block_size_default;
pub const block_size_max = spec.block_size_max;
pub const block_size_min = spec.block_size_min;

pub fn decodeWorkspaceSize(max_block: u32) usize {
    return workspace.decodeSize(max_block);
}

pub fn decodeWorkspaceSizeFor(input: []const u8) Exception!usize {
    const first = try spec.parseHeader(input);
    var max_block = first.max_block;
    var from: usize = 4;
    while (std.mem.findPos(u8, input, from, "BZh")) |found| {
        const digit_at = found + 3;
        if (digit_at < input.len) {
            const digit = input[digit_at];
            if (digit >= '1' and digit <= '9') max_block = @max(max_block, spec.maxBlockForDigit(digit - '0'));
        }
        from = found + 1;
    }
    return decodeWorkspaceSize(max_block);
}

pub fn encodeWorkspaceSize(max_block: u32) usize {
    return workspace.encodeSize(max_block);
}

pub fn encodedSizeBound(input_len: usize) usize {
    return spec.encodedSizeBound(input_len);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try decode_mod.stream(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    var fixed = std.Io.Writer.fixed(output);
    decode_mod.stream(input, &fixed, scratch, options) catch |failure| {
        return if (failure == error.IoException) error.CapacityException else failure;
    };
    return fixed.end;
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return decode(input, output, scratch, options);
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    try decode_mod.stream(input, writer, scratch, options);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try encode_mod.stream(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    var fixed = std.Io.Writer.fixed(output);
    encode_mod.stream(input, &fixed, scratch, options) catch |failure| {
        return if (failure == error.IoException) error.CapacityException else failure;
    };
    return fixed.end;
}
