const std = @import("std");

const transform = @import("../transform.zig");
const zstd = @import("../zstd/onprem.zig");
pub const Options = @import("options.zig").Options;

fn sampleCount(input_len: usize, options: Options) transform.Exception!usize {
    const sample_size = std.math.cast(usize, options.sample_size) orelse return error.CallException;
    if (sample_size == 0) return error.CallException;
    if (input_len % sample_size != 0) return error.CallException;
    return input_len / sample_size;
}

fn capacity(input_len: usize, options: Options) transform.Exception!usize {
    const base = std.math.add(usize, input_len, zstd.dictionary_header_size) catch return error.ResourceException;
    const wanted = options.dictionary_size orelse return base;
    const narrow = std.math.cast(usize, wanted) orelse return error.CallException;
    if (narrow < zstd.dictionary_header_size + 8) return error.CallException;
    return @min(base, narrow);
}

fn scratchLayout(input_len: usize, options: Options) transform.Exception!struct { slice_bytes: usize, train: usize, total: usize } {
    const count = try sampleCount(input_len, options);
    const slice_bytes = std.mem.alignForward(usize, count * @sizeOf([]const u8), @alignOf(u8));
    const train = zstd.trainWorkspaceSize();
    return .{ .slice_bytes = slice_bytes, .train = train, .total = std.math.add(usize, slice_bytes, train) catch return error.ResourceException };
}

fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    const count = try sampleCount(input.len, options);
    if (count == 0 or count > (1 << 20)) return error.CallException;
    const layout = try scratchLayout(input.len, options);
    if (scratch.len < layout.total) return error.CapacityException;
    if (@intFromPtr(scratch.ptr) % @alignOf([]const u8) != 0) return error.CapacityException;
    const sample_size = std.math.cast(usize, options.sample_size) orelse return error.CallException;
    const samples_ptr: [*][]const u8 = @ptrCast(@alignCast(scratch.ptr));
    const samples = samples_ptr[0..count];
    for (0..count) |index| samples[index] = input[index * sample_size ..][0..sample_size];
    const capacity_value = try capacity(input.len, options);
    if (output.len < capacity_value) return error.CapacityException;
    return zstd.trainDictionary(samples, capacity_value, output, scratch[layout.slice_bytes..][0..layout.train], options.provider);
}

fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ scratch, options };
    const content = try zstd.dictionaryContent(input);
    if (output.len < content.len) return error.CapacityException;
    @memcpy(output[0..content.len], content);
    return content.len;
}

fn decodedSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = .{ scratch, options };
    return (try zstd.dictionaryContent(input)).len;
}

fn requiredSize(input: []const u8, scratch: []u8, options: Options) transform.Exception!usize {
    _ = scratch;
    _ = try sampleCount(input.len, options);
    return capacity(input.len, options);
}

fn encodedSizeBound(input_len: usize, options: Options) usize {
    const base = std.math.add(usize, input_len, zstd.dictionary_header_size) catch return std.math.maxInt(usize);
    const wanted = options.dictionary_size orelse return base;
    return @min(base, std.math.cast(usize, wanted) orelse base);
}

fn encodeWorkspaceSize(options: Options) usize {
    _ = options;
    return 0;
}

fn encodeWorkspaceSizeFor(input_len: usize, options: Options) usize {
    return (scratchLayout(input_len, options) catch return 0).total;
}

fn decodeWorkspaceSize(options: Options) usize {
    _ = options;
    return 0;
}

pub const specification: transform.CodecSpec(Options) = .{
    .Options = Options,
    .name = "zdict",
    .encode = encode,
    .required_size = requiredSize,
    .encoded_size_bound = encodedSizeBound,
    .decode = decode,
    .decoded_size = decodedSize,
    .decode_workspace_size = decodeWorkspaceSize,
    .encode_workspace_size = encodeWorkspaceSize,
    .encode_workspace_size_for = encodeWorkspaceSizeFor,
};
