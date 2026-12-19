const std = @import("std");

const lane_driver = @import("../../../common/lanes.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception = @import("../../../common/primitive/exception.zig");
const zstd = @import("../../leaf/zstd/onprem.zig");
const frame = @import("frame.zig");
const lanes = @import("lanes.zig");
const table = @import("table.zig");
const wire = @import("wire.zig");

const Exception = exception.Exception;
pub const frame_size_max: u32 = zstd.encoder_frame_size_max;
pub const frame_size_min: u32 = zstd.window_size_min;
pub const FrameInfo = table.Info;
pub const Record = table.Record;
pub const Span = table.Span;

pub const frame_size_default: u32 = 1 << 20;

pub const Tuning = struct {
    window_size: u32 = 1 << 20,
    hash_bits: u5 = 17,
    max_chain: u32 = 32,
    nice_len: u32 = 64,
    search_window: u32 = 8,
    lazy: bool = false,
    skip_interior_insert: bool = false,
    double_hash: bool = true,
    row_match: bool = false,
    strategy: u32 = 0,
    entropy: u32 = 0,
    provider: checksum.Provider = checksum.default_provider,
};

pub const Options = struct {
    frame_size: u32 = frame_size_default,
    tuning: Tuning = .{},
};

pub fn frameOptions(options: Options) zstd.Options {
    const tuning = options.tuning;
    return .{
        .window_size = @max(tuning.window_size, zstd.window_size_min),
        .hash_bits = tuning.hash_bits,
        .max_chain = tuning.max_chain,
        .nice_len = tuning.nice_len,
        .search_window = tuning.search_window,
        .lazy = tuning.lazy,
        .skip_interior_insert = tuning.skip_interior_insert,
        .double_hash = tuning.double_hash,
        .row_match = tuning.row_match,
        .strategy = tuning.strategy,
        .entropy = tuning.entropy,
        .provider = tuning.provider,
    };
}

pub fn frameCountFor(input_len: usize, options: Options) usize {
    const frame_size = @max(options.frame_size, frame_size_min);
    return if (input_len == 0) 1 else (input_len - 1) / frame_size + 1;
}

pub fn encodedSizeBound(input_len: usize, options: Options) usize {
    var bound_options = frameOptions(options);
    bound_options.window_size = @min(bound_options.window_size, @max(options.frame_size, frame_size_min));
    return zstd.encodedSizeBound(input_len, bound_options) +|
        wire.tableSize(frameCountFor(input_len, options), true);
}

pub fn historySize(options: Options) usize {
    return @as(usize, frameOptions(options).window_size) +| zstd.block_size_max;
}

pub fn workspaceSize(options: Options, lane_count: u8) usize {
    return historySize(options) *| @as(usize, lane_count);
}

pub fn inspect(input: []const u8) Exception!FrameInfo {
    const parsed = try table.Table.parse(input);
    return parsed.info();
}

pub fn decode(input: []const u8, output: *std.Io.Writer, history: []u8, options: Options) Exception!usize {
    const parsed = try table.Table.parse(input);
    const frame_options = frameOptions(options);
    var cursor = parsed.cursor();
    var total: usize = 0;
    while (try cursor.next()) |span| {
        const produced = try frame.decode(
            input[span.offset..][0..span.compressed_size],
            span.decompressed_size,
            span.checksum,
            output,
            history,
            frame_options,
        );
        total = std.math.add(usize, total, produced) catch return error.ResourceException;
    }
    return total;
}

pub fn decodedSize(input: []const u8, history: []u8, options: Options) Exception!usize {
    var buffer: [0]u8 = .{};
    var sink = std.Io.Writer.Discarding.init(&buffer);
    return decode(input, &sink.writer, history, options);
}

pub fn decodeLanes(
    input: []const u8,
    output: []u8,
    workspace: []u8,
    options: Options,
    lane_options: lane_driver.Options,
) Exception!usize {
    return lanes.decode(input, output, workspace, historySize(options), frameOptions(options), lane_options);
}

fn validateEncode(options: Options, frame_options: zstd.Options) Exception!void {
    if (options.frame_size < frame_size_min or options.frame_size > frame_size_max) {
        return error.CallException;
    }
    if (options.tuning.window_size < zstd.window_size_min or options.tuning.window_size > zstd.window_size_max) {
        return error.CallException;
    }
    try zstd.validateEncode(frame_options);
}

pub fn encodeToWriter(
    input: []const u8,
    output: *std.Io.Writer,
    history: []u8,
    workspace: []u32,
    records: []Record,
    options: Options,
) Exception!void {
    const frame_options = frameOptions(options);
    try validateEncode(options, frame_options);
    const frame_count = frameCountFor(input.len, options);
    if (frame_count > std.math.maxInt(u32)) return error.ResourceException;
    if (wire.tableField(frame_count, true) > std.math.maxInt(u32)) return error.ResourceException;
    if (records.len < frame_count) return error.CapacityException;
    if (history.len < historySize(options)) return error.CapacityException;
    if (workspace.len < zstd.encodePlanForDictionaryLen(0, options.frame_size, frame_options).workspace_u32_count) {
        return error.CapacityException;
    }
    var count: usize = 0;
    var offset: usize = 0;
    while (offset < input.len or (input.len == 0 and count == 0)) {
        const chunk_len = if (input.len == 0) 0 else @min(input.len - offset, options.frame_size);
        const chunk = input[offset..][0..chunk_len];
        const written = zstd.encodeFrame(output, chunk, workspace, frame_options, 0) catch |err| switch (err) {
            error.DataException => return error.CallException,
            else => |other| return other,
        };
        records[count] = .{
            .compressed_size = std.math.cast(u32, written) orelse return error.ResourceException,
            .decompressed_size = std.math.cast(u32, chunk_len) orelse return error.ResourceException,
        };
        count += 1;
        offset += chunk_len;
        if (input.len == 0) break;
    }
    std.debug.assert(count == frame_count);
    const count_u32 = std.math.cast(u32, count) orelse return error.ResourceException;
    const table_len = std.math.cast(u32, wire.tableField(count, true)) orelse return error.ResourceException;
    output.writeInt(u32, wire.seek_table_magic, .little) catch return error.IoException;
    output.writeInt(u32, table_len, .little) catch return error.IoException;
    var checksum_offset: usize = 0;
    for (records[0..count]) |record| {
        output.writeInt(u32, record.compressed_size, .little) catch return error.IoException;
        output.writeInt(u32, record.decompressed_size, .little) catch return error.IoException;
        const chunk_len = if (input.len == 0) 0 else @min(input.len - checksum_offset, options.frame_size);
        const checksum_value: u32 = @truncate(checksum.xxh64With(frame_options.provider, input[checksum_offset..][0..chunk_len]));
        output.writeInt(u32, checksum_value, .little) catch return error.IoException;
        checksum_offset += chunk_len;
    }
    output.writeInt(u32, count_u32, .little) catch return error.IoException;
    output.writeByte(wire.descriptor_checksum) catch return error.IoException;
    output.writeInt(u32, wire.seekable_magic, .little) catch return error.IoException;
}

pub fn encode(
    input: []const u8,
    output: []u8,
    history: []u8,
    workspace: []u32,
    records: []Record,
    options: Options,
) Exception!usize {
    var writer = std.Io.Writer.fixed(output);
    try encodeToWriter(input, &writer, history, workspace, records, options);
    return writer.end;
}
