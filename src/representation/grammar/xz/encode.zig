const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const wire = @import("wire.zig");
const Options = @import("options.zig").Options;

const Exception = exception_prim.Exception;

fn canonicalDictionarySize(dictionary_size: u32) u32 {
    return lzma2.dictionarySizeFromProperties(lzma2.propertiesFromDictionarySize(dictionary_size));
}

pub fn encodeWorkspaceSize(dictionary_size: u32) usize {
    return lzma2.encodeWorkspaceSize(canonicalDictionarySize(dictionary_size)) +|
        wire.workspace_headroom;
}

pub fn encodeWorkspaceSizeBt(dictionary_size: u32) usize {
    return lzma2.encodeWorkspaceSizeBt(canonicalDictionarySize(dictionary_size)) +|
        wire.workspace_headroom;
}

fn blockCount(input_len: usize, block_size: u32) usize {
    if (block_size == 0) return 1;
    const rounded = input_len +| @as(usize, block_size - 1);
    return @max(1, rounded / block_size);
}

pub fn blockRecordScratchSize(input_len: usize, block_size: u32) usize {
    return blockCount(input_len, block_size) *| @sizeOf(wire.Record);
}

pub fn encodeScratchSize(input_len: usize, options: Options) usize {
    const base = if (options.match_finder == .bt4)
        encodeWorkspaceSizeBt(options.dictionary_size)
    else
        encodeWorkspaceSize(options.dictionary_size);
    const records = blockRecordScratchSize(input_len, options.block_size);
    const filtered = if (options.filters != .none) input_len else 0;
    return base +| records +| filtered;
}

pub fn encodedSizeBound(input_len: usize, block_size: u32) usize {
    const base = lzma2.encodedSizeBound(input_len) +| 128;
    if (block_size == 0) return base;
    return base +| blockCount(input_len, block_size) *| 192;
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try encodeStream(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    var writer = std.Io.Writer.fixed(output);
    try encodeStream(input, &writer, scratch, options);
    return writer.end;
}

fn encodeStream(
    input: []const u8,
    writer: *std.Io.Writer,
    scratch: []u8,
    options: Options,
) Exception!void {
    if (options.block_size != 0 and options.block_size < 4096) return error.CallException;
    if (options.filters == .delta and
        (options.delta_distance < 1 or options.delta_distance > 256)) return error.CallException;
    const dictionary_props = lzma2.propertiesFromDictionarySize(options.dictionary_size);
    const dictionary_size = canonicalDictionarySize(options.dictionary_size);
    const lzma_scratch_size = if (options.match_finder == .bt4)
        lzma2.encodeWorkspaceSizeBt(dictionary_size)
    else
        lzma2.encodeWorkspaceSize(dictionary_size);
    const record_size = blockRecordScratchSize(input.len, options.block_size);
    const filter_size = if (options.filters != .none) input.len else 0;
    const staging = std.math.add(usize, record_size, filter_size) catch {
        return error.CapacityException;
    };
    const needed = std.math.add(usize, lzma_scratch_size, staging) catch {
        return error.CapacityException;
    };
    if (scratch.len < needed) return error.CapacityException;
    const lzma_scratch = scratch[0..lzma_scratch_size];
    const records = std.mem.bytesAsSlice(wire.Record, scratch[lzma_scratch_size..][0..record_size]);
    const filter_buffer: ?[]u8 = if (filter_size != 0)
        scratch[lzma_scratch_size + record_size ..][0..input.len]
    else
        null;
    if (filter_buffer) |buffer| @memcpy(buffer, input);
    const lzma_options: lzma2.Options = .{
        .dictionary_size = dictionary_size,
        .properties = lzma2.defaultProperties(dictionary_size),
        .max_work = std.math.maxInt(u64),
        .match_finder_depth = options.match_finder_depth,
        .lazy = options.lazy,
        .nice_len = options.nice_len,
        .match_finder = options.match_finder,
    };
    try wire.StreamHeader.write(writer, options.check);
    const chunk_count = records.len;
    var chunk_start: usize = 0;
    for (0..chunk_count) |chunk_index| {
        const chunk_end = if (options.block_size == 0)
            input.len
        else
            @min(input.len, chunk_start +| @as(usize, options.block_size));
        const plain = input[chunk_start..chunk_end];
        if (filter_buffer) |buffer| {
            try options.filters.applyEncode(options.delta_distance, buffer[chunk_start..chunk_end]);
        }
        const chunk = if (filter_buffer) |buffer| buffer[chunk_start..chunk_end] else plain;
        const header = try wire.BlockHeader.build(
            plain.len,
            dictionary_props,
            options.filters,
            options.delta_distance,
        );
        try io.writeBytes(writer, header.slice());
        var counter = measurement.Counter.init(writer);
        try lzma2.encodeToWriter(chunk, &counter.writer, lzma_scratch, lzma_options);
        const compressed = try measurement.measuredLength(&counter);
        const padding = wire.blockPadding(compressed);
        if (padding != 0) {
            const zeroes: [3]u8 = @splat(0);
            try io.writeBytes(writer, zeroes[0..padding]);
        }
        var digest = options.check.digest();
        digest.update(plain);
        try digest.write(writer);
        const checked = std.math.add(usize, compressed, options.check.size()) catch {
            return error.ResourceException;
        };
        const unpadded = std.math.add(usize, header.slice().len, checked) catch {
            return error.ResourceException;
        };
        records[chunk_index] = .{
            .unpadded_size = @intCast(unpadded),
            .uncompressed_size = @intCast(plain.len),
        };
        chunk_start = chunk_end;
    }
    const index_size = try wire.Index.write(writer, records);
    try wire.StreamFooter.write(writer, options.check, index_size);
}
