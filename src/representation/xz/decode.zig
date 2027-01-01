const std = @import("std");

const checksum = @import("substrate").primitive.checksum;
const exception_prim = @import("substrate").primitive.exception;
const lane_driver = @import("substrate").lanes;

const lzma = @import("../lzma/onprem.zig");
const lzma2 = @import("../lzma2/onprem.zig");
const lzma2_seam = @import("../lzma2/seam.zig");
const wire = @import("wire.zig");

pub fn decodeWorkspaceSize(dictionary_size: u32) usize {
    return lzma2.decodeWorkspaceSize(dictionary_size) +| wire.workspace_headroom;
}

pub fn decodeInPlaceWorkspaceSize(dictionary_size: u32) usize {
    return lzma2.decodeInPlaceWorkspaceSize(dictionary_size) +| wire.workspace_headroom;
}

fn optionsFor(dictionary_size: u32) lzma2.Options {
    return .{
        .dictionary_size = dictionary_size,
        .properties = lzma2.defaultProperties(dictionary_size),
        .max_work = std.math.maxInt(u64),
    };
}

fn blockWorkspace(input: []const u8, provider: lzma2_seam.Provider, in_place: bool) ?usize {
    var blocks = wire.Blocks.init(input);
    var greatest: usize = 0;
    var seen = false;
    while (blocks.next() catch return null) |block| {
        const dictionary = lzma2.dictionarySizeFromProperties(block.header.filters.lzma2Props());
        if (dictionary < lzma.dictionary_min or dictionary > lzma.dictionary_max) return null;
        const decoded = std.math.cast(usize, block.record.uncompressed_size) orelse return null;
        const options = optionsFor(dictionary);
        const needed = if (in_place)
            lzma2_seam.decodeInPlaceWorkspaceSize(provider, decoded, options)
        else
            lzma2_seam.decodeStreamWorkspaceSize(provider, decoded, options);
        greatest = @max(greatest, needed);
        seen = true;
    }
    return if (seen) greatest else null;
}

pub fn workspaceSizeForProvider(provider: lzma2_seam.Provider, dictionary_size: u32, in_place: bool) usize {
    const options = optionsFor(dictionary_size);
    const needed = if (in_place)
        lzma2_seam.decodeInPlaceWorkspaceSize(provider, null, options)
    else
        lzma2_seam.decodeStreamWorkspaceSize(provider, null, options);
    return needed +| wire.workspace_headroom;
}

pub fn workspaceSizeForInput(input: []const u8, provider: lzma2_seam.Provider, dictionary_size: u32, in_place: bool) usize {
    const scanned_dict = streamMaxDictionary(input) catch dictionary_size;
    const dictionary = @max(dictionary_size, scanned_dict);
    const exact = blockWorkspace(input, provider, in_place) orelse
        workspaceSizeForProvider(provider, dictionary, in_place);
    return exact +| wire.workspace_headroom;
}

pub fn workspaceSize(dictionary_size: u32, lane_count: u8) usize {
    return decodeWorkspaceSize(dictionary_size) *| @as(usize, lane_count);
}

pub fn streamMaxDictionary(input: []const u8) exception_prim.Exception!u32 {
    if (input.len == 0) return error.DataException;
    var offset: usize = 0;
    var maximum: u32 = 0;
    while (offset < input.len) {
        const stream = try wire.Stream.init(input, offset);
        maximum = @max(maximum, stream.max_dictionary);
        if (stream.next_stream_offset <= offset) break;
        offset = stream.next_stream_offset;
    }
    return maximum;
}

pub const Sink = struct {
    buffer: []u8,
    offset: usize = 0,
    in_place: bool,

    pub fn block(self: *Sink, length: usize) exception_prim.Exception![]u8 {
        if (length > self.buffer.len - self.offset) return error.CapacityException;
        return self.buffer[self.offset..][0..length];
    }

    pub fn commit(self: *Sink, length: usize) void {
        self.offset += length;
    }
};

pub fn decodeBlock(
    block: wire.Block,
    output: []u8,
    scratch: []u8,
    in_place: bool,
    provider: checksum.Provider,
) exception_prim.Exception!void {
    const dictionary_size = lzma2.dictionarySizeFromProperties(block.header.filters.lzma2Props());
    if (dictionary_size < lzma.dictionary_min or dictionary_size > lzma.dictionary_max)
        return error.UnsupportedException;
    const options = optionsFor(dictionary_size);
    const needed = if (in_place)
        lzma2_seam.decodeInPlaceWorkspaceSize(provider, output.len, options)
    else
        lzma2_seam.decodeStreamWorkspaceSize(provider, output.len, options);
    if (scratch.len < needed) return error.CapacityException;
    if (in_place) {
        const result = try lzma2_seam.decodeInPlace(
            provider,
            block.data,
            output,
            scratch[0..needed],
            options,
        );
        if (result.produced != output.len or result.consumed != block.data.len)
            return error.IntegrityException;
    } else {
        var reader = std.Io.Reader.fixed(block.data);
        var writer = std.Io.Writer.fixed(output);
        try lzma2_seam.decodeStream(provider, &reader, &writer, scratch[0..needed], options);
        if (writer.end != output.len or reader.seek != block.data.len)
            return error.IntegrityException;
    }
    block.header.filters.decode(output);
    var digest = block.check.digest();
    digest.update(output);
    try digest.verify(block.check_bytes);
}

pub fn decodeStreams(
    input: []const u8,
    sink: *Sink,
    scratch: []u8,
    provider: checksum.Provider,
) exception_prim.Exception!void {
    if (input.len == 0) return error.DataException;
    var blocks = wire.Blocks.init(input);
    while (try blocks.next()) |block| {
        const length = std.math.cast(usize, block.record.uncompressed_size) orelse
            return error.ResourceException;
        const target = try sink.block(length);
        try decodeBlock(block, target, scratch, sink.in_place, provider);
        sink.commit(length);
    }
}

pub fn decode(
    input: []const u8,
    output: []u8,
    scratch: []u8,
    provider: checksum.Provider,
) exception_prim.Exception!usize {
    var sink: Sink = .{ .buffer = output, .in_place = false };
    try decodeStreams(input, &sink, scratch, provider);
    return sink.offset;
}

pub fn decodeInPlace(
    input: []const u8,
    output: []u8,
    scratch: []u8,
    provider: checksum.Provider,
) exception_prim.Exception!usize {
    var sink: Sink = .{ .buffer = output, .in_place = true };
    try decodeStreams(input, &sink, scratch, provider);
    return sink.offset;
}

const BlockSource = struct {
    pub const Exception = exception_prim.Exception;

    stream: wire.Stream,
    output: []u8,
    provider: checksum.Provider,
    written: usize = 0,
    pending: [lane_driver.max_lanes]wire.Block = undefined,

    fn slotOf(ordinal: u32) usize {
        return @intCast(ordinal % @as(u32, lane_driver.max_lanes));
    }

    pub fn nextUnit(self: *BlockSource, ordinal: u32, staging: []u8) Exception!?lane_driver.Unit {
        _ = staging;
        const block = try self.stream.next() orelse return null;
        const size = std.math.cast(usize, block.record.uncompressed_size) orelse
            return error.ResourceException;
        if (size > self.output.len - self.written) return error.CapacityException;
        const target = self.output[self.written..][0..size];
        self.written += size;
        self.pending[slotOf(ordinal)] = block;
        return .{
            .ordinal = ordinal,
            .input = block.data,
            .output = target,
            .decoded_size = block.record.uncompressed_size,
        };
    }

    pub fn decode(self: *BlockSource, unit: lane_driver.Unit, scratch: []u8) Exception!usize {
        const block = self.pending[slotOf(unit.ordinal)];
        try decodeBlock(block, unit.output, scratch, false, self.provider);
        return unit.output.len;
    }
};

pub fn decodeLanes(
    input: []const u8,
    output: []u8,
    workspace: []u8,
    lane_options: lane_driver.Options,
    provider: checksum.Provider,
) exception_prim.Exception!usize {
    if (lane_options.lanes == 0 or lane_options.lanes > lane_driver.max_lanes)
        return error.CallException;
    const stream = try wire.Stream.init(input, 0);
    if (stream.next_stream_offset != input.len) return decode(input, output, workspace, provider);
    if (stream.max_dictionary != 0 and
        (stream.max_dictionary < lzma.dictionary_min or
            stream.max_dictionary > lzma.dictionary_max))
        return error.UnsupportedException;
    const per_lane = if (stream.max_dictionary == 0)
        0
    else
        workspaceSizeForInput(input, provider, stream.max_dictionary, false);
    const lane_bytes = std.math.mul(usize, per_lane, @as(usize, lane_options.lanes)) catch {
        return error.CapacityException;
    };
    if (workspace.len < lane_bytes) return error.CapacityException;
    var buffers: [lane_driver.max_lanes]lane_driver.Lane = @splat(.{});
    for (0..@as(usize, lane_options.lanes)) |index| {
        buffers[index].scratch = workspace[index * per_lane ..][0..per_lane];
    }

    const source: BlockSource = .{
        .stream = stream,
        .output = output,
        .provider = provider,
    };
    var decoder = try lane_driver.Decoder(BlockSource).init(source, lane_options, buffers);
    var total: usize = 0;
    while (try decoder.next()) |unit| {
        total = std.math.add(usize, total, unit.output.len) catch return error.ResourceException;
    }
    return total;
}
