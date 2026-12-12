const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const lzma = @import("../lzma/onprem.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

pub const InPlaceResult = struct { produced: usize, consumed: usize };
pub const in_place_result = true;

pub fn workspaceSize(dictionary_size: u32) usize {
    return lzma.decodeWorkspaceSize(model.defaultProperties(dictionary_size)) + wire.max_unpacked;
}

pub fn inPlaceWorkspaceSize(dictionary_size: u32) usize {
    return lzma.decodeInPlaceWorkspaceSize(model.defaultProperties(dictionary_size)) + wire.max_unpacked;
}

const Outcome = struct { produced: usize, consumed: u64 };

fn decodeCore(
    comptime in_place: bool,
    reader: *std.Io.Reader,
    destination: if (in_place) []u8 else *std.Io.Writer,
    scratch: []u8,
    options: model.Options,
) Exception!Outcome {
    const properties = try model.canonicalProperties(options);
    const lzma_scratch_size = if (in_place)
        lzma.decodeInPlaceWorkspaceSize(properties)
    else
        lzma.decodeWorkspaceSize(properties);
    if (scratch.len < lzma_scratch_size + wire.max_unpacked) return error.CapacityException;
    const lzma_scratch = scratch[0..lzma_scratch_size];
    const staging = scratch[lzma_scratch_size..][0..wire.max_unpacked];
    const SliceDecoder = lzma.DecoderOf(true);
    var decoder = if (comptime in_place)
        try SliceDecoder.initPropertiesInPlace(properties, destination, lzma_scratch)
    else
        try SliceDecoder.initProperties(properties, lzma_scratch);
    if (comptime !in_place) decoder.setWriter(destination);

    var parser = wire.Parser{};
    var consumed: u64 = 0;
    while (try parser.next(reader)) |chunk| {
        const wire_length: u64 = @intCast(chunk.wireLength());
        const next_consumed = std.math.add(u64, consumed, wire_length) catch return error.ResourceException;
        const next_output = std.math.add(u64, decoder.decoded, chunk.unpacked) catch return error.ResourceException;
        if (model.exceedsWork(next_consumed, next_output, options)) return error.ResourceException;
        consumed = next_consumed;

        if (chunk.isCopy()) {
            if (chunk.kind == .copy_reset) decoder.resetDictionary();
            const payload = staging[0..@as(usize, chunk.unpacked)];
            try wire.readExact(reader, payload);
            if (comptime !in_place) try wire.writeBytes(destination, payload);
            for (payload) |byte| try decoder.feedByte(byte);
        } else {
            if (chunk.properties) |shape| {
                decoder.setProperties(.{
                    .lc = shape.lc,
                    .lp = shape.lp,
                    .pb = shape.pb,
                    .dictionary_size = properties.dictionary_size,
                });
            }
            if (chunk.kind != .lzma) {
                decoder.resetState();
                decoder.resetProbabilities();
            }
            if (chunk.kind == .lzma_dictionary) decoder.resetDictionary();
            const payload = staging[0..@as(usize, chunk.packed_size)];
            try wire.readExact(reader, payload);
            try decoder.resetReaderSlice(payload);
            try decoder.decodeToOutput(null, chunk.unpacked, false, false);
            if (decoder.range_coder.input.position != payload.len) return error.DataException;
        }
    }
    consumed = std.math.add(u64, consumed, 1) catch return error.ResourceException;
    const produced = std.math.cast(usize, decoder.decoded) orelse return error.ResourceException;
    return .{ .produced = produced, .consumed = consumed };
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: model.Options) Exception!usize {
    try model.checkWork(input.len, output.len, options);
    var reader = std.Io.Reader.fixed(input);
    var writer = std.Io.Writer.fixed(output);
    const outcome = try decodeCore(false, &reader, &writer, scratch, options);
    std.debug.assert(writer.end == outcome.produced);
    return outcome.produced;
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: model.Options) Exception!InPlaceResult {
    try model.checkWork(input.len, output.len, options);
    var reader = std.Io.Reader.fixed(input);
    const outcome = try decodeCore(true, &reader, output, scratch, options);
    return .{
        .produced = outcome.produced,
        .consumed = std.math.cast(usize, outcome.consumed) orelse return error.ResourceException,
    };
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: model.Options) Exception!void {
    try model.checkWork(input.len, 0, options);
    var reader = std.Io.Reader.fixed(input);
    _ = try decodeCore(false, &reader, writer, scratch, options);
}

pub fn decodeStream(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: model.Options) Exception!void {
    _ = try decodeCore(false, reader, writer, scratch, options);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: model.Options) Exception!usize {
    _ = scratch;
    return wire.decodedSize(input, options.max_work);
}

fn appendChunk(
    writer: *std.Io.Writer,
    input: []const u8,
    properties: lzma.Properties,
    encode_scratch: []u8,
    reset: bool,
) !void {
    var payload: [wire.max_packed]u8 = undefined;
    const packed_size = try lzma.encode(input, &payload, encode_scratch, .{
        .properties = properties,
        .unpack_size = input.len,
    });
    try wire.writeChunkHeader(writer, .{
        .kind = if (reset) .lzma_dictionary else .lzma,
        .unpacked = @intCast(input.len),
        .packed_size = @intCast(packed_size),
        .properties = if (reset) model.shapeOf(properties) else null,
    });
    try wire.writeBytes(writer, payload[0..packed_size]);
}
