const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const lzma_model = @import("../lzma/model.zig");
const lzma = @import("../lzma/onprem.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

pub fn workspaceSize(dictionary_size: u32) usize {
    return workspaceSizeFor(dictionary_size, .hash_chain);
}

pub fn workspaceSizeBt(dictionary_size: u32) usize {
    return workspaceSizeFor(dictionary_size, .bt4);
}

fn workspaceSizeFor(dictionary_size: u32, match_finder: lzma.MatchFinder) usize {
    const properties = model.widestProperties(dictionary_size);
    var plan = io.WorkspacePlan.init(null);
    carveWorkspace(&plan, properties) catch return 0;
    return 2 * encoderScratchSize(properties, match_finder) + plan.cursor + 2 * @alignOf(u16);
}

const WorkspaceCarve = struct {
    model_snapshot: []u16,
    pack_buffer: []u8,
};

fn carveWorkspace(arena: anytype, properties: lzma.Properties) Exception!lzma_model.Carved(@TypeOf(arena), WorkspaceCarve) {
    const model_snapshot = try arena.take(u16, lzma.modelProbCount(properties));
    const pack_buffer = try arena.take(u8, 4 * wire.max_packed);
    if (comptime @TypeOf(arena) == *io.Workspace) {
        return .{ .model_snapshot = model_snapshot, .pack_buffer = pack_buffer };
    } else {
        lzma_model.markUsed(.{ model_snapshot, pack_buffer });
        return;
    }
}

fn encoderScratchSize(properties: lzma.Properties, match_finder: lzma.MatchFinder) usize {
    return if (match_finder == .bt4)
        lzma.encodeWorkspaceSizeBt(properties)
    else
        lzma.encodeWorkspaceSize(properties);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: model.Options) Exception!usize {
    var writer = std.Io.Writer.fixed(output);
    try encodeCore(input, &writer, scratch, options);
    return writer.end;
}

pub fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: model.Options) Exception!void {
    try encodeCore(input, writer, scratch, options);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: model.Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    try encodeCore(input, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

fn encodeCore(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: model.Options) Exception!void {
    if (input.len > options.max_work) return error.ResourceException;
    const properties = try model.canonicalProperties(options);
    const encoder_scratch_size = encoderScratchSize(properties, options.match_finder);
    if (scratch.len < 2 * encoder_scratch_size) return error.CapacityException;
    const encoder_scratch = scratch[0..encoder_scratch_size];
    const estimate_scratch = scratch[encoder_scratch_size..][0..encoder_scratch_size];
    const remainder = scratch[2 * encoder_scratch_size ..];
    var workspace = try io.Workspace.init(remainder.ptr, remainder.len);
    const carved = try carveWorkspace(&workspace, properties);

    var encoder = try lzma.Encoder.init(properties, writer, encoder_scratch, .{
        .properties = properties,
        .unpack_size = null,
        .marker_required = false,
        .max_work = options.max_work,
        .match_finder_depth = options.match_finder_depth,
        .lazy = options.lazy,
        .nice_len = options.nice_len,
        .match_finder = options.match_finder,
    });

    var offset: usize = 0;
    var is_first_chunk = true;
    var props_sent = false;
    var last_fitting_len: usize = model.chunk_max_unpacked;
    while (offset < input.len) {
        var chunk_len = @min(last_fitting_len, input.len - offset);
        var compressible = isChunkCompressible(input[offset..][0..chunk_len], estimate_scratch, properties, options);
        while (!compressible and chunk_len >= model.chunk_min_unpacked) {
            chunk_len >>= 1;
            compressible = isChunkCompressible(input[offset..][0..chunk_len], estimate_scratch, properties, options);
        }
        if (compressible) last_fitting_len = chunk_len;
        const chunk = input[offset..][0..chunk_len];

        if (compressible) {
            var pack_writer = std.Io.Writer.fixed(carved.pack_buffer);
            const snap_state = encoder.state;
            const snap_reps = encoder.reps;
            encoder.snapshotModel(carved.model_snapshot);
            encoder.setRangeEncoder(lzma.RangeEncoder.init(&pack_writer));
            const send_props = !props_sent;
            if (send_props and !is_first_chunk) encoder.resetModelKeepDictionary();

            try encoder.encodeInput(chunk, false);
            const packed_size = pack_writer.end;
            if (packed_size <= wire.max_packed) {
                const kind: wire.Kind = if (is_first_chunk)
                    .lzma_dictionary
                else if (send_props)
                    .lzma_properties
                else
                    .lzma;
                try wire.writeChunkHeader(writer, .{
                    .kind = kind,
                    .unpacked = @intCast(chunk.len),
                    .packed_size = @intCast(packed_size),
                    .properties = if (send_props) model.shapeOf(properties) else null,
                });
                try wire.writeBytes(writer, carved.pack_buffer[0..packed_size]);
                props_sent = true;
            } else {
                encoder.restoreModel(carved.model_snapshot);
                encoder.state = snap_state;
                encoder.reps = snap_reps;
                try writeCopyChunk(writer, chunk, is_first_chunk);
            }
        } else {
            try writeCopyChunk(writer, chunk, is_first_chunk);
            for (chunk) |byte| encoder.putByte(byte);
        }
        is_first_chunk = false;
        offset += chunk_len;
    }
    try wire.writeEnd(writer);
}

fn isChunkCompressible(chunk: []const u8, estimate_scratch: []u8, properties: lzma.Properties, options: model.Options) bool {
    if (chunk.len == 0) return false;
    const limit = @min(wire.max_packed, chunk.len - 1);
    const estimate = lzma.estimatedSizeCapped(chunk, estimate_scratch, .{
        .properties = properties,
        .unpack_size = chunk.len,
        .marker_required = false,
        .max_work = options.max_work,
        .match_finder_depth = 4,
        .lazy = false,
        .nice_len = 32,
        .match_finder = .hash_chain,
    }, limit) catch return false;
    return estimate <= limit;
}

fn writeCopyChunk(writer: *std.Io.Writer, chunk: []const u8, reset_dictionary: bool) Exception!void {
    var copy_offset: usize = 0;
    while (copy_offset < chunk.len) {
        const batch_len = @min(chunk.len - copy_offset, wire.max_packed);
        const kind: wire.Kind = if (reset_dictionary and copy_offset == 0) .copy_reset else .copy;
        try wire.writeChunkHeader(writer, .{
            .kind = kind,
            .unpacked = @intCast(batch_len),
            .packed_size = @intCast(batch_len),
        });
        try wire.writeBytes(writer, chunk[copy_offset..][0..batch_len]);
        copy_offset += batch_len;
    }
}
