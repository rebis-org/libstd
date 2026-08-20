const std = @import("std");

const measurement = @import("../../../common/primitive/measurement.zig");
const raw = @import("../lzma/liblzma.zig");
const model = @import("model.zig");
const onprem = @import("onprem.zig");

const Exception = raw.Exception;
const c = raw.c;
pub const InPlaceResult = onprem.InPlaceResult;
pub const Options = onprem.Options;
pub const encodedSizeBound = onprem.encodedSizeBound;

pub const in_place_result = true;

fn noWorkspace(_: u32) usize {
    return 0;
}

pub const decodeWorkspaceSize = noWorkspace;
pub const decodeInPlaceWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSizeBt = noWorkspace;

const Filters = struct {
    options: c.lzma_options_lzma,
    array: [2]c.lzma_filter,

    fn open(self: *Filters, leaf: Options, comptime encoder: bool) Exception!void {
        const properties = try model.canonicalProperties(leaf);
        try raw.validateProperties(properties.lc, properties.lp, properties.pb, properties.dictionary_size);
        self.options = std.mem.zeroes(c.lzma_options_lzma);
        if (encoder) try raw.preset(&self.options);
        self.options.dict_size = properties.dictionary_size;
        self.options.lc = properties.lc;
        self.options.lp = properties.lp;
        self.options.pb = properties.pb;
        if (encoder) {
            self.options.mf = raw.matchFinder(leaf.match_finder);
            self.options.mode = if (leaf.match_finder == .bt4) c.LZMA_MODE_NORMAL else c.LZMA_MODE_FAST;
            self.options.nice_len = raw.clampedNiceLength(leaf.nice_len);
            self.options.depth = leaf.match_finder_depth;
        }
        self.array = .{
            .{ .id = c.LZMA_FILTER_LZMA2, .options = @ptrCast(&self.options) },
            .{ .id = c.LZMA_VLI_UNKNOWN, .options = null },
        };
    }
};

const Decoded = struct { produced: usize, consumed: usize };

fn decodeOnce(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!Decoded {
    if (input.len == 0) return error.DataException;
    if (input.len > options.max_work) return error.ResourceException;
    var filters: Filters = undefined;
    try filters.open(options, false);
    var stream = try raw.Stream.decoder(&filters.array);
    defer stream.deinit();
    const produced = try stream.decodeSlice(input, writer, null, false, options.max_work);
    return .{ .produced = produced, .consumed = stream.consumedInput(input.len) };
}

pub fn decode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    try requireWork(input.len, output.len, options);
    var fixed = std.Io.Writer.fixed(output);
    return (try decodeOnce(input, &fixed, options)).produced;
}

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!InPlaceResult {
    _ = scratch;
    try requireWork(input.len, output.len, options);
    var fixed = std.Io.Writer.fixed(output);
    const result = try decodeOnce(input, &fixed, options);
    return .{ .produced = result.produced, .consumed = result.consumed };
}

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    try requireWork(input.len, 0, options);
    _ = try decodeOnce(input, writer, options);
}

pub fn decodeStream(reader: *std.Io.Reader, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    var filters: Filters = undefined;
    try filters.open(options, false);
    var stream = try raw.Stream.decoder(&filters.array);
    defer stream.deinit();
    _ = try stream.decodeReader(reader, writer, options.max_work);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    var counter = measurement.Counter.init(null);
    var source = std.Io.Reader.fixed(input);
    try decodeStream(&source, &counter.writer, scratch, options);
    return measurement.measuredLength(&counter);
}

fn encodeOnce(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!usize {
    if (input.len > options.max_work) return error.ResourceException;
    var filters: Filters = undefined;
    try filters.open(options, true);
    var stream = try raw.Stream.encoder(&filters.array);
    defer stream.deinit();
    return stream.encodeSlice(input, writer, options.max_work);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var counter = measurement.Counter.init(null);
    _ = try encodeOnce(input, &counter.writer, options);
    return measurement.measuredLength(&counter);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var fixed = std.Io.Writer.fixed(output);
    _ = try encodeOnce(input, &fixed, options);
    return fixed.end;
}

pub fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    _ = try encodeOnce(input, writer, options);
}

fn requireWork(input_len: usize, output_len: usize, options: Options) Exception!void {
    const input: u64 = @intCast(input_len);
    const output: u64 = @intCast(output_len);
    const work = std.math.add(u64, input, output) catch return error.ResourceException;
    if (work > options.max_work) return error.ResourceException;
}
