const std = @import("std");

const measurement = @import("../../../common/primitive/measurement.zig");
const raw = @import("liblzma.zig");
const onprem = @import("onprem.zig");

const Exception = raw.Exception;
const c = raw.c;
pub const Options = onprem.Options;
pub const encodedSizeBound = onprem.encodedSizeBound;

fn checkDecodeShape(options: Options) Exception!void {
    if (!options.marker_required and options.unpack_size == null) return error.UnsupportedException;
}

fn baseOptions(properties: onprem.Properties) Exception!c.lzma_options_lzma {
    try properties.validate();
    var options: c.lzma_options_lzma = std.mem.zeroes(c.lzma_options_lzma);
    options.dict_size = properties.dictionary_size;
    options.lc = properties.lc;
    options.lp = properties.lp;
    options.pb = properties.pb;
    return options;
}

const Filters = struct {
    options: c.lzma_options_lzma,
    array: [2]c.lzma_filter,

    fn setFilter(self: *Filters) void {
        self.array = .{
            .{ .id = c.LZMA_FILTER_LZMA1, .options = @ptrCast(&self.options) },
            .{ .id = c.LZMA_VLI_UNKNOWN, .options = null },
        };
    }

    fn initDecoder(self: *Filters, leaf: Options) Exception!void {
        self.options = try baseOptions(leaf.properties);
        self.setFilter();
        const size = leaf.unpack_size orelse return;
        if (leaf.marker_required) return;
        self.array[0].id = c.LZMA_FILTER_LZMA1EXT;
        self.options.ext_size_low = @intCast(size & 0xffff_ffff);
        self.options.ext_size_high = @intCast(size >> 32);
        if (leaf.allow_eopm) self.options.ext_flags = c.LZMA_LZMA1EXT_ALLOW_EOPM;
    }

    fn initEncoder(self: *Filters, leaf: Options) Exception!void {
        try leaf.properties.validate();
        try raw.preset(&self.options);
        self.options.dict_size = leaf.properties.dictionary_size;
        self.options.lc = leaf.properties.lc;
        self.options.lp = leaf.properties.lp;
        self.options.pb = leaf.properties.pb;
        self.options.mf = raw.matchFinder(leaf.match_finder);
        self.options.mode = if (leaf.match_finder == .bt4) c.LZMA_MODE_NORMAL else c.LZMA_MODE_FAST;
        self.options.nice_len = raw.clampedNiceLength(leaf.nice_len);
        self.options.depth = leaf.match_finder_depth;
        self.setFilter();
    }
};

fn noWorkspace(properties: onprem.Properties) usize {
    _ = properties;
    return 0;
}

pub const decodeWorkspaceSize = noWorkspace;
pub const decodeInPlaceWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSize = noWorkspace;
pub const encodeWorkspaceSizeBt = noWorkspace;

pub fn decodeInPlace(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    try checkDecodeShape(options);
    if (input.len + output.len > options.max_work) return error.ResourceException;
    var filters: Filters = undefined;
    try filters.initDecoder(options);
    var stream = try raw.Stream.decoder(&filters.array);
    defer stream.deinit();
    var fixed = std.Io.Writer.fixed(output);
    return stream.decodeSlice(input, &fixed, options.unpack_size, options.reject_trailing, options.max_work);
}

pub const decode = decodeInPlace;

pub fn decodeToWriter(input: []const u8, writer: *std.Io.Writer, scratch: []u8, options: Options) Exception!void {
    _ = scratch;
    try checkDecodeShape(options);
    if (input.len > options.max_work) return error.ResourceException;
    var filters: Filters = undefined;
    try filters.initDecoder(options);
    var stream = try raw.Stream.decoder(&filters.array);
    defer stream.deinit();
    _ = try stream.decodeSlice(input, writer, options.unpack_size, options.reject_trailing, options.max_work);
}

pub fn decodedSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var counter = measurement.Counter.init(null);
    try decodeToWriter(input, &counter.writer, &.{}, options);
    return measurement.measuredLength(&counter);
}

pub fn requiredSize(input: []const u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var counter = measurement.Counter.init(null);
    try encodeToWriter(input, &counter.writer, options);
    return measurement.measuredLength(&counter);
}

fn encodeToWriter(input: []const u8, writer: *std.Io.Writer, options: Options) Exception!void {
    if (input.len > options.max_work) return error.ResourceException;
    var filters: Filters = undefined;
    try filters.initEncoder(options);
    var stream = try raw.Stream.encoder(&filters.array);
    defer stream.deinit();
    _ = try stream.encodeSlice(input, writer, options.max_work);
}

pub fn encode(input: []const u8, output: []u8, scratch: []u8, options: Options) Exception!usize {
    _ = scratch;
    var fixed = std.Io.Writer.fixed(output);
    encodeToWriter(input, &fixed, options) catch |err| switch (err) {
        error.IoException => return error.CapacityException,
        else => return err,
    };
    return fixed.end;
}
