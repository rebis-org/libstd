const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const bcj = @import("../../leaf/bcj/onprem.zig");
const bzip2 = @import("../../leaf/bzip2/onprem.zig");
const deflate = @import("../../leaf/deflate/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const delta = @import("../../leaf/delta/onprem.zig");
const lzma = @import("../../leaf/lzma/onprem.zig");
const lzma_seam = @import("../../leaf/lzma/seam.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const lzma2_seam = @import("../../leaf/lzma2/seam.zig");
const method = @import("method.zig");
const model = @import("model.zig");
const ppmd = @import("../../leaf/ppmd/codec.zig").variant_h;

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Coder = model.Coder;

pub const default_dictionary: u32 = 1 << 20;
pub const default_bzip2_block: u32 = 100_000;
pub const default_deflate_options: deflate.Options = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 128 };
pub const default_ppmd_order: u32 = 8;
pub const default_ppmd_mem: u32 = 4 << 20;

pub const Packed = struct {
    coder: Coder,
    filters: []const Coder,
    data: []const u8,
    unpack_size: usize,
};

fn packBuffer(comptime Codec: type, coder: Coder, input: []const u8, workspace: *Workspace, limits: Limits, scratch_size: usize, options: Codec.Options) Exception!Packed {
    const scratch = try workspace.take(u8, scratch_size);
    const packed_size = try Codec.requiredSize(input, scratch, options);
    if (packed_size > limits.encoded_bytes) return error.ResourceException;
    if (try bounds.addUsize(input.len, packed_size) > limits.codec_work) return error.ResourceException;
    const packed_data = try workspace.take(u8, packed_size);
    _ = try Codec.encode(input, packed_data, scratch, options);
    return .{ .coder = coder, .filters = &.{}, .data = packed_data, .unpack_size = input.len };
}

fn deflatePack(input: []const u8, workspace: *Workspace, limits: Limits) Exception!Packed {
    const measure_history = try workspace.take(u8, deflate.history_size);
    var counter = measurement.Counter.init(null);
    var measure_compressor = deflate.Compress.init(&counter.writer, measure_history, default_deflate_options) catch return error.CapacityException;
    var measure_source = std.Io.Reader.fixed(input);
    _ = std.Io.Reader.streamRemaining(&measure_source, &measure_compressor.writer) catch return error.IoException;
    measure_compressor.finish() catch return error.IoException;
    const packed_size = std.math.cast(usize, try counter.written()) orelse return error.ResourceException;
    if (packed_size > limits.encoded_bytes) return error.ResourceException;
    if (try bounds.addUsize(input.len, packed_size) > limits.codec_work) return error.ResourceException;
    const packed_data = try workspace.take(u8, packed_size);
    const history = try workspace.take(u8, deflate.history_size);
    var fixed_writer = std.Io.Writer.fixed(packed_data);
    var compressor = deflate.Compress.init(&fixed_writer, history, default_deflate_options) catch return error.CapacityException;
    var entry_source = std.Io.Reader.fixed(input);
    _ = std.Io.Reader.streamRemaining(&entry_source, &compressor.writer) catch return error.IoException;
    compressor.finish() catch return error.IoException;
    return .{ .coder = .deflate, .filters = &.{}, .data = packed_data, .unpack_size = input.len };
}

pub fn bcjKind(coder: Coder) bcj.Kind {
    return switch (coder) {
        .x86 => .x86,
        .ppc => .ppc,
        .ia64 => .ia64,
        .arm => .arm,
        .armt => .armt,
        .sparc => .sparc,
        .arm64 => .arm64,
        .riscv => .riscv,
        else => unreachable,
    };
}

fn applyEncodeFilter(coder: Coder, data: []u8) Exception!void {
    switch (coder) {
        .delta => delta.encode(data, delta.Distance.one),
        .x86, .ppc, .ia64, .arm, .armt, .sparc, .arm64, .riscv => bcj.encode(bcjKind(coder), 0, data),
        else => return error.CallException,
    }
}

pub fn applyDecodeFilter(coder: Coder, attributes: []const u8, data: []u8) Exception!void {
    switch (coder) {
        .delta => {
            if (attributes.len != 1) return error.DataException;
            delta.decode(data, delta.Distance.fromWire(attributes[0]));
        },
        .x86, .ppc, .ia64, .arm, .armt, .sparc, .arm64, .riscv => {
            const start_offset: u32 = if (attributes.len == 0) 0 else if (attributes.len == 4)
                std.mem.readInt(u32, attributes[0..4], .little)
            else
                return error.DataException;
            const kind = bcjKind(coder);
            if (start_offset % bcj.alignment(kind) != 0) return error.DataException;
            bcj.decode(kind, start_offset, data);
        },
        else => return error.InternalException,
    }
}

pub fn applyFiltersEncode(filters: []const Coder, data: []u8) Exception!void {
    for (filters) |filter| try applyEncodeFilter(filter, data);
}

pub fn pack(input: []const u8, coder: Coder, filters: []const Coder, workspace: *Workspace, limits: Limits) Exception!Packed {
    var source = input;
    if (filters.len != 0) {
        if (coder != .lzma and coder != .lzma2) return error.CallException;
        const filtered = try workspace.take(u8, input.len);
        @memcpy(filtered, input);
        try applyFiltersEncode(filters, filtered);
        source = filtered;
    }
    const packed_entries = switch (coder) {
        .bcj2 => return error.CallException,
        .copy => blk: {
            if (source.len > limits.encoded_bytes) return error.ResourceException;
            if (source.len > limits.codec_work) return error.ResourceException;
            break :blk Packed{ .coder = .copy, .filters = &.{}, .data = source, .unpack_size = source.len };
        },
        .deflate => try deflatePack(source, workspace, limits),
        .bzip2 => try packBuffer(bzip2, .bzip2, source, workspace, limits, bzip2.encodeWorkspaceSize(default_bzip2_block), .{ .block_size = default_bzip2_block }),
        .lzma => blk: {
            const properties = lzma2.defaultProperties(default_dictionary);
            const options: lzma.Options = .{ .properties = properties, .unpack_size = source.len, .marker_required = false, .allow_eopm = true, .max_work = limits.codec_work };
            break :blk try packBuffer(lzma, .lzma, source, workspace, limits, lzma.encodeWorkspaceSizeBt(properties), options);
        },
        .lzma2 => blk: {
            const options: lzma2.Options = .{ .dictionary_size = default_dictionary, .properties = lzma2.defaultProperties(default_dictionary), .max_work = limits.codec_work };
            break :blk try packBuffer(lzma2, .lzma2, source, workspace, limits, lzma2.encodeWorkspaceSizeBt(default_dictionary), options);
        },
        .ppmd => blk: {
            const options: ppmd.Options = .{ .order = default_ppmd_order, .mem_size = default_ppmd_mem, .unpack_size = source.len, .max_work = limits.codec_work };
            break :blk try packBuffer(ppmd, .ppmd, source, workspace, limits, ppmd.encodeWorkspaceSize(default_ppmd_mem), options);
        },
        .delta, .x86, .ppc, .ia64, .arm, .armt, .sparc, .arm64, .riscv => blk: {
            const filtered = try workspace.take(u8, input.len);
            @memcpy(filtered, input);
            try applyEncodeFilter(coder, filtered);
            const options: lzma2.Options = .{ .dictionary_size = default_dictionary, .properties = lzma2.defaultProperties(default_dictionary), .max_work = limits.codec_work };
            var result = try packBuffer(lzma2, .lzma2, filtered, workspace, limits, lzma2.encodeWorkspaceSizeBt(default_dictionary), options);
            const chain = try workspace.take(Coder, 1);
            chain[0] = coder;
            result.filters = chain;
            break :blk result;
        },
    };
    if (filters.len != 0) {
        var result = packed_entries;
        result.filters = filters;
        return result;
    }
    return packed_entries;
}

fn readLzma2Prop(attributes: []const u8) Exception!u8 {
    if (attributes.len != 1) return error.DataException;
    return attributes[0];
}

fn parseLzmaProperties(attributes: []const u8) Exception!lzma.Properties {
    if (attributes.len != 5) return error.DataException;
    const properties_byte = attributes[0];
    var dictionary: u32 = 0;
    for (0..4) |index| dictionary |= @as(u32, attributes[1 + index]) << @intCast(8 * index);
    if (dictionary < lzma.dictionary_min or dictionary > lzma.dictionary_max) return error.UnsupportedException;
    return try lzma.Properties.decode(properties_byte, dictionary);
}

fn parsePpmdOptions(attributes: []const u8, unpack_size: usize, codec_work: u64) Exception!ppmd.Options {
    if (attributes.len != 5) return error.DataException;
    const mem_size = std.mem.readInt(u32, attributes[1..5], .little);
    return .{
        .order = attributes[0],
        .mem_size = mem_size,
        .unpack_size = unpack_size,
        .max_work = codec_work,
    };
}

pub fn decode(coder: Coder, attributes: []const u8, packed_entries: []const u8, output: []u8, workspace: *Workspace, limits: Limits, provider: crypto.Provider) Exception!usize {
    switch (coder) {
        .copy => {
            if (packed_entries.len < output.len) return error.DataException;
            @memcpy(output, packed_entries[0..output.len]);
            return output.len;
        },
        .deflate => {
            const history = try workspace.take(u8, deflate.history_size);
            var source_reader = std.Io.Reader.fixed(packed_entries);
            var destination_writer = std.Io.Writer.fixed(output);
            var inflater = try deflate_seam.Decode.initBound(provider, &source_reader, history);
            defer deflate_seam.deinitDecode(&inflater);
            _ = inflater.readerPtr().streamRemaining(&destination_writer) catch |err| return switch (err) {
                error.WriteFailed => error.IoException,
                else => deflate_seam.decodeFailureHint(&inflater) orelse error.DataException,
            };
            if (destination_writer.end != output.len) return error.DataException;
            return output.len;
        },
        .bzip2 => {
            const scratch = try workspace.take(u8, try bzip2.decodeWorkspaceSizeFor(packed_entries));
            const decoded = try bzip2.decode(packed_entries, output, scratch, .{ .provider = provider });
            if (decoded != output.len) return error.DataException;
            return decoded;
        },
        .lzma => {
            const properties = try parseLzmaProperties(attributes);
            const options: lzma.Options = .{ .properties = properties, .unpack_size = output.len, .marker_required = false, .allow_eopm = true, .max_work = limits.codec_work };
            const scratch = try workspace.take(u8, lzma.decodeWorkspaceSize(properties));
            const decoded = try lzma_seam.decode(provider, packed_entries, output, scratch, options);
            if (decoded != output.len) return error.DataException;
            return decoded;
        },
        .lzma2 => {
            const dictionary = lzma2.dictionarySizeFromProperties(try readLzma2Prop(attributes));
            if (dictionary < lzma.dictionary_min or dictionary > lzma.dictionary_max) return error.UnsupportedException;
            const options: lzma2.Options = .{ .dictionary_size = dictionary, .properties = lzma2.defaultProperties(dictionary), .max_work = limits.codec_work };
            const scratch = try workspace.take(u8, lzma2.decodeWorkspaceSize(dictionary));
            const decoded = try lzma2_seam.decode(provider, packed_entries, output, scratch, options);
            if (decoded != output.len) return error.DataException;
            return decoded;
        },
        .ppmd => {
            const options = try parsePpmdOptions(attributes, output.len, limits.codec_work);
            const scratch = try workspace.take(u8, ppmd.decodeWorkspaceSize(options.mem_size));
            const decoded = try ppmd.decode(packed_entries, output, scratch, options);
            if (decoded != output.len) return error.DataException;
            return decoded;
        },
        else => return error.UnsupportedException,
    }
}

pub fn decodeAllocated(coder: Coder, attributes: []const u8, packed_entries: []const u8, workspace: *Workspace, limits: Limits, provider: crypto.Provider) Exception![]const u8 {
    switch (coder) {
        .copy => return packed_entries,
        .lzma2 => {
            const dictionary = lzma2.dictionarySizeFromProperties(try readLzma2Prop(attributes));
            if (dictionary < lzma.dictionary_min or dictionary > lzma.dictionary_max) return error.UnsupportedException;
            const options: lzma2.Options = .{ .dictionary_size = dictionary, .properties = lzma2.defaultProperties(dictionary), .max_work = limits.codec_work };
            const scratch = try workspace.take(u8, lzma2.decodeWorkspaceSize(dictionary));
            const decoded_size = try lzma2_seam.decodedSize(provider, packed_entries, scratch, options);
            if (decoded_size > limits.decoded_bytes) return error.ResourceException;
            const buffer = try workspace.take(u8, decoded_size);
            const decoded = try lzma2_seam.decode(provider, packed_entries, buffer, scratch, options);
            return buffer[0..decoded];
        },
        else => return error.UnsupportedException,
    }
}
