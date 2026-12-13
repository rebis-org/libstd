const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const measurement = @import("../../../common/primitive/measurement.zig");
const bzip2 = @import("../../leaf/bzip2/onprem.zig");
const deflate = @import("../../leaf/deflate/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const lzma = @import("../../leaf/lzma/onprem.zig");
const lzma_seam = @import("../../leaf/lzma/seam.zig");
const zstd = @import("../../leaf/zstd/onprem.zig");
const xz = @import("../xz/onprem.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");
const ppmd = @import("../../leaf/ppmd/codec.zig").variant_i;

const Exception = exception_prim.Exception;
pub const deflate64_decode_history_size = deflate.deflate64_decode_history_size;
pub const deflate64_history_size = deflate.deflate64_history_size;
pub const deflate_history_size = deflate.history_size;
pub const deflate_measurement_buffer_size = deflate.measurement_buffer_size;
const ppmd_restore_default = ppmd.restore_restart;

const deflate_options: deflate.Options = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 128 };
const bzip2_block_default = 100_000;
const lzma_props_default: lzma.Properties = .{ .lc = 3, .lp = 0, .pb = 2, .dictionary_size = 1 << 20 };
const lzma_header_size: usize = 9;
const zstd_window_default: u32 = 1 << 20;
const zstd_history_default: usize = std.mem.alignForward(usize, zstd_window_default + zstd.block_size_max, 4);
const xz_dictionary_default: u32 = 1 << 20;
const ppmd_order_default: u32 = 8;
const ppmd_mem_default: u32 = 4 << 20;

pub const Spec = struct {
    code: u16,
    version: u16,
    history: usize,
    decode_history: usize,
    scratch: *const fn (entry: model.Entry) usize,
    measure: *const fn (entry: model.Entry, history: []u8, scratch: []u8) Exception!usize,
    encode: *const fn (entry: model.Entry, history: []u8, output: []u8, scratch: []u8) Exception!usize,
    decode: *const fn (entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize,
};

fn storeScratch(_: model.Entry) usize {
    return 0;
}

fn storeMeasure(entry: model.Entry, _: []u8, _: []u8) Exception!usize {
    return entry.data.len;
}

fn storeEncode(entry: model.Entry, _: []u8, output: []u8, _: []u8) Exception!usize {
    if (output.len < entry.data.len) return error.CapacityException;
    @memcpy(output[0..entry.data.len], entry.data);
    return entry.data.len;
}

fn storeDecode(entry: model.Info, compressed: []const u8, output: []u8, _: model.Options) Exception!usize {
    if (compressed.len != entry.uncompressed_size) return error.DataException;
    @memcpy(output[0..entry.uncompressed_size], compressed);
    return entry.uncompressed_size;
}

fn deflateWrite(comptime C: type, history: []u8, input: []const u8, writer: *std.Io.Writer) Exception!void {
    var compressor = try C.init(writer, history, deflate_options);
    compressor.writer.writeAll(input) catch return error.CapacityException;
    compressor.finish() catch return error.CapacityException;
}

fn deflateMeasureOf(comptime C: type, comptime history_size: usize, entry: model.Entry, history: []u8, _: []u8) Exception!usize {
    if (history.len < history_size) return error.CapacityException;
    var counter = measurement.Counter.init(null);
    try deflateWrite(C, history[0..history_size], entry.data, &counter.writer);
    return measurement.measuredLength(&counter);
}

fn deflateEncodeOf(comptime C: type, comptime history_size: usize, entry: model.Entry, history: []u8, output: []u8, _: []u8) Exception!usize {
    if (history.len < history_size) return error.CapacityException;
    var writer = std.Io.Writer.fixed(output);
    try deflateWrite(C, history[0..history_size], entry.data, &writer);
    return writer.end;
}

fn deflateMeasure(entry: model.Entry, history: []u8, scratch: []u8) Exception!usize {
    return deflateMeasureOf(deflate.Compress, deflate_history_size, entry, history, scratch);
}

fn deflateEncode(entry: model.Entry, history: []u8, output: []u8, scratch: []u8) Exception!usize {
    return deflateEncodeOf(deflate.Compress, deflate_history_size, entry, history, output, scratch);
}

fn deflate64Measure(entry: model.Entry, history: []u8, scratch: []u8) Exception!usize {
    return deflateMeasureOf(deflate.Compress64, deflate64_history_size, entry, history, scratch);
}

fn deflate64Encode(entry: model.Entry, history: []u8, output: []u8, scratch: []u8) Exception!usize {
    return deflateEncodeOf(deflate.Compress64, deflate64_history_size, entry, history, output, scratch);
}

fn deflateDecode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    if (options.history.len < deflate_history_size) return error.CapacityException;
    var source = std.Io.Reader.fixed(compressed);
    var writer = std.Io.Writer.fixed(output[0..entry.uncompressed_size]);
    var inflater = try deflate_seam.Decode.initBound(options.provider, &source, options.history[0..deflate_history_size]);
    defer deflate_seam.deinitDecode(&inflater);
    inflater.readerPtr().streamExact64(&writer, entry.uncompressed_size) catch |err| return switch (err) {
        error.WriteFailed => error.IoException,
        else => deflate_seam.decodeFailureHint(&inflater) orelse error.DataException,
    };
    if (writer.end != entry.uncompressed_size or source.seek != compressed.len) return error.DataException;
    return entry.uncompressed_size;
}

fn deflate64Decode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    if (options.history.len < deflate64_decode_history_size) return error.CapacityException;
    var source = std.Io.Reader.fixed(compressed);
    var writer = std.Io.Writer.fixed(output[0..entry.uncompressed_size]);
    var inflater = deflate.Decompress64.init(&source, options.history[0..deflate64_decode_history_size]);
    inflater.reader.streamExact64(&writer, entry.uncompressed_size) catch return error.DataException;
    if (writer.end != entry.uncompressed_size or source.seek != compressed.len) return error.DataException;
    return entry.uncompressed_size;
}

fn bzip2Scratch(_: model.Entry) usize {
    return bzip2.encodeWorkspaceSize(bzip2_block_default);
}

fn bzip2Measure(entry: model.Entry, _: []u8, scratch: []u8) Exception!usize {
    const required = bzip2.encodeWorkspaceSize(bzip2_block_default);
    if (scratch.len < required) return error.CapacityException;
    return bzip2.requiredSize(entry.data, scratch[0..required], .{ .block_size = bzip2_block_default });
}

fn bzip2Encode(entry: model.Entry, _: []u8, output: []u8, scratch: []u8) Exception!usize {
    const required = bzip2.encodeWorkspaceSize(bzip2_block_default);
    if (scratch.len < required) return error.CapacityException;
    return bzip2.encode(entry.data, output, scratch[0..required], .{ .block_size = bzip2_block_default });
}

fn bzip2Decode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    const required = try bzip2.decodeWorkspaceSizeFor(compressed);
    if (required > options.scratch.len) return error.CapacityException;
    const decoded = try bzip2.decode(compressed, output[0..entry.uncompressed_size], options.scratch[0..required], .{ .provider = options.provider });
    if (decoded != entry.uncompressed_size) return error.DataException;
    return decoded;
}

fn lzmaScratch(_: model.Entry) usize {
    return lzma.encodeWorkspaceSizeBt(lzma_props_default);
}

fn lzmaMeasure(entry: model.Entry, _: []u8, scratch: []u8) Exception!usize {
    const required = lzma.encodeWorkspaceSizeBt(lzma_props_default);
    if (scratch.len < required) return error.CapacityException;
    const stream = try lzma.requiredSize(entry.data, scratch[0..required], .{ .properties = lzma_props_default, .marker_required = true });
    return bounds.addUsize(stream, lzma_header_size);
}

fn lzmaEncode(entry: model.Entry, _: []u8, output: []u8, scratch: []u8) Exception!usize {
    const required = lzma.encodeWorkspaceSizeBt(lzma_props_default);
    if (scratch.len < required) return error.CapacityException;
    if (output.len < lzma_header_size) return error.CapacityException;
    std.mem.writeInt(u16, output[0..2], 0x0306, .little);
    std.mem.writeInt(u16, output[2..4], 5, .little);
    output[4] = lzma_props_default.encode();
    std.mem.writeInt(u32, output[5..9], lzma_props_default.dictionary_size, .little);
    const written = try lzma.encode(entry.data, output[lzma_header_size..], scratch[0..required], .{ .properties = lzma_props_default, .marker_required = true });
    return bounds.addUsize(lzma_header_size, written);
}

fn lzmaDecode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    if (compressed.len < lzma_header_size) return error.DataException;
    const properties_size = wire.readU16(compressed, 2);
    if (properties_size != 5 or compressed.len < lzma_header_size + properties_size) return error.DataException;
    const dictionary = wire.readU32(compressed, 5);
    const properties = try lzma.Properties.decode(compressed[4], dictionary);
    const required = lzma.decodeWorkspaceSize(properties);
    if (required > options.scratch.len) return error.CapacityException;
    const lzma_options: lzma.Options = .{
        .properties = properties,
        .unpack_size = entry.uncompressed_size,
        .marker_required = entry.flags & model.flag_lzma_eopm != 0,
    };
    const decoded = try lzma_seam.decode(options.provider, compressed[lzma_header_size..], output[0..entry.uncompressed_size], options.scratch[0..required], lzma_options);
    if (decoded != entry.uncompressed_size) return error.DataException;
    return decoded;
}

fn zstdScratch(_: model.Entry) usize {
    return zstd_history_default + zstd.encoder_workspace_size;
}

fn zstdWorkspace(scratch: []u8) Exception![]u32 {
    if (scratch.len < zstd_history_default + zstd.encoder_workspace_size) return error.CapacityException;
    return @alignCast(std.mem.bytesAsSlice(u32, scratch[zstd_history_default..][0..zstd.encoder_workspace_size]));
}

fn zstdMeasure(entry: model.Entry, _: []u8, scratch: []u8) Exception!usize {
    const workspace = try zstdWorkspace(scratch);
    var counter = measurement.Counter.init(null);
    var source = std.Io.Reader.fixed(entry.data);
    _ = zstd.encodeStream(&source, &counter.writer, scratch[0..zstd_history_default], workspace, .{ .window_size = zstd_window_default }) catch |err| return encodeMap(err);
    return measurement.measuredLength(&counter);
}

fn zstdEncode(entry: model.Entry, _: []u8, output: []u8, scratch: []u8) Exception!usize {
    const workspace = try zstdWorkspace(scratch);
    var source = std.Io.Reader.fixed(entry.data);
    var writer = std.Io.Writer.fixed(output);
    _ = zstd.encodeStream(&source, &writer, scratch[0..zstd_history_default], workspace, .{ .window_size = zstd_window_default }) catch |err| return encodeMap(err);
    return writer.end;
}

fn zstdDecode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    const window = try zstdWindow(compressed);
    const required = try bounds.addUsize(window, zstd.block_size_max);
    if (required > options.scratch.len) return error.CapacityException;
    var source = std.Io.Reader.fixed(compressed);
    var writer = std.Io.Writer.fixed(output[0..entry.uncompressed_size]);
    const decoded = zstd.decodeStream(&source, &writer, options.scratch[0..required], .{
        .window_size = window,
        .max_decoded_bytes = entry.uncompressed_size,
    }) catch |err| {
        return switch (err) {
            error.UnsupportedException => error.UnsupportedException,
            error.ResourceException => error.ResourceException,
            error.IoException => error.IoException,
            error.IntegrityException => error.IntegrityException,
            else => error.DataException,
        };
    };
    if (decoded != entry.uncompressed_size or source.seek != compressed.len) return error.DataException;
    return decoded;
}

fn zstdWindow(compressed: []const u8) Exception!u32 {
    if (compressed.len < 6) return error.DataException;
    const magic = wire.readU32(compressed, 0);
    if (magic == 0xFD2F_B528) {
        const descriptor = compressed[4];
        if (descriptor & 0x20 == 0) {
            if (compressed.len < 6) return error.DataException;
            const window_descriptor = compressed[5];
            const window_log: u32 = 10 + (window_descriptor >> 3);
            if (window_log > 31) return error.DataException;
            const window_base: u32 = @as(u32, 1) << @intCast(window_log);
            const window_add = (window_base / 8) * (window_descriptor & 0x07);
            return window_base + window_add;
        }
        const content_size = zstd.frameContentSize(compressed, zstd.window_size_max) catch return error.DataException;
        return @intCast(@max(content_size, 1024));
    }
    if (magic >= 0x184D_2A50 and magic <= 0x184D_2A5F) return 1024;
    return error.DataException;
}

fn encodeMap(err: zstd.EncodeError) Exception {
    return switch (err) {
        error.CallException => error.CallException,
        error.CapacityException => error.CapacityException,
        error.DataException => error.DataException,
        error.ResourceException => error.ResourceException,
        error.IoException => error.IoException,
        error.UnsupportedException => error.UnsupportedException,
    };
}

fn xzOptions() xz.Options {
    return .{ .dictionary_size = xz_dictionary_default, .check = .crc32 };
}

fn xzScratch(entry: model.Entry) usize {
    return xz.encodeScratchSize(entry.data.len, xzOptions());
}

fn xzMeasure(entry: model.Entry, _: []u8, scratch: []u8) Exception!usize {
    const required = xz.encodeScratchSize(entry.data.len, xzOptions());
    if (scratch.len < required) return error.CapacityException;
    return xz.requiredSize(entry.data, scratch[0..required], xzOptions());
}

fn xzEncode(entry: model.Entry, _: []u8, output: []u8, scratch: []u8) Exception!usize {
    const required = xz.encodeScratchSize(entry.data.len, xzOptions());
    if (scratch.len < required) return error.CapacityException;
    return xz.encode(entry.data, output, scratch[0..required], xzOptions());
}

fn xzDecode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    if (options.scratch.len == 0) return error.CapacityException;
    const decoded = try xz.decode(compressed, output[0..entry.uncompressed_size], options.scratch, options.provider);
    if (decoded != entry.uncompressed_size) return error.DataException;
    return decoded;
}

fn ppmdScratch(_: model.Entry) usize {
    return ppmd.encodeWorkspaceSize(ppmd_mem_default);
}

fn ppmdOptions() ppmd.Options {
    return .{ .order = ppmd_order_default, .mem_size = ppmd_mem_default, .restore_method = ppmd_restore_default };
}

fn ppmdMeasure(entry: model.Entry, _: []u8, scratch: []u8) Exception!usize {
    const required = ppmd.encodeWorkspaceSize(ppmd_mem_default);
    if (scratch.len < required) return error.CapacityException;
    const stream = try ppmd.requiredSize(entry.data, scratch[0..required], ppmdOptions());
    return bounds.addUsize(stream, 2);
}

fn ppmdEncode(entry: model.Entry, _: []u8, output: []u8, scratch: []u8) Exception!usize {
    const required = ppmd.encodeWorkspaceSize(ppmd_mem_default);
    if (scratch.len < required) return error.CapacityException;
    if (output.len < 2) return error.CapacityException;
    const prop_value: u16 = @intCast((ppmd_order_default - 1) | ((ppmd_mem_default >> 20) - 1) << 4 | ppmd_restore_default << 12);
    std.mem.writeInt(u16, output[0..2], prop_value, .little);
    const written = try ppmd.encode(entry.data, output[2..], scratch[0..required], ppmdOptions());
    return bounds.addUsize(2, written);
}

fn ppmdDecode(entry: model.Info, compressed: []const u8, output: []u8, options: model.Options) Exception!usize {
    if (compressed.len < 6) return error.DataException;
    const props = wire.readU16(compressed, 0);
    const order = (props & 0xF) + 1;
    const mem_mb = ((props >> 4) & 0xFF) + 1;
    const restore = props >> 12;
    if (order < ppmd.order_min or order > ppmd.order_max) return error.UnsupportedException;
    if (restore > ppmd.restore_cut_off) return error.UnsupportedException;
    const mem_size: u32 = @as(u32, mem_mb) << 20;
    const required = ppmd.decodeWorkspaceSize(mem_size);
    if (required > options.scratch.len) return error.CapacityException;
    const result = try ppmd.decode(compressed[2..], output[0..entry.uncompressed_size], options.scratch[0..required], .{
        .order = order,
        .mem_size = mem_size,
        .restore_method = restore,
    });
    if (result.decoded != entry.uncompressed_size) return error.DataException;
    if (result.consumed + 2 != compressed.len) return error.DataException;
    return result.decoded;
}

const specs = [_]Spec{
    .{ .code = model.method_store, .version = 20, .history = 0, .decode_history = 0, .scratch = storeScratch, .measure = storeMeasure, .encode = storeEncode, .decode = storeDecode },
    .{ .code = model.method_deflate, .version = 20, .history = deflate_history_size, .decode_history = deflate_history_size, .scratch = storeScratch, .measure = deflateMeasure, .encode = deflateEncode, .decode = deflateDecode },
    .{ .code = model.method_deflate64, .version = 21, .history = deflate64_history_size, .decode_history = deflate64_decode_history_size, .scratch = storeScratch, .measure = deflate64Measure, .encode = deflate64Encode, .decode = deflate64Decode },
    .{ .code = model.method_bzip2, .version = 46, .history = 0, .decode_history = 0, .scratch = bzip2Scratch, .measure = bzip2Measure, .encode = bzip2Encode, .decode = bzip2Decode },
    .{ .code = model.method_lzma, .version = 63, .history = 0, .decode_history = 0, .scratch = lzmaScratch, .measure = lzmaMeasure, .encode = lzmaEncode, .decode = lzmaDecode },
    .{ .code = model.method_zstd, .version = 63, .history = 0, .decode_history = 0, .scratch = zstdScratch, .measure = zstdMeasure, .encode = zstdEncode, .decode = zstdDecode },
    .{ .code = model.method_xz, .version = 63, .history = 0, .decode_history = 0, .scratch = xzScratch, .measure = xzMeasure, .encode = xzEncode, .decode = xzDecode },
    .{ .code = model.method_ppmd, .version = 63, .history = 0, .decode_history = 0, .scratch = ppmdScratch, .measure = ppmdMeasure, .encode = ppmdEncode, .decode = ppmdDecode },
};

pub fn find(code: u16) ?*const Spec {
    for (&specs) |*spec| {
        if (spec.code == code) return spec;
    }
    return null;
}

pub fn isSupported(code: u16) bool {
    return find(code) != null;
}

pub fn encodeHistory(code: u16) usize {
    return if (find(code)) |spec| spec.history else 0;
}

pub fn decodeHistory(code: u16) usize {
    return if (find(code)) |spec| spec.decode_history else 0;
}

pub fn scratchSize(entry: model.Entry) usize {
    return if (find(entry.method)) |spec| spec.scratch(entry) else 0;
}

pub fn versionNeeded(code: u16) u16 {
    return if (find(code)) |spec| spec.version else 20;
}
