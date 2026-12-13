const std = @import("std");

const checksum = @import("../../../common/primitive/checksum.zig");
const exception = @import("../../../common/primitive/exception.zig");
const tee = @import("../../../common/primitive/tee.zig");
const zstd = @import("../../leaf/zstd/onprem.zig");
const wire = @import("wire.zig");

const Exception = exception.Exception;

pub fn decode(
    compressed: []const u8,
    decompressed_size: u32,
    expected_checksum: ?u32,
    output: *std.Io.Writer,
    history: []u8,
    options: zstd.Options,
) Exception!usize {
    if (compressed.len < 4) return error.DataException;
    const magic = std.mem.readInt(u32, compressed[0..4], .little);
    if (wire.isSkippable(magic)) {
        if (compressed.len < wire.header_size or decompressed_size != 0) return error.DataException;
        const payload = std.mem.readInt(u32, compressed[4..8], .little);
        if (@as(u64, payload) + wire.header_size != compressed.len) return error.DataException;
        if (expected_checksum) |expected| {
            if (@as(u32, @truncate(checksum.xxh64With(options.provider, ""))) != expected) {
                return error.IntegrityException;
            }
        }
        return 0;
    }
    if (magic != wire.frame_magic) return error.DataException;
    var source = std.Io.Reader.fixed(compressed);
    const produced = if (expected_checksum) |expected| blk: {
        var counter = tee.CountingTee(.{ .xxh64 = true }).initWithProvider(output, options.provider);
        const count = try zstd.decodeStream(&source, &counter.writer, history, options);
        if (count != @as(usize, decompressed_size)) return error.IntegrityException;
        if (@as(u32, @truncate(try counter.xxh64Value())) != expected) return error.IntegrityException;
        break :blk count;
    } else blk: {
        const count = try zstd.decodeStream(&source, output, history, options);
        if (count != @as(usize, decompressed_size)) return error.IntegrityException;
        break :blk count;
    };
    if (source.seek != compressed.len) return error.DataException;
    return produced;
}
