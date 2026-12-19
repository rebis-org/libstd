const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const lzma_grammar = @import("../../grammar/lzma/onprem.zig");
const xz_grammar = @import("../../grammar/xz/onprem.zig");
const deflate_seam = @import("../../leaf/deflate/seam.zig");
const lz4_seam = @import("../../leaf/lz4/seam.zig");
const lzma_seam = @import("../../leaf/lzma/seam.zig");
const lzo_seam = @import("../../leaf/lzo/seam.zig");
const zstd_seam = @import("../../leaf/zstd/seam.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
const compression_gzip = wire.compression_gzip;
const compression_lz4 = wire.compression_lz4;
const compression_lzma = wire.compression_lzma;
const compression_lzo = wire.compression_lzo;
const compression_xz = wire.compression_xz;
const compression_zstd = wire.compression_zstd;

pub const zstd_window: u32 = 1 << 20;
pub const zstd_options: zstd_seam.Options = .{ .window_size = zstd_window };

pub fn inflateMeta(
    compression: u16,
    archive: []const u8,
    at: u64,
    out: []u8,
    history: []u8,
    aux: []u8,
) Exception!wire.MetaBlock {
    const head = try bounds.slice(archive, at, 2);
    const header = wire.getU16(head, 0);
    const size: usize = header & ~wire.flag_uncompressed_metadata;
    const payload = try bounds.slice(archive, try bounds.addU64(at, 2), size);
    if (header & wire.flag_uncompressed_metadata != 0) {
        if (size > out.len) return error.DataException;
        @memcpy(out[0..size], payload);
        return .{ .len = size, .disk_size = 2 + size };
    }
    const len = inflateBlock(compression, payload, out, history, aux) catch |err| return switch (err) {
        error.CapacityException => error.DataException,
        else => err,
    };
    return .{ .len = len, .disk_size = 2 + size };
}

pub fn inflateBlock(
    compression: u16,
    payload: []const u8,
    out: []u8,
    history: []u8,
    aux: []u8,
) Exception!usize {
    switch (compression) {
        compression_gzip => return inflateZlib(payload, out, history),
        compression_lzma => return lzma_grammar.decodeInPlace(payload, out, aux, lzma_seam.default_provider),
        compression_lzo => return lzo_seam.decodeInPlace(lzo_seam.default_provider, payload, out, &.{}, .{}),
        compression_xz => return xz_grammar.decode(payload, out, aux, xz_grammar.default_provider),
        compression_lz4 => return lz4_seam.decompressBlock(lz4_seam.default_provider, payload, out, &.{}) catch |err| return switch (err) {
            error.CapacityException => error.CapacityException,
            else => err,
        },
        compression_zstd => {
            var reader = std.Io.Reader.fixed(payload);
            var writer = std.Io.Writer.fixed(out);
            return zstd_seam.decodeStream(zstd_seam.default_provider, &reader, &writer, aux, zstd_options) catch |err| return switch (err) {
                error.CapacityException => error.CapacityException,
                error.UnsupportedException => error.UnsupportedException,
                else => error.DataException,
            };
        },
        else => return error.UnsupportedException,
    }
}

pub fn inflateData(
    compression: u16,
    payload: []const u8,
    out: []u8,
    history: []u8,
    aux: []u8,
) Exception!void {
    if (try inflateBlock(compression, payload, out, history, aux) != out.len) return error.DataException;
}

fn inflateZlib(payload: []const u8, out: []u8, history: []u8) Exception!usize {
    if (payload.len < 2 + 4 + 1) return error.DataException;
    const cmf = payload[0];
    const flg = payload[1];
    if (cmf & 0x0f != 8) return error.UnsupportedException;
    if ((@as(u32, cmf) << 8 | flg) % 31 != 0) return error.DataException;
    if (flg & 0x20 != 0) return error.UnsupportedException;
    var fixed = std.Io.Writer.fixed(out);
    const used = deflate_seam.decodeSliceConsumed(deflate_seam.default_provider, payload[2..], &fixed, history) catch |err| return switch (err) {
        error.IoException => error.DataException,
        else => err,
    };
    if (used > payload.len - 2) return error.DataException;
    const trailer_at = 2 + used;
    if (payload.len - trailer_at != 4) return error.DataException;
    var adler = checksum.Adler32.bind(checksum.default_provider, {});
    adler.update(out[0..fixed.end]);
    if (std.mem.readInt(u32, payload[trailer_at..][0..4], .big) != adler.final({})) return error.IntegrityException;
    return fixed.end;
}

pub fn compressFrame(stage: []u8, raw: []const u8, workspace: []u32) ?[]const u8 {
    if (raw.len == 0 or stage.len < raw.len) return null;
    var sink = std.Io.Writer.fixed(stage);
    const written = zstd_seam.encodeFrame(zstd_seam.default_provider, &sink, raw, workspace, zstd_options, 0) catch return null;
    if (written >= raw.len) return null;
    return stage[0..written];
}
