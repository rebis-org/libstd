const std = @import("std");

const build_options = @import("options");
const seam = @import("seam");
const substrate = @import("substrate");

const bcj_engine_mod = @import("../representation/bcj/engine.zig");
const bcj_onprem = @import("../representation/bcj/onprem.zig");
const bcj2_engine_mod = @import("../representation/bcj2/engine.zig");
const bcj2_onprem = @import("../representation/bcj2/onprem.zig");
const brotli_engine_mod = @import("../representation/brotli/engine.zig");
const brotli_onprem = @import("../representation/brotli/onprem.zig");
const bzip2_engine_mod = @import("../representation/bzip2/engine.zig");
const bzip2_onprem = @import("../representation/bzip2/onprem.zig");
const bzip2_seam = @import("../representation/bzip2/seam.zig");
const deflate_engine_mod = @import("../representation/deflate/engine.zig");
const deflate_onprem = @import("../representation/deflate/onprem.zig");
const deflate_seam = @import("../representation/deflate/seam.zig");
const delta_engine_mod = @import("../representation/delta/engine.zig");
const delta_onprem = @import("../representation/delta/onprem.zig");
const gzip_engine_mod = @import("../representation/gzip/engine.zig");
const lz4_engine_mod = @import("../representation/lz4/engine.zig");
const lz4_seam = @import("../representation/lz4/seam.zig");
const lzma_engine_mod = @import("../representation/lzma/engine.zig");
const lzma_file_engine_mod = @import("../representation/lzma/file/engine.zig");
const lzma_file_onprem = @import("../representation/lzma/file/onprem.zig");
const lzma_onprem = @import("../representation/lzma/onprem.zig");
const lzma_seam = @import("../representation/lzma/seam.zig");
const lzma2_engine_mod = @import("../representation/lzma2/engine.zig");
const lzma2_model = @import("../representation/lzma2/model.zig");
const lzma2_onprem = @import("../representation/lzma2/onprem.zig");
const lzma2_seam = @import("../representation/lzma2/seam.zig");
const lzo_spec = @import("../representation/lzo/spec.zig");
const ppmd_spec = @import("../representation/ppmd/spec.zig");
const engine_mod = @import("../representation/transform.zig");
const xz_engine_mod = @import("../representation/xz/engine.zig");
const xz_onprem = @import("../representation/xz/onprem.zig");
const zdict_engine_mod = @import("../representation/zdict/engine.zig");
const zlib_engine_mod = @import("../representation/zlib/engine.zig");
const zstd_engine_mod = @import("../representation/zstd/engine.zig");
const zstd_seam = @import("../representation/zstd/seam.zig");
const zstd_seek_engine_mod = @import("../representation/zstd/seekable/engine.zig");
const zstd_seek_onprem = @import("../representation/zstd/seekable/onprem.zig");
const opts_mod = @import("options.zig");

pub const Provider = seam.Provider;
const checksum = substrate.primitive.checksum;
pub const Exception = substrate.primitive.exception.Exception;
const options_impl = bzip2_seam.record.implementation;
const bzip2_system_linked = bzip2_seam.record.system_linked;
const lzma_impl = lzma_seam.record.implementation;
const lzma_system_linked = lzma_seam.record.system_linked;
const lzma2_impl = lzma2_seam.record.implementation;
const lzma2_system_linked = lzma2_seam.record.system_linked;
pub const Record = opts_mod.Record;

pub const format_deflate: u32 = 0;
pub const format_gzip: u32 = 1;
pub const format_zlib: u32 = 2;
pub const format_zstd: u32 = 3;
pub const format_zstd_seekable: u32 = 4;
pub const format_brotli: u32 = 5;
pub const format_bzip2: u32 = 6;
pub const format_lzma: u32 = 7;
pub const format_lzma2: u32 = 8;
pub const format_lzma_file: u32 = 9;
pub const format_xz: u32 = 10;
pub const format_lz4: u32 = 11;
pub const format_ppmd: u32 = 13;
pub const format_zdict: u32 = 14;
pub const format_bcj: u32 = 15;
pub const format_bcj2: u32 = 16;
pub const format_delta: u32 = 17;
pub const format_lzo: u32 = 18;

pub fn isBufferedFormat(format: u32) bool {
    return switch (format) {
        format_deflate, format_gzip, format_zlib, format_zstd, format_zstd_seekable, format_brotli, format_bzip2, format_lzma, format_lzma2, format_lzma_file, format_xz, format_lz4, format_ppmd, format_zdict, format_bcj, format_bcj2, format_delta, format_lzo => true,
        else => false,
    };
}

pub fn decodeOutputSlack(format: u32) usize {
    return if (format == format_zstd) zstd_seam.block_size_max else 0;
}

fn tag(family: u32, ordinal: u32) u32 {
    return opts_mod.tagOf(family, ordinal);
}

fn scalar(records: []const Record, family: u32, ordinal: u32) ?u64 {
    return opts_mod.scalar(records, tag(family, ordinal));
}

fn bytesTag(records: []const Record, family: u32, ordinal: u32) ?[]const u8 {
    return opts_mod.bytesOf(records, tag(family, ordinal));
}

fn narrow(comptime T: type, value: u64) Exception!T {
    return std.math.cast(T, value) orelse return error.CallException;
}

const DeflateEngine = engine_mod.Engine(deflate_engine_mod.specification);
const GzipEngine = engine_mod.Engine(gzip_engine_mod.specification);
const ZlibEngine = engine_mod.Engine(zlib_engine_mod.specification);
const ZstdEngine = engine_mod.Engine(zstd_engine_mod.specification);
const ZstdSeekEngine = engine_mod.Engine(zstd_seek_engine_mod.specification);
const BrotliEngine = engine_mod.Engine(brotli_engine_mod.specification);
const Bzip2Engine = engine_mod.Engine(bzip2_engine_mod.specification(bzip2_seam.onprem_codec));
const Bzip2VendorEngine = if (bzip2_seam.record.vendor_linked) engine_mod.Engine(bzip2_engine_mod.specification(bzip2_seam.vendor_codec)) else struct {};
const Bzip2SystemEngine = if (bzip2_seam.record.system_linked) engine_mod.Engine(bzip2_engine_mod.specification(bzip2_seam.system_codec)) else struct {};
const LzmaEngine = engine_mod.Engine(lzma_engine_mod.specification(lzma_onprem));
const LzmaSystemEngine = if (lzma_seam.record.system_linked) engine_mod.Engine(lzma_engine_mod.specification(lzma_seam.system_codec)) else struct {};
const Lzma2Engine = engine_mod.Engine(lzma2_engine_mod.specification(lzma2_onprem));
const Lzma2VendorEngine = if (lzma2_seam.record.vendor_linked) engine_mod.Engine(lzma2_engine_mod.specification(lzma2_seam.vendor_codec)) else struct {};
const Lzma2SystemEngine = if (lzma2_seam.record.system_linked) engine_mod.Engine(lzma2_engine_mod.specification(lzma2_seam.system_codec)) else struct {};
const LzmaFileEngine = engine_mod.Engine(lzma_file_engine_mod.specification);
const XzEngine = engine_mod.Engine(xz_engine_mod.specification);
const Lz4Engine = engine_mod.Engine(lz4_engine_mod.specification);
const PpmdEngine = engine_mod.Engine(ppmd_spec.specification);
const LzoEngine = engine_mod.Engine(lzo_spec.specification);
const BcjEngine = engine_mod.Engine(bcj_engine_mod.specification);
const Bcj2Engine = engine_mod.Engine(bcj2_engine_mod.specification);
const DeltaEngine = engine_mod.Engine(delta_engine_mod.specification);
const ZdictEngine = engine_mod.Engine(zdict_engine_mod.specification);

pub fn stepperFor(format: u32, encode: bool) ?engine_mod.Stepped {
    return switch (format) {
        format_deflate => if (encode) DeflateEngine.stepperFor(.encode) else DeflateEngine.stepperFor(.decode),
        format_gzip => if (encode) GzipEngine.stepperFor(.encode) else GzipEngine.stepperFor(.decode),
        format_zlib => if (encode) ZlibEngine.stepperFor(.encode) else ZlibEngine.stepperFor(.decode),
        format_lz4 => if (encode) Lz4Engine.stepperFor(.encode) else Lz4Engine.stepperFor(.decode),
        format_brotli => if (encode) BrotliEngine.stepperFor(.encode) else BrotliEngine.stepperFor(.decode),
        else => null,
    };
}

pub fn providerServed(format: u32, encode: bool, provider: Provider) bool {
    return switch (format) {
        format_deflate => if (encode) deflate_seam.encodeServed(provider) else deflate_seam.decodeServed(provider),
        format_gzip => (if (encode) deflate_seam.encodeServed(provider) else deflate_seam.decodeServed(provider)) and checksum.Crc32.served(provider),
        format_zlib => (if (encode) deflate_seam.encodeServed(provider) else deflate_seam.decodeServed(provider)) and checksum.Adler32.served(provider),
        format_zstd => zstd_seam.encodeServed(provider),
        format_lz4 => lz4_seam.decodeServed(provider),
        format_bzip2 => bzip2_seam.served(provider),
        format_lzma => if (encode) lzma_seam.record.encodeServed(provider) else lzma_seam.record.served(provider),
        format_lzma2 => if (encode) lzma2_seam.record.encodeServed(provider) else lzma2_seam.record.served(provider),
        format_xz, format_lzma_file, format_zstd_seekable => provider == .onprem or provider == .offprem,
        else => provider == .onprem,
    };
}

pub fn missingRequired(format: u32, encode: bool, records: []const Record) bool {
    return switch (format) {
        format_lzma, format_lzma2 => scalar(records, 6, 1) == null,
        format_xz => scalar(records, 7, 4) == null,
        format_ppmd => !encode and scalar(records, 11, 3) == null,
        format_bcj => scalar(records, 10, 2) == null,
        format_bcj2 => encode or scalar(records, 10, 7) == null or
            bytesTag(records, 10, 4) == null or bytesTag(records, 10, 5) == null or bytesTag(records, 10, 6) == null,
        format_zdict => encode and scalar(records, 13, 2) == null,
        else => false,
    };
}

fn deflateOptions(records: []const Record, encode: bool) Exception!deflate_onprem.Options {
    var options = deflate_onprem.default_options;
    if (!encode) return options;
    if (scalar(records, 8, 1)) |value| options.good = try narrow(u16, value);
    if (scalar(records, 8, 2)) |value| options.nice = try narrow(u16, value);
    if (scalar(records, 8, 3)) |value| options.lazy = try narrow(u16, value);
    if (scalar(records, 8, 4)) |value| options.chain = try narrow(u16, value);
    if (scalar(records, 8, 5)) |value| options.optimal = value != 0;
    if (scalar(records, 8, 6)) |value| {
        if (value > @backingInt(deflate_onprem.Strategy.rle)) return error.CallException;
        options.strategy = @fromBackingInt(@intCast(@as(u8, @intCast(value))));
    }
    return options;
}

fn gzipOptions(records: []const Record, encode: bool, provider: Provider) Exception!gzip_engine_mod.Options {
    var options: gzip_engine_mod.Options = .{
        .deflate = try deflateOptions(records, encode),
        .provider = provider,
    };
    if (scalar(records, 3, 1)) |value| options.header.modification_time = try narrow(u32, value);
    if (scalar(records, 3, 2)) |value| options.header.extra_flags = try narrow(u8, value);
    if (scalar(records, 3, 3)) |value| options.header.operating_system = try narrow(u8, value);
    if (scalar(records, 3, 4)) |value| options.header.text = value != 0;
    if (scalar(records, 3, 5)) |value| options.header.header_crc = value != 0;
    if (bytesTag(records, 3, 6)) |value| options.header.extra = value;
    if (bytesTag(records, 3, 7)) |value| options.header.name = value;
    if (bytesTag(records, 3, 8)) |value| options.header.comment = value;
    return options;
}

fn zlibOptions(records: []const Record, encode: bool, provider: Provider) Exception!zlib_engine_mod.Options {
    return .{ .deflate = try deflateOptions(records, encode), .provider = provider };
}

fn lz4Options(records: []const Record, encode: bool, provider: Provider, work: u64) Exception!lz4_engine_mod.Options {
    var options: lz4_engine_mod.Options = .{ .provider = provider, .max_work = work };
    if (!encode) return options;
    if (scalar(records, 12, 1)) |value| options.block_size = try narrow(u32, value);
    if (scalar(records, 12, 2)) |value| options.block_checksum = value != 0;
    if (scalar(records, 12, 3)) |value| options.content_checksum = value != 0;
    if (scalar(records, 12, 4)) |value| options.acceleration = try narrow(u32, value);
    if (scalar(records, 12, 5)) |value| options.search_depth = try narrow(u32, value);
    return options;
}

fn zstdOptions(records: []const Record, encode: bool, provider: Provider, work: u64) Exception!zstd_engine_mod.Options {
    var options: zstd_engine_mod.Options = .{
        .window_size = if (scalar(records, 4, 1)) |value| try narrow(u32, value) else (1 << 20),
        .dictionary = bytesTag(records, 4, 2),
        .provider = provider,
        .max_encoded_bytes = work,
        .max_decoded_bytes = work,
    };
    if (encode) {
        if (scalar(records, 4, 3)) |value| options.hash_bits = try narrow(u5, value);
        if (scalar(records, 4, 4)) |value| options.max_chain = try narrow(u32, value);
        if (scalar(records, 4, 5)) |value| options.nice_len = try narrow(u32, value);
        if (scalar(records, 4, 6)) |value| options.search_window = try narrow(u32, value);
        if (scalar(records, 4, 7)) |value| options.lazy = value != 0;
        if (scalar(records, 4, 8)) |value| options.skip_interior_insert = value != 0;
        if (scalar(records, 4, 9)) |value| options.double_hash = value != 0;
        if (scalar(records, 4, 10)) |value| options.row_match = value != 0;
        if (scalar(records, 4, 11)) |value| options.strategy = try narrow(u32, value);
        if (scalar(records, 4, 12)) |value| options.entropy = try narrow(u32, value);
        const zstd_options_mod = @import("../representation/zstd/options.zig");
        try zstd_options_mod.validateEncode(options);
    }
    return options;
}

fn brotliOptions(records: []const Record, encode: bool) Exception!brotli_engine_mod.Options {
    var options: brotli_engine_mod.Options = .{};
    if (encode) {
        if (scalar(records, 4, 1)) |quality| {
            if (quality > 11) return error.CallException;
            if (quality != 5) return error.UnsupportedException;
            options.quality = @intCast(quality);
        }
    }
    return options;
}

fn bzip2Options(records: []const Record, encode: bool, provider: Provider, work: u64) Exception!bzip2_onprem.Options {
    var options: bzip2_onprem.Options = .{ .provider = provider, .max_work = work };
    if (encode) {
        if (scalar(records, 5, 1)) |value| {
            const block_size = try narrow(u32, value);
            const spec = @import("../representation/bzip2/spec.zig");
            if (block_size < spec.block_size_min or block_size > spec.block_size_max) return error.CallException;
            options.block_size = block_size;
        }
    }
    return options;
}

const MatchParams = struct {
    depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: lzma_onprem.MatchFinder = .bt4,
};

fn matchParams(records: []const Record, encode: bool, fam: u32) Exception!MatchParams {
    var params = MatchParams{};
    if (!encode) return params;
    var lazy_set = false;
    if (scalar(records, fam, 2)) |value| {
        if (value == 0) return error.CallException;
        params.depth = try narrow(u32, value);
    }
    if (scalar(records, fam, 3)) |value| {
        params.lazy = value != 0;
        lazy_set = true;
    }
    if (scalar(records, fam, 4)) |value| {
        if (value < 2 or value > 273) return error.CallException;
        params.nice_len = try narrow(u32, value);
    }
    if (scalar(records, fam, 5)) |value| {
        params.match_finder = switch (value) {
            0 => .hash_chain,
            1 => .bt4,
            else => return error.CallException,
        };
    }
    if (!lazy_set and params.match_finder == .bt4) params.lazy = true;
    return params;
}

fn dictionaryOf(records: []const Record, family: u32, ordinal: u32, fallback: u32) Exception!u32 {
    const value = scalar(records, family, ordinal) orelse return fallback;
    const dict = try narrow(u32, value);
    if (dict < lzma_onprem.dictionary_min or dict > lzma_onprem.dictionary_max) return error.CallException;
    return dict;
}

fn lzmaOptions(records: []const Record, encode: bool, work: u64) Exception!lzma_onprem.Options {
    const dict = try dictionaryOf(records, 6, 1, 1 << 23);
    const params = try matchParams(records, encode, 6);
    return .{
        .properties = lzma2_model.defaultProperties(dict),
        .unpack_size = null,
        .marker_required = true,
        .max_work = work,
        .match_finder_depth = params.depth,
        .lazy = params.lazy,
        .nice_len = params.nice_len,
        .match_finder = params.match_finder,
    };
}

fn lzma2Options(records: []const Record, encode: bool, work: u64) Exception!lzma2_onprem.Options {
    const dict = try dictionaryOf(records, 6, 1, 1 << 23);
    const params = try matchParams(records, encode, 6);
    return .{
        .dictionary_size = dict,
        .properties = lzma2_model.defaultProperties(dict),
        .max_work = work,
        .match_finder_depth = params.depth,
        .lazy = params.lazy,
        .nice_len = params.nice_len,
        .match_finder = params.match_finder,
    };
}

fn lzmaFileOptions(records: []const Record, encode: bool, input: []const u8, provider: Provider) Exception!lzma_file_engine_mod.Options {
    if (!encode) {
        const codec = lzma_file_onprem.decodeOptions(input) catch try lzma_file_onprem.encodeOptions(lzma_file_onprem.default_dictionary, null);
        return .{ .codec = codec, .provider = provider };
    }
    const dict = try dictionaryOf(records, 6, 1, lzma_file_onprem.default_dictionary);
    const properties_byte: ?u8 = if (scalar(records, 6, 6)) |value| try narrow(u8, value) else null;
    var codec = try lzma_file_onprem.encodeOptionsWithProperties(dict, input.len, properties_byte);
    const params = try matchParams(records, true, 6);
    codec.match_finder_depth = params.depth;
    codec.lazy = params.lazy;
    codec.nice_len = params.nice_len;
    codec.match_finder = params.match_finder;
    return .{ .codec = codec, .provider = provider };
}

fn xzOptions(records: []const Record, encode: bool, provider: Provider) Exception!xz_engine_mod.Options {
    const dict = try dictionaryOf(records, 7, 4, 1 << 23);
    var check: xz_onprem.Check = .crc32;
    if (scalar(records, 7, 1)) |value| {
        check = switch (value) {
            0 => .none,
            1 => .crc32,
            4 => .crc64,
            0x0A => .sha256,
            else => return error.UnsupportedException,
        };
    }
    var filters: xz_onprem.FilterChoice = .none;
    if (scalar(records, 7, 2)) |value| {
        filters = switch (value) {
            0 => .none,
            1 => .delta,
            2 => .x86,
            3 => .ppc,
            4 => .ia64,
            5 => .arm,
            6 => .armt,
            7 => .sparc,
            8 => .arm64,
            9 => .riscv,
            else => return error.CallException,
        };
    }
    var delta_distance: u16 = 1;
    if (filters == .delta) {
        if (scalar(records, 7, 5)) |value| {
            if (value < 1 or value > 256) return error.CallException;
            delta_distance = @intCast(value);
        }
    }
    var params = MatchParams{};
    if (encode) {
        var lazy_set = false;
        if (scalar(records, 7, 6)) |value| {
            if (value == 0) return error.CallException;
            params.depth = try narrow(u32, value);
        }
        if (scalar(records, 7, 7)) |value| {
            params.lazy = value != 0;
            lazy_set = true;
        }
        if (scalar(records, 7, 8)) |value| {
            if (value < 2 or value > 273) return error.CallException;
            params.nice_len = try narrow(u32, value);
        }
        if (scalar(records, 7, 9)) |value| {
            params.match_finder = switch (value) {
                0 => .hash_chain,
                1 => .bt4,
                else => return error.CallException,
            };
        }
        if (!lazy_set and params.match_finder == .bt4) params.lazy = true;
    }
    const block_size: u32 = if (scalar(records, 7, 3)) |value| try narrow(u32, value) else 0;
    return .{
        .codec = .{
            .dictionary_size = dict,
            .check = check,
            .filters = filters,
            .delta_distance = delta_distance,
            .match_finder_depth = params.depth,
            .lazy = params.lazy,
            .nice_len = params.nice_len,
            .match_finder = params.match_finder,
            .block_size = block_size,
        },
        .provider = provider,
    };
}

fn ppmdOptions(records: []const Record) Exception!ppmd_spec.Options {
    var options: ppmd_spec.Options = .{ .order = 6, .mem_size = 16 << 20 };
    if (scalar(records, 11, 1)) |value| options.order = try narrow(u32, value);
    if (scalar(records, 11, 2)) |value| options.mem_size = try narrow(u32, value);
    if (scalar(records, 11, 3)) |_| options.unpack_size = scalar(records, 11, 3).?;
    return options;
}

fn bcjOptions(records: []const Record) Exception!bcj_engine_mod.Options {
    const kind_value = scalar(records, 10, 2) orelse return error.CallException;
    const kind_byte = try narrow(u8, kind_value);
    const kind = bcj_onprem.fromId(kind_byte) orelse return error.CallException;
    var options: bcj_engine_mod.Options = .{ .kind = kind };
    if (scalar(records, 10, 3)) |value| options.start_offset = try narrow(u32, value);
    if (options.start_offset % bcj_onprem.alignment(kind) != 0) return error.CallException;
    return options;
}

fn deltaOptions(records: []const Record) Exception!delta_engine_mod.Options {
    var options: delta_engine_mod.Options = .{};
    if (scalar(records, 10, 1)) |value| {
        options.distance = delta_onprem.Distance.fromSpan(value) orelse return error.CallException;
    }
    return options;
}

const bcj2_streams_present = struct {
    fn build(records: []const Record) Exception!bcj2_engine_mod.Options {
        const unpacked = scalar(records, 10, 7) orelse return error.CallException;
        return .{
            .streams = .{
                .main = &.{},
                .call = bytesTag(records, 10, 4) orelse return error.CallException,
                .jump = bytesTag(records, 10, 5) orelse return error.CallException,
                .rc = bytesTag(records, 10, 6) orelse return error.CallException,
            },
            .unpacked_size = unpacked,
        };
    }
};

fn zdictOptions(records: []const Record, provider: Provider) Exception!zdict_engine_mod.Options {
    var options: zdict_engine_mod.Options = .{
        .provider = provider,
        .sample_size = scalar(records, 13, 2) orelse 0,
    };
    if (scalar(records, 13, 3)) |value| options.dictionary_size = value;
    return options;
}

fn zstdSeekOptions(records: []const Record, provider: Provider) Exception!zstd_seek_onprem.Options {
    var options: zstd_seek_onprem.Options = .{};
    if (scalar(records, 13, 1)) |value| {
        const frame_size = try narrow(u32, value);
        if (frame_size < zstd_seek_onprem.frame_size_min or frame_size > zstd_seek_onprem.frame_size_max) return error.CallException;
        options.frame_size = frame_size;
    }
    options.tuning.provider = provider;
    return options;
}

pub fn encodedBound(format: u32, input_len: usize, records: []const Record, provider: Provider) ?usize {
    const opts_encode = true;
    _ = opts_encode;
    return switch (format) {
        format_deflate => DeflateEngine.encodedSizeBound(input_len, .{ .codec = deflateOptions(records, true) catch return null, .provider = provider }),
        format_gzip => GzipEngine.encodedSizeBound(input_len, gzipOptions(records, true, provider) catch return null),
        format_zlib => ZlibEngine.encodedSizeBound(input_len, zlibOptions(records, true, provider) catch return null),
        format_zstd => ZstdEngine.encodedSizeBound(input_len, zstdOptions(records, true, provider, std.math.maxInt(u64)) catch return null),
        format_zstd_seekable => blk: {
            const codec_opts = zstdSeekOptions(records, provider) catch return null;
            break :blk ZstdSeekEngine.encodedSizeBound(input_len, .{ .codec = codec_opts });
        },
        format_brotli => BrotliEngine.encodedSizeBound(input_len, brotliOptions(records, true) catch return null),
        format_bzip2 => Bzip2Engine.encodedSizeBound(input_len, bzip2Options(records, true, provider, std.math.maxInt(u64)) catch return null),
        format_lzma => LzmaEngine.encodedSizeBound(input_len, lzmaOptions(records, true, std.math.maxInt(u64)) catch return null),
        format_lzma2 => Lzma2Engine.encodedSizeBound(input_len, lzma2Options(records, true, std.math.maxInt(u64)) catch return null),
        format_lzma_file => LzmaFileEngine.encodedSizeBound(input_len, .{ .codec = lzma_file_onprem.encodeOptions(lzma_file_onprem.default_dictionary, input_len) catch return null, .provider = provider }),
        format_xz => XzEngine.encodedSizeBound(input_len, xzOptions(records, true, provider) catch return null),
        format_lz4 => Lz4Engine.encodedSizeBound(input_len, lz4Options(records, true, provider, std.math.maxInt(u64)) catch return null),
        format_ppmd => PpmdEngine.encodedSizeBound(input_len, ppmdOptions(records) catch return null),
        format_zdict => ZdictEngine.encodedSizeBound(input_len, zdictOptions(records, provider) catch return null),
        format_bcj => BcjEngine.encodedSizeBound(input_len, bcjOptions(records) catch return null),
        format_delta => DeltaEngine.encodedSizeBound(input_len, deltaOptions(records) catch return null),
        format_lzo => LzoEngine.encodedSizeBound(input_len, .{}),
        else => null,
    };
}

pub fn extraScratch(format: u32, input_len: usize, records: []const Record, provider: Provider) usize {
    if (format != format_zstd_seekable) return 0;
    const codec_opts = zstdSeekOptions(records, provider) catch return 0;
    const frame_options = zstd_seek_onprem.frameOptions(codec_opts);
    const zstd_onprem = @import("../representation/zstd/onprem.zig");
    const plan = zstd_onprem.encodePlanForDictionaryLen(0, codec_opts.frame_size, frame_options);
    const workspace_bytes = plan.workspace_u32_count * @sizeOf(u32);
    const records_bytes = zstd_seek_onprem.frameCountFor(input_len, codec_opts) * @sizeOf(zstd_seek_onprem.Record);
    return std.mem.alignForward(usize, workspace_bytes, 8) + records_bytes;
}

fn lzma2DecodedLen(input: []const u8, options: lzma2_onprem.Options) ?usize {
    if (input.len == 0) return null;
    const scan = lzma2_onprem.scan(input, options.max_work) catch return null;
    return scan.decoded;
}

pub fn decodedSizeOfReader(format: u32, reader: *std.Io.Reader, input_len: usize, work: u64) ?usize {
    return switch (format) {
        format_lzma2 => lzma2_onprem.scanReader(reader, input_len, work) catch null,
        else => null,
    };
}

pub fn workspaceFor(format: u32, encode: bool, input: []const u8, input_len: usize, decoded_hint: ?usize, records: []const Record, provider: Provider, work: u64) usize {
    if (encode) {
        return switch (format) {
            format_deflate => DeflateEngine.encodeWorkspaceSizeFor(input_len, .{ .codec = deflateOptions(records, true) catch return 0, .provider = provider }),
            format_gzip => GzipEngine.encodeWorkspaceSizeFor(input_len, gzipOptions(records, true, provider) catch return 0),
            format_zlib => ZlibEngine.encodeWorkspaceSizeFor(input_len, zlibOptions(records, true, provider) catch return 0),
            format_zstd => ZstdEngine.encodeWorkspaceSizeFor(input_len, zstdOptions(records, true, provider, work) catch return 0),
            format_zstd_seekable => ZstdSeekEngine.encodeWorkspaceSizeFor(input_len, .{ .codec = zstdSeekOptions(records, provider) catch return 0 }),
            format_brotli => BrotliEngine.encodeWorkspaceSizeFor(input_len, brotliOptions(records, true) catch return 0),
            format_bzip2 => bzip2EncodeWorkspace(input_len, records, provider, work),
            format_lzma => LzmaEngine.encodeWorkspaceSizeFor(input_len, lzmaOptions(records, true, work) catch return 0),
            format_lzma2 => Lzma2Engine.encodeWorkspaceSizeFor(input_len, lzma2Options(records, true, work) catch return 0),
            format_lzma_file => LzmaFileEngine.encodeWorkspaceSizeFor(input_len, lzmaFileOptions(records, true, input, provider) catch return 0),
            format_xz => XzEngine.encodeWorkspaceSizeFor(input_len, xzOptions(records, true, provider) catch return 0),
            format_lz4 => Lz4Engine.encodeWorkspaceSizeFor(input_len, lz4Options(records, true, provider, work) catch return 0),
            format_ppmd => PpmdEngine.encodeWorkspaceSizeFor(input_len, ppmdOptions(records) catch return 0),
            format_zdict => ZdictEngine.encodeWorkspaceSizeFor(input_len, zdictOptions(records, provider) catch return 0),
            format_bcj => BcjEngine.encodeWorkspaceSizeFor(input_len, bcjOptions(records) catch return 0),
            format_delta => DeltaEngine.encodeWorkspaceSizeFor(input_len, deltaOptions(records) catch return 0),
            format_lzo => LzoEngine.encodeWorkspaceSizeFor(input_len, .{}),
            else => 0,
        };
    }
    return switch (format) {
        format_deflate => DeflateEngine.decodeWorkspaceSizeFor(input, .{ .codec = deflate_onprem.default_options, .provider = provider }),
        format_gzip => GzipEngine.decodeWorkspaceSizeFor(input, gzipOptions(records, false, provider) catch return 0),
        format_zlib => ZlibEngine.decodeWorkspaceSizeFor(input, zlibOptions(records, false, provider) catch return 0),
        format_zstd => ZstdEngine.decodeWorkspaceSizeFor(input, zstdOptions(records, false, provider, work) catch return 0),
        format_zstd_seekable => ZstdSeekEngine.decodeWorkspaceSizeFor(input, .{ .codec = zstdSeekOptions(records, provider) catch return 0 }),
        format_brotli => BrotliEngine.decodeWorkspaceSizeFor(input, brotliOptions(records, false) catch return 0),
        format_bzip2 => bzip2DecodeWorkspace(records, provider, work),
        format_lzma => LzmaEngine.decodeWorkspaceSizeFor(input, lzmaOptions(records, false, work) catch return 0),
        format_lzma2 => blk: {
            const options = lzma2Options(records, false, work) catch return 0;
            const decoded = decoded_hint orelse lzma2DecodedLen(input, options);
            break :blk lzma2_seam.decodeWorkspaceSize(provider, decoded, options);
        },
        format_lzma_file => LzmaFileEngine.decodeWorkspaceSizeFor(input, lzmaFileOptions(records, false, input, provider) catch return 0),
        format_xz => XzEngine.decodeWorkspaceSizeFor(input, xzOptions(records, false, provider) catch return 0),
        format_lz4 => Lz4Engine.decodeWorkspaceSizeFor(input, lz4Options(records, false, provider, work) catch return 0),
        format_ppmd => PpmdEngine.decodeWorkspaceSizeFor(input, ppmdOptions(records) catch return 0),
        format_zdict => 0,
        format_bcj => BcjEngine.decodeWorkspaceSizeFor(input, bcjOptions(records) catch return 0),
        format_bcj2 => Bcj2Engine.decodeWorkspaceSizeFor(input, bcj2_streams_present.build(records) catch return 0),
        format_delta => DeltaEngine.decodeWorkspaceSizeFor(input, deltaOptions(records) catch return 0),
        format_lzo => LzoEngine.decodeWorkspaceSizeFor(input, .{}),
        else => 0,
    };
}

fn bzip2EncodeWorkspace(input_len: usize, records: []const Record, provider: Provider, work: u64) usize {
    const options = bzip2Options(records, true, provider, work) catch return 0;
    if (comptime (options_impl == .system)) return Bzip2SystemEngine.encodeWorkspaceSizeFor(input_len, options);
    if (comptime options_impl == .vendor) return Bzip2VendorEngine.encodeWorkspaceSizeFor(input_len, options);
    if (comptime options_impl == .mergeable) {
        if (bzip2_system_linked and provider == .system) return Bzip2SystemEngine.encodeWorkspaceSizeFor(input_len, options);
        if (provider == .vendor) return Bzip2VendorEngine.encodeWorkspaceSizeFor(input_len, options);
    }
    return Bzip2Engine.encodeWorkspaceSizeFor(input_len, options);
}

fn bzip2DecodeWorkspace(records: []const Record, provider: Provider, work: u64) usize {
    const options = bzip2Options(records, false, provider, work) catch return 0;
    if (comptime (options_impl == .system)) return Bzip2SystemEngine.decodeWorkspaceSize(options);
    if (comptime options_impl == .vendor) return Bzip2VendorEngine.decodeWorkspaceSize(options);
    if (comptime options_impl == .mergeable) {
        if (bzip2_system_linked and provider == .system) return Bzip2SystemEngine.decodeWorkspaceSize(options);
        if (provider == .vendor) return Bzip2VendorEngine.decodeWorkspaceSize(options);
    }
    return Bzip2Engine.decodeWorkspaceSize(options);
}

pub fn frameContentSize(format: u32, input: []const u8, records: []const Record, provider: Provider) ?u64 {
    return switch (format) {
        format_zstd => ZstdEngine.frameContentSize(input, zstdOptions(records, false, provider, std.math.maxInt(u64)) catch return null) catch return null,
        format_lz4 => Lz4Engine.frameContentSize(input, lz4Options(records, false, provider, std.math.maxInt(u64)) catch return null) catch return null,
        format_ppmd => scalar(records, 11, 3),
        format_bcj2 => scalar(records, 10, 7),
        format_lzma_file => blk: {
            const header = lzma_file_onprem.Header.parse(input) catch break :blk null;
            break :blk header.unpack_size;
        },
        else => null,
    };
}

pub fn decodedSizeOf(format: u32, input: []const u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    return switch (format) {
        format_deflate => DeflateEngine.decodedSize(input, scratch, .{ .codec = deflate_onprem.default_options, .provider = provider }),
        format_gzip => GzipEngine.decodedSize(input, scratch, try gzipOptions(records, false, provider)),
        format_zlib => ZlibEngine.decodedSize(input, scratch, try zlibOptions(records, false, provider)),
        format_zstd => ZstdEngine.decodedSize(input, scratch, try zstdOptions(records, false, provider, work)),
        format_zstd_seekable => ZstdSeekEngine.decodedSize(input, scratch, .{ .codec = try zstdSeekOptions(records, provider) }),
        format_brotli => BrotliEngine.decodedSize(input, scratch, try brotliOptions(records, false)),
        format_bzip2 => bzip2DecodedSize(input, scratch, records, provider, work),
        format_lzma => lzma_seam.decodedSize(provider, input, scratch, try lzmaOptions(records, false, work)),
        format_lzma2 => lzma2_seam.decodedSize(provider, input, scratch, try lzma2Options(records, false, work)),
        format_lzma_file => LzmaFileEngine.decodedSize(input, scratch, try lzmaFileOptions(records, false, input, provider)),
        format_xz => XzEngine.decodedSize(input, scratch, try xzOptions(records, false, provider)),
        format_lz4 => Lz4Engine.decodedSize(input, scratch, try lz4Options(records, false, provider, work)),
        format_ppmd => PpmdEngine.decodedSize(input, scratch, try ppmdOptions(records)),
        format_zdict => ZdictEngine.decodedSize(input, scratch, try zdictOptions(records, provider)),
        format_bcj => BcjEngine.decodedSize(input, scratch, try bcjOptions(records)),
        format_bcj2 => Bcj2Engine.decodedSize(input, scratch, try bcj2_streams_present.build(records)),
        format_delta => DeltaEngine.decodedSize(input, scratch, try deltaOptions(records)),
        format_lzo => LzoEngine.decodedSize(input, scratch, .{}),
        else => error.UnsupportedException,
    };
}

fn bzip2DecodedSize(input: []const u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try bzip2Options(records, false, provider, work);
    if (comptime (options_impl == .system)) return Bzip2SystemEngine.decodedSize(input, scratch, options);
    if (comptime options_impl == .vendor) return Bzip2VendorEngine.decodedSize(input, scratch, options);
    if (comptime options_impl == .mergeable) {
        if (bzip2_system_linked and provider == .system) return Bzip2SystemEngine.decodedSize(input, scratch, options);
        if (provider == .vendor) return Bzip2VendorEngine.decodedSize(input, scratch, options);
    }
    return Bzip2Engine.decodedSize(input, scratch, options);
}

pub fn encodeRun(format: u32, input: []const u8, output: []u8, scratch: []u8, extra: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    return switch (format) {
        format_deflate => blk: {
            const options: DeflateEngine.Options = .{ .codec = try deflateOptions(records, true), .provider = provider };
            break :blk @call(.never_inline, DeflateEngine.encode, .{ input, output, scratch, options });
        },
        format_gzip => @call(.never_inline, GzipEngine.encode, .{ input, output, scratch, try gzipOptions(records, true, provider) }),
        format_zlib => @call(.never_inline, ZlibEngine.encode, .{ input, output, scratch, try zlibOptions(records, true, provider) }),
        format_zstd => @call(.never_inline, ZstdEngine.encode, .{ input, output, scratch, try zstdOptions(records, true, provider, work) }),
        format_zstd_seekable => blk: {
            const codec_opts = try zstdSeekOptions(records, provider);
            const frame_options = zstd_seek_onprem.frameOptions(codec_opts);
            const zstd_onprem = @import("../representation/zstd/onprem.zig");
            const plan = zstd_onprem.encodePlanForDictionaryLen(0, codec_opts.frame_size, frame_options);
            const ws_bytes = plan.workspace_u32_count * @sizeOf(u32);
            const aligned_ws = std.mem.alignForward(usize, ws_bytes, 8);
            if (extra.len < aligned_ws) return error.CapacityException;
            const ws_ptr: [*]u32 = @ptrCast(@alignCast(extra.ptr));
            const workspace = ws_ptr[0..plan.workspace_u32_count];
            const rec_count = zstd_seek_onprem.frameCountFor(input.len, codec_opts);
            if (extra.len < aligned_ws + rec_count * @sizeOf(zstd_seek_onprem.Record)) return error.CapacityException;
            const rec_ptr: [*]zstd_seek_onprem.Record = @ptrCast(@alignCast(extra.ptr + aligned_ws));
            const recs = rec_ptr[0..rec_count];
            const seek_options: ZstdSeekEngine.Options = .{ .codec = codec_opts, .workspace = workspace, .records = recs };
            break :blk @call(.never_inline, ZstdSeekEngine.encode, .{ input, output, scratch, seek_options });
        },
        format_brotli => @call(.never_inline, BrotliEngine.encode, .{ input, output, scratch, try brotliOptions(records, true) }),
        format_bzip2 => @call(.never_inline, bzip2EncodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma => @call(.never_inline, lzmaEncodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma2 => @call(.never_inline, lzma2EncodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma_file => @call(.never_inline, LzmaFileEngine.encode, .{ input, output, scratch, try lzmaFileOptions(records, true, input, provider) }),
        format_xz => @call(.never_inline, XzEngine.encode, .{ input, output, scratch, try xzOptions(records, true, provider) }),
        format_lz4 => @call(.never_inline, Lz4Engine.encode, .{ input, output, scratch, try lz4Options(records, true, provider, work) }),
        format_ppmd => @call(.never_inline, PpmdEngine.encode, .{ input, output, scratch, try ppmdOptions(records) }),
        format_zdict => @call(.never_inline, ZdictEngine.encode, .{ input, output, scratch, try zdictOptions(records, provider) }),
        format_bcj => @call(.never_inline, BcjEngine.encode, .{ input, output, scratch, try bcjOptions(records) }),
        format_delta => @call(.never_inline, DeltaEngine.encode, .{ input, output, scratch, try deltaOptions(records) }),
        format_lzo => blk: {
            const lzo_options: LzoEngine.Options = .{};
            break :blk @call(.never_inline, LzoEngine.encode, .{ input, output, scratch, lzo_options });
        },
        else => error.UnsupportedException,
    };
}

fn bzip2EncodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try bzip2Options(records, true, provider, work);
    if (comptime (options_impl == .system)) return Bzip2SystemEngine.encode(input, output, scratch, options);
    if (comptime options_impl == .vendor) return Bzip2VendorEngine.encode(input, output, scratch, options);
    if (comptime options_impl == .mergeable) {
        if (bzip2_system_linked and provider == .system) return Bzip2SystemEngine.encode(input, output, scratch, options);
        if (provider == .vendor) return Bzip2VendorEngine.encode(input, output, scratch, options);
    }
    return Bzip2Engine.encode(input, output, scratch, options);
}

fn lzmaEncodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try lzmaOptions(records, true, work);
    if (comptime (lzma_impl == .system)) {
        if (comptime lzma_system_linked) return LzmaSystemEngine.encode(input, output, scratch, options);
        return error.UnsupportedException;
    }
    if (comptime (lzma_impl == .mergeable and lzma_system_linked)) {
        if (provider == .system) return LzmaSystemEngine.encode(input, output, scratch, options);
    }
    return LzmaEngine.encode(input, output, scratch, options);
}

fn lzma2EncodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try lzma2Options(records, true, work);
    if (comptime (lzma2_impl == .system)) {
        if (comptime lzma2_system_linked) return Lzma2SystemEngine.encode(input, output, scratch, options);
        return error.UnsupportedException;
    }
    if (comptime lzma2_impl == .vendor) return Lzma2VendorEngine.encode(input, output, scratch, options);
    if (comptime lzma2_impl == .mergeable) {
        if (comptime lzma2_system_linked) {
            if (provider == .system) return Lzma2SystemEngine.encode(input, output, scratch, options);
        }
        if (provider == .vendor) return Lzma2VendorEngine.encode(input, output, scratch, options);
    }
    return Lzma2Engine.encode(input, output, scratch, options);
}

pub fn decodeRun(format: u32, input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    return switch (format) {
        format_deflate => blk: {
            const options: DeflateEngine.Options = .{ .codec = deflate_onprem.default_options, .provider = provider };
            break :blk @call(.never_inline, DeflateEngine.decode, .{ input, output, scratch, options });
        },
        format_gzip => @call(.never_inline, GzipEngine.decode, .{ input, output, scratch, try gzipOptions(records, false, provider) }),
        format_zlib => @call(.never_inline, ZlibEngine.decode, .{ input, output, scratch, try zlibOptions(records, false, provider) }),
        format_zstd => blk: {
            const options = try zstdOptions(records, false, provider, work);
            if (options.dictionary == null and output.len >= @as(usize, options.window_size) + zstd_seam.block_size_max) {
                break :blk @call(.never_inline, ZstdEngine.decodeInPlace, .{ input, output, scratch, options });
            }
            var writer = std.Io.Writer.fixed(output);
            try @call(.never_inline, ZstdEngine.decodeToWriter, .{ input, &writer, scratch, options });
            break :blk writer.end;
        },
        format_zstd_seekable => blk: {
            const seek_options: ZstdSeekEngine.Options = .{ .codec = try zstdSeekOptions(records, provider) };
            break :blk @call(.never_inline, ZstdSeekEngine.decode, .{ input, output, scratch, seek_options });
        },
        format_brotli => @call(.never_inline, BrotliEngine.decode, .{ input, output, scratch, try brotliOptions(records, false) }),
        format_bzip2 => @call(.never_inline, bzip2DecodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma => @call(.never_inline, lzmaDecodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma2 => @call(.never_inline, lzma2DecodeRun, .{ input, output, scratch, records, provider, work }),
        format_lzma_file => @call(.never_inline, LzmaFileEngine.decodeInPlace, .{ input, output, scratch, try lzmaFileOptions(records, false, input, provider) }),
        format_xz => @call(.never_inline, XzEngine.decode, .{ input, output, scratch, try xzOptions(records, false, provider) }),
        format_lz4 => @call(.never_inline, Lz4Engine.decode, .{ input, output, scratch, try lz4Options(records, false, provider, work) }),
        format_ppmd => @call(.never_inline, PpmdEngine.decode, .{ input, output, scratch, try ppmdOptions(records) }),
        format_zdict => @call(.never_inline, ZdictEngine.decode, .{ input, output, scratch, try zdictOptions(records, provider) }),
        format_bcj => @call(.never_inline, BcjEngine.decode, .{ input, output, scratch, try bcjOptions(records) }),
        format_bcj2 => @call(.never_inline, Bcj2Engine.decode, .{ input, output, scratch, try bcj2_streams_present.build(records) }),
        format_delta => @call(.never_inline, DeltaEngine.decode, .{ input, output, scratch, try deltaOptions(records) }),
        format_lzo => blk: {
            const lzo_options: LzoEngine.Options = .{};
            break :blk @call(.never_inline, LzoEngine.decode, .{ input, output, scratch, lzo_options });
        },
        else => error.UnsupportedException,
    };
}

fn bzip2DecodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try bzip2Options(records, false, provider, work);
    if (comptime (options_impl == .system)) return Bzip2SystemEngine.decode(input, output, scratch, options);
    if (comptime options_impl == .vendor) return Bzip2VendorEngine.decode(input, output, scratch, options);
    if (comptime options_impl == .mergeable) {
        if (bzip2_system_linked and provider == .system) return Bzip2SystemEngine.decode(input, output, scratch, options);
        if (provider == .vendor) return Bzip2VendorEngine.decode(input, output, scratch, options);
    }
    return Bzip2Engine.decode(input, output, scratch, options);
}

fn lzmaDecodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try lzmaOptions(records, false, work);
    return lzma_seam.decode(provider, input, output, scratch, options);
}

fn lzma2DecodeRun(input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) Exception!usize {
    const options = try lzma2Options(records, false, work);
    return lzma2_seam.decode(provider, input, output, scratch, options);
}

pub fn checkOptions(format: u32, encode: bool, records: []const Record, provider: Provider, work: u64) Exception!void {
    switch (format) {
        format_deflate => _ = try deflateOptions(records, encode),
        format_gzip => _ = try gzipOptions(records, encode, provider),
        format_zlib => _ = try zlibOptions(records, encode, provider),
        format_zstd => _ = try zstdOptions(records, encode, provider, work),
        format_zstd_seekable => _ = try zstdSeekOptions(records, provider),
        format_brotli => _ = try brotliOptions(records, encode),
        format_bzip2 => _ = try bzip2Options(records, encode, provider, work),
        format_lzma => _ = try lzmaOptions(records, encode, work),
        format_lzma2 => _ = try lzma2Options(records, encode, work),
        format_lzma_file => _ = try lzmaFileOptions(records, encode, &.{}, provider),
        format_xz => _ = try xzOptions(records, encode, provider),
        format_lz4 => _ = try lz4Options(records, encode, provider, work),
        format_ppmd => _ = try ppmdOptions(records),
        format_zdict => _ = try zdictOptions(records, provider),
        format_bcj => _ = try bcjOptions(records),
        format_bcj2 => _ = try bcj2_streams_present.build(records),
        format_delta => _ = try deltaOptions(records),
        format_lzo => {},
        else => return error.UnsupportedException,
    }
}

fn countLzmaFileActual(input: []const u8, scratch: []u8, provider: Provider) Exception!usize {
    const header = try lzma_file_onprem.Header.parse(input);
    var codec = header.decodeOptions();
    codec.unpack_size = null;
    codec.marker_required = true;
    codec.allow_eopm = true;
    codec.reject_trailing = false;
    return lzma_seam.decodedSize(provider, input[lzma_file_onprem.Header.wire_size..], scratch, codec);
}

pub fn decodePrefix(format: u32, input: []const u8, output: []u8, scratch: []u8, records: []const Record, provider: Provider, work: u64) struct { produced: usize, failure: ?Exception } {
    if (format != format_lzma_file) {
        const produced = decodeRun(format, input, output, scratch, records, provider, work) catch |err| return .{ .produced = 0, .failure = err };
        return .{ .produced = produced, .failure = null };
    }
    const opts = lzmaFileOptions(records, false, input, provider) catch return .{ .produced = 0, .failure = error.CallException };
    const produced = LzmaFileEngine.decodeInPlace(input, output, scratch, opts) catch |err| {
        const actual = countLzmaFileActual(input, scratch, provider) catch 0;
        return .{ .produced = @min(actual, output.len), .failure = err };
    };
    return .{ .produced = produced, .failure = null };
}
