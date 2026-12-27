const std = @import("std");

pub const Library = enum {
    zlib,
    lzo,
    lz4,
    liblzma,
    zstd,
    fast_lzma2,
    bzip2,
    openssl,
    sevenzip,
    libarchive,
    libzip,
    squashfs,
    squashfs_writer,

    pub fn snake(self: Library) []const u8 {
        return @tagName(self);
    }
};

pub const Identity = struct {
    id: u32,
    name: []const u8,
    header_stem: []const u8,
    foreign_name: []const u8,
    map_path: []const u8,
};

pub fn identity(library: Library) Identity {
    const name = @tagName(library);
    return switch (library) {
        .zlib => .{ .id = 1, .name = name, .header_stem = "zlib", .foreign_name = name, .map_path = "build/providers/data/maps/zlib.txt" },
        .zstd => .{ .id = 2, .name = name, .header_stem = "zstd", .foreign_name = name, .map_path = "build/providers/data/maps/zstd.txt" },
        .lz4 => .{ .id = 3, .name = name, .header_stem = "lz4", .foreign_name = name, .map_path = "build/providers/data/maps/lz4.txt" },
        .bzip2 => .{ .id = 4, .name = name, .header_stem = "bzip2", .foreign_name = name, .map_path = "build/providers/data/maps/bzip2.txt" },
        .fast_lzma2 => .{ .id = 5, .name = name, .header_stem = "fast-lzma2", .foreign_name = name, .map_path = "build/providers/data/maps/fast-lzma2.txt" },
        .liblzma => .{ .id = 6, .name = name, .header_stem = "liblzma", .foreign_name = name, .map_path = "build/providers/data/maps/liblzma.txt" },
        .libarchive => .{ .id = 7, .name = name, .header_stem = "libarchive", .foreign_name = name, .map_path = "build/providers/data/maps/libarchive.txt" },
        .libzip => .{ .id = 8, .name = name, .header_stem = "libzip", .foreign_name = name, .map_path = "build/providers/data/maps/libzip.txt" },
        .openssl => .{ .id = 9, .name = name, .header_stem = "openssl", .foreign_name = name, .map_path = "build/providers/data/maps/openssl.txt" },
        .sevenzip => .{ .id = 10, .name = name, .header_stem = "sevenzip", .foreign_name = name, .map_path = "build/providers/data/maps/sevenzip.txt" },
        .squashfs => .{ .id = 11, .name = name, .header_stem = "squashfs/reader", .foreign_name = "squashfs", .map_path = "build/providers/data/maps/squashfs/reader.txt" },
        .squashfs_writer => .{ .id = 12, .name = name, .header_stem = "squashfs/writer", .foreign_name = "squashfs", .map_path = "build/providers/data/maps/squashfs/writer.txt" },
        .lzo => .{ .id = 13, .name = name, .header_stem = "lzo", .foreign_name = name, .map_path = "build/providers/data/maps/lzo.txt" },
    };
}

pub fn byName(name: []const u8) ?Library {
    return std.meta.stringToEnum(Library, name);
}

pub const GroupTarget = enum {
    any,
    posix,
    windows,

    pub fn matches(self: GroupTarget, os: std.Target.Os.Tag) bool {
        return switch (self) {
            .any => true,
            .posix => os != .windows,
            .windows => os == .windows,
        };
    }
};

pub const Language = enum {
    c,
    cxx,

    pub fn isCxx(self: Language) bool {
        return self == .cxx;
    }
};

pub const Group = struct {
    sources: []const []const u8,
    flags: []const []const u8 = &.{},
    target: GroupTarget = .any,
    language: Language = .c,
};

pub const Generated = struct {
    destination: []const u8,
    source: []const u8,
};

pub const Configure = struct {
    inputs: []const []const u8 = &.{},
    sources: []const []const u8 = &.{},
    include: []const u8,
};

pub const Unsupported = struct {
    os: std.Target.Os.Tag,
    reason: []const u8,
};

pub const ForeignException = struct {
    kind: []const u8,
    name: []const u8,
    reason: []const u8,
};

pub const Prebuilt = struct {
    target_aarch64: []const u8,
    target_x86_64: []const u8,
    headers: []const []const u8,
    objects: []const u8,
};

pub const Cxx = struct {
    manifest: []const u8,
    externals: []const u8,
};

pub const Closure = struct {
    library: Library,
    path: []const u8,
    revision: []const u8,
    version: []const u8 = "",

    groups: []const Group,
    include_roots: []const []const u8,
    dependencies: []const Library = &.{},
    defines: []const []const u8 = &.{},
    sanitize_flags: []const []const u8 = &.{},

    patches: []const []const u8 = &.{},
    generated: []const Generated = &.{},
    exclude: []const []const u8 = &.{},
    configure: ?Configure = null,

    unsupported: []const Unsupported = &.{},

    bridge_headers: []const []const u8 = &.{},
    foreign_headers: []const []const u8 = &.{},
    foreign_quote_headers: []const []const u8 = &.{},
    foreign_exceptions: []const ForeignException = &.{},
    foreign_pending: []const ForeignException = &.{},

    cxx: ?Cxx = null,
    prebuilt: ?Prebuilt = null,
};

const squashfs_vendor = struct {
    pub const path = "vendor/squashfs-tools";
    pub const revision = "708c59ae80853b0845017c33b42e56061cc546cd";

    pub const include_roots = [_][]const u8{"squashfs-tools"};

    pub const dependencies = [_]Library{ .zlib, .lzo, .lz4, .liblzma, .zstd };

    pub const defines = [_][]const u8{
        "-DGZIP_SUPPORT",
        "-DLZO_SUPPORT",
        "-DLZ4_SUPPORT",
        "-DXZ_SUPPORT",
        "-DZSTD_SUPPORT",
        "-DCOMP_DEFAULT=\"gzip\"",
        "-D_FILE_OFFSET_BITS=64",
        "-D_LARGEFILE_SOURCE",
        "-D_GNU_SOURCE",
    };

    pub const codec_sources = [_][]const u8{
        "squashfs-tools/compressor.c",
        "squashfs-tools/gzip_wrapper.c",
        "squashfs-tools/lzo_wrapper.c",
        "squashfs-tools/lz4_wrapper.c",
        "squashfs-tools/xz_wrapper.c",
        "squashfs-tools/zstd_wrapper.c",
        "squashfs-tools/swap.c",
    };
};

const zlib = struct {
    const gz_sources = [_][]const u8{ "gzclose.c", "gzlib.c", "gzread.c", "gzwrite.c" };

    pub const closure: Closure = .{
        .library = .zlib,
        .path = "vendor/zlib",
        .revision = "99623ef7097352da7993ba614161fd6a311e046e",
        .groups = &.{
            .{ .sources = &.{
                "adler32.c", "compress.c", "crc32.c",    "deflate.c", "infback.c",
                "inffast.c", "inflate.c",  "inftrees.c", "trees.c",   "uncompr.c",
                "zutil.c",
            } },
            .{ .sources = &gz_sources, .flags = &.{"-D_POSIX_C_SOURCE=200809L"}, .target = .posix },
            .{ .sources = &gz_sources, .target = .windows },
        },
        .include_roots = &.{""},
        .patches = &.{"build/providers/patches/zlib/gzguts.h.patch"},
        .bridge_headers = &.{"zlib.h"},
        .foreign_headers = &.{"zlib.h"},
    };
};

const lzo = struct {
    pub const closure: Closure = .{
        .library = .lzo,
        .path = "vendor/lzo",
        .revision = "0083878c235a89ef96a009d1ff0b500f3a364e4b",
        .groups = &.{.{
            .sources = &.{
                "src/lzo_crc.c",
                "src/lzo_init.c",
                "src/lzo_ptr.c",
                "src/lzo_str.c",
                "src/lzo_util.c",
                "src/lzo1_99.c",
                "src/lzo1.c",
                "src/lzo1a_99.c",
                "src/lzo1a.c",
                "src/lzo1b_1.c",
                "src/lzo1b_2.c",
                "src/lzo1b_3.c",
                "src/lzo1b_4.c",
                "src/lzo1b_5.c",
                "src/lzo1b_6.c",
                "src/lzo1b_7.c",
                "src/lzo1b_8.c",
                "src/lzo1b_9.c",
                "src/lzo1b_99.c",
                "src/lzo1b_9x.c",
                "src/lzo1b_cc.c",
                "src/lzo1b_d1.c",
                "src/lzo1b_d2.c",
                "src/lzo1b_rr.c",
                "src/lzo1b_xx.c",
                "src/lzo1c_1.c",
                "src/lzo1c_2.c",
                "src/lzo1c_3.c",
                "src/lzo1c_4.c",
                "src/lzo1c_5.c",
                "src/lzo1c_6.c",
                "src/lzo1c_7.c",
                "src/lzo1c_8.c",
                "src/lzo1c_9.c",
                "src/lzo1c_99.c",
                "src/lzo1c_9x.c",
                "src/lzo1c_cc.c",
                "src/lzo1c_d1.c",
                "src/lzo1c_d2.c",
                "src/lzo1c_rr.c",
                "src/lzo1c_xx.c",
                "src/lzo1f_1.c",
                "src/lzo1f_9x.c",
                "src/lzo1f_d1.c",
                "src/lzo1f_d2.c",
                "src/lzo1x_1.c",
                "src/lzo1x_1k.c",
                "src/lzo1x_1l.c",
                "src/lzo1x_1o.c",
                "src/lzo1x_9x.c",
                "src/lzo1x_d1.c",
                "src/lzo1x_d2.c",
                "src/lzo1x_d3.c",
                "src/lzo1x_o.c",
                "src/lzo1y_1.c",
                "src/lzo1y_9x.c",
                "src/lzo1y_d1.c",
                "src/lzo1y_d2.c",
                "src/lzo1y_d3.c",
                "src/lzo1y_o.c",
                "src/lzo1z_9x.c",
                "src/lzo1z_d1.c",
                "src/lzo1z_d2.c",
                "src/lzo1z_d3.c",
                "src/lzo2a_9x.c",
                "src/lzo2a_d1.c",
                "src/lzo2a_d2.c",
            },
        }},
        .include_roots = &.{ "", "include" },
    };
};

const lz4 = struct {
    pub const closure: Closure = .{
        .library = .lz4,
        .path = "vendor/lz4",
        .revision = "aa4647fad575d01a874aaaadcdbe8e6a40e072f5",
        .groups = &.{.{
            .sources = &.{ "lib/lz4.c", "lib/lz4frame.c", "lib/lz4hc.c", "lib/xxhash.c" },
        }},
        .include_roots = &.{ "", "lib" },
        .defines = &.{ "-DXXH_NAMESPACE=LZ4_", "-DLZ4LIB_VISIBILITY=", "-DLZ4FLIB_VISIBILITY=" },
        .bridge_headers = &.{ "lz4.h", "lz4frame.h", "lz4hc.h" },
        .foreign_headers = &.{ "lz4.h", "lz4hc.h", "lz4frame.h" },
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "lz4",
            .reason = "LZ4F_preferences_t has an anonymous member, so the functions that take it by value are not callable.",
        }},
    };
};

const liblzma = struct {
    const sources = [_][]const u8{
        "src/common/tuklib_cgroup.c",
        "src/common/tuklib_cpucores.c",
        "src/common/tuklib_physmem.c",
        "src/liblzma/check/check.c",
        "src/liblzma/check/crc32_fast.c",
        "src/liblzma/check/crc64_fast.c",
        "src/liblzma/check/sha256.c",
        "src/liblzma/common/alone_decoder.c",
        "src/liblzma/common/alone_encoder.c",
        "src/liblzma/common/auto_decoder.c",
        "src/liblzma/common/block_buffer_decoder.c",
        "src/liblzma/common/block_buffer_encoder.c",
        "src/liblzma/common/block_decoder.c",
        "src/liblzma/common/block_encoder.c",
        "src/liblzma/common/block_header_decoder.c",
        "src/liblzma/common/block_header_encoder.c",
        "src/liblzma/common/block_util.c",
        "src/liblzma/common/common.c",
        "src/liblzma/common/easy_buffer_encoder.c",
        "src/liblzma/common/easy_decoder_memusage.c",
        "src/liblzma/common/easy_encoder_memusage.c",
        "src/liblzma/common/easy_encoder.c",
        "src/liblzma/common/easy_preset.c",
        "src/liblzma/common/file_info.c",
        "src/liblzma/common/filter_buffer_decoder.c",
        "src/liblzma/common/filter_buffer_encoder.c",
        "src/liblzma/common/filter_common.c",
        "src/liblzma/common/filter_decoder.c",
        "src/liblzma/common/filter_encoder.c",
        "src/liblzma/common/filter_flags_decoder.c",
        "src/liblzma/common/filter_flags_encoder.c",
        "src/liblzma/common/hardware_cputhreads.c",
        "src/liblzma/common/hardware_physmem.c",
        "src/liblzma/common/index_decoder.c",
        "src/liblzma/common/index_encoder.c",
        "src/liblzma/common/index_hash.c",
        "src/liblzma/common/index.c",
        "src/liblzma/common/lzip_decoder.c",
        "src/liblzma/common/microlzma_decoder.c",
        "src/liblzma/common/microlzma_encoder.c",
        "src/liblzma/common/outqueue.c",
        "src/liblzma/common/stream_buffer_decoder.c",
        "src/liblzma/common/stream_buffer_encoder.c",
        "src/liblzma/common/stream_decoder_mt.c",
        "src/liblzma/common/stream_decoder.c",
        "src/liblzma/common/stream_encoder_mt.c",
        "src/liblzma/common/stream_encoder.c",
        "src/liblzma/common/stream_flags_common.c",
        "src/liblzma/common/stream_flags_decoder.c",
        "src/liblzma/common/stream_flags_encoder.c",
        "src/liblzma/common/string_conversion.c",
        "src/liblzma/common/vli_decoder.c",
        "src/liblzma/common/vli_encoder.c",
        "src/liblzma/common/vli_size.c",
        "src/liblzma/delta/delta_common.c",
        "src/liblzma/delta/delta_decoder.c",
        "src/liblzma/delta/delta_encoder.c",
        "src/liblzma/lz/lz_decoder.c",
        "src/liblzma/lz/lz_encoder_mf.c",
        "src/liblzma/lz/lz_encoder.c",
        "src/liblzma/lzma/fastpos_table.c",
        "src/liblzma/lzma/lzma_decoder.c",
        "src/liblzma/lzma/lzma_encoder_optimum_fast.c",
        "src/liblzma/lzma/lzma_encoder_optimum_normal.c",
        "src/liblzma/lzma/lzma_encoder_presets.c",
        "src/liblzma/lzma/lzma_encoder.c",
        "src/liblzma/lzma/lzma2_decoder.c",
        "src/liblzma/lzma/lzma2_encoder.c",
        "src/liblzma/rangecoder/price_table.c",
        "src/liblzma/simple/arm.c",
        "src/liblzma/simple/arm64.c",
        "src/liblzma/simple/armthumb.c",
        "src/liblzma/simple/ia64.c",
        "src/liblzma/simple/powerpc.c",
        "src/liblzma/simple/riscv.c",
        "src/liblzma/simple/simple_coder.c",
        "src/liblzma/simple/simple_decoder.c",
        "src/liblzma/simple/simple_encoder.c",
        "src/liblzma/simple/sparc.c",
        "src/liblzma/simple/x86.c",
    };

    pub const closure: Closure = .{
        .library = .liblzma,
        .path = "vendor/xz",
        .revision = "4ff438ec456af147cd881dc2e168c7d555ef5b51",
        .groups = &.{
            .{ .sources = &sources, .flags = &.{ "-DMYTHREAD_POSIX", "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE" }, .target = .posix },
            .{ .sources = &sources, .flags = &.{"-DMYTHREAD_VISTA"}, .target = .windows },
        },
        .include_roots = &.{
            "src/liblzma/api",
            "src/liblzma/common",
            "src/liblzma/check",
            "src/liblzma/lz",
            "src/liblzma/rangecoder",
            "src/liblzma/lzma",
            "src/liblzma/delta",
            "src/liblzma/simple",
            "src/common",
        },
        .defines = &.{
            "-DHAVE_CHECK_CRC32",
            "-DHAVE_CHECK_CRC64",
            "-DHAVE_CHECK_SHA256",
            "-DHAVE_DECODERS",
            "-DHAVE_DECODER_ARM",
            "-DHAVE_DECODER_ARM64",
            "-DHAVE_DECODER_ARMTHUMB",
            "-DHAVE_DECODER_DELTA",
            "-DHAVE_DECODER_IA64",
            "-DHAVE_DECODER_LZMA1",
            "-DHAVE_DECODER_LZMA2",
            "-DHAVE_DECODER_POWERPC",
            "-DHAVE_DECODER_RISCV",
            "-DHAVE_DECODER_SPARC",
            "-DHAVE_DECODER_X86",
            "-DHAVE_ENCODERS",
            "-DHAVE_ENCODER_ARM",
            "-DHAVE_ENCODER_ARM64",
            "-DHAVE_ENCODER_ARMTHUMB",
            "-DHAVE_ENCODER_DELTA",
            "-DHAVE_ENCODER_IA64",
            "-DHAVE_ENCODER_LZMA1",
            "-DHAVE_ENCODER_LZMA2",
            "-DHAVE_ENCODER_POWERPC",
            "-DHAVE_ENCODER_RISCV",
            "-DHAVE_ENCODER_SPARC",
            "-DHAVE_ENCODER_X86",
            "-DHAVE_LZIP_DECODER",
            "-DHAVE_MF_BT2",
            "-DHAVE_MF_BT3",
            "-DHAVE_MF_BT4",
            "-DHAVE_MF_HC3",
            "-DHAVE_MF_HC4",
            "-DHAVE_VISIBILITY=0",
            "-DHAVE_STDINT_H",
            "-DHAVE_INTTYPES_H",
            "-DHAVE_STDBOOL_H",
            "-DHAVE__BOOL",
            "-DHAVE_FUNC_ATTRIBUTE_CONSTRUCTOR",
            "-DHAVE___BUILTIN_ASSUME_ALIGNED",
            "-DHAVE___BUILTIN_BSWAPXX",
            "-DTUKLIB_FAST_UNALIGNED_ACCESS",
            "-DTUKLIB_SYMBOL_PREFIX=lzma_",
        },
        .bridge_headers = &.{"lzma.h"},
        .foreign_headers = &.{"lzma.h"},
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "liblzma",
            .reason = "the lzma_allocator callback shape is not wired through a trampoline yet.",
        }},
    };
};

const zstd = struct {
    pub const closure: Closure = .{
        .library = .zstd,
        .path = "vendor/zstd",
        .revision = "916e8e70b33317d469a41ee837e47317807815c8",
        .groups = &.{.{
            .sources = &.{
                "lib/common/debug.c",                      "lib/common/entropy_common.c",
                "lib/common/error_private.c",              "lib/common/fse_decompress.c",
                "lib/common/pool.c",                       "lib/common/threading.c",
                "lib/common/xxhash.c",                     "lib/common/zstd_common.c",
                "lib/compress/fse_compress.c",             "lib/compress/hist.c",
                "lib/compress/huf_compress.c",             "lib/compress/zstd_compress.c",
                "lib/compress/zstd_compress_literals.c",   "lib/compress/zstd_compress_sequences.c",
                "lib/compress/zstd_compress_superblock.c", "lib/compress/zstd_double_fast.c",
                "lib/compress/zstd_fast.c",                "lib/compress/zstd_lazy.c",
                "lib/compress/zstd_ldm.c",                 "lib/compress/zstd_opt.c",
                "lib/compress/zstd_preSplit.c",            "lib/compress/zstdmt_compress.c",
                "lib/decompress/huf_decompress.c",         "lib/decompress/zstd_ddict.c",
                "lib/decompress/zstd_decompress.c",        "lib/decompress/zstd_decompress_block.c",
                "lib/dictBuilder/cover.c",                 "lib/dictBuilder/divsufsort.c",
                "lib/dictBuilder/fastcover.c",             "lib/dictBuilder/zdict.c",
            },
        }},
        .include_roots = &.{ "", "lib", "lib/common", "lib/compress", "lib/decompress", "lib/dictBuilder" },
        .defines = &.{ "-DXXH_NAMESPACE=ZSTD_", "-DZSTD_DISABLE_ASM", "-DZSTDLIB_VISIBILITY=", "-DZDICTLIB_VISIBILITY=", "-DZSTDERRORLIB_VISIBILITY=" },
        .bridge_headers = &.{ "zstd.h", "zstd_errors.h", "zdict.h", "stdk_zstd_xxhash_bridge.h" },
        .foreign_headers = &.{ "zstd.h", "zstd_errors.h", "zdict.h" },
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "zstd",
            .reason = "the descriptor cannot pass or return a structure by value, so ZSTD_cParam_getBounds and ZDICT_finalizeDictionary are not callable.",
        }},
        .generated = &.{.{
            .destination = "stdk_zstd_xxhash_bridge.h",
            .source = "build/providers/bridges/zstd/xxhash.h",
        }},
    };
};

const fast_lzma2 = struct {
    pub const closure: Closure = .{
        .library = .fast_lzma2,
        .path = "vendor/fast-lzma2",
        .revision = "9d13017df02e3a0c6cdd1dfd87e141a6a5e2ba30",
        .groups = &.{.{
            .sources = &.{
                "dict_buffer.c",   "fl2_common.c",    "fl2_compress.c", "fl2_decompress.c",
                "fl2_pool.c",      "fl2_threading.c", "lzma2_dec.c",    "lzma2_enc.c",
                "radix_bitpack.c", "radix_mf.c",      "radix_struct.c", "range_enc.c",
                "util.c",          "xxhash.c",
            },
        }},
        .include_roots = &.{""},
        .defines = &.{ "-DFL2_SINGLETHREAD", "-DFL2LIB_VISIBILITY=" },
        .bridge_headers = &.{"fast-lzma2.h"},
        .foreign_headers = &.{"fast-lzma2.h"},
    };
};

const bzip2 = struct {
    pub const closure: Closure = .{
        .library = .bzip2,
        .path = "vendor/bzip2",
        .revision = "bf905ea2251191ff9911ae7ec0cfc35d41f9f7f6",
        .groups = &.{
            .{
                .sources = &.{
                    "blocksort.c", "huffman.c",    "crctable.c", "randtable.c",
                    "compress.c",  "decompress.c", "bzlib.c",
                },
            },
            .{ .sources = &.{"stdk_crc32.c"} },
        },
        .include_roots = &.{""},
        .defines = &.{"-D_POSIX_C_SOURCE=200809L"},
        .bridge_headers = &.{ "bzlib.h", "stdk_bzip2_crc32_bridge.h" },
        .foreign_headers = &.{"bzlib.h"},
        .patches = &.{
            "build/providers/patches/bzip2/crctable.c.patch",
            "build/providers/patches/bzip2/bzlib_private.h.patch",
        },
        .generated = &.{
            .{
                .destination = "bz_version.h",
                .source = "build/providers/bridges/bzip2/version.h",
            },
            .{
                .destination = "stdk_crc32.c",
                .source = "build/providers/bridges/bzip2/crc32.c",
            },
            .{
                .destination = "stdk_bzip2_crc32_bridge.h",
                .source = "build/providers/bridges/bzip2/crc32.h",
            },
        },
    };
};

const openssl = struct {
    const sources = [_][]const u8{
        "crypto/sha/sha1dgst.c",
        "crypto/sha/sha256.c",
        "crypto/mem_clr.c",
    };

    const surface_headers = [_][]const u8{
        "openssl/evp.h",
        "openssl/bio.h",
        "openssl/err.h",
        "openssl/crypto.h",
        "openssl/x509.h",
        "openssl/pem.h",
        "openssl/ssl.h",
        "openssl/core.h",
        "openssl/core_dispatch.h",
        "openssl/core_names.h",
        "openssl/core_object.h",
        "openssl/params.h",
        "openssl/param_build.h",
        "openssl/provider.h",
    };

    const primitive_headers = [_][]const u8{ "openssl/sha.h", "openssl/aes.h" };

    const bridge_headers = [_][]const u8{"openssl/crypto.h"} ++ primitive_headers;

    const prebuilt_headers = surface_headers ++ primitive_headers;

    const objects = @embedFile("../providers/data/openssl/objects.txt");

    pub const closure: Closure = .{
        .library = .openssl,
        .path = "vendor/openssl",
        .revision = "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
        .groups = &.{
            .{ .sources = &sources },
            .{ .sources = &.{"crypto/aes/aes_core.c"}, .flags = &.{"-DOPENSSL_AES_CONST_TIME"} },
        },
        .include_roots = &.{ "include", "" },
        .defines = &.{
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
        },
        .configure = .{
            .inputs = &.{
                "include/openssl/configuration.h.in",
                "include/openssl/opensslv.h.in",
                "include/crypto/dso_conf.h.in",
            },
            .include = "openssl/include",
        },
        .exclude = &.{"include/openssl/evp.h"},
        .bridge_headers = &bridge_headers,
        .foreign_headers = &surface_headers,
        .prebuilt = .{
            .target_aarch64 = "darwin64-arm64-cc",
            .target_x86_64 = "darwin64-x86_64-cc",
            .headers = &prebuilt_headers,
            .objects = objects,
        },
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "openssl",
            .reason = "the pinned Configure build fetches no implementation for these algorithms: MD2, MD4, MDC2, Whirlpool, RC2, RC4, Blowfish, CAST5, IDEA, DES and SEED; a runtime EVP fetch probe returns NULL for each and no legacy provider loads.",
        }},
    };
};

const sevenzip = struct {
    const c_sources = [_][]const u8{
        "C/LzmaDec.c",    "C/Lzma2Dec.c",  "C/LzmaEnc.c",  "C/Lzma2Enc.c",
        "C/LzFind.c",     "C/LzFindOpt.c", "C/LzFindMt.c", "C/Lzma2DecMt.c",
        "C/XzCrc64Opt.c", "C/7zStream.c",  "C/CpuArch.c",  "C/Threads.c",
        "C/7zArcIn.c",    "C/7zDec.c",     "C/7zBuf.c",    "C/7zBuf2.c",
        "C/Bra.c",        "C/Bra86.c",     "C/Bcj2.c",     "C/Bcj2Enc.c",
        "C/Delta.c",      "C/Ppmd7.c",     "C/Ppmd7Dec.c", "C/Ppmd7Enc.c",
        "C/Ppmd7aDec.c",  "C/LzmaLib.c",
    };

    const cxx_sources = [_][]const u8{
        "CPP/7zip/Archive/7z/7zCompressionMode.cpp",
        "CPP/7zip/Archive/7z/7zDecode.cpp",
        "CPP/7zip/Archive/7z/7zEncode.cpp",
        "CPP/7zip/Archive/7z/7zExtract.cpp",
        "CPP/7zip/Archive/7z/7zFolderInStream.cpp",
        "CPP/7zip/Archive/7z/7zHandler.cpp",
        "CPP/7zip/Archive/7z/7zHandlerOut.cpp",
        "CPP/7zip/Archive/7z/7zHeader.cpp",
        "CPP/7zip/Archive/7z/7zIn.cpp",
        "CPP/7zip/Archive/7z/7zOut.cpp",
        "CPP/7zip/Archive/7z/7zProperties.cpp",
        "CPP/7zip/Archive/7z/7zSpecStream.cpp",
        "CPP/7zip/Archive/7z/7zUpdate.cpp",
        "CPP/7zip/Common/CreateCoder.cpp",
        "CPP/7zip/Common/CWrappers.cpp",
        "CPP/7zip/Common/FilterCoder.cpp",
        "CPP/7zip/Common/InBuffer.cpp",
        "CPP/7zip/Common/InOutTempBuffer.cpp",
        "CPP/7zip/Common/LimitedStreams.cpp",
        "CPP/7zip/Common/LockedStream.cpp",
        "CPP/7zip/Common/MemBlocks.cpp",
        "CPP/7zip/Common/MethodId.cpp",
        "CPP/7zip/Common/MethodProps.cpp",
        "CPP/7zip/Common/OffsetStream.cpp",
        "CPP/7zip/Common/OutBuffer.cpp",
        "CPP/7zip/Common/OutMemStream.cpp",
        "CPP/7zip/Common/ProgressMt.cpp",
        "CPP/7zip/Common/ProgressUtils.cpp",
        "CPP/7zip/Common/PropId.cpp",
        "CPP/7zip/Common/StreamBinder.cpp",
        "CPP/7zip/Common/StreamObjects.cpp",
        "CPP/7zip/Common/StreamUtils.cpp",
        "CPP/7zip/Common/UniqBlocks.cpp",
        "CPP/7zip/Common/VirtThread.cpp",
        "CPP/7zip/Archive/Common/CoderMixer2.cpp",
        "CPP/7zip/Archive/Common/DummyOutStream.cpp",
        "CPP/7zip/Archive/Common/HandlerOut.cpp",
        "CPP/7zip/Archive/Common/InStreamWithCRC.cpp",
        "CPP/7zip/Archive/Common/ItemNameUtils.cpp",
        "CPP/7zip/Archive/Common/MultiStream.cpp",
        "CPP/7zip/Archive/Common/OutStreamWithCRC.cpp",
        "CPP/7zip/Archive/Common/ParseProperties.cpp",
        "CPP/Windows/PropVariant.cpp",
        "CPP/Windows/PropVariantConv.cpp",
        "CPP/Windows/PropVariantUtils.cpp",
        "CPP/Windows/TimeUtils.cpp",
        "CPP/Windows/Synchronization.cpp",
        "CPP/Windows/System.cpp",
        "CPP/Windows/FileDir.cpp",
        "CPP/Windows/FileFind.cpp",
        "CPP/Windows/FileIO.cpp",
        "CPP/Windows/FileName.cpp",
        "CPP/Common/IntToString.cpp",
        "CPP/Common/MyString.cpp",
        "CPP/Common/MyVector.cpp",
        "CPP/Common/MyWindows.cpp",
        "CPP/Common/StringConvert.cpp",
        "CPP/Common/StringToInt.cpp",
        "CPP/Common/UTFConvert.cpp",
        "CPP/Common/Wildcard.cpp",
        "CPP/Common/NewHandler.cpp",
        "CPP/7zip/Compress/CopyCoder.cpp",
        "CPP/7zip/Compress/CopyRegister.cpp",
        "CPP/7zip/Compress/LzmaEncoder.cpp",
        "CPP/7zip/Compress/LzmaDecoder.cpp",
        "CPP/7zip/Compress/LzmaRegister.cpp",
        "CPP/7zip/Compress/Lzma2Encoder.cpp",
        "CPP/7zip/Compress/Lzma2Decoder.cpp",
        "CPP/7zip/Compress/Lzma2Register.cpp",
        "CPP/7zip/Compress/DeltaFilter.cpp",
        "CPP/7zip/Compress/BcjCoder.cpp",
        "CPP/7zip/Compress/BcjRegister.cpp",
        "CPP/7zip/Compress/Bcj2Coder.cpp",
        "CPP/7zip/Compress/Bcj2Register.cpp",
        "CPP/7zip/Compress/BranchMisc.cpp",
        "CPP/7zip/Compress/BranchRegister.cpp",
        "CPP/7zip/Compress/PpmdEncoder.cpp",
        "CPP/7zip/Compress/PpmdDecoder.cpp",
        "CPP/7zip/Compress/PpmdRegister.cpp",
        "stdk_sevenzip_writer.cpp",
    };

    pub const closure: Closure = .{
        .library = .sevenzip,
        .path = "vendor/7zip",
        .revision = "d3296e39e1f1f92c7b41c0c3848e65640428d42d",
        .groups = &.{
            .{ .sources = &c_sources },
            .{
                .sources = &.{"C/Alloc.c"},
                .flags = &.{"-D_POSIX_C_SOURCE=200809L"},
            },
            .{ .sources = &.{ "stdk_7z_archive.c", "stdk_crc32.c" } },
            .{ .language = .cxx, .sources = &cxx_sources },
        },
        .include_roots = &.{ "", "C", "CPP" },
        .defines = &.{ "-DZ7_ST", "-DZ7_PPMD_SUPPORT" },
        .bridge_headers = &.{ "7z.h", "7zBuf.h", "LzmaDec.h", "Lzma2Dec.h", "LzmaEnc.h", "Lzma2Enc.h", "LzmaLib.h", "7zCrc.h", "XzCrc64.h", "LzFind.h", "LzFindMt.h", "Lzma2DecMt.h", "Bra.h", "Delta.h", "Bcj2.h", "Ppmd7.h", "stdk_sevenzip_crc64_bridge.h", "stdk_sevenzip_archive.h", "stdk_sevenzip_writer.h" },
        .foreign_quote_headers = &.{"stdk_sevenzip_writer.h"},
        .cxx = .{
            .manifest = "build/providers/data/sevenzip/symbols.txt",
            .externals = "build/providers/data/sevenzip/externals.txt",
        },
        .foreign_headers = &.{ "7z.h", "7zBuf.h", "7zTypes.h", "LzmaDec.h", "Lzma2Dec.h", "LzmaEnc.h", "Lzma2Enc.h", "LzmaLib.h", "7zCrc.h", "XzCrc64.h", "LzFind.h", "LzFindMt.h", "Lzma2DecMt.h", "Bra.h", "Delta.h", "Bcj2.h", "Ppmd7.h" },
        .foreign_exceptions = &.{
            .{
                .kind = "capability",
                .name = "sevenzip-callbacks",
                .reason = "the allocator callback shape is not wired through a trampoline yet.",
            },
        },
        .sanitize_flags = &.{"-fno-sanitize=alignment"},
        .patches = &.{
            "patch/7zip/Sha512.stdio.patch",
            "build/providers/patches/sevenzip/CpuArch.c.patch",
        },
        .generated = &.{
            .{
                .destination = "stdk_sevenzip_crc64_bridge.h",
                .source = "build/providers/bridges/sevenzip/crc64.h",
            },
            .{
                .destination = "stdk_sevenzip_archive.h",
                .source = "build/providers/bridges/sevenzip/archive.h",
            },
            .{
                .destination = "stdk_7z_archive.c",
                .source = "build/providers/bridges/sevenzip/archive.c",
            },
            .{
                .destination = "stdk_sevenzip_writer.h",
                .source = "build/providers/bridges/sevenzip/writer.h",
            },
            .{
                .destination = "stdk_sevenzip_writer.cpp",
                .source = "build/providers/bridges/sevenzip/writer.cpp",
            },
            .{
                .destination = "stdk_crc32.c",
                .source = "build/providers/bridges/sevenzip/crc32.c",
            },
        },
    };
};

const libarchive = struct {
    const sources = [_][]const u8{
        "libarchive/archive_acl.c",                           "libarchive/archive_check_magic.c",                    "libarchive/archive_cmdline.c",                     "libarchive/archive_crc32.c",
        "libarchive/archive_cryptor.c",                       "libarchive/archive_digest.c",                         "libarchive/archive_entry_copy_stat.c",             "libarchive/archive_entry_link_resolver.c",
        "libarchive/archive_entry_sparse.c",                  "libarchive/archive_entry_stat.c",                     "libarchive/archive_entry_strmode.c",               "libarchive/archive_entry_xattr.c",
        "libarchive/archive_entry.c",                         "libarchive/archive_hmac.c",                           "libarchive/archive_match.c",                       "libarchive/archive_options.c",
        "libarchive/archive_pack_dev.c",                      "libarchive/archive_parse_date.c",                     "libarchive/archive_pathmatch.c",                   "libarchive/archive_ppmd7.c",
        "libarchive/archive_ppmd8.c",                         "libarchive/archive_random.c",                         "libarchive/archive_rb.c",                          "libarchive/archive_read_add_passphrase.c",
        "libarchive/archive_read_append_filter.c",            "libarchive/archive_read_data_into_fd.c",              "libarchive/archive_read_disk_entry_from_file.c",   "libarchive/archive_read_disk_posix.c",
        "libarchive/archive_read_disk_set_standard_lookup.c", "libarchive/archive_read_extract.c",                   "libarchive/archive_read_extract2.c",               "libarchive/archive_read_open_fd.c",
        "libarchive/archive_read_open_file.c",                "libarchive/archive_read_open_filename.c",             "libarchive/archive_read_open_memory.c",            "libarchive/archive_read_set_format.c",
        "libarchive/archive_read_set_options.c",              "libarchive/archive_read_support_filter_all.c",        "libarchive/archive_read_support_filter_by_code.c", "libarchive/archive_read_support_filter_bzip2.c",
        "libarchive/archive_read_support_filter_compress.c",  "libarchive/archive_read_support_filter_grzip.c",      "libarchive/archive_read_support_filter_gzip.c",    "libarchive/archive_read_support_filter_lrzip.c",
        "libarchive/archive_read_support_filter_lz4.c",       "libarchive/archive_read_support_filter_lzop.c",       "libarchive/archive_read_support_filter_none.c",    "libarchive/archive_read_support_filter_program.c",
        "libarchive/archive_read_support_filter_rpm.c",       "libarchive/archive_read_support_filter_uu.c",         "libarchive/archive_read_support_filter_xz.c",      "libarchive/archive_read_support_filter_zstd.c",
        "libarchive/archive_read_support_format_7zip.c",      "libarchive/archive_read_support_format_all.c",        "libarchive/archive_read_support_format_ar.c",      "libarchive/archive_read_support_format_by_code.c",
        "libarchive/archive_read_support_format_cab.c",       "libarchive/archive_read_support_format_cpio.c",       "libarchive/archive_read_support_format_empty.c",   "libarchive/archive_read_support_format_iso9660.c",
        "libarchive/archive_read_support_format_lha.c",       "libarchive/archive_read_support_format_mtree.c",      "libarchive/archive_read_support_format_rar.c",     "libarchive/archive_read_support_format_rar5.c",
        "libarchive/archive_read_support_format_raw.c",       "libarchive/archive_read_support_format_tar.c",        "libarchive/archive_read_support_format_warc.c",    "libarchive/archive_read_support_format_xar.c",
        "libarchive/archive_read_support_format_zip.c",       "libarchive/archive_read.c",                           "libarchive/archive_string_sprintf.c",              "libarchive/archive_string.c",
        "libarchive/archive_time.c",                          "libarchive/archive_umask.c",                          "libarchive/archive_util.c",                        "libarchive/archive_version_details.c",
        "libarchive/archive_virtual.c",                       "libarchive/archive_write_add_filter_b64encode.c",     "libarchive/archive_write_add_filter_by_name.c",    "libarchive/archive_write_add_filter_bzip2.c",
        "libarchive/archive_write_add_filter_compress.c",     "libarchive/archive_write_add_filter_grzip.c",         "libarchive/archive_write_add_filter_gzip.c",       "libarchive/archive_write_add_filter_lrzip.c",
        "libarchive/archive_write_add_filter_lz4.c",          "libarchive/archive_write_add_filter_lzop.c",          "libarchive/archive_write_add_filter_none.c",       "libarchive/archive_write_add_filter_program.c",
        "libarchive/archive_write_add_filter_uuencode.c",     "libarchive/archive_write_add_filter_xz.c",            "libarchive/archive_write_add_filter_zstd.c",       "libarchive/archive_write_add_filter.c",
        "libarchive/archive_write_disk_posix.c",              "libarchive/archive_write_disk_set_standard_lookup.c", "libarchive/archive_write_open_fd.c",               "libarchive/archive_write_open_file.c",
        "libarchive/archive_write_open_filename.c",           "libarchive/archive_write_open_memory.c",              "libarchive/archive_write_set_format_7zip.c",       "libarchive/archive_write_set_format_ar.c",
        "libarchive/archive_write_set_format_by_name.c",      "libarchive/archive_write_set_format_cpio_binary.c",   "libarchive/archive_write_set_format_cpio_newc.c",  "libarchive/archive_write_set_format_cpio_odc.c",
        "libarchive/archive_write_set_format_cpio.c",         "libarchive/archive_write_set_format_filter_by_ext.c", "libarchive/archive_write_set_format_gnutar.c",     "libarchive/archive_write_set_format_iso9660.c",
        "libarchive/archive_write_set_format_mtree.c",        "libarchive/archive_write_set_format_pax.c",           "libarchive/archive_write_set_format_raw.c",        "libarchive/archive_write_set_format_shar.c",
        "libarchive/archive_write_set_format_ustar.c",        "libarchive/archive_write_set_format_v7tar.c",         "libarchive/archive_write_set_format_warc.c",       "libarchive/archive_write_set_format_xar.c",
        "libarchive/archive_write_set_format_zip.c",          "libarchive/archive_write_set_format.c",               "libarchive/archive_write_set_options.c",           "libarchive/archive_write_set_passphrase.c",
        "libarchive/archive_write.c",                         "libarchive/filter_fork_posix.c",                      "libarchive/xxhash.c",                              "libarchive/archive_blake2s_ref.c",
        "libarchive/archive_blake2sp_ref.c",
    };

    pub const closure: Closure = .{
        .library = .libarchive,
        .path = "vendor/libarchive",
        .revision = "68acf70c1fb6e490e45bbd0c29590945c29a069d",
        .version = "3.8.12",
        .groups = &.{.{ .sources = &sources }},
        .include_roots = &.{"libarchive"},
        .dependencies = &.{.zlib},
        .defines = &.{
            "-DPLATFORM_CONFIG_H=\"stdk_vendor_libarchive_config.h\"",
            "-DARCHIVE_CLOSURE_STUB_CRYPTO",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
        },
        .patches = &.{
            "build/providers/patches/libarchive/archive_cryptor_private.h.patch",
            "build/providers/patches/libarchive/archive_hmac_private.h.patch",
        },
        .configure = .{ .include = "libarchive" },
        .unsupported = &.{.{
            .os = .windows,
            .reason = "the closure needs the Win32 disk and file source family.",
        }},
        .bridge_headers = &.{ "archive.h", "archive_entry.h" },
        .foreign_headers = &.{ "archive.h", "archive_entry.h" },
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "libarchive",
            .reason = "callback parameters beyond the zlib allocator shapes are not wired through trampolines yet.",
        }},
    };
};

const libzip = struct {
    const common_sources = [_][]const u8{
        "lib/siphash.c",
        "lib/zip_add.c",
        "lib/zip_add_dir.c",
        "lib/zip_add_entry.c",
        "lib/zip_algorithm_deflate.c",
        "lib/zip_buffer.c",
        "lib/zip_close.c",
        "lib/zip_crypto.c",
        "lib/zip_delete.c",
        "lib/zip_dir_add.c",
        "lib/zip_dirent.c",
        "lib/zip_discard.c",
        "lib/zip_entry.c",
        "lib/zip_error.c",
        "lib/zip_error_clear.c",
        "lib/zip_error_get.c",
        "lib/zip_error_get_sys_type.c",
        "lib/zip_error_strerror.c",
        "lib/zip_error_to_str.c",
        "lib/zip_extra_field.c",
        "lib/zip_extra_field_api.c",
        "lib/zip_fclose.c",
        "lib/zip_fdopen.c",
        "lib/zip_file_add.c",
        "lib/zip_file_error_clear.c",
        "lib/zip_file_error_get.c",
        "lib/zip_file_get_comment.c",
        "lib/zip_file_get_external_attributes.c",
        "lib/zip_file_get_offset.c",
        "lib/zip_file_rename.c",
        "lib/zip_file_replace.c",
        "lib/zip_file_set_comment.c",
        "lib/zip_file_set_encryption.c",
        "lib/zip_file_set_external_attributes.c",
        "lib/zip_file_set_mtime.c",
        "lib/zip_file_strerror.c",
        "lib/zip_fopen.c",
        "lib/zip_fopen_encrypted.c",
        "lib/zip_fopen_index.c",
        "lib/zip_fopen_index_encrypted.c",
        "lib/zip_fread.c",
        "lib/zip_fseek.c",
        "lib/zip_ftell.c",
        "lib/zip_get_archive_comment.c",
        "lib/zip_get_archive_flag.c",
        "lib/zip_get_encryption_implementation.c",
        "lib/zip_get_file_comment.c",
        "lib/zip_get_name.c",
        "lib/zip_get_num_entries.c",
        "lib/zip_get_num_files.c",
        "lib/zip_hash.c",
        "lib/zip_io_util.c",
        "lib/zip_libzip_version.c",
        "lib/zip_memdup.c",
        "lib/zip_name_locate.c",
        "lib/zip_new.c",
        "lib/zip_open.c",
        "lib/zip_pkware.c",
        "lib/zip_progress.c",
        "lib/zip_realloc.c",
        "lib/zip_rename.c",
        "lib/zip_replace.c",
        "lib/zip_set_archive_comment.c",
        "lib/zip_set_archive_flag.c",
        "lib/zip_set_default_password.c",
        "lib/zip_set_file_comment.c",
        "lib/zip_set_file_compression.c",
        "lib/zip_set_name.c",
        "lib/zip_source_accept_empty.c",
        "lib/zip_source_at_eof.c",
        "lib/zip_source_begin_write.c",
        "lib/zip_source_begin_write_cloning.c",
        "lib/zip_source_buffer.c",
        "lib/zip_source_call.c",
        "lib/zip_source_close.c",
        "lib/zip_source_commit_write.c",
        "lib/zip_source_compress.c",
        "lib/zip_source_crc.c",
        "lib/zip_source_error.c",
        "lib/zip_source_file_common.c",
        "lib/zip_source_file_stdio.c",
        "lib/zip_source_free.c",
        "lib/zip_source_function.c",
        "lib/zip_source_get_dostime.c",
        "lib/zip_source_get_file_attributes.c",
        "lib/zip_source_is_deleted.c",
        "lib/zip_source_layered.c",
        "lib/zip_source_open.c",
        "lib/zip_source_pass_to_lower_layer.c",
        "lib/zip_source_pkware_decode.c",
        "lib/zip_source_pkware_encode.c",
        "lib/zip_source_read.c",
        "lib/zip_source_remove.c",
        "lib/zip_source_rollback_write.c",
        "lib/zip_source_seek.c",
        "lib/zip_source_seek_write.c",
        "lib/zip_source_stat.c",
        "lib/zip_source_supports.c",
        "lib/zip_source_tell.c",
        "lib/zip_source_tell_write.c",
        "lib/zip_source_window.c",
        "lib/zip_source_write.c",
        "lib/zip_source_zip.c",
        "lib/zip_source_zip_new.c",
        "lib/zip_stat.c",
        "lib/zip_stat_index.c",
        "lib/zip_stat_init.c",
        "lib/zip_strerror.c",
        "lib/zip_string.c",
        "lib/zip_unchange.c",
        "lib/zip_unchange_all.c",
        "lib/zip_unchange_archive.c",
        "lib/zip_unchange_data.c",
        "lib/zip_utf-8.c",
    };

    const posix_tail = [_][]const u8{
        "lib/zip_source_file_stdio_named.c",
        "lib/zip_random_unix.c",
    };

    const windows_tail = [_][]const u8{
        "lib/zip_source_file_win32.c",
        "lib/zip_source_file_win32_named.c",
        "lib/zip_source_file_win32_utf16.c",
        "lib/zip_source_file_win32_utf8.c",
        "lib/zip_source_file_win32_ansi.c",
        "lib/zip_random_win32.c",
    };

    const posix_sources = common_sources ++ posix_tail;
    const windows_sources = common_sources ++ windows_tail;

    pub const closure: Closure = .{
        .library = .libzip,
        .path = "vendor/libzip",
        .revision = "8e037534ccd62f444abbe4ce265443ee74bbfeb3",
        .version = "1.12.1",
        .groups = &.{
            .{ .target = .posix, .sources = &posix_sources, .flags = &.{"-D_GNU_SOURCE"} },
            .{ .target = .windows, .sources = &windows_sources, .flags = &.{"-DWIN32_LEAN_AND_MEAN"} },
        },
        .defines = &.{ "-DZIP_EXTERN=", "-DHAVE_LIBZ" },
        .include_roots = &.{"lib"},
        .dependencies = &.{.zlib},
        .configure = .{
            .inputs = &.{ "lib/zip.h", "lib/zipint.h" },
            .sources = &.{"libzip/zip_err_str.c"},
            .include = "libzip",
        },
        .bridge_headers = &.{"zip.h"},
        .foreign_headers = &.{"zip.h"},
        .foreign_exceptions = &.{.{
            .kind = "capability",
            .name = "libzip",
            .reason = "callback parameters beyond the zlib allocator shapes are not wired through trampolines yet.",
        }},
    };
};

const squashfs = struct {
    const vendor = squashfs_vendor;

    const sources = [_][]const u8{
        "squashfs-tools/unsquashfs.c",
        "squashfs-tools/unsquash-4.c",
        "squashfs-tools/unsquash-34.c",
        "squashfs-tools/unsquash-3.c",
        "squashfs-tools/unsquash-123.c",
        "squashfs-tools/unsquash-1234.c",
    } ++ vendor.codec_sources ++ [_][]const u8{"stdk_squashfs_reader.c"};

    const defines = [_][]const u8{"-DSTDK_SQUASHFS_READER_LIBRARY"} ++ vendor.defines ++ [_][]const u8{
        "-DVERSION=\"4.7.5\"",
        "-DDATE=\"2026/03/01\"",
        "-DYEAR=\"2026\"",
    };

    pub const closure: Closure = .{
        .library = .squashfs,
        .path = vendor.path,
        .revision = vendor.revision,
        .groups = &.{.{ .sources = &sources }},
        .include_roots = &vendor.include_roots,
        .dependencies = &vendor.dependencies,
        .defines = &defines,
        .unsupported = &.{.{
            .os = .windows,
            .reason = "the closure header surface needs the POSIX uid_t and gid_t types the MinGW headers lack.",
        }},
        .patches = &.{
            "build/providers/patches/squashfs-tools/reader/alloc.h.patch",
            "build/providers/patches/squashfs-tools/reader/compressor.c.patch",
            "build/providers/patches/squashfs-tools/reader/endian_compat.h.patch",
            "build/providers/patches/squashfs-tools/reader/error.h.patch",
            "build/providers/patches/squashfs-tools/reader/gzip_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquash-34.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquash-4.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquashfs.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquashfs.h.patch",
            "build/providers/patches/squashfs-tools/reader/unsquashfs_error.h.patch",
            "build/providers/patches/squashfs-tools/reader/lz4_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/reader/xz_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/reader/zstd_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/reader/lzo_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquash-3.c.patch",
            "build/providers/patches/squashfs-tools/reader/unsquash-123.c.patch",
        },
        .bridge_headers = &.{"reader/bridge.h"},
        .foreign_quote_headers = &.{"reader/bridge.h"},
        .generated = &.{
            .{
                .destination = "squashfs-tools/reader/stdk_sq_arena.h",
                .source = "build/providers/bridges/squashfs/common/arena.h",
            },
            .{
                .destination = "squashfs-tools/reader/stdk_sq_rules.h",
                .source = "build/providers/bridges/squashfs/common/rules.h",
            },
            .{
                .destination = "squashfs-tools/reader/reader.h",
                .source = "build/providers/bridges/squashfs/reader/reader.h",
            },
            .{
                .destination = "squashfs-tools/reader/error.h",
                .source = "build/providers/bridges/squashfs/reader/error.h",
            },
            .{
                .destination = "squashfs-tools/reader/bridge.h",
                .source = "build/providers/bridges/squashfs/reader.h",
            },
            .{
                .destination = "stdk_squashfs_reader.c",
                .source = "build/providers/bridges/squashfs/reader/reader.c",
            },
        },
    };
};

const squashfs_writer = struct {
    const vendor = squashfs_vendor;

    const sources = [_][]const u8{"squashfs-tools/mksquashfs.c"} ++
        vendor.codec_sources ++ [_][]const u8{
        "squashfs-tools/xattr.c",
        "stdk_squashfs_writer.c",
    };

    const defines = [_][]const u8{
        "-DSTDK_SQUASHFS_WRITER_LIBRARY",
        "-DXATTR_SUPPORT",
    } ++ vendor.defines;

    pub const closure: Closure = .{
        .library = .squashfs_writer,
        .path = vendor.path,
        .revision = vendor.revision,
        .groups = &.{.{ .sources = &sources }},
        .include_roots = &vendor.include_roots,
        .dependencies = &vendor.dependencies,
        .defines = &defines,
        .unsupported = &.{.{
            .os = .windows,
            .reason = "the closure header surface needs the POSIX regex.h header the MinGW headers lack.",
        }},
        .patches = &.{
            "patch/squashfs-tools/mksquashfs.patch",
            "build/providers/patches/squashfs-tools/writer/alloc.h.patch",
            "build/providers/patches/squashfs-tools/writer/compressor.c.patch",
            "build/providers/patches/squashfs-tools/writer/compressor.h.patch",
            "build/providers/patches/squashfs-tools/writer/error.h.patch",
            "build/providers/patches/squashfs-tools/writer/gzip_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/writer/gzip_wrapper.h.patch",
            "build/providers/patches/squashfs-tools/writer/lz4_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/writer/lzo_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/writer/mksquashfs.c.patch",
            "build/providers/patches/squashfs-tools/writer/mksquashfs.h.patch",
            "build/providers/patches/squashfs-tools/writer/mksquashfs_error.h.patch",
            "build/providers/patches/squashfs-tools/writer/virt_disk_pos.h.patch",
            "build/providers/patches/squashfs-tools/writer/xattr.c.patch",
            "build/providers/patches/squashfs-tools/writer/xattr.h.patch",
            "build/providers/patches/squashfs-tools/writer/xz_wrapper.c.patch",
            "build/providers/patches/squashfs-tools/writer/zstd_wrapper.c.patch",
        },
        .bridge_headers = &.{"writer/bridge.h"},
        .foreign_quote_headers = &.{"writer/bridge.h"},
        .generated = &.{
            .{
                .destination = "squashfs-tools/writer/stdk_sq_arena.h",
                .source = "build/providers/bridges/squashfs/common/arena.h",
            },
            .{
                .destination = "squashfs-tools/writer/stdk_sq_rules.h",
                .source = "build/providers/bridges/squashfs/common/rules.h",
            },
            .{
                .destination = "squashfs-tools/writer/writer.h",
                .source = "build/providers/bridges/squashfs/writer/writer.h",
            },
            .{
                .destination = "squashfs-tools/writer/error.h",
                .source = "build/providers/bridges/squashfs/writer/error.h",
            },
            .{
                .destination = "squashfs-tools/writer/bridge.h",
                .source = "build/providers/bridges/squashfs/writer.h",
            },
            .{
                .destination = "stdk_squashfs_writer.c",
                .source = "build/providers/bridges/squashfs/writer/writer.c",
            },
        },
    };
};

const records = [_]Closure{
    zlib.closure,
    lzo.closure,
    lz4.closure,
    liblzma.closure,
    zstd.closure,
    fast_lzma2.closure,
    bzip2.closure,
    openssl.closure,
    sevenzip.closure,
    libarchive.closure,
    libzip.closure,
    squashfs.closure,
    squashfs_writer.closure,
};

pub const libraries = std.enums.values(Library);

pub fn of(library: Library) Closure {
    return records[@backingInt(library)];
}

pub const ClosureSet = struct {
    items: [libraries.len]Library,
    len: usize,
};

const transitive: [libraries.len]ClosureSet = blk: {
    var table: [libraries.len]ClosureSet = undefined;
    for (libraries, 0..) |library, index| {
        var seen: [libraries.len]bool = @splat(false);
        seen[index] = true;
        for (of(library).dependencies) |dependency| {
            const dependency_index = @backingInt(dependency);
            if (dependency_index >= index) @compileError("the dependency linearization is not a tree order");
            for (table[dependency_index].items[0..table[dependency_index].len]) |item| {
                seen[@backingInt(item)] = true;
            }
        }
        var items: [libraries.len]Library = undefined;
        var len: usize = 0;
        for (libraries, 0..) |candidate, candidate_index| {
            if (seen[candidate_index] and candidate_index != index) {
                items[len] = candidate;
                len += 1;
            }
        }
        items[len] = library;
        len += 1;
        table[index] = .{ .items = items, .len = len };
    }
    break :blk table;
};

pub fn dependencyClosure(library: Library) ClosureSet {
    return transitive[@backingInt(library)];
}

comptime {
    var ids: [libraries.len]u32 = @splat(0);
    for (records, 0..) |closure, index| {
        if (@backingInt(closure.library) != index) {
            @compileError("the closure registry places " ++ @tagName(closure.library) ++ " at the wrong slot");
        }
        for (closure.dependencies) |dependency| {
            if (@backingInt(dependency) >= index) {
                @compileError(@tagName(closure.library) ++ " depends on " ++ @tagName(dependency) ++ ", which the linearization places later");
            }
        }
        var has_cxx = false;
        for (closure.groups) |group| has_cxx = has_cxx or group.language == .cxx;
        if (has_cxx != (closure.cxx != null)) {
            @compileError(@tagName(closure.library) ++ " must declare the C++ lane's manifest and externals exactly when it has a C++ group");
        }
        const id = identity(closure.library).id;
        if (id == 0 or id > libraries.len) {
            @compileError(@tagName(closure.library) ++ " has an out-of-range descriptor id");
        }
        for (ids[0..index]) |previous| {
            if (previous == id) @compileError(@tagName(closure.library) ++ " reuses a descriptor id");
        }
        ids[index] = id;
    }
}
