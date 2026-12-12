const schema = @import("../model.zig");

pub const closure: schema.Closure = .{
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
