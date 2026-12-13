const schema = @import("../model.zig");

pub const closure: schema.Closure = .{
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
