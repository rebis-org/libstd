const schema = @import("../model.zig");

pub const closure: schema.Closure = .{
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
            .source = "build/providers/generated/bzip2/version.h",
        },
        .{
            .destination = "stdk_crc32.c",
            .source = "build/providers/generated/bzip2/crc32.c",
        },
        .{
            .destination = "stdk_bzip2_crc32_bridge.h",
            .source = "build/providers/bridges/bzip2/crc32.h",
        },
    },
};
