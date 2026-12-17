const schema = @import("../../model.zig");
const vendor = @import("vendor.zig");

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

pub const closure: schema.Closure = .{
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
            .source = "build/providers/generated/squashfs/common/arena.h",
        },
        .{
            .destination = "squashfs-tools/reader/stdk_sq_rules.h",
            .source = "build/providers/generated/squashfs/common/rules.h",
        },
        .{
            .destination = "squashfs-tools/reader/reader.h",
            .source = "build/providers/generated/squashfs/reader/reader.h",
        },
        .{
            .destination = "squashfs-tools/reader/error.h",
            .source = "build/providers/generated/squashfs/reader/error.h",
        },
        .{
            .destination = "squashfs-tools/reader/bridge.h",
            .source = "build/providers/bridges/squashfs/reader.h",
        },
        .{
            .destination = "stdk_squashfs_reader.c",
            .source = "build/providers/generated/squashfs/reader/reader.c",
        },
    },
};
