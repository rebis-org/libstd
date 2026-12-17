const schema = @import("../../model.zig");

pub const path = "vendor/squashfs-tools";
pub const revision = "708c59ae80853b0845017c33b42e56061cc546cd";

pub const include_roots = [_][]const u8{"squashfs-tools"};

pub const dependencies = [_]schema.Library{ .zlib, .lzo, .lz4, .liblzma, .zstd };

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
