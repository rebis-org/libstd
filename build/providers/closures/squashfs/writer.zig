const schema = @import("../../model.zig");
const vendor = @import("vendor.zig");

const sources = [_][]const u8{"squashfs-tools/mksquashfs.c"} ++
    vendor.codec_sources ++ [_][]const u8{
    "squashfs-tools/xattr.c",
    "stdk_squashfs_writer.c",
};

const defines = [_][]const u8{
    "-DSTDK_SQUASHFS_WRITER_LIBRARY",
    "-DXATTR_SUPPORT",
} ++ vendor.defines;

pub const closure: schema.Closure = .{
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
            .source = "build/providers/generated/squashfs/common/arena.h",
        },
        .{
            .destination = "squashfs-tools/writer/stdk_sq_rules.h",
            .source = "build/providers/generated/squashfs/common/rules.h",
        },
        .{
            .destination = "squashfs-tools/writer/writer.h",
            .source = "build/providers/generated/squashfs/writer/writer.h",
        },
        .{
            .destination = "squashfs-tools/writer/error.h",
            .source = "build/providers/generated/squashfs/writer/error.h",
        },
        .{
            .destination = "squashfs-tools/writer/bridge.h",
            .source = "build/providers/bridges/squashfs/writer.h",
        },
        .{
            .destination = "stdk_squashfs_writer.c",
            .source = "build/providers/generated/squashfs/writer/writer.c",
        },
    },
};
