const schema = @import("../model.zig");

const gz_sources = [_][]const u8{ "gzclose.c", "gzlib.c", "gzread.c", "gzwrite.c" };

pub const closure: schema.Closure = .{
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
