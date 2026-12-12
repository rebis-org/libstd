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

    groups: []const Group,
    include_roots: []const []const u8,
    dependencies: []const Library = &.{},
    defines: []const []const u8 = &.{},
    sanitize_flags: []const []const u8 = &.{},

    patches: []const []const u8 = &.{},
    generated: []const Generated = &.{},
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
