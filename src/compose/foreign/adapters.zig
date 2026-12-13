const std = @import("std");

const adapter = @import("adapter");
const generated = @import("foreign_adapters");

pub fn find(provider: []const u8, library_id: u32, function_id: u32) ?*const adapter.Entry {
    for (generated.tables) |*table| {
        if (!std.mem.eql(u8, table.provider, provider)) continue;
        if (table.library_id != library_id) continue;
        for (table.entries) |*entry| {
            if (entry.id == function_id) return entry;
        }
        return null;
    }
    return null;
}

pub const Status = enum { linked, excluded, pending };

pub const Surface = struct {
    provider: []const u8,
    library: []const u8,
    library_id: u32,
    status: Status,
    reason: []const u8 = "",
};

pub const surfaces = [_]Surface{
    .{ .provider = "vendor", .library = "zlib", .library_id = 1, .status = .linked },
    .{ .provider = "vendor", .library = "zstd", .library_id = 2, .status = .linked },
    .{ .provider = "vendor", .library = "lz4", .library_id = 3, .status = .linked },
    .{ .provider = "vendor", .library = "bzip2", .library_id = 4, .status = .linked },
    .{ .provider = "vendor", .library = "fast_lzma2", .library_id = 5, .status = .linked },
    .{ .provider = "vendor", .library = "liblzma", .library_id = 6, .status = .linked },
    .{ .provider = "vendor", .library = "libarchive", .library_id = 7, .status = .linked },
    .{ .provider = "vendor", .library = "libzip", .library_id = 8, .status = .linked },
    .{ .provider = "vendor", .library = "openssl", .library_id = 9, .status = .linked },
    .{ .provider = "vendor", .library = "sevenzip", .library_id = 10, .status = .linked },
    .{ .provider = "vendor", .library = "squashfs", .library_id = 11, .status = .linked },
    .{ .provider = "system", .library = "zlib", .library_id = 1, .status = .linked },
    .{ .provider = "system", .library = "bzip2", .library_id = 4, .status = .linked },
    .{
        .provider = "system",
        .library = "liblzma",
        .library_id = 6,
        .status = .excluded,
        .reason = "the SDK ships liblzma without its public development header, so the system surface does not describe it.",
    },
    .{ .provider = "system", .library = "zstd", .library_id = 2, .status = .linked },
    .{ .provider = "system", .library = "lz4", .library_id = 3, .status = .linked },
    .{
        .provider = "system",
        .library = "libarchive",
        .library_id = 7,
        .status = .excluded,
        .reason = "the SDK ships libarchive without its public development header, so the system surface does not describe it.",
    },
    .{ .provider = "system", .library = "libzip", .library_id = 8, .status = .linked },
    .{ .provider = "system", .library = "openssl", .library_id = 9, .status = .linked },
};

fn surfaceFor(provider: []const u8, library_id: u32) ?*const Surface {
    for (&surfaces) |*surface| {
        if (!std.mem.eql(u8, surface.provider, provider)) continue;
        if (surface.library_id == library_id) return surface;
    }
    return null;
}
