const std = @import("std");

const abi = @import("abi.zig");

pub const Id = abi.Id;

pub const Ids = struct {
    test_echo: Id,
    test_read: Id,
    deflate: Id,
    gzip: Id,
    zstd: Id,
    brotli: Id,
    tar: Id,
    cpio: Id,
    xar: Id,
    xip: Id,
    wim: Id,
    squashfs: Id,
    iso: Id,
    dwarfs: Id,
    apfs: Id,
    age: Id,
    lzo: Id,
    ppmd: Id,
    pkg: Id,
    bcj: Id,
    bcj2: Id,
    delta: Id,
    zip: Id,
    bzip2: Id,
    lzma: Id,
    lzma_file: Id,
    lzma2: Id,
    xz: Id,
    sevenzip: Id,
    rar: Id,
    zlib: Id,
    lz4: Id,
    zstd_seekable: Id,
    zdict: Id,
    crc32: Id,
    adler32: Id,
    xxh32: Id,
    xxh64: Id,
    sha1: Id,
    sha256: Id,
    hmac_sha1: Id,
    hmac_sha256: Id,
    pbkdf2: Id,
    aes: Id,
    crypto: Id,
};

pub const AbiDescriptor = struct {
    name: []const u8,
    format: u32,
    family: u32,
    verbs: u32,
    option_tags: []const u32,
    option_count: u64,
    capabilities: u32,
    provider_mask: u32,
};

pub const AbiCatalog = struct {
    version: u32,
    count: u64,
    descriptors: []const AbiDescriptor,
};

const CatalogJson = struct {
    version: u32,
    count: u64,
    descriptors: []const AbiDescriptor,
};

pub const Catalog = struct {
    version: u32,
    count: u64,
    descriptors: []const AbiDescriptor,
    abi: AbiCatalog,
};

pub var last_abi: ?AbiCatalog = null;

pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) !Catalog {
    const parsed = try std.json.parseFromSlice(CatalogJson, allocator, bytes, .{ .ignore_unknown_fields = true });
    const abi_catalog: AbiCatalog = .{ .version = parsed.value.version, .count = parsed.value.count, .descriptors = parsed.value.descriptors };
    last_abi = abi_catalog;
    return .{ .version = parsed.value.version, .count = parsed.value.count, .descriptors = parsed.value.descriptors, .abi = abi_catalog };
}

pub fn loadIds(_: *const Catalog) !Ids {
    var result: Ids = undefined;
    inline for (@typeInfo(Ids).@"struct".field_names, 0..) |name, index| {
        @field(result, name) = .{
            .low = @intCast(index + 1),
            .high = 0x5354_0000_0000_0000 | @as(u64, @intCast(index + 1)),
        };
    }
    return result;
}

pub fn hyphenatedEql(component_name: []const u8, field_name: []const u8) bool {
    if (component_name.len != field_name.len) return false;
    for (component_name, field_name) |a, b| {
        if (a != b and !(a == '-' and b == '_')) return false;
    }
    return true;
}

pub fn descriptorForField(catalog: *const Catalog, field_name: []const u8) ?AbiDescriptor {
    for (catalog.descriptors) |descriptor| {
        if (std.mem.eql(u8, descriptor.name, field_name) or hyphenatedEql(descriptor.name, field_name)) return descriptor;
    }
    return null;
}

pub fn fieldNameForId(id: Id) ?[]const u8 {
    const ids = ids_snapshot orelse return null;
    inline for (@typeInfo(Ids).@"struct".field_names) |name| {
        const candidate = @field(ids, name);
        if (candidate.low == id.low and candidate.high == id.high) return name;
    }
    return null;
}

pub var ids_snapshot: ?Ids = null;

pub fn snapshotIds(ids: Ids) void {
    ids_snapshot = ids;
}
