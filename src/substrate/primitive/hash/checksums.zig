const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const adler32_onprem = @import("adler32/onprem.zig");
const crc = @import("crc.zig");
const xxhash = @import("xxhash.zig");

const adler32_vendor = if (seam.isExternal(options.adler32_impl)) @import("adler32/vendor.zig") else struct {};
const crc32_vendor = if (seam.isExternal(options.crc32_impl)) @import("crc32/vendor.zig") else struct {};
const crc64xz_vendor = if (seam.isExternal(options.crc64xz_impl)) @import("crc64xz/vendor.zig") else struct {};
const bzip2crc32_vendor = if (seam.isExternal(options.bzip2crc32_impl)) @import("bzip2crc32/vendor.zig") else struct {};
const xxh32_vendor = if (seam.isExternal(options.xxh32_impl)) @import("xxh32/vendor.zig") else struct {};
const xxh64_vendor = if (seam.isExternal(options.xxh64_impl)) @import("xxh64/vendor.zig") else struct {};

const adler32_system: ?type = if (seam.isSystem(options.adler32_impl, options.system_zlib))
    @import("adler32/system.zig").Adler32
else
    null;
const crc32_system: ?type = if (seam.isSystem(options.crc32_impl, options.system_zlib))
    @import("crc32/system.zig").Crc32
else
    null;

const Adler32Off = struct {
    inner: std.hash.Adler32 = .{},

    pub fn init() @This() {
        return .{};
    }

    pub fn update(self: *@This(), input: []const u8) void {
        self.inner.update(input);
    }

    pub fn final(self: *const @This()) u32 {
        return self.inner.adler;
    }
};

pub const Adler32 = seam.ChecksumWith(
    options.adler32_impl,
    adler32_onprem.Adler32,
    Adler32Off,
    if (seam.isExternal(options.adler32_impl)) adler32_vendor.Adler32 else struct {},
    adler32_system,
);
pub const Crc32 = seam.ChecksumWith(
    options.crc32_impl,
    crc.Crc32Onprem,
    std.hash.Crc32,
    if (seam.isExternal(options.crc32_impl)) crc32_vendor.Crc32 else struct {},
    crc32_system,
);
pub const XzCrc64 = seam.Checksum(
    options.crc64xz_impl,
    crc.XzCrc64Onprem,
    std.hash.crc.@"CRC-64/XZ",
    if (seam.isExternal(options.crc64xz_impl)) crc64xz_vendor.XzCrc64 else struct {},
);
pub const Bzip2Crc32 = seam.Checksum(
    options.bzip2crc32_impl,
    crc.Bzip2Crc32Onprem,
    std.hash.crc.@"CRC-32/BZIP2",
    if (seam.isExternal(options.bzip2crc32_impl)) bzip2crc32_vendor.Bzip2Crc32 else struct {},
);
pub const XxHash32 = seam.Hash(
    options.xxh32_impl,
    xxhash.XxHash32,
    std.hash.XxHash32,
    if (seam.isExternal(options.xxh32_impl)) xxh32_vendor.XxHash32 else struct {},
);
pub const XxHash64 = seam.Hash(
    options.xxh64_impl,
    xxhash.XxHash64,
    std.hash.XxHash64,
    if (seam.isExternal(options.xxh64_impl)) xxh64_vendor.XxHash64 else struct {},
);
