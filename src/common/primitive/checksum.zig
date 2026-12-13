const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const catalog = @import("hash/checksums.zig");

pub const Provider = seam.Provider;
pub const default_provider = seam.default_provider;
pub const Adler32 = catalog.Adler32;
pub const Bzip2Crc32 = catalog.Bzip2Crc32;
pub const Crc32 = catalog.Crc32;
pub const XxHash32 = catalog.XxHash32;
pub const XxHash64 = catalog.XxHash64;
pub const XzCrc64 = catalog.XzCrc64;

fn OneShot(comptime H: type, comptime seed: anytype) type {
    const Result = @typeInfo(@TypeOf(H.final)).@"fn".return_type.?;
    return struct {
        fn withProvider(provider: seam.Provider, input: []const u8) Result {
            var hash = H.bind(provider, seed);
            hash.update(input);
            return hash.final({});
        }
        fn withDefault(input: []const u8) Result {
            return withProvider(default_provider, input);
        }
    };
}

pub const crc32 = OneShot(Crc32, {}).withDefault;
pub const crc32With = OneShot(Crc32, {}).withProvider;
pub const xxh64 = OneShot(XxHash64, 0).withDefault;
pub const xxh64With = OneShot(XxHash64, 0).withProvider;
pub const adler32 = OneShot(Adler32, {}).withDefault;
pub const adler32With = OneShot(Adler32, {}).withProvider;
pub const xxh32 = OneShot(XxHash32, 0).withDefault;
pub const xxh32With = OneShot(XxHash32, 0).withProvider;
