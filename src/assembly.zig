const std = @import("std");

const components = @import("components");
pub const interface = @import("interface");
const contract = @import("interface").contract;

pub const lanes = @import("common/lanes.zig");
pub const composition = @import("compose/composition.zig");
pub const drivers = @import("compose/drivers.zig");
pub const executor = @import("compose/executor.zig");
pub const machines = @import("compose/machines.zig");
pub const sessions = @import("compose/sessions.zig");
pub const threaded = @import("compose/threaded.zig");

pub const ProfileTag = components.ProfileTag;
pub const Descriptor = contract.Descriptor;

pub const descriptors = blk: {
    @setEvalBranchQuota(50_000);
    var list: [components.descriptors.len]contract.Descriptor = undefined;
    var count: usize = 0;
    for (components.descriptors) |descriptor| {
        if (isProtocolFixture(descriptor.name)) continue;
        list[count] = descriptor;
        count += 1;
    }
    break :blk list[0..count].*;
};

pub fn tagForName(comptime name: []const u8) ?ProfileTag {
    return components.tagForName(name);
}

fn isProtocolFixture(comptime name: []const u8) bool {
    return std.mem.eql(u8, name, "test_echo") or
        std.mem.eql(u8, name, "test_read") or
        std.mem.eql(u8, name, "crypto");
}

pub const leaf = struct {
    pub const bcj = @import("representation/leaf/bcj/onprem.zig");
    pub const bcj2 = @import("representation/leaf/bcj2/onprem.zig");
    pub const brotli = @import("representation/leaf/brotli/onprem.zig");
    pub const bzip2 = @import("representation/leaf/bzip2/onprem.zig");
    pub const deflate = @import("representation/leaf/deflate/onprem.zig");
    pub const delta = @import("representation/leaf/delta/onprem.zig");
    pub const lz4 = @import("representation/leaf/lz4/onprem.zig");
    pub const lzma = @import("representation/leaf/lzma/onprem.zig");
    pub const lzma2 = @import("representation/leaf/lzma2/onprem.zig");
    pub const lzo = @import("representation/leaf/lzo/onprem.zig");
    pub const ppmd = @import("representation/leaf/ppmd/codec.zig").variant_h;
    pub const zstd = @import("representation/leaf/zstd/onprem.zig");
    pub const zdict = zstd;
};

pub const grammar = struct {
    pub const age = @import("representation/grammar/age/onprem.zig");
    pub const cpio = @import("representation/grammar/cpio/onprem.zig");
    pub const gzip = @import("representation/grammar/gzip/onprem.zig");
    pub const lzma_file = @import("representation/grammar/lzma/onprem.zig");
    pub const pkg = @import("representation/grammar/pkg/onprem.zig");
    pub const rar = struct {
        pub const onprem = @import("representation/grammar/rar/onprem.zig");
        pub const writer = @import("representation/grammar/rar/writer.zig");
    };
    pub const sevenzip = @import("representation/grammar/sevenzip/onprem.zig");
    pub const tar = @import("representation/grammar/tar/onprem.zig");
    pub const wim = @import("representation/grammar/wim/onprem.zig");
    pub const xar = @import("representation/grammar/xar/onprem.zig");
    pub const xip = @import("representation/grammar/xip/onprem.zig");
    pub const xz = @import("representation/grammar/xz/onprem.zig");
    pub const zip = @import("representation/grammar/zip/onprem.zig");
    pub const zlib = @import("representation/grammar/zlib/onprem.zig");
    pub const zstd_seekable = @import("representation/grammar/zstd/onprem.zig");
};

pub const volume = struct {
    pub const apfs = @import("representation/volume/apfs/onprem.zig");
    pub const dwarfs = @import("representation/volume/dwarfs/onprem.zig");
    pub const iso = @import("representation/volume/iso/onprem.zig");
    pub const squashfs = @import("representation/volume/squashfs/onprem.zig");
};

pub const primitive = struct {
    pub const checksum = @import("common/primitive/checksum.zig");
    pub const crypto = @import("common/primitive/crypto.zig");
};

pub const seam = struct {
    pub const zstd = @import("representation/leaf/zstd/seam.zig");
    pub const lzma = @import("representation/leaf/lzma/seam.zig");
    pub const lzma2 = @import("representation/leaf/lzma2/seam.zig");
    pub const brotli = @import("representation/leaf/brotli/seam.zig");
    pub const deflate = @import("representation/leaf/deflate/seam.zig");
    pub const age = @import("representation/grammar/age/seam.zig");
    pub const cpio = @import("representation/grammar/cpio/seam.zig");
    pub const tar = @import("representation/grammar/tar/seam.zig");
    pub const wim = @import("representation/grammar/wim/seam.zig");
    pub const xar = @import("representation/grammar/xar/seam.zig");
    pub const xip = @import("representation/grammar/xip/seam.zig");
    pub const apfs = @import("representation/volume/apfs/seam.zig");
    pub const dwarfs = @import("representation/volume/dwarfs/seam.zig");
    pub const iso = @import("representation/volume/iso/seam.zig");
    pub const squashfs = @import("representation/volume/squashfs/seam.zig");
};

pub fn namespaceFor(comptime tag: components.ProfileTag) ?type {
    return switch (tag) {
        .age => grammar.age,
        .apfs => volume.apfs,
        .bcj => leaf.bcj,
        .bcj2 => leaf.bcj2,
        .brotli => leaf.brotli,
        .bzip2 => leaf.bzip2,
        .cpio => grammar.cpio,
        .deflate => leaf.deflate,
        .delta => leaf.delta,
        .dwarfs => volume.dwarfs,
        .gzip => grammar.gzip,
        .iso => volume.iso,
        .lz4 => leaf.lz4,
        .lzma => leaf.lzma,
        .lzma_file => grammar.lzma_file,
        .lzma2 => leaf.lzma2,
        .lzo => leaf.lzo,
        .ppmd => leaf.ppmd,
        .pkg => grammar.pkg,
        .rar => grammar.rar,
        .sevenzip => grammar.sevenzip,
        .squashfs => volume.squashfs,
        .tar => grammar.tar,
        .wim => grammar.wim,
        .xar => grammar.xar,
        .xip => grammar.xip,
        .xz => grammar.xz,
        .zdict => leaf.zdict,
        .zip => grammar.zip,
        .zlib => grammar.zlib,
        .zstd => leaf.zstd,
        .zstd_seekable => grammar.zstd_seekable,
        .crc32, .adler32, .xxh32, .xxh64 => primitive.checksum,
        .aes, .hmac_sha1, .hmac_sha256, .pbkdf2, .sha1, .sha256 => primitive.crypto,
        .test_echo, .test_read, .crypto => null,
    };
}

comptime {
    @setEvalBranchQuota(100_000);
    for (components.descriptors) |descriptor| {
        if (isProtocolFixture(descriptor.name)) continue;
        const tag = components.tagForName(descriptor.name) orelse
            @compileError("representation descriptor has no profile tag: " ++ descriptor.name);
        if (namespaceFor(tag) == null)
            @compileError("representation descriptor has no public assembly namespace: " ++ descriptor.name);
    }
}
