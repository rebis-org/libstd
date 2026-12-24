const components = @import("components");
pub const interface = @import("substrate");
const contract = @import("substrate").contract;
pub const executor = @import("substrate").executor;
pub const lanes = @import("substrate").lanes;

pub const formats = @import("abi/catalog.zig");
const abi_types = @import("abi/types.zig");
pub const foreign = @import("foreign/surface.zig");
pub const machine = @import("machine/machine.zig");
pub const machines = @import("machine/machines.zig");
pub const threaded = @import("machine/threaded.zig");

const Descriptor = contract.Descriptor;
pub const allocator = abi_types.Allocator;
pub const stream = abi_types.Stream;

pub const specs = struct {
    pub const engine = @import("representation/transform.zig");
    pub const bcj = @import("representation/bcj/engine.zig").specification;
    pub const bcj2 = @import("representation/bcj2/engine.zig").specification;
    pub const brotli = @import("representation/brotli/engine.zig").specification;
    pub const bzip2 = @import("representation/bzip2/engine.zig").specification(@import("representation/bzip2/onprem.zig"));
    pub const deflate = @import("representation/deflate/engine.zig").specification;
    pub const delta = @import("representation/delta/engine.zig").specification;
    pub const gzip = @import("representation/gzip/engine.zig").specification;
    pub const lz4 = @import("representation/lz4/engine.zig").specification;
    pub const lzma = @import("representation/lzma/engine.zig").specification(@import("representation/lzma/onprem.zig"));
    pub const lzma2 = @import("representation/lzma2/engine.zig").specification(@import("representation/lzma2/onprem.zig"));
    pub const lzma_file = @import("representation/lzma/file/engine.zig").specification;
    pub const lzo = @import("representation/lzo/spec.zig").specification;
    pub const ppmd = @import("representation/ppmd/spec.zig").specification;
    pub const xz = @import("representation/xz/engine.zig").specification;
    pub const zlib = @import("representation/zlib/engine.zig").specification;
    pub const zstd = @import("representation/zstd/engine.zig").specification;
    pub const zstd_seekable = @import("representation/zstd/seekable/engine.zig").specification;
    pub const zdict = @import("representation/zdict/engine.zig").specification;

    comptime {
        @setEvalBranchQuota(10_000);
        for (.{ bcj, bcj2, brotli, bzip2, deflate, delta, gzip, lz4, lzma, lzma2, lzma_file, lzo, ppmd, xz, zlib, zstd, zstd_seekable, zdict }) |spec| {
            _ = engine.Engine(spec);
        }
    }
};

pub const descriptors = blk: {
    @setEvalBranchQuota(50_000);
    var list: [components.descriptors.len]Descriptor = undefined;
    var count: usize = 0;
    for (components.descriptors) |descriptor| {
        if (!hasPublicNamespace(descriptor.name)) continue;
        list[count] = descriptor;
        count += 1;
    }
    break :blk list[0..count].*;
};

fn hasPublicNamespace(comptime name: []const u8) bool {
    return components.publicNamespace(name);
}

pub const leaf = struct {
    pub const bcj = @import("representation/bcj/onprem.zig");
    pub const bcj2 = @import("representation/bcj2/onprem.zig");
    pub const brotli = @import("representation/brotli/onprem.zig");
    pub const bzip2 = @import("representation/bzip2/onprem.zig");
    pub const deflate = @import("representation/deflate/onprem.zig");
    pub const delta = @import("representation/delta/onprem.zig");
    pub const lz4 = @import("representation/lz4/onprem.zig");
    pub const lzma = @import("representation/lzma/onprem.zig");
    pub const lzma2 = @import("representation/lzma2/onprem.zig");
    pub const lzo = @import("representation/lzo/onprem.zig");
    pub const ppmd = @import("representation/ppmd/codec.zig").variant_h;
    pub const zstd = @import("representation/zstd/onprem.zig");
    pub const zdict = zstd;
};

pub const grammar = struct {
    pub const age = @import("representation/age/onprem.zig");
    pub const cpio = @import("representation/cpio/onprem.zig");
    pub const gzip = @import("representation/gzip/onprem.zig");
    pub const lzma_file = @import("representation/lzma/file/onprem.zig");
    pub const pkg = @import("representation/pkg/onprem.zig");
    pub const rar = struct {
        pub const onprem = @import("representation/rar/onprem.zig");
        pub const writer = @import("representation/rar/writer.zig");
    };
    pub const sevenzip = @import("representation/sevenzip/onprem.zig");
    pub const tar = @import("representation/tar/onprem.zig");
    pub const wim = @import("representation/wim/onprem.zig");
    pub const xar = @import("representation/xar/onprem.zig");
    pub const xip = @import("representation/xip/onprem.zig");
    pub const xz = @import("representation/xz/onprem.zig");
    pub const zip = @import("representation/zip/onprem.zig");
    pub const zlib = @import("representation/zlib/onprem.zig");
    pub const zstd_seekable = @import("representation/zstd/seekable/onprem.zig");
};

pub const volume = struct {
    pub const apfs = @import("representation/apfs/onprem.zig");
    pub const dwarfs = @import("representation/dwarfs/onprem.zig");
    pub const iso = @import("representation/iso/onprem.zig");
    pub const squashfs = @import("representation/squashfs/onprem.zig");
};

const primitive = struct {
    const checksum = @import("substrate").primitive.checksum;
    const crypto = @import("substrate").primitive.crypto;
};

pub const seam = struct {
    pub const zstd = @import("representation/zstd/seam.zig");
    pub const lzma = @import("representation/lzma/seam.zig");
    pub const lzma2 = @import("representation/lzma2/seam.zig");
    pub const deflate = @import("representation/deflate/seam.zig");
    pub const tar = @import("representation/tar/seam.zig");
    pub const squashfs = @import("representation/squashfs/seam.zig");
};

comptime {
    @setEvalBranchQuota(100_000);
    for (components.descriptors) |descriptor| {
        _ = hasPublicNamespace(descriptor.name);
    }
}
