const c = @import("vendor_c_zlib");

const foreign = @import("foreign.zig");

const bridge_c = c;

const Syms = struct {
    pub const inflateInit2_ = c.stdk_vendor_zlib_inflateInit2_;
    pub const inflate = c.stdk_vendor_zlib_inflate;
    pub const inflateEnd = c.stdk_vendor_zlib_inflateEnd;
    pub const deflateInit2_ = c.stdk_vendor_zlib_deflateInit2_;
    pub const deflate = c.stdk_vendor_zlib_deflate;
    pub const deflateEnd = c.stdk_vendor_zlib_deflateEnd;
    pub const deflateTune = c.stdk_vendor_zlib_deflateTune;
};

const Config = struct {
    pub const c = bridge_c;
    pub const syms = Syms;
    pub const tag = .vendor;
    pub const Alloc = foreign.DefaultAlloc(bridge_c);
};

const Parts = foreign.Parts(Config);

pub const Options = Parts.Options;
pub const Strategy = Parts.Strategy;
pub const history_size = Parts.history_size;
pub const measurement_buffer_size = Parts.measurement_buffer_size;
pub const optimal_workspace_size = Parts.optimal_workspace_size;
pub const encodedSizeBound = Parts.encodedSizeBound;
pub const Decompress = Parts.Decompress;
pub const Compress = Parts.Compress;
