const c = @import("system_zlib");

const foreign = @import("foreign.zig");

const bridge_c = c;

const Syms = struct {
    pub const inflateInit2_ = c.inflateInit2_;
    pub const inflate = c.inflate;
    pub const inflateEnd = c.inflateEnd;
    pub const deflateInit2_ = c.deflateInit2_;
    pub const deflate = c.deflate;
    pub const deflateEnd = c.deflateEnd;
    pub const deflateTune = c.deflateTune;
};

const Config = struct {
    pub const c = bridge_c;
    pub const syms = Syms;
    pub const tag = .system;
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
