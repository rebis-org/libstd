const deflate_options = @import("../deflate/options.zig");
const deflate_seam = @import("../deflate/seam.zig");

pub const Options = struct {
    deflate: deflate_options.Options,
    provider: deflate_seam.Provider = deflate_seam.default_provider,
};
