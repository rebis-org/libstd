const seam = @import("seam");

pub const Options = struct {
    provider: seam.Provider,
    sample_size: u64,
    dictionary_size: ?u64 = null,
};
