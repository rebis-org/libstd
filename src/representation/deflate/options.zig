pub const Strategy = enum(u8) {
    default,
    stored,
    fixed,
    huffman_only,
    rle,
    filtered,
};

pub const Options = struct {
    good: u16,
    nice: u16,
    lazy: u16,
    chain: u16,
    optimal: bool = false,
    strategy: Strategy = .default,
    iterations: u16 = 1,
};

pub const default_options: Options = .{ .good = 8, .nice = 128, .lazy = 16, .chain = 8 };
