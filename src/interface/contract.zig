pub const Id = extern struct {
    low: u64 align(8),
    high: u64 align(8),

    pub fn eql(self: Id, other: Id) bool {
        return self.low == other.low and self.high == other.high;
    }

    pub fn isZero(self: Id) bool {
        return self.low == 0 and self.high == 0;
    }

    pub fn lessThan(self: Id, other: Id) bool {
        return self.high < other.high or (self.high == other.high and self.low < other.low);
    }
};

pub const Class = enum { slice, streaming, grammar, volume, filter, digest };

pub const Verb = enum {
    required_size,
    decoded_size,
    encoded_size_bound,
    encode,
    decode,
    encode_stream,
    decode_stream,
    inspect,
    decode_ordinal,
    encode_ordinal,
};

pub fn verbsFor(class: Class) []const Verb {
    return switch (class) {
        .slice => &.{
            .required_size,
            .decoded_size,
            .encoded_size_bound,
            .encode,
            .decode,
        },
        .streaming => &.{
            .encode_stream,
            .decode_stream,
            .decoded_size,
            .encoded_size_bound,
        },
        .grammar, .volume => &.{
            .inspect,
            .decode_ordinal,
            .encode_ordinal,
        },
        .filter => &.{
            .encode,
            .decode,
        },
        .digest => &.{
            .required_size,
            .encoded_size_bound,
            .encode,
        },
    };
}

pub const Representation = enum { scalar_words, bytes, node_chain, none };

pub const SizingMode = enum {
    unavailable,
    metadata_exact,
    measured,
    materialization,
    bounded,
};

pub const CommitMode = enum {
    irreversible,
    revertible,
};

pub const Parameter = struct {
    name: []const u8,
    family: u16,
    ordinal: u16,
    representation: Representation,
};

pub const Limits = struct {
    window: u64 = 0,
    block: u64 = 0,
    history: u64 = 0,
};

pub const Benchmark = struct {
    row: []const u8,
    params: []const u8,
};

pub const Descriptor = struct {
    id: Id,
    name: []const u8,
    class: Class,
    verbs: []const Verb,
    parameters: []const Parameter = &.{},
    capabilities: u32 = 0,
    command_mask: u32 = 0,
    sizing: SizingMode = .unavailable,
    commit: CommitMode = .irreversible,
    limits: Limits = .{},
    volumes: u32 = 0,
    benchmark: ?Benchmark = null,
};

pub fn eql(left: Id, right: Id) bool {
    return left.eql(right);
}
