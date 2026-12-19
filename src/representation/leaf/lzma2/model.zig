const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const lzma = @import("../lzma/onprem.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
pub const MatchFinder = lzma.MatchFinder;
pub const Properties = lzma.Properties;
pub const chunk_max_unpacked = wire.max_unpacked;

pub const chunk_min_unpacked: usize = 4 * 1024;

pub const Options = struct {
    dictionary_size: u32,
    properties: Properties,
    max_work: u64 = std.math.maxInt(u64),
    match_finder_depth: u32 = 32,
    lazy: bool = false,
    nice_len: u32 = 273,
    match_finder: MatchFinder = .bt4,
};

pub fn defaultProperties(dictionary_size: u32) Properties {
    return .{ .lc = 3, .lp = 0, .pb = 2, .dictionary_size = dictionary_size };
}

pub fn widestProperties(dictionary_size: u32) Properties {
    return .{ .lc = 4, .lp = 0, .pb = 4, .dictionary_size = dictionary_size };
}

pub fn canonicalProperties(options: Options) Exception!Properties {
    if (options.properties.dictionary_size != options.dictionary_size) return error.CallException;
    var properties = options.properties;
    try properties.validate();
    return properties;
}

pub fn shapeOf(properties: Properties) wire.Shape {
    return .{ .lc = properties.lc, .lp = properties.lp, .pb = properties.pb };
}

pub fn encodedSizeBound(input_len: usize) usize {
    const chunks = input_len / (chunk_min_unpacked / 2) + 1;
    return input_len +| (input_len / 4) +| 72 *| chunks +| 8;
}

pub fn checkWork(input_len: usize, output_len: usize, options: Options) Exception!void {
    const input: u64 = @intCast(input_len);
    const output: u64 = @intCast(output_len);
    const work = std.math.add(u64, input, output) catch return error.ResourceException;
    if (work > options.max_work) return error.ResourceException;
}

pub fn exceedsWork(input: u64, output: u64, options: Options) bool {
    return wire.exceedsWork(input, output, options.max_work);
}
