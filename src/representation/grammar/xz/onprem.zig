const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const lzma2 = @import("../../leaf/lzma2/onprem.zig");
const lzma2_seam = @import("../../leaf/lzma2/seam.zig");
const check_impl = @import("check.zig");
const decode_impl = @import("decode.zig");
const encode_impl = @import("encode.zig");
const filter_impl = @import("filter.zig");
const options_impl = @import("options.zig");
const wire = @import("wire.zig");

pub const default_provider = lzma2_seam.default_provider;
pub const Check = check_impl.Check;
pub const decode = decode_impl.decode;
pub const decodeInPlace = decode_impl.decodeInPlace;
pub const decodeInPlaceWorkspaceSize = decode_impl.decodeInPlaceWorkspaceSize;
pub const decodeLanes = decode_impl.decodeLanes;
pub const decodeWorkspaceSize = decode_impl.decodeWorkspaceSize;
pub const workspaceSize = decode_impl.workspaceSize;
pub const blockRecordScratchSize = encode_impl.blockRecordScratchSize;
pub const encode = encode_impl.encode;
pub const encodeScratchSize = encode_impl.encodeScratchSize;
pub const encodeWorkspaceSize = encode_impl.encodeWorkspaceSize;
pub const encodeWorkspaceSizeBt = encode_impl.encodeWorkspaceSizeBt;
pub const encodedSizeBound = encode_impl.encodedSizeBound;
pub const requiredSize = encode_impl.requiredSize;
pub const FilterChoice = filter_impl.FilterChoice;
pub const Options = options_impl.Options;
pub const BlockRecord = wire.Record;
pub const footer_magic = wire.footer_magic;
pub const header_magic = wire.header_magic;
pub const stream_footer_size = wire.stream_footer_size;
pub const stream_header_size = wire.stream_header_size;
pub const workspace_headroom = wire.workspace_headroom;

fn providerServesBoth() bool {
    const deflate_seam = @import("../../leaf/deflate/seam.zig");
    return deflate_seam.decodeServed(checksum.default_provider);
}

pub fn decodedSize(input: []const u8) exception_prim.Exception!usize {
    if (input.len == 0) return error.DataException;
    var total: u64 = 0;
    var blocks = wire.Blocks.init(input);
    while (try blocks.next()) |block| {
        total = std.math.add(u64, total, block.record.uncompressed_size) catch {
            return error.ResourceException;
        };
    }
    return std.math.cast(usize, total) orelse error.ResourceException;
}

pub fn inspectCheck(input: []const u8) exception_prim.Exception!u8 {
    var cursor = binary.ReadCursor.init(input);
    return (try wire.StreamHeader.parse(&cursor)).check.wire();
}

pub fn inspectBlocks(input: []const u8, records: []BlockRecord) exception_prim.Exception!usize {
    if (input.len == 0) return error.DataException;
    var count: usize = 0;
    var blocks = wire.Blocks.init(input);
    while (try blocks.next()) |block| {
        if (count >= records.len) return error.ResourceException;
        records[count] = block.record;
        count += 1;
    }
    return count;
}
