const std = @import("std");

const exception_prim = @import("../../../common/primitive/exception.zig");
const lzms = @import("lzms.zig");
const lzx = @import("lzx.zig");
const xpress = @import("xpress.zig");

const Exception = exception_prim.Exception;

pub const Codec = enum { store, xpress, lzx, lzms };

pub const flag_compression: u32 = 0x00000002;
pub const flag_xpress: u32 = 0x00020000;
pub const flag_xpress2: u32 = 0x00200000;
pub const flag_lzx: u32 = 0x00040000;
pub const flag_lzms: u32 = 0x00080000;

pub const Spec = struct {
    header_flag: u32,
    format: u32,
    max_chunk: u64,
    default_chunk: u32,
    workspace: *const fn (usize) usize,
    encode: *const fn (usize, []const u8, []u8, []u8) Exception!usize,
    decode: *const fn (usize, []const u8, []u8) Exception!void,
};

fn zeroWorkspace(_: usize) usize {
    return 0;
}

fn storeEncode(_: usize, input: []const u8, output: []u8, _: []u8) Exception!usize {
    if (output.len < input.len) return error.CapacityException;
    @memcpy(output[0..input.len], input);
    return input.len;
}

fn storeDecode(_: usize, input: []const u8, output: []u8) Exception!void {
    if (output.len != input.len) return error.DataException;
    @memcpy(output, input);
}

fn xpressEncodeChunk(_: usize, input: []const u8, output: []u8, scratch: []u8) Exception!usize {
    return xpress.xpressEncode(input, output, scratch);
}

fn xpressDecodeChunk(_: usize, input: []const u8, output: []u8) Exception!void {
    return xpress.xpressDecode(input, output);
}

fn lzmsEncodeChunk(_: usize, input: []const u8, output: []u8, scratch: []u8) Exception!usize {
    return lzms.lzmsEncode(input, output, scratch);
}

fn lzmsDecodeChunk(_: usize, input: []const u8, output: []u8) Exception!void {
    return lzms.lzmsDecode(input, output);
}

const specs = [4]Spec{
    .{ .header_flag = 0, .format = 0, .max_chunk = 0, .default_chunk = 0, .workspace = zeroWorkspace, .encode = storeEncode, .decode = storeDecode },
    .{ .header_flag = flag_xpress, .format = 1, .max_chunk = 65536, .default_chunk = 65536, .workspace = xpress.encodeWorkspaceSize, .encode = xpressEncodeChunk, .decode = xpressDecodeChunk },
    .{ .header_flag = flag_lzx, .format = 2, .max_chunk = 1 << 21, .default_chunk = 1 << 21, .workspace = lzx.encodeWorkspaceSize, .encode = lzx.lzxEncode, .decode = lzx.lzxDecode },
    .{ .header_flag = flag_lzms, .format = 3, .max_chunk = 1 << 30, .default_chunk = 1 << 26, .workspace = lzms.encodeWorkspaceSize, .encode = lzmsEncodeChunk, .decode = lzmsDecodeChunk },
};

pub fn spec(codec: Codec) *const Spec {
    return &specs[@backingInt(codec)];
}

pub fn fromHeader(flags: u32) Exception!Codec {
    const compressed = flags & flag_compression != 0;
    const xp = flags & (flag_xpress | flag_xpress2) != 0;
    const lz = flags & flag_lzx != 0;
    const lzm = flags & flag_lzms != 0;
    if (!compressed) {
        if (xp or lz or lzm) return error.DataException;
        return .store;
    }
    const count = @as(u32, @intFromBool(xp)) + @as(u32, @intFromBool(lz)) + @as(u32, @intFromBool(lzm));
    if (count != 1) return error.DataException;
    if (xp) return .xpress;
    if (lz) return .lzx;
    return .lzms;
}

pub fn fromFormat(format: u32) Exception!Codec {
    return switch (format) {
        0 => .store,
        1 => .xpress,
        2 => .lzx,
        3 => .lzms,
        else => error.DataException,
    };
}

pub fn validateChunk(codec: Codec, chunk_size: u64) Exception!void {
    if (codec == .store) return error.DataException;
    if (chunk_size == 0 or (chunk_size & (chunk_size - 1)) != 0) return error.DataException;
    if (chunk_size > spec(codec).max_chunk) return error.DataException;
}

pub fn chunkCount(len: u64, chunk_size: u64) u64 {
    if (len == 0) return 0;
    return len / chunk_size + @intFromBool(len % chunk_size != 0);
}
