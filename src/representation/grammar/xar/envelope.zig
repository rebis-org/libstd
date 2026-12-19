const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const header_size = 28;
pub const digest_length = 20;
pub const algorithm_none = 0;
pub const algorithm_sha1 = 1;

pub const Header = struct {
    toc_compressed: u64,
    toc_xml: u64,
    algorithm: u32,
};

pub const Parsed = struct {
    header: Header,
    toc: []const u8,
    heap: []const u8,
};

fn be16(data: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, data[at..][0..2], .big);
}

fn be32(data: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, data[at..][0..4], .big);
}

pub fn parse(archive: []const u8) Exception!Parsed {
    if (archive.len < header_size) return error.DataException;
    if (!std.mem.eql(u8, archive[0..4], "xar!")) return error.DataException;
    const header_length = be16(archive, 4);
    if (header_length < header_size or header_length > archive.len) return error.DataException;
    if (be16(archive, 6) != 1) return error.UnsupportedException;
    const toc_compressed = std.mem.readInt(u64, archive[8..16], .big);
    const toc_xml = std.mem.readInt(u64, archive[16..24], .big);
    const algorithm = be32(archive, 24);
    switch (algorithm) {
        algorithm_none, algorithm_sha1 => {},
        else => return error.UnsupportedException,
    }
    if (toc_compressed > std.math.maxInt(u64) - @as(u64, header_length)) return error.DataException;
    const heap_start = header_length + toc_compressed;
    if (heap_start > archive.len) return error.DataException;
    const header_at: usize = @intCast(header_length);
    const toc_length = std.math.cast(usize, toc_compressed) orelse return error.ResourceException;
    const heap_at = std.math.cast(usize, heap_start) orelse return error.ResourceException;
    return .{
        .header = .{ .toc_compressed = toc_compressed, .toc_xml = toc_xml, .algorithm = algorithm },
        .toc = archive[header_at..][0..toc_length],
        .heap = archive[heap_at..],
    };
}

fn writeHeader(sink: *binary.WriteCursor, toc_compressed: u64, toc_xml: u64) Exception!void {
    var header: [header_size]u8 = undefined;
    @memcpy(header[0..4], "xar!");
    std.mem.writeInt(u16, header[4..6], @intCast(header_size), .big);
    std.mem.writeInt(u16, header[6..8], 1, .big);
    std.mem.writeInt(u64, header[8..16], toc_compressed, .big);
    std.mem.writeInt(u64, header[16..24], toc_xml, .big);
    std.mem.writeInt(u32, header[24..28], algorithm_sha1, .big);
    try sink.write(&header);
}

pub fn storedTocLen(xml_len: u64) Exception!u64 {
    if (xml_len == 0) return 11;
    const blocks = (xml_len - 1) / 65535 + 1;
    const overhead = std.math.mul(u64, 5, blocks) catch return error.ResourceException;
    return bounds.addU64(6, try bounds.addU64(xml_len, overhead));
}

fn writeStored(sink: *binary.WriteCursor, source: []const u8, adler: u32) Exception!void {
    try sink.write(&[_]u8{ 0x78, 0x01 });
    var position: usize = 0;
    while (true) {
        const chunk = @min(65535, source.len - position);
        const last = position + chunk == source.len;
        try sink.write(&[_]u8{if (last) 1 else 0});
        var length: [4]u8 = undefined;
        std.mem.writeInt(u16, length[0..2], @intCast(chunk), .little);
        std.mem.writeInt(u16, length[2..4], ~@as(u16, @intCast(chunk)), .little);
        try sink.write(&length);
        try sink.write(source[position..][0..chunk]);
        position += chunk;
        if (last) break;
    }
    var trailer: [4]u8 = undefined;
    std.mem.writeInt(u32, &trailer, adler, .big);
    try sink.write(&trailer);
}

pub fn sha1Digest(out: *[digest_length]u8, data: []const u8) void {
    var hasher = crypto.Sha1.bind(crypto.default_provider, .{});
    hasher.update(data);
    hasher.final(out);
}

pub fn sha1Hex(out: *[digest_length * 2]u8, data: []const u8) void {
    var digest: [digest_length]u8 = undefined;
    sha1Digest(&digest, data);
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, at| {
        out[at * 2] = digits[byte >> 4];
        out[at * 2 + 1] = digits[byte & 0xF];
    }
}

pub fn writeToc(sink: *binary.WriteCursor, xml: []const u8) Exception!void {
    const compressed = try storedTocLen(xml.len);
    try writeHeader(sink, compressed, xml.len);
    const start = sink.pos;
    try writeStored(sink, xml, checksum.adler32With(checksum.default_provider, xml));
    var digest: [digest_length]u8 = undefined;
    sha1Digest(&digest, sink.buffer[start..sink.pos]);
    try sink.write(&digest);
}
