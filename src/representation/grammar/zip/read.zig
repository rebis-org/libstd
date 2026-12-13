const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const codec = @import("codec.zig");
const directory = @import("directory.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
const Limits = limits_prim.Limits;

pub const Buffers = struct { history: usize, staging: usize };

pub fn decodeBuffers(entry: model.Info) Buffers {
    return .{
        .history = codec.decodeHistory(entry.actual_method),
        .staging = if (entry.flags & model.flag_encrypted != 0) entry.compressed_size else 0,
    };
}

fn join(parts: []const []const u8, joined: []u8, disk_starts: []usize) Exception![]const u8 {
    if (parts.len == 0) return error.DataException;
    var total: usize = 0;
    for (parts) |part| total = try bounds.addUsize(total, part.len);
    if (joined.len < total or disk_starts.len < parts.len) return error.CapacityException;
    var at: usize = 0;
    for (parts, 0..) |part, index| {
        disk_starts[index] = at;
        @memcpy(joined[at..][0..part.len], part);
        at += part.len;
    }
    return joined[0..total];
}

fn count(entries: directory.Directory, limits: Limits) Exception!usize {
    if (entries.count > limits.entries) return error.ResourceException;
    var cursor = entries.offset;
    var index: usize = 0;
    while (index < entries.count) : (index += 1) _ = try entries.next(&cursor, index);
    if (cursor != try bounds.addUsize(entries.offset, entries.size)) return error.DataException;
    return entries.count;
}

fn locate(entries: directory.Directory, ordinal: usize, limits: Limits) Exception!model.Info {
    if (entries.count > limits.entries) return error.ResourceException;
    if (ordinal >= entries.count) return error.DataException;
    var cursor = entries.offset;
    var index: usize = 0;
    while (index < entries.count) : (index += 1) {
        const entry = try entries.next(&cursor, index);
        if (index == ordinal) return entry;
    }
    return error.DataException;
}

pub fn inspectCount(archive: []const u8, limits: Limits) Exception!usize {
    return count(try directory.open(archive, &.{}), limits);
}

pub fn spannedInspectCount(parts: []const []const u8, joined: []u8, disk_starts: []usize, limits: Limits) Exception!usize {
    const archive = try join(parts, joined, disk_starts);
    return count(try directory.open(archive, disk_starts[0..parts.len]), limits);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: usize, limits: Limits) Exception!model.Info {
    return locate(try directory.open(archive, &.{}), ordinal, limits);
}

pub fn spannedInspectOrdinal(parts: []const []const u8, ordinal: usize, joined: []u8, disk_starts: []usize, limits: Limits) Exception!model.Info {
    const archive = try join(parts, joined, disk_starts);
    return locate(try directory.open(archive, disk_starts[0..parts.len]), ordinal, limits);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, options: model.Options) Exception!usize {
    options.failure_cause.* = .none;
    const entries = try directory.open(archive, &.{});
    const entry = try locate(entries, ordinal, .{});
    return decodeEntry(entries, entry, output, options);
}

pub fn spannedDecodeOrdinal(parts: []const []const u8, ordinal: usize, output: []u8, joined: []u8, disk_starts: []usize, options: model.Options) Exception!usize {
    options.failure_cause.* = .none;
    const archive = try join(parts, joined, disk_starts);
    const entries = try directory.open(archive, disk_starts[0..parts.len]);
    const entry = try locate(entries, ordinal, .{});
    return decodeEntry(entries, entry, output, options);
}

fn decodeEntry(entries: directory.Directory, entry: model.Info, output: []u8, options: model.Options) Exception!usize {
    if (entry.flags & model.flag_strong_encryption != 0) return error.UnsupportedException;
    if (entry.flags & model.flag_patched != 0) return error.UnsupportedException;
    const encrypted = entry.flags & model.flag_encrypted != 0;
    if (encrypted and entry.method != model.method_winzip_aes and !codec.isSupported(entry.method)) return error.UnsupportedException;
    if (!encrypted and entry.method == model.method_winzip_aes) return error.DataException;
    if (output.len < entry.uncompressed_size) return error.CapacityException;
    const record = try bounds.slice(entries.archive, entry.local_offset, wire.local_record_length);
    if (wire.readU32(record, 0) != wire.local_signature) return error.DataException;
    const header = wire.readLocalHeader(record);
    if (header.flags != entry.flags or header.method != entry.method) return error.DataException;
    const name_offset = try bounds.addUsize(entry.local_offset, wire.local_record_length);
    const name = try bounds.slice(entries.archive, name_offset, header.name_length);
    if (!std.mem.eql(u8, name, entry.name)) return error.DataException;
    if (entry.flags & model.flag_data_descriptor == 0) {
        if (header.crc != entry.crc) return error.DataException;
        if (header.compressed != std.math.maxInt(u32) and @as(usize, header.compressed) != entry.compressed_size) return error.DataException;
        if (header.uncompressed != std.math.maxInt(u32) and @as(usize, header.uncompressed) != entry.uncompressed_size) return error.DataException;
    }
    const data_offset = try bounds.addUsize(try bounds.addUsize(name_offset, header.name_length), header.extra_length);
    const compressed = try bounds.slice(entries.archive, data_offset, entry.compressed_size);
    if (entry.flags & model.flag_data_descriptor != 0) try wire.validateDataDescriptor(entries.archive, data_offset, entry);
    return seal.decode(entry, compressed, output, options);
}

pub fn zipInspectCount(archive: []const u8) Exception!usize {
    return inspectCount(archive, .{});
}

pub fn zipInspectOrdinal(archive: []const u8, ordinal: usize) Exception!model.Info {
    return inspectOrdinal(archive, ordinal, .{});
}

pub fn zipDecodeOrdinal(archive: []const u8, ordinal: usize, output: []u8, options: model.Options) Exception!usize {
    return decodeOrdinal(archive, ordinal, output, options);
}
