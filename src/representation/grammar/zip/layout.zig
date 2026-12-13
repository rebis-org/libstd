const std = @import("std");

const bounds = @import("../../../common/primitive/bounds.zig");
const checksum = @import("../../../common/primitive/checksum.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const codec = @import("codec.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

const plan_magic: u32 = 0x5a49_5050;
const plan_alignment: usize = 8;

const PlanHeader = struct {
    magic: u32,
    count: usize,
    entries_ptr: usize,
    comment_ptr: usize,
    comment_len: usize,
    comment_hash: u64,
    local_base: usize,
    local_bytes: usize,
    central_bytes: usize,
    total: usize,
    needs_zip64: bool,
};

pub const PlanEntry = struct {
    stored_size: usize,
    crc: u32,
    fingerprint: u64,
    local_offset: usize,
    central_offset: usize,
};

pub const Plan = struct {
    entries: []PlanEntry,
    codec: []u8,
    local_base: usize,
    local_bytes: usize,
    central_bytes: usize,
    total: usize,
    needs_zip64: bool,

    pub fn centralStart(self: Plan) usize {
        return self.local_base + self.local_bytes;
    }
};

const Region = struct {
    header: *PlanHeader,
    entries: []PlanEntry,
    codec: []u8,
};

fn planRegion(scratch: []u8, count: usize) Exception!Region {
    const base = @intFromPtr(scratch.ptr);
    const header_address = std.mem.alignForward(usize, base, plan_alignment);
    const entries_address = std.mem.alignForward(usize, header_address + @sizeOf(PlanHeader), plan_alignment);
    const entries_bytes = std.math.mul(usize, count, @sizeOf(PlanEntry)) catch return error.ResourceException;
    const entries_end = std.math.add(usize, entries_address, entries_bytes) catch return error.ResourceException;
    const codec_address = std.mem.alignForward(usize, entries_end, plan_alignment);
    const codec_offset = codec_address - base;
    if (codec_offset > scratch.len) return error.CapacityException;
    return .{
        .header = @ptrFromInt(header_address),
        .entries = @as([*]PlanEntry, @ptrFromInt(entries_address))[0..count],
        .codec = scratch[codec_offset..],
    };
}

pub fn planSpanSize(count: usize) Exception!usize {
    const entries_bytes = std.math.mul(usize, count, @sizeOf(PlanEntry)) catch return error.ResourceException;
    var total = std.math.add(usize, @sizeOf(PlanHeader), entries_bytes) catch return error.ResourceException;
    total = std.math.add(usize, total, 3 * plan_alignment) catch return error.ResourceException;
    return total;
}

pub fn writeHistorySize(entries: []const model.Entry) usize {
    var widest: usize = 0;
    for (entries) |entry| widest = @max(widest, codec.encodeHistory(entry.method));
    return widest;
}

pub fn writeScratchSize(entries: []const model.Entry) Exception!usize {
    var widest: usize = 0;
    for (entries) |entry| widest = @max(widest, codec.scratchSize(entry));
    return bounds.addUsize(try planSpanSize(entries.len), widest);
}

fn cached(scratch: []u8, entries: []const model.Entry, comment: []const u8, local_base: usize) ?Plan {
    const region = planRegion(scratch, entries.len) catch return null;
    const header = region.header;
    if (header.magic != plan_magic or header.count != entries.len or header.entries_ptr != @intFromPtr(entries.ptr)) return null;
    if (header.comment_ptr != @intFromPtr(comment.ptr) or header.comment_len != comment.len) return null;
    if (header.comment_hash != hashComment(comment) or header.local_base != local_base) return null;
    for (entries, region.entries) |entry, planned| {
        if (planned.fingerprint != entryFingerprint(entry)) return null;
        if (planned.crc != checksum.crc32With(crypto.default_provider, entry.data)) return null;
    }
    return .{
        .entries = region.entries,
        .codec = region.codec,
        .local_base = header.local_base,
        .local_bytes = header.local_bytes,
        .central_bytes = header.central_bytes,
        .total = header.total,
        .needs_zip64 = header.needs_zip64,
    };
}

pub fn ensurePlan(entries: []const model.Entry, comment: []const u8, history: []u8, scratch: []u8, local_base: usize, failure_cause: *crypto.FailureCause) Exception!Plan {
    if (cached(scratch, entries, comment, local_base)) |cached_plan| {
        failure_cause.* = .none;
        return cached_plan;
    }
    return plan(entries, comment, history, scratch, local_base, failure_cause);
}

pub fn plan(entries: []const model.Entry, comment: []const u8, history: []u8, scratch: []u8, local_base: usize, failure_cause: *crypto.FailureCause) Exception!Plan {
    failure_cause.* = .none;
    if (comment.len > std.math.maxInt(u16)) return error.ResourceException;
    const region = try planRegion(scratch, entries.len);
    var local_offset = local_base;
    for (entries, region.entries) |entry, *planned| {
        try validateEntry(entry);
        const spec = codec.find(entry.method) orelse return error.UnsupportedException;
        if (entry.encrypted and !entry.zipcrypto and entry.kdf_rounds_limit != 0 and entry.kdf_rounds_limit < crypto.winzip_pbkdf2_rounds) {
            failure_cause.* = .kdf_limit;
            return error.ResourceException;
        }
        const compressed = try spec.measure(entry, history, region.codec);
        const overhead = try seal.overhead(entry);
        if (entry.encrypted and entry.password_lifetime != 0 and compressed > entry.password_lifetime) {
            failure_cause.* = .password_lifetime;
            return error.ResourceException;
        }
        const stored = try bounds.addUsize(compressed, overhead);
        const descriptor = seal.hasDescriptor(entry);
        const aes_extra = seal.extraLength(entry);
        const local_zip64 = wire.localZip64Length(stored, entry.data.len, descriptor);
        const descriptor_length = wire.dataDescriptorLength(stored, entry.data.len, descriptor);
        const local_header = try bounds.addUsize(try bounds.addUsize(try bounds.addUsize(30, entry.name.len), entry.extra.len), try bounds.addUsize(aes_extra, local_zip64));
        const local_length = try bounds.addUsize(try bounds.addUsize(local_header, descriptor_length), stored);
        planned.* = .{
            .stored_size = stored,
            .crc = checksum.crc32With(crypto.default_provider, entry.data),
            .fingerprint = entryFingerprint(entry),
            .local_offset = local_offset,
            .central_offset = 0,
        };
        local_offset = try bounds.addUsize(local_offset, local_length);
    }
    const central_start = local_offset;
    var central_offset = central_start;
    for (entries, region.entries) |entry, *planned| {
        planned.central_offset = central_offset;
        const central_zip64 = wire.centralZip64Length(planned.stored_size, entry.data.len, planned.local_offset);
        const central_header = try bounds.addUsize(try bounds.addUsize(try bounds.addUsize(46, entry.name.len), entry.extra.len), try bounds.addUsize(seal.extraLength(entry), central_zip64));
        const central_length = try bounds.addUsize(central_header, entry.comment.len);
        central_offset = try bounds.addUsize(central_offset, central_length);
    }
    const central_bytes = central_offset - central_start;
    const local_bytes = central_start - local_base;
    const needs_zip64 = model.zip64Needed(entries.len, central_bytes, central_start);
    const trailer = try bounds.addUsize(22, comment.len);
    const total = try bounds.addUsize(central_offset, try bounds.addUsize(trailer, if (needs_zip64) wire.zip64_trailer_length else 0));
    region.header.* = .{
        .magic = plan_magic,
        .count = entries.len,
        .entries_ptr = @intFromPtr(entries.ptr),
        .comment_ptr = @intFromPtr(comment.ptr),
        .comment_len = comment.len,
        .comment_hash = hashComment(comment),
        .local_base = local_base,
        .local_bytes = local_bytes,
        .central_bytes = central_bytes,
        .total = total,
        .needs_zip64 = needs_zip64,
    };
    return .{
        .entries = region.entries,
        .codec = region.codec,
        .local_base = local_base,
        .local_bytes = local_bytes,
        .central_bytes = central_bytes,
        .total = total,
        .needs_zip64 = needs_zip64,
    };
}

fn hashComment(comment: []const u8) u64 {
    var hash = std.hash.Wyhash.init(0);
    hash.update(comment);
    return hash.final();
}

fn hashSlice(hash: *std.hash.Wyhash, bytes: []const u8) void {
    var length: u64 = bytes.len;
    hash.update(std.mem.asBytes(&length));
    hash.update(bytes);
}

fn entryFingerprint(entry: model.Entry) u64 {
    var hash = std.hash.Wyhash.init(0);
    inline for ([_][]const u8{ "method", "flags", "dos_time", "dos_date", "version_made_by", "internal_attributes", "external_attributes", "encrypted", "zipcrypto", "salt_length", "aes_strength", "kdf_rounds_limit", "password_lifetime" }) |field| {
        const value = @field(entry, field);
        hash.update(std.mem.asBytes(&value));
    }
    var data_length: u64 = entry.data.len;
    hash.update(std.mem.asBytes(&data_length));
    hashSlice(&hash, entry.name);
    hashSlice(&hash, entry.extra);
    hashSlice(&hash, entry.comment);
    hashSlice(&hash, entry.password);
    const salt_length = if (entry.encrypted and !entry.zipcrypto) @min(@as(usize, entry.salt_length), 16) else 0;
    hashSlice(&hash, entry.salt[0..salt_length]);
    return hash.final();
}

fn validateEntry(entry: model.Entry) Exception!void {
    if (entry.name.len == 0 or entry.name.len > std.math.maxInt(u16) or
        entry.extra.len > std.math.maxInt(u16) or entry.comment.len > std.math.maxInt(u16)) return error.CallException;
    const writable = model.flag_utf8 | model.flag_data_descriptor | model.flag_lzma_eopm;
    if (entry.flags & ~writable != 0 or (entry.flags & model.flag_utf8 != 0 and !std.unicode.utf8ValidateSlice(entry.name))) return error.UnsupportedException;
    try model.validatePath(entry.name, entry.flags, error.CallException);
    if (!codec.isSupported(entry.method)) return error.UnsupportedException;
    if (model.isDirectoryName(entry.name) and entry.data.len != 0) return error.CallException;
    try wire.validateExtra(entry.extra, error.CallException);
    if (!entry.encrypted) return;
    if (entry.password.len == 0) return error.CallException;
    if (entry.zipcrypto) {
        if (entry.salt_length != 0) return error.CallException;
        return;
    }
    if (entry.aes_strength < 1 or entry.aes_strength > 3) return error.UnsupportedException;
    if (entry.salt_length > 16) return error.CallException;
    if (entry.salt_length != 0) {
        const expected = try crypto.winzipSaltLength(entry.aes_strength);
        if (@as(usize, entry.salt_length) != expected) return error.CallException;
    }
}
