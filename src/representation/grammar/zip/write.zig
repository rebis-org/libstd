const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const codec = @import("codec.zig");
const layout = @import("layout.zig");
const model = @import("model.zig");
const seal = @import("seal.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

pub const VolumePlan = struct { volumes: u64 };

pub const SpannedResult = struct { total_len: usize, volumes: u64 };

pub const volume_floor: u64 = 4096;

pub fn spannedVolumeExtents(total_len: usize, volume_size: u64) Exception!VolumePlan {
    if (volume_size < volume_floor) return error.CallException;
    const vs: usize = std.math.cast(usize, volume_size) orelse return error.ResourceException;
    if (total_len <= vs) return .{ .volumes = 1 };
    const padded = std.math.add(usize, total_len, vs - 1) catch return error.ResourceException;
    return .{ .volumes = padded / vs };
}

pub fn requiredSize(entries: []const model.Entry, comment: []const u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    return (try layout.ensurePlan(entries, comment, history, scratch, 0, failure_cause)).total;
}

pub fn spannedRequiredSize(entries: []const model.Entry, comment: []const u8, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    return (try layout.ensurePlan(entries, comment, history, scratch, 4, failure_cause)).total;
}

pub fn encode(entries: []const model.Entry, comment: []const u8, output: []u8, provider: crypto.Provider, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!usize {
    const plan = try layout.ensurePlan(entries, comment, history, scratch, 0, failure_cause);
    return emit(plan, entries, comment, output, provider, history);
}

pub fn encodeSpanned(entries: []const model.Entry, comment: []const u8, output: []u8, volume_size: u64, provider: crypto.Provider, history: []u8, scratch: []u8, failure_cause: *crypto.FailureCause) Exception!SpannedResult {
    if (volume_size < volume_floor) return error.CallException;
    const vs: usize = std.math.cast(usize, volume_size) orelse return error.ResourceException;
    const plan = try layout.ensurePlan(entries, comment, history, scratch, 4, failure_cause);
    if (output.len < plan.total) return error.CapacityException;
    const disks = 1 + (plan.total - 1) / vs;
    if (disks > std.math.maxInt(u16)) return error.UnsupportedException;
    wire.writeU32(output, 0, wire.spanning_signature);
    _ = try emit(plan, entries, comment, output, provider, history);
    try patchSpanned(output, plan, comment, vs, disks);
    return .{ .total_len = plan.total, .volumes = disks };
}

fn emit(plan: layout.Plan, entries: []const model.Entry, comment: []const u8, output: []u8, provider: crypto.Provider, history: []u8) Exception!usize {
    if (output.len < plan.total) return error.CapacityException;
    var sink = binary.WriteCursor{ .buffer = output, .pos = plan.local_base };
    try writeLocals(plan, entries, &sink, provider, history);
    try writeCentrals(plan, entries, &sink);
    try writeEnd(plan, entries, comment, &sink);
    if (sink.pos != plan.total) return error.InternalException;
    return sink.pos;
}

fn writeLocals(plan: layout.Plan, entries: []const model.Entry, sink: *binary.WriteCursor, provider: crypto.Provider, history: []u8) Exception!void {
    for (entries, plan.entries, 0..) |entry, planned, index| {
        if (sink.pos != planned.local_offset) return error.InternalException;
        const next = if (index + 1 < entries.len) plan.entries[index + 1].local_offset else plan.local_base + plan.local_bytes;
        const descriptor = seal.hasDescriptor(entry);
        const zip64 = planned.stored_size >= std.math.maxInt(u32) or entry.data.len >= std.math.maxInt(u32);
        const local_zip64 = wire.localZip64Length(planned.stored_size, entry.data.len, descriptor);
        const extra_length = try bounds.addUsize(try bounds.addUsize(entry.extra.len, seal.extraLength(entry)), local_zip64);
        if (extra_length > std.math.maxInt(u16)) return error.ResourceException;
        try wire.writeLocalHeader(sink, .{
            .version_needed = seal.versionFor(entry, zip64),
            .flags = seal.effectiveFlags(entry),
            .method = seal.methodField(entry),
            .time = entry.dos_time,
            .date = entry.dos_date,
            .crc = if (descriptor or seal.isAes(entry)) 0 else planned.crc,
            .compressed = if (descriptor) 0 else if (zip64) std.math.maxInt(u32) else @intCast(planned.stored_size),
            .uncompressed = if (descriptor) 0 else if (zip64) std.math.maxInt(u32) else @intCast(entry.data.len),
            .name_length = @intCast(entry.name.len),
            .extra_length = @intCast(extra_length),
        });
        try sink.write(entry.name);
        try wire.writeLocalZip64(sink, planned.stored_size, entry.data.len, descriptor);
        try sink.write(entry.extra);
        try seal.writeExtra(sink, entry);
        var sealer = try seal.Encoder.begin(entry, sink, provider, planned.crc);
        const start = sealer.payloadStart();
        const overhead = try seal.overhead(entry);
        if (planned.stored_size < overhead) return error.InternalException;
        const expected = planned.stored_size - overhead;
        if (start > sink.buffer.len or expected > sink.buffer.len - start) return error.InternalException;
        const spec = codec.find(entry.method) orelse return error.InternalException;
        const written = try spec.encode(entry, history, sink.buffer[start..][0..expected], plan.codec);
        if (written != expected) return error.InternalException;
        sink.pos = try bounds.addUsize(start, written);
        try sealer.finish(sink, provider);
        if (descriptor) try wire.writeDataDescriptor(sink, .{
            .crc = planned.crc,
            .compressed = planned.stored_size,
            .uncompressed = entry.data.len,
            .wide = zip64,
        });
        if (sink.pos != next) return error.InternalException;
    }
}

fn writeCentrals(plan: layout.Plan, entries: []const model.Entry, sink: *binary.WriteCursor) Exception!void {
    for (entries, plan.entries) |entry, planned| {
        if (sink.pos != planned.central_offset) return error.InternalException;
        const zip64_compressed = planned.stored_size >= std.math.maxInt(u32);
        const zip64_uncompressed = entry.data.len >= std.math.maxInt(u32);
        const zip64_offset = planned.local_offset >= std.math.maxInt(u32);
        const central_zip64 = wire.centralZip64Length(planned.stored_size, entry.data.len, planned.local_offset);
        const extra_length = try bounds.addUsize(try bounds.addUsize(entry.extra.len, seal.extraLength(entry)), central_zip64);
        if (extra_length > std.math.maxInt(u16)) return error.ResourceException;
        try wire.writeCentralHeader(sink, .{
            .version_made_by = entry.version_made_by,
            .version_needed = seal.versionFor(entry, zip64_compressed or zip64_uncompressed or zip64_offset),
            .flags = seal.effectiveFlags(entry),
            .method = seal.methodField(entry),
            .time = entry.dos_time,
            .date = entry.dos_date,
            .crc = seal.crcField(entry, planned.crc),
            .compressed = if (zip64_compressed) std.math.maxInt(u32) else @intCast(planned.stored_size),
            .uncompressed = if (zip64_uncompressed) std.math.maxInt(u32) else @intCast(entry.data.len),
            .name_length = @intCast(entry.name.len),
            .extra_length = @intCast(extra_length),
            .comment_length = @intCast(entry.comment.len),
            .disk = 0,
            .internal_attributes = entry.internal_attributes,
            .external_attributes = entry.external_attributes,
            .local_offset = if (zip64_offset) std.math.maxInt(u32) else @intCast(planned.local_offset),
        });
        try sink.write(entry.name);
        try wire.writeCentralZip64(sink, planned.stored_size, entry.data.len, planned.local_offset);
        try sink.write(entry.extra);
        try seal.writeExtra(sink, entry);
        try sink.write(entry.comment);
    }
    if (sink.pos != plan.centralStart() + plan.central_bytes) return error.InternalException;
}

fn writeEnd(plan: layout.Plan, entries: []const model.Entry, comment: []const u8, sink: *binary.WriteCursor) Exception!void {
    const central_start = plan.centralStart();
    if (plan.needs_zip64) {
        const record_offset = sink.pos;
        try wire.writeZip64End(sink, .{
            .disk = 0,
            .central_disk = 0,
            .disk_entries = entries.len,
            .entries = entries.len,
            .central_size = plan.central_bytes,
            .central_offset = central_start,
        });
        try wire.writeZip64Locator(sink, 0, record_offset, 1);
        try wire.writeEnd(sink, .{
            .disk = std.math.maxInt(u16),
            .central_disk = std.math.maxInt(u16),
            .disk_entries = std.math.maxInt(u16),
            .entries = std.math.maxInt(u16),
            .central_size = std.math.maxInt(u32),
            .central_offset = std.math.maxInt(u32),
            .comment_length = @intCast(comment.len),
        });
    } else {
        try wire.writeEnd(sink, .{
            .disk = 0,
            .central_disk = 0,
            .disk_entries = @intCast(entries.len),
            .entries = @intCast(entries.len),
            .central_size = @intCast(plan.central_bytes),
            .central_offset = @intCast(central_start),
            .comment_length = @intCast(comment.len),
        });
    }
    try sink.write(comment);
    if (sink.pos != plan.total) return error.InternalException;
}

fn patchSpanned(output: []u8, plan: layout.Plan, comment: []const u8, vs: usize, disks: usize) Exception!void {
    const central_start = plan.centralStart();
    const eocd = plan.total - wire.end_record_length - comment.len;
    const has_locator = eocd >= wire.zip64_trailer_length and wire.readU32(output, eocd - wire.zip64_locator_length) == wire.zip64_locator_signature;
    if (has_locator != plan.needs_zip64) return error.InternalException;
    const end_pos = if (plan.needs_zip64) eocd - wire.zip64_trailer_length else eocd;
    const eocd_disk: u32 = @intCast(if (plan.needs_zip64) end_pos / vs else eocd / vs);
    const central_disk: u32 = @intCast(central_start / vs);
    const entries_on_disk = countCentralOnDisk(plan, vs, eocd_disk);
    for (plan.entries) |planned| {
        const central = planned.central_offset;
        if (wire.readU32(output, central) != wire.central_signature) return error.InternalException;
        const disk = planned.local_offset / vs;
        if (disk > std.math.maxInt(u16)) return error.InternalException;
        wire.writeU16(output, central + 34, @intCast(disk));
        const relative = planned.local_offset % vs;
        if (planned.local_offset < std.math.maxInt(u32)) {
            if (relative >= std.math.maxInt(u32)) return error.ResourceException;
            wire.writeU32(output, central + 42, @intCast(relative));
        } else {
            const name_length = wire.readU16(output, central + 28);
            var value = central + wire.central_record_length + name_length + 4;
            if (wire.readU32(output, central + 24) == std.math.maxInt(u32)) value += 8;
            if (wire.readU32(output, central + 20) == std.math.maxInt(u32)) value += 8;
            wire.writeU64(output, value, relative);
        }
    }
    if (plan.needs_zip64) {
        if (wire.readU32(output, end_pos) != wire.zip64_end_signature) return error.InternalException;
        wire.writeU32(output, end_pos + 16, eocd_disk);
        wire.writeU32(output, end_pos + 20, central_disk);
        wire.writeU64(output, end_pos + 24, entries_on_disk);
        wire.writeU64(output, end_pos + 32, plan.entries.len);
        wire.writeU64(output, end_pos + 40, plan.central_bytes);
        wire.writeU64(output, end_pos + 48, central_start % vs);
        const locator = end_pos + wire.zip64_end_record_length;
        if (wire.readU32(output, locator) != wire.zip64_locator_signature) return error.InternalException;
        wire.writeU32(output, locator + 4, eocd_disk);
        wire.writeU64(output, locator + 8, end_pos);
        wire.writeU32(output, locator + 16, @intCast(disks));
        wire.writeU16(output, eocd + 4, std.math.maxInt(u16));
        wire.writeU16(output, eocd + 6, std.math.maxInt(u16));
        wire.writeU16(output, eocd + 8, std.math.maxInt(u16));
        wire.writeU16(output, eocd + 10, std.math.maxInt(u16));
        wire.writeU32(output, eocd + 12, std.math.maxInt(u32));
        wire.writeU32(output, eocd + 16, std.math.maxInt(u32));
    } else {
        if (plan.central_bytes >= std.math.maxInt(u32) or central_start % vs >= std.math.maxInt(u32)) return error.ResourceException;
        wire.writeU16(output, eocd + 4, @intCast(eocd_disk));
        wire.writeU16(output, eocd + 6, @intCast(central_disk));
        wire.writeU16(output, eocd + 8, @intCast(entries_on_disk));
        wire.writeU16(output, eocd + 10, @intCast(plan.entries.len));
        wire.writeU32(output, eocd + 12, @intCast(plan.central_bytes));
        wire.writeU32(output, eocd + 16, @intCast(central_start % vs));
    }
    wire.writeU16(output, eocd + 20, @intCast(comment.len));
}

fn countCentralOnDisk(plan: layout.Plan, vs: usize, disk: u32) u64 {
    var count: u64 = 0;
    for (plan.entries) |planned| {
        if (planned.central_offset / vs == @as(usize, disk)) count += 1;
    }
    return count;
}
