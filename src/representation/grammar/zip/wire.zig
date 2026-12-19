const std = @import("std");

const binary = @import("../../../common/primitive/binary.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;

pub const local_signature: u32 = 0x0403_4b50;
pub const central_signature: u32 = 0x0201_4b50;
pub const end_signature: u32 = 0x0605_4b50;
pub const zip64_end_signature: u32 = 0x0606_4b50;
pub const zip64_locator_signature: u32 = 0x0706_4b50;
pub const spanning_signature: u32 = 0x0807_4b50;
pub const data_descriptor_signature: u32 = 0x0807_4b50;

pub const zip64_extra_id: u16 = 0x0001;
pub const winzip_aes_extra_id: u16 = 0x9901;
pub const winzip_aes_extra_data_length: usize = 7;
pub const winzip_aes_extra_record_length: usize = winzip_aes_extra_data_length + 4;
pub const winzip_aes_version: u16 = 2;
pub const winzip_aes_version_needed: u16 = 51;
pub const winzip_aes_vendor = "AE";

pub const end_record_length: usize = 22;
pub const zip64_end_record_length: usize = 56;
pub const zip64_locator_length: usize = 20;
pub const zip64_trailer_length: usize = zip64_end_record_length + zip64_locator_length;
pub const local_record_length: usize = 30;
pub const central_record_length: usize = 46;

pub const LocalHeader = struct {
    version_needed: u16,
    flags: u16,
    method: u16,
    time: u16,
    date: u16,
    crc: u32,
    compressed: u32,
    uncompressed: u32,
    name_length: u16,
    extra_length: u16,
};

pub const CentralHeader = struct {
    version_made_by: u16,
    version_needed: u16,
    flags: u16,
    method: u16,
    time: u16,
    date: u16,
    crc: u32,
    compressed: u32,
    uncompressed: u32,
    name_length: u16,
    extra_length: u16,
    comment_length: u16,
    disk: u16,
    internal_attributes: u16,
    external_attributes: u32,
    local_offset: u32,
};

pub const EndRecord = struct {
    disk: u16,
    central_disk: u16,
    disk_entries: u16,
    entries: u16,
    central_size: u32,
    central_offset: u32,
    comment_length: u16,
};

pub const Zip64EndRecord = struct {
    disk: u32,
    central_disk: u32,
    disk_entries: u64,
    entries: u64,
    central_size: u64,
    central_offset: u64,
};

pub const Zip64Locator = struct {
    disk: u32,
    record_offset: u64,
    disks: u32,
};

pub const Descriptor = struct {
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    wide: bool,
};

pub fn readU16(data: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, data[offset..][0..2], .little);
}

pub fn readU32(data: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, data[offset..][0..4], .little);
}

pub fn readU64(data: []const u8, offset: usize) u64 {
    return std.mem.readInt(u64, data[offset..][0..8], .little);
}

pub fn putU16(sink: *binary.WriteCursor, value: u16) Exception!void {
    sink.writeInt(u16, value, .little) catch return error.CapacityException;
}

pub fn putU32(sink: *binary.WriteCursor, value: u32) Exception!void {
    sink.writeInt(u32, value, .little) catch return error.CapacityException;
}

pub fn putU64(sink: *binary.WriteCursor, value: u64) Exception!void {
    sink.writeInt(u64, value, .little) catch return error.CapacityException;
}

pub fn writeU16(data: []u8, offset: usize, value: u16) void {
    std.mem.writeInt(u16, data[offset..][0..2], value, .little);
}

pub fn writeU32(data: []u8, offset: usize, value: u32) void {
    std.mem.writeInt(u32, data[offset..][0..4], value, .little);
}

pub fn writeU64(data: []u8, offset: usize, value: u64) void {
    std.mem.writeInt(u64, data[offset..][0..8], value, .little);
}

pub fn readLocalHeader(record: []const u8) LocalHeader {
    return .{
        .version_needed = readU16(record, 4),
        .flags = readU16(record, 6),
        .method = readU16(record, 8),
        .time = readU16(record, 10),
        .date = readU16(record, 12),
        .crc = readU32(record, 14),
        .compressed = readU32(record, 18),
        .uncompressed = readU32(record, 22),
        .name_length = readU16(record, 26),
        .extra_length = readU16(record, 28),
    };
}

pub fn readCentralHeader(record: []const u8) CentralHeader {
    return .{
        .version_made_by = readU16(record, 4),
        .version_needed = readU16(record, 6),
        .flags = readU16(record, 8),
        .method = readU16(record, 10),
        .time = readU16(record, 12),
        .date = readU16(record, 14),
        .crc = readU32(record, 16),
        .compressed = readU32(record, 20),
        .uncompressed = readU32(record, 24),
        .name_length = readU16(record, 28),
        .extra_length = readU16(record, 30),
        .comment_length = readU16(record, 32),
        .disk = readU16(record, 34),
        .internal_attributes = readU16(record, 36),
        .external_attributes = readU32(record, 38),
        .local_offset = readU32(record, 42),
    };
}

pub fn readEnd(record: []const u8) EndRecord {
    return .{
        .disk = readU16(record, 4),
        .central_disk = readU16(record, 6),
        .disk_entries = readU16(record, 8),
        .entries = readU16(record, 10),
        .central_size = readU32(record, 12),
        .central_offset = readU32(record, 16),
        .comment_length = readU16(record, 20),
    };
}

pub fn readZip64End(record: []const u8) Zip64EndRecord {
    return .{
        .disk = readU32(record, 16),
        .central_disk = readU32(record, 20),
        .disk_entries = readU64(record, 24),
        .entries = readU64(record, 32),
        .central_size = readU64(record, 40),
        .central_offset = readU64(record, 48),
    };
}

pub fn readZip64Locator(record: []const u8) Zip64Locator {
    return .{
        .disk = readU32(record, 4),
        .record_offset = readU64(record, 8),
        .disks = readU32(record, 16),
    };
}

pub fn readDescriptor(record: []const u8, wide: bool) Descriptor {
    return if (wide) .{
        .crc = readU32(record, 0),
        .compressed = readU64(record, 4),
        .uncompressed = readU64(record, 12),
        .wide = true,
    } else .{
        .crc = readU32(record, 0),
        .compressed = readU32(record, 4),
        .uncompressed = readU32(record, 8),
        .wide = false,
    };
}

pub fn writeLocalHeader(sink: *binary.WriteCursor, header: LocalHeader) Exception!void {
    try putU32(sink, local_signature);
    try putU16(sink, header.version_needed);
    try putU16(sink, header.flags);
    try putU16(sink, header.method);
    try putU16(sink, header.time);
    try putU16(sink, header.date);
    try putU32(sink, header.crc);
    try putU32(sink, header.compressed);
    try putU32(sink, header.uncompressed);
    try putU16(sink, header.name_length);
    try putU16(sink, header.extra_length);
}

pub fn writeCentralHeader(sink: *binary.WriteCursor, header: CentralHeader) Exception!void {
    try putU32(sink, central_signature);
    try putU16(sink, header.version_made_by);
    try putU16(sink, header.version_needed);
    try putU16(sink, header.flags);
    try putU16(sink, header.method);
    try putU16(sink, header.time);
    try putU16(sink, header.date);
    try putU32(sink, header.crc);
    try putU32(sink, header.compressed);
    try putU32(sink, header.uncompressed);
    try putU16(sink, header.name_length);
    try putU16(sink, header.extra_length);
    try putU16(sink, header.comment_length);
    try putU16(sink, header.disk);
    try putU16(sink, header.internal_attributes);
    try putU32(sink, header.external_attributes);
    try putU32(sink, header.local_offset);
}

pub fn writeEnd(sink: *binary.WriteCursor, record: EndRecord) Exception!void {
    try putU32(sink, end_signature);
    try putU16(sink, record.disk);
    try putU16(sink, record.central_disk);
    try putU16(sink, record.disk_entries);
    try putU16(sink, record.entries);
    try putU32(sink, record.central_size);
    try putU32(sink, record.central_offset);
    try putU16(sink, record.comment_length);
}

pub fn writeZip64End(sink: *binary.WriteCursor, record: Zip64EndRecord) Exception!void {
    try putU32(sink, zip64_end_signature);
    try putU64(sink, 44);
    try putU16(sink, 45);
    try putU16(sink, 45);
    try putU32(sink, record.disk);
    try putU32(sink, record.central_disk);
    try putU64(sink, record.disk_entries);
    try putU64(sink, record.entries);
    try putU64(sink, record.central_size);
    try putU64(sink, record.central_offset);
}

pub fn writeZip64Locator(sink: *binary.WriteCursor, disk: u32, record_offset: u64, disks: u32) Exception!void {
    try putU32(sink, zip64_locator_signature);
    try putU32(sink, disk);
    try putU64(sink, record_offset);
    try putU32(sink, disks);
}

pub fn writeDataDescriptor(sink: *binary.WriteCursor, descriptor: Descriptor) Exception!void {
    try putU32(sink, data_descriptor_signature);
    try putU32(sink, descriptor.crc);
    if (descriptor.wide) {
        try putU64(sink, descriptor.compressed);
        try putU64(sink, descriptor.uncompressed);
    } else {
        try putU32(sink, std.math.cast(u32, descriptor.compressed) orelse return error.ResourceException);
        try putU32(sink, std.math.cast(u32, descriptor.uncompressed) orelse return error.ResourceException);
    }
}

pub fn localZip64Length(compressed: usize, uncompressed: usize, descriptor: bool) usize {
    if (descriptor) return 0;
    return if (compressed >= std.math.maxInt(u32) or uncompressed >= std.math.maxInt(u32)) 20 else 0;
}

pub fn centralZip64Length(compressed: usize, uncompressed: usize, local_offset: usize) usize {
    var length: usize = 0;
    if (uncompressed >= std.math.maxInt(u32)) length += 8;
    if (compressed >= std.math.maxInt(u32)) length += 8;
    if (local_offset >= std.math.maxInt(u32)) length += 8;
    return if (length == 0) 0 else length + 4;
}

pub fn writeLocalZip64(sink: *binary.WriteCursor, compressed: usize, uncompressed: usize, descriptor: bool) Exception!void {
    if (localZip64Length(compressed, uncompressed, descriptor) == 0) return;
    try putU16(sink, zip64_extra_id);
    try putU16(sink, 16);
    try putU64(sink, uncompressed);
    try putU64(sink, compressed);
}

pub fn writeCentralZip64(sink: *binary.WriteCursor, compressed: usize, uncompressed: usize, local_offset: usize) Exception!void {
    const length = centralZip64Length(compressed, uncompressed, local_offset);
    if (length == 0) return;
    try putU16(sink, zip64_extra_id);
    try putU16(sink, @intCast(length - 4));
    if (uncompressed >= std.math.maxInt(u32)) try putU64(sink, uncompressed);
    if (compressed >= std.math.maxInt(u32)) try putU64(sink, compressed);
    if (local_offset >= std.math.maxInt(u32)) try putU64(sink, local_offset);
}

pub fn dataDescriptorLength(compressed: usize, uncompressed: usize, descriptor: bool) usize {
    if (!descriptor) return 0;
    const wide = compressed >= std.math.maxInt(u32) or uncompressed >= std.math.maxInt(u32);
    return if (wide) 24 else 16;
}

pub const Extra = struct { id: u16, payload: []const u8 };

pub const ExtraIterator = struct {
    extra: []const u8,
    offset: usize = 0,

    pub fn next(self: *ExtraIterator, bad: Exception) Exception!?Extra {
        if (self.offset == self.extra.len) return null;
        if (self.extra.len - self.offset < 4) return bad;
        const id = readU16(self.extra, self.offset);
        const length = readU16(self.extra, self.offset + 2);
        self.offset += 4;
        if (length > self.extra.len - self.offset) return bad;
        const payload = self.extra[self.offset..][0..length];
        self.offset += length;
        return .{ .id = id, .payload = payload };
    }
};

pub fn validateExtra(extra: []const u8, bad: Exception) Exception!void {
    var iterator = ExtraIterator{ .extra = extra };
    while (try iterator.next(bad)) |field| {
        if (field.id == zip64_extra_id or field.id == winzip_aes_extra_id) return bad;
    }
}

pub const AesExtra = struct { version: u16, strength: u8, method: u16 };

pub fn parseAesExtra(extra: []const u8, bad: Exception) Exception!?AesExtra {
    var iterator = ExtraIterator{ .extra = extra };
    while (try iterator.next(bad)) |field| {
        if (field.id != winzip_aes_extra_id) continue;
        if (field.payload.len != winzip_aes_extra_data_length) return bad;
        if (!std.mem.eql(u8, field.payload[2..4], winzip_aes_vendor)) return bad;
        const strength = field.payload[4];
        if (strength < 1 or strength > 3) return bad;
        return .{
            .version = readU16(field.payload, 0),
            .strength = strength,
            .method = readU16(field.payload, 5),
        };
    }
    return null;
}

pub fn zip64Extents(extra: []const u8, compressed: *u64, uncompressed: *u64, local_offset: *u64, disk: *u64, bad: Exception) Exception!void {
    var iterator = ExtraIterator{ .extra = extra };
    while (try iterator.next(bad)) |field| {
        if (field.id != zip64_extra_id) continue;
        var offset: usize = 0;
        if (uncompressed.* == std.math.maxInt(u32)) {
            if (field.payload.len - offset < 8) return bad;
            uncompressed.* = readU64(field.payload, offset);
            offset += 8;
        }
        if (compressed.* == std.math.maxInt(u32)) {
            if (field.payload.len - offset < 8) return bad;
            compressed.* = readU64(field.payload, offset);
            offset += 8;
        }
        if (local_offset.* == std.math.maxInt(u32)) {
            if (field.payload.len - offset < 8) return bad;
            local_offset.* = readU64(field.payload, offset);
            offset += 8;
        }
        if (disk.* == std.math.maxInt(u16)) {
            if (field.payload.len - offset < 4) return bad;
            disk.* = readU32(field.payload, offset);
        }
        return;
    }
    if (compressed.* == std.math.maxInt(u32) or uncompressed.* == std.math.maxInt(u32) or
        local_offset.* == std.math.maxInt(u32) or disk.* == std.math.maxInt(u16)) return bad;
}

pub fn findEnd(archive: []const u8) ?usize {
    if (archive.len < end_record_length) return null;
    const earliest = if (archive.len > end_record_length + std.math.maxInt(u16))
        archive.len - (end_record_length + std.math.maxInt(u16))
    else
        0;
    var position = archive.len - end_record_length;
    while (true) {
        if (readU32(archive, position) == end_signature) {
            const comment = readU16(archive, position + 20);
            if (comment == archive.len - position - end_record_length) return position;
        }
        if (position == earliest) break;
        position -= 1;
    }
    return null;
}

pub fn findZip64Locator(archive: []const u8, eocd: usize) ?usize {
    if (eocd < zip64_locator_length) return null;
    const locator = eocd - zip64_locator_length;
    if (readU32(archive, locator) != zip64_locator_signature) return null;
    return locator;
}

fn descriptorMatches(archive: []const u8, at: usize, entry: model.Info, wide: bool) bool {
    const length: usize = if (wide) 20 else 12;
    if (at > archive.len or archive.len - at < length) return false;
    const descriptor = readDescriptor(archive[at..][0..length], wide);
    return descriptor.crc == entry.crc and descriptor.compressed == entry.compressed_size and
        descriptor.uncompressed == entry.uncompressed_size;
}

pub fn validateDataDescriptor(archive: []const u8, data_offset: usize, entry: model.Info) Exception!void {
    const start = try bounds.addUsize(data_offset, entry.compressed_size);
    for ([_]bool{ false, true }) |signed| {
        if (signed and (start > archive.len or archive.len - start < 4 or
            readU32(archive[start..], 0) != data_descriptor_signature)) continue;
        const at = if (signed) start + 4 else start;
        for ([_]bool{ false, true }) |wide| {
            if (descriptorMatches(archive, at, entry, wide)) return;
        }
    }
    return error.DataException;
}
