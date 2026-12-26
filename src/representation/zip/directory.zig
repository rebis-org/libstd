const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const codec = @import("codec.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;

pub const Directory = struct {
    archive: []const u8,
    disk_starts: []const usize,
    offset: usize,
    size: usize,
    count: usize,
    base: usize,

    pub fn next(self: Directory, cursor: *usize, ordinal: usize) Exception!model.Info {
        const end = try bounds.addUsize(self.offset, self.size);
        if (cursor.* > end or end - cursor.* < wire.central_record_length) return error.DataException;
        const record = try bounds.slice(self.archive, cursor.*, wire.central_record_length);
        if (wire.readU32(record, 0) != wire.central_signature) return error.DataException;
        const header = wire.readCentralHeader(record);
        if (header.flags & model.flag_masked_directory != 0) return error.UnsupportedException;
        const record_length = try bounds.addUsize(try bounds.addUsize(wire.central_record_length + header.name_length, header.extra_length), header.comment_length);
        if (record_length > end - cursor.*) return error.DataException;
        const name = try bounds.slice(self.archive, cursor.* + wire.central_record_length, header.name_length);
        try model.validatePath(name, header.flags, error.DataException);
        const extra = try bounds.slice(self.archive, cursor.* + wire.central_record_length + header.name_length, header.extra_length);
        var compressed: u64 = header.compressed;
        var uncompressed: u64 = header.uncompressed;
        var local_relative: u64 = header.local_offset;
        var disk: u64 = header.disk;
        try wire.zip64Extents(extra, &compressed, &uncompressed, &local_relative, &disk, error.DataException);
        const local_offset = try resolveLocal(self.disk_starts, self.base, disk, local_relative);
        var aes_strength: u8 = 0;
        var aes_version: u16 = 0;
        var actual_method: u16 = header.method;
        if (header.method == model.method_winzip_aes) {
            const aes = try wire.parseAesExtra(extra, error.DataException) orelse return error.DataException;
            if (!codec.isSupported(aes.method)) return error.UnsupportedException;
            aes_strength = aes.strength;
            aes_version = aes.version;
            actual_method = aes.method;
        }
        cursor.* = try bounds.addUsize(cursor.*, record_length);
        return .{
            .name = name,
            .method = header.method,
            .flags = header.flags,
            .name_encoding = if (header.flags & model.flag_utf8 != 0) .utf8 else .cp437,
            .dos_time = header.time,
            .crc = header.crc,
            .compressed_size = std.math.cast(usize, compressed) orelse return error.ResourceException,
            .uncompressed_size = std.math.cast(usize, uncompressed) orelse return error.ResourceException,
            .local_offset = local_offset,
            .ordinal = ordinal,
            .version_made_by = header.version_made_by,
            .internal_attributes = header.internal_attributes,
            .external_attributes = header.external_attributes,
            .encrypted = header.flags & model.flag_encrypted != 0,
            .aes_strength = aes_strength,
            .aes_version = aes_version,
            .actual_method = actual_method,
            .extra = extra,
            .typeflag = model.typeflagFor(name, header.external_attributes),
        };
    }
};

fn resolveLocal(disk_starts: []const usize, base: usize, disk: u64, relative: u64) Exception!usize {
    const offset = std.math.cast(usize, relative) orelse return error.ResourceException;
    if (disk_starts.len == 0) {
        if (disk != 0) return error.UnsupportedException;
        return bounds.addUsize(base, offset);
    }
    const index = std.math.cast(usize, disk) orelse return error.ResourceException;
    if (index >= disk_starts.len) return error.DataException;
    return bounds.addUsize(disk_starts[index], offset);
}

pub fn open(archive: []const u8, disk_starts: []const usize) Exception!Directory {
    if (archive.len < wire.end_record_length) return error.DataException;
    const spanned = disk_starts.len != 0;
    if (spanned and wire.readU32(archive, 0) != wire.spanning_signature) return error.DataException;
    const eocd = wire.findEnd(archive) orelse return error.DataException;
    const end = wire.readEnd(archive[eocd..][0..wire.end_record_length]);
    const zip64 = end.disk == std.math.maxInt(u16) or end.central_disk == std.math.maxInt(u16) or
        end.disk_entries == std.math.maxInt(u16) or end.entries == std.math.maxInt(u16) or
        end.central_size == std.math.maxInt(u32) or end.central_offset == std.math.maxInt(u32);
    if (spanned) return openSpanned(archive, disk_starts, eocd, end, zip64);
    if (zip64) return openZip64Single(archive, eocd);
    if (end.disk != 0 or end.central_disk != 0 or end.disk_entries != end.entries) return error.UnsupportedException;
    const size = std.math.cast(usize, end.central_size) orelse return error.ResourceException;
    const offset = std.math.cast(usize, end.central_offset) orelse return error.ResourceException;
    if (size > eocd) return error.DataException;
    const physical = eocd - size;
    if (offset > physical) return error.DataException;
    return .{ .archive = archive, .disk_starts = &.{}, .offset = physical, .size = size, .count = end.entries, .base = physical - offset };
}

fn openSpanned(archive: []const u8, disk_starts: []const usize, eocd: usize, end: wire.EndRecord, zip64: bool) Exception!Directory {
    const disks = disk_starts.len;
    if (zip64) {
        const locator = wire.findZip64Locator(archive, eocd) orelse return error.DataException;
        const locator_record = try bounds.slice(archive, locator, wire.zip64_locator_length);
        const loc = wire.readZip64Locator(locator_record);
        const record_at = std.math.cast(usize, loc.record_offset) orelse return error.ResourceException;
        if (loc.disk >= disks or (loc.disks != 0 and loc.disks != disks)) return error.DataException;
        const header = try bounds.slice(archive, record_at, 12);
        if (wire.readU32(header, 0) != wire.zip64_end_signature) return error.DataException;
        const record_size = std.math.cast(usize, wire.readU64(header, 4)) orelse return error.DataException;
        if (record_size < 44) return error.UnsupportedException;
        const record_end = try bounds.addUsize(try bounds.addUsize(record_at, 12), record_size);
        if (record_end != locator) return error.DataException;
        const record = try bounds.slice(archive, record_at, wire.zip64_end_record_length);
        const z = wire.readZip64End(record);
        if (z.disk != loc.disk or z.central_disk >= disks) return error.UnsupportedException;
        const central_size = std.math.cast(usize, z.central_size) orelse return error.ResourceException;
        const central_relative = std.math.cast(usize, z.central_offset) orelse return error.ResourceException;
        const central = try bounds.addUsize(disk_starts[z.central_disk], central_relative);
        const central_end = try bounds.addUsize(central, central_size);
        if (central_end != record_at) return error.DataException;
        return .{ .archive = archive, .disk_starts = disk_starts, .offset = central, .size = central_size, .count = std.math.cast(usize, z.entries) orelse return error.ResourceException, .base = 0 };
    }
    if (end.disk >= disks or end.central_disk >= disks) return error.DataException;
    const relative = std.math.cast(usize, end.central_offset) orelse return error.ResourceException;
    const central = try bounds.addUsize(disk_starts[end.central_disk], relative);
    if (central > eocd) return error.DataException;
    return .{ .archive = archive, .disk_starts = disk_starts, .offset = central, .size = eocd - central, .count = end.entries, .base = 0 };
}

fn openZip64Single(archive: []const u8, eocd: usize) Exception!Directory {
    const locator = wire.findZip64Locator(archive, eocd) orelse return error.DataException;
    const locator_record = try bounds.slice(archive, locator, wire.zip64_locator_length);
    const loc = wire.readZip64Locator(locator_record);
    if (loc.disk != 0 or loc.disks != 1) return error.UnsupportedException;
    const relative = std.math.cast(usize, loc.record_offset) orelse return error.ResourceException;
    if (locator < 12 or relative > locator - 12) return error.DataException;
    var candidate = locator - 12;
    while (true) {
        if (wire.readU32(archive, candidate) == wire.zip64_end_signature) {
            const header = try bounds.slice(archive, candidate, 12);
            const record_size = std.math.cast(usize, wire.readU64(header, 4)) orelse return error.DataException;
            if (record_size >= 44) {
                const record_end = try bounds.addUsize(try bounds.addUsize(candidate, 12), record_size);
                if (record_end == locator) {
                    const record = try bounds.slice(archive, candidate, wire.zip64_end_record_length);
                    const z = wire.readZip64End(record);
                    if (z.disk != 0 or z.central_disk != 0 or z.disk_entries != z.entries) return error.UnsupportedException;
                    const size = std.math.cast(usize, z.central_size) orelse return error.ResourceException;
                    const offset = std.math.cast(usize, z.central_offset) orelse return error.ResourceException;
                    if (candidate < relative) return error.DataException;
                    const base = candidate - relative;
                    const central = try bounds.addUsize(base, offset);
                    if (central > candidate or size != candidate - central) return error.DataException;
                    return .{ .archive = archive, .disk_starts = &.{}, .offset = central, .size = size, .count = std.math.cast(usize, z.entries) orelse return error.ResourceException, .base = base };
                }
            }
        }
        if (candidate == relative) break;
        candidate -= 1;
    }
    return error.DataException;
}
