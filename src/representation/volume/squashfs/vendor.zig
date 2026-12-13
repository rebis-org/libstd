const std = @import("std");

const c = @import("vendor_c_squashfs");

const exception_prim = @import("../../../common/primitive/exception.zig");
const mksquashfs = @import("mksquashfs.zig");
const onprem = @import("onprem.zig");
const wire = @import("wire.zig");

const Exception = exception_prim.Exception;
pub const Entry = onprem.Entry;
pub const EntryInfo = onprem.EntryInfo;

const allocation_limit: usize = 256 << 20;

const max_depth: usize = 64;
const max_segment: usize = 256;
const name_capacity: usize = (max_depth + 1) * (max_segment + 1);

const storage_alignment: usize = 8;

fn storageSize() usize {
    return c.stdk_vendor_squashfs_StdkSquashfsReaderStorageSize();
}

fn storageAlign() usize {
    return @max(c.stdk_vendor_squashfs_StdkSquashfsReaderStorageAlign(), storage_alignment);
}

pub fn scratchSize() usize {
    const alignment = storageAlign();
    return storageSize() + alignment - 1 + name_capacity;
}

fn mapStatus(status: c_int) Exception!void {
    return switch (status) {
        c.STDK_SQUASHFS_READER_OK => {},
        c.STDK_SQUASHFS_READER_INVALID_DATA => error.DataException,
        c.STDK_SQUASHFS_READER_UNSUPPORTED => error.UnsupportedException,
        c.STDK_SQUASHFS_READER_CAPACITY => error.CapacityException,
        c.STDK_SQUASHFS_READER_RESOURCE => error.ResourceException,
        else => error.InternalException,
    };
}

const Session = struct {
    storage: []u8,
    name: []u8,
};

fn carve(scratch: []u8) Exception!Session {
    const alignment = storageAlign();
    const size = storageSize();
    if (size == 0 or alignment == 0 or alignment > 64 or (alignment & (alignment - 1)) != 0) {
        return error.InternalException;
    }
    const address = @intFromPtr(scratch.ptr);
    const aligned = (address + alignment - 1) & ~(alignment - 1);
    const offset = aligned - address;
    if (scratch.len < offset + size + name_capacity) return error.CapacityException;
    return .{
        .storage = scratch[offset..][0..size],
        .name = scratch[offset + size ..][0..name_capacity],
    };
}

fn open(archive: []const u8, session: *const Session) Exception!void {
    const bytes: ?*const anyopaque = if (archive.len == 0) null else @ptrCast(archive.ptr);
    try mapStatus(c.stdk_vendor_squashfs_StdkSquashfsReaderInit(
        session.storage.ptr,
        session.storage.len,
        bytes,
        archive.len,
        allocation_limit,
    ));
}

fn close(session: *const Session) void {
    c.stdk_vendor_squashfs_StdkSquashfsReaderRelease(session.storage.ptr);
}

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    const session = try carve(scratch);
    try open(archive, &session);
    defer close(&session);
    var count: c_ulonglong = 0;
    try mapStatus(c.stdk_vendor_squashfs_StdkSquashfsReaderCount(session.storage.ptr, &count));
    return count;
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    const session = try carve(scratch);
    try open(archive, &session);
    defer close(&session);
    var info: c.StdkSquashfsReaderInfo = std.mem.zeroes(c.StdkSquashfsReaderInfo);
    try mapStatus(c.stdk_vendor_squashfs_StdkSquashfsReaderOrdinal(
        session.storage.ptr,
        ordinal,
        &info,
        @ptrCast(session.name.ptr),
        session.name.len,
    ));
    const length = std.math.cast(usize, info.name_length) orelse return error.ResourceException;
    if (length > session.name.len) return error.InternalException;
    return .{
        .name = session.name[0..length],
        .size = info.size,
        .ordinal = ordinal,
    };
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    const session = try carve(scratch);
    try open(archive, &session);
    defer close(&session);
    var written: usize = 0;
    var placeholder: [1]u8 = undefined;
    const destination: [*]u8 = if (output.len == 0) &placeholder else output.ptr;
    try mapStatus(c.stdk_vendor_squashfs_StdkSquashfsReaderDecode(
        session.storage.ptr,
        ordinal,
        @ptrCast(destination),
        output.len,
        &written,
    ));
    if (written > output.len) return error.InternalException;
    return written;
}

pub fn compressionSupported(identifier: u16) bool {
    return switch (identifier) {
        1, 3, 4, 5, 6 => true,
        else => false,
    };
}

const empty = [_]u8{};

fn superblock(major: u16, minor: u16, compression: u16, block_size: u32, block_log: u16, bytes_used: u64) [96]u8 {
    var image: [96]u8 = undefined;
    const super = wire.Super{
        .inode_count = 0,
        .block_size = block_size,
        .fragments = 0,
        .compression = compression,
        .block_log = block_log,
        .flags = 0,
        .id_count = 1,
        .major = major,
        .minor = minor,
        .root_ref = 0,
        .bytes_used = bytes_used,
        .id_table_start = 0,
        .inode_table_start = 0,
        .dir_table_start = 0,
        .fragment_table_start = 0,
        .lookup_table_start = wire.invalid64,
    };
    super.write(&image);
    return image;
}

const v3_image_length = 224;
const v3_payload_block = [_]u8{
    0x78, 0x9c, 0x73, 0x74, 0x1c, 0x05, 0x23, 0x19, 0x00, 0x00, 0x4a, 0x9e, 0x82, 0x01,
};

fn v3Image() [v3_image_length]u8 {
    var image: [v3_image_length]u8 = @splat(0);
    std.mem.writeInt(u32, image[0..4], 0x7371_7368, .little);
    std.mem.writeInt(u32, image[4..8], 2, .little);
    std.mem.writeInt(u16, image[28..30], 3, .little);
    std.mem.writeInt(u16, image[30..32], 0, .little);
    std.mem.writeInt(u16, image[32..34], 4096, .little);
    std.mem.writeInt(u16, image[34..36], 12, .little);
    image[36] = 0;
    image[37] = 1;
    image[38] = 1;
    std.mem.writeInt(u32, image[51..55], 4096, .little);
    std.mem.writeInt(u64, image[63..71], v3_image_length, .little);
    std.mem.writeInt(u64, image[71..79], 216, .little);
    std.mem.writeInt(u64, image[79..87], 220, .little);
    std.mem.writeInt(u64, image[87..95], 133, .little);
    std.mem.writeInt(u64, image[95..103], 199, .little);
    std.mem.writeInt(u64, image[103..111], 216, .little);
    std.mem.writeInt(u64, image[111..119], 0xffff_ffff_ffff_ffff, .little);
    @memcpy(image[119..133], &v3_payload_block);
    std.mem.writeInt(u16, image[133..135], 0x8040, .little);
    std.mem.writeInt(u32, image[135..139], 1 | (0o755 << 4), .little);
    std.mem.writeInt(u32, image[143..147], 1, .little);
    std.mem.writeInt(u32, image[147..151], 2, .little);
    std.mem.writeInt(u32, image[151..155], 18, .little);
    std.mem.writeInt(u32, image[159..163], 1, .little);
    std.mem.writeInt(u32, image[163..167], 2 | (0o644 << 4), .little);
    std.mem.writeInt(u32, image[171..175], 2, .little);
    std.mem.writeInt(u64, image[175..183], 119, .little);
    std.mem.writeInt(u32, image[183..187], 0xffff_ffff, .little);
    std.mem.writeInt(u32, image[191..195], 512, .little);
    std.mem.writeInt(u32, image[195..199], v3_payload_block.len, .little);
    std.mem.writeInt(u16, image[199..201], 0x800f, .little);
    std.mem.writeInt(u32, image[206..210], 2, .little);
    std.mem.writeInt(u16, image[210..212], 28 | (2 << 13), .little);
    std.mem.writeInt(u16, image[213..215], 2, .little);
    image[215] = 'a';
    return image;
}
