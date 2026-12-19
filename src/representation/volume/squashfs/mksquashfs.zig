const std = @import("std");

const c = @import("vendor_c_squashfs_writer");

const entry_prim = @import("../../../common/entry.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const onprem = @import("onprem.zig");

const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;

pub const Compression = enum(u16) {
    gzip = 1,
    lzma = 2,
    lzo = 3,
    xz = 4,
    lz4 = 5,
    zstd = 6,
};

pub const Options = struct {
    compression: Compression = .gzip,
    block_size: u32 = 131072,
    fragments: bool = false,
    always_fragments: bool = false,
    xattrs: bool = false,
    exportable: bool = false,
};

pub const Xattr = struct {
    name: []const u8,
    value: []const u8,
};

pub const XattrEntry = struct {
    entry: Entry,
    xattrs: []const Xattr = &.{},
};

fn mapStatus(status: c_int) Exception!void {
    return switch (status) {
        c.STDK_SQUASHFS_WRITER_OK => {},
        c.STDK_SQUASHFS_WRITER_INVALID_DATA => error.DataException,
        c.STDK_SQUASHFS_WRITER_UNSUPPORTED => error.UnsupportedException,
        c.STDK_SQUASHFS_WRITER_CAPACITY => error.CapacityException,
        c.STDK_SQUASHFS_WRITER_RESOURCE => error.ResourceException,
        c.STDK_SQUASHFS_WRITER_CALL => error.CallException,
        else => error.InternalException,
    };
}

pub const Session = struct {
    writer: *c.struct_stdk_sqw_context,
};

const Batch = union(enum) {
    plain: []const Entry,
    xattrs: []const XattrEntry,
};

fn batchEntries(batch: Batch) usize {
    return switch (batch) {
        .plain => |entries| entries.len,
        .xattrs => |entries| entries.len,
    };
}

fn batchXattrs(batch: Batch) usize {
    return switch (batch) {
        .plain => 0,
        .xattrs => |entries| blk: {
            var count: usize = 0;
            for (entries) |entry| count += entry.xattrs.len;
            break :blk count;
        },
    };
}

fn alignedSlice(comptime T: type, scratch: []u8) Exception![]u8 {
    const alignment: usize = @alignOf(T);
    const address = @intFromPtr(scratch.ptr);
    const offset = (alignment - (address & (alignment - 1))) & (alignment - 1);
    if (scratch.len < offset) return error.CapacityException;
    return scratch[offset..];
}

fn alignSlack(comptime T: type) usize {
    return @as(usize, @alignOf(T)) - 1;
}

pub fn writeScratchSize(entries: []const Entry) usize {
    return entries.len * @sizeOf(c.struct_stdk_sqw_entry) + alignSlack(c.struct_stdk_sqw_entry);
}

pub fn xattrScratchSize(entries: []const XattrEntry) usize {
    return entries.len * @sizeOf(c.struct_stdk_sqw_entry) + alignSlack(c.struct_stdk_sqw_entry) +
        batchXattrs(.{ .xattrs = entries }) * @sizeOf(c.struct_stdk_sqw_xattr) +
        alignSlack(c.struct_stdk_sqw_xattr);
}

fn entryIsDirectory(entry: Entry) bool {
    return entry.name.len != 0 and entry.name[entry.name.len - 1] == '/';
}

fn entryName(entry: Entry) []const u8 {
    return if (entryIsDirectory(entry)) entry.name[0 .. entry.name.len - 1] else entry.name;
}

fn recordOptions(options: Options) c.struct_stdk_sqw_options {
    return .{
        .compression = @backingInt(options.compression),
        .block_size = options.block_size,
        .fragments = @intFromBool(options.fragments),
        .always_fragments = @intFromBool(options.always_fragments),
        .xattrs = @intFromBool(options.xattrs),
        .exportable = @intFromBool(options.exportable),
    };
}

fn recordEntry(entry: Entry) c.struct_stdk_sqw_entry {
    return .{
        .name = if (entry.name.len == 0) null else @ptrCast(entry.name.ptr),
        .name_length = entry.name.len,
        .data = if (entry.data.len == 0) null else @ptrCast(entry.data.ptr),
        .data_length = entry.data.len,
        .is_directory = 0,
        .xattrs = null,
        .xattr_count = 0,
    };
}

fn create(records: ?[*]c.struct_stdk_sqw_entry, count: usize, options: Options) Exception!Session {
    var record = recordOptions(options);
    var writer: ?*c.struct_stdk_sqw_context = null;
    try mapStatus(c.stdk_sqw_create_with_options(records, count, &record, &writer));
    return .{ .writer = writer orelse return error.InternalException };
}

fn open(batch: Batch, scratch: []u8, options: Options) Exception!Session {
    const entry_records_size = @sizeOf(c.struct_stdk_sqw_entry);
    const aligned = try alignedSlice(c.struct_stdk_sqw_entry, scratch);
    const count = batchEntries(batch);
    if (count != 0 and aligned.len < count * entry_records_size) return error.CapacityException;
    const records: [*]c.struct_stdk_sqw_entry = @ptrCast(@alignCast(aligned.ptr));
    const xattr_count = batchXattrs(batch);
    var xattr_records: [*]c.struct_stdk_sqw_xattr = undefined;
    if (xattr_count != 0) {
        const remainder = aligned[count * entry_records_size ..];
        const xattr_aligned = try alignedSlice(c.struct_stdk_sqw_xattr, remainder);
        if (xattr_aligned.len < xattr_count * @sizeOf(c.struct_stdk_sqw_xattr)) return error.CapacityException;
        xattr_records = @ptrCast(@alignCast(xattr_aligned.ptr));
    }
    switch (batch) {
        .plain => |entries| {
            for (entries, 0..) |entry, index| records[index] = recordEntry(entry);
        },
        .xattrs => |entries| {
            var xattr_index: usize = 0;
            for (entries, 0..) |entry, index| {
                const name = entryName(entry.entry);
                records[index] = .{
                    .name = if (name.len == 0) null else @ptrCast(name.ptr),
                    .name_length = name.len,
                    .data = if (entry.entry.data.len == 0) null else @ptrCast(entry.entry.data.ptr),
                    .data_length = entry.entry.data.len,
                    .is_directory = @intFromBool(entryIsDirectory(entry.entry)),
                    .xattrs = if (entry.xattrs.len == 0) null else xattr_records + xattr_index,
                    .xattr_count = entry.xattrs.len,
                };
                for (entry.xattrs) |xattr| {
                    xattr_records[xattr_index] = .{
                        .name = if (xattr.name.len == 0) null else @ptrCast(xattr.name.ptr),
                        .name_length = xattr.name.len,
                        .value = if (xattr.value.len == 0) null else @ptrCast(xattr.value.ptr),
                        .value_length = xattr.value.len,
                    };
                    xattr_index += 1;
                }
            }
        },
    }
    return create(if (count == 0) null else records, count, options);
}

fn close(session: *const Session) void {
    c.stdk_sqw_destroy(session.writer);
}

fn measureSession(session: *const Session) Exception!u64 {
    var size: c_ulonglong = 0;
    try mapStatus(c.stdk_sqw_measure(session.writer, &size));
    if (c.stdk_sqw_live_allocations(session.writer) != 0) return error.InternalException;
    return size;
}

fn encodeSession(session: *const Session, output: []u8, expected: u64) Exception!usize {
    const expected_size = std.math.cast(usize, expected) orelse return error.ResourceException;
    if (output.len < expected_size) return error.CapacityException;
    var written: usize = 0;
    try mapStatus(c.stdk_sqw_encode(session.writer, if (output.len == 0) null else @ptrCast(output.ptr), output.len, expected, &written));
    if (written != expected_size) return error.InternalException;
    if (c.stdk_sqw_live_allocations(session.writer) != 0) return error.InternalException;
    return written;
}

fn measureBatch(batch: Batch, scratch: []u8, options: Options) Exception!u64 {
    const session = try open(batch, scratch, options);
    defer close(&session);
    return measureSession(&session);
}

fn encodeBatch(batch: Batch, output: []u8, planned: ?u64, scratch: []u8, options: Options) Exception!usize {
    const session = try open(batch, scratch, options);
    defer close(&session);
    const expected = planned orelse try measureSession(&session);
    return encodeSession(&session, output, expected);
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    return archiveSizeWithOptions(entries, scratch, .{});
}

pub fn archiveSizeWithOptions(entries: []const Entry, scratch: []u8, options: Options) Exception!u64 {
    return measureBatch(.{ .plain = entries }, scratch, options);
}

pub fn archiveSizeXattrs(entries: []const XattrEntry, scratch: []u8, options: Options) Exception!u64 {
    return measureBatch(.{ .xattrs = entries }, scratch, options);
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    return encodeWithOptions(entries, output, scratch, .{});
}

pub fn encodeWithOptions(entries: []const Entry, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return encodeBatch(.{ .plain = entries }, output, null, scratch, options);
}

pub fn encodeSized(entries: []const Entry, output: []u8, planned: u64, scratch: []u8) Exception!usize {
    return encodeSizedWithOptions(entries, output, planned, scratch, .{});
}

pub fn encodeSizedWithOptions(entries: []const Entry, output: []u8, planned: u64, scratch: []u8, options: Options) Exception!usize {
    return encodeBatch(.{ .plain = entries }, output, planned, scratch, options);
}

pub fn encodeXattrs(entries: []const XattrEntry, output: []u8, scratch: []u8, options: Options) Exception!usize {
    return encodeBatch(.{ .xattrs = entries }, output, null, scratch, options);
}

pub fn encodeSizedXattrs(entries: []const XattrEntry, output: []u8, planned: u64, scratch: []u8, options: Options) Exception!usize {
    return encodeBatch(.{ .xattrs = entries }, output, planned, scratch, options);
}

pub const testing = struct {
    pub fn liveAllocations(writer: *c.struct_stdk_sqw_context) usize {
        return c.stdk_sqw_live_allocations(writer);
    }

    pub fn liveBytes(writer: *c.struct_stdk_sqw_context) usize {
        return c.stdk_sqw_live_bytes(writer);
    }

    pub fn setFailAt(writer: *c.struct_stdk_sqw_context, index: usize) void {
        c.stdk_sqw_set_fail_at(writer, index);
    }

    pub fn create(entries: []const Entry, scratch: []u8) Exception!Session {
        return open(.{ .plain = entries }, scratch, .{});
    }

    pub fn createWithOptions(entries: []const Entry, scratch: []u8, options: Options) Exception!Session {
        return open(.{ .plain = entries }, scratch, options);
    }

    pub fn createXattrs(entries: []const XattrEntry, scratch: []u8, options: Options) Exception!Session {
        return open(.{ .xattrs = entries }, scratch, options);
    }

    pub fn release(session: *const Session) void {
        close(session);
    }

    pub fn measure(session: *const Session) Exception!u64 {
        return measureSession(session);
    }

    pub fn encode(session: *const Session, output: []u8, expected: u64) Exception!usize {
        return encodeSession(session, output, expected);
    }
};
