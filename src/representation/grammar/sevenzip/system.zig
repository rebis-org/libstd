const std = @import("std");

const c = @import("system_libarchive");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const external = @import("external.zig");
const model = @import("model.zig");

const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Coder = model.Coder;
const Entry = model.Entry;
const HeaderOptions = model.HeaderOptions;
const Options = model.Options;

const archive_ok: c_int = 0;
const archive_eof: c_int = 1;
const filetype_directory: c.mode_t = 0o40000;

fn mapArchive(handle: *c.struct_archive) Exception {
    return switch (c.archive_errno(handle)) {
        12 => error.CapacityException,
        else => error.DataException,
    };
}

fn nextEntry(handle: *c.struct_archive) Exception!?*c.struct_archive_entry {
    var entry: ?*c.struct_archive_entry = null;
    const result = c.archive_read_next_header(handle, &entry);
    if (result == archive_eof) return null;
    if (result != archive_ok) return mapArchive(handle);
    if (entry == null) return error.DataException;
    return entry;
}

fn entryName(entry: *c.struct_archive_entry) Exception![]const u8 {
    const raw = c.archive_entry_pathname_utf8(entry) orelse return error.DataException;
    return std.mem.span(raw);
}

fn entrySize(entry: *c.struct_archive_entry) Exception!usize {
    const size = c.archive_entry_size(entry);
    if (size < 0) return error.DataException;
    return std.math.cast(usize, size) orelse error.ResourceException;
}

fn entryIsDirectory(entry: *c.struct_archive_entry) bool {
    return c.archive_entry_filetype(entry) == filetype_directory;
}

const Backend = struct {
    const Handle = *c.struct_archive;

    pub fn open(archive: []const u8, limits: Limits) Exception!Handle {
        if (archive.len > limits.encoded_bytes) return error.ResourceException;
        const handle = c.archive_read_new() orelse return error.CapacityException;
        errdefer _ = c.archive_read_free(handle);
        if (c.archive_read_support_filter_all(handle) != archive_ok) return error.DataException;
        if (c.archive_read_support_format_7zip(handle) != archive_ok) return error.UnsupportedException;
        if (c.archive_read_open_memory(handle, if (archive.len == 0) null else archive.ptr, archive.len) != archive_ok) return mapArchive(handle);
        return handle;
    }

    pub fn close(handle: Handle) void {
        _ = c.archive_read_close(handle);
        _ = c.archive_read_free(handle);
    }

    pub fn count(handle: Handle, limits: Limits) Exception!u64 {
        var entry_count: u64 = 0;
        while (try nextEntry(handle) != null) {
            entry_count += 1;
            if (entry_count > limits.entries) return error.ResourceException;
        }
        return entry_count;
    }

    pub fn locate(handle: Handle, ordinal: u64, workspace: *Workspace, limits: Limits) Exception!external.View {
        if (ordinal >= limits.entries) return error.ResourceException;
        var index: u64 = 0;
        while (try nextEntry(handle)) |entry| {
            if (index == ordinal) {
                const source = try entryName(entry);
                const name = try workspace.take(u8, source.len);
                @memcpy(name, source);
                try entry_prim.validateImageName(name);
                const is_directory = entryIsDirectory(entry);
                return .{
                    .info = .{
                        .name = name,
                        .size = try entrySize(entry),
                        .is_directory = is_directory,
                        .crc = null,
                        .coder = .copy,
                        .encrypted = c.archive_entry_is_encrypted(entry) != 0,
                        .typeflag = if (is_directory) '5' else '0',
                    },
                };
            }
            index += 1;
            if (index > limits.entries) return error.ResourceException;
        }
        return error.DataException;
    }

    pub fn extract(handle: Handle, ordinal: u64, output: []u8) Exception!void {
        _ = ordinal;
        var produced: usize = 0;
        while (produced < output.len) {
            const read = c.archive_read_data(handle, output.ptr + produced, output.len - produced);
            if (read < 0) return mapArchive(handle);
            if (read == 0) return error.DataException;
            produced += std.math.cast(usize, read) orelse return error.ResourceException;
        }
        var probe: [1]u8 = undefined;
        const trailing = c.archive_read_data(handle, &probe, probe.len);
        if (trailing < 0) return mapArchive(handle);
        if (trailing != 0) return error.DataException;
    }
};

const reader = external.Reader(Backend);

pub const inspectCount = reader.inspectCount;
pub const inspectOrdinal = reader.inspectOrdinal;
pub const decodeOrdinal = reader.decodeOrdinal;

pub fn writeUnsupported(entries: []const Entry, header: HeaderOptions) ?[]const u8 {
    if (header.encrypt) return "the libarchive 7z writer emits no encrypted header";
    if (header.compress) return "the libarchive 7z writer emits no compressed header";
    if (header.password.len != 0) return "the libarchive 7z writer emits no encryption";
    for (entries) |entry| {
        if (entry.name.len == 0) return "the entry name is empty";
        if (entry.seal != null) return "the libarchive 7z writer emits no encryption";
        if (entry.filters.len != 0) return "the libarchive 7z writer registers no per-entry filters";
        if (entry.coder != .copy) return "the libarchive 7z writer writes copy entries only";
        if (model.isDirectory(entry) and entry.data.len != 0) return "the 7-Zip writer rejects directory data";
    }
    return null;
}

const WriteSink = struct {
    buffer: []u8 = &.{},
    length: usize = 0,
    capacity: usize = 0,
    grow: bool = false,
    failed: bool = false,
};

fn sinkOpen(_: ?*c.struct_archive, _: ?*anyopaque) callconv(.c) c_int {
    return archive_ok;
}

fn sinkWrite(_: ?*c.struct_archive, client: ?*anyopaque, buffer: ?*const anyopaque, length: usize) callconv(.c) isize {
    const sink: *WriteSink = @ptrCast(@alignCast(client orelse return -1));
    const needed = std.math.add(usize, sink.length, length) catch {
        sink.failed = true;
        return -1;
    };
    if (needed > sink.capacity) {
        if (!sink.grow) {
            sink.failed = true;
            return -1;
        }
        const doubled = std.math.mul(usize, sink.capacity, 2) catch sink.capacity;
        const target = @max(needed, doubled);
        const larger = external.resize(if (sink.buffer.len == 0) null else @ptrCast(sink.buffer.ptr), target) orelse {
            sink.failed = true;
            return -1;
        };
        sink.buffer = @as([*]u8, @ptrCast(larger))[0..target];
        sink.capacity = target;
    }
    if (length != 0) {
        const source = buffer orelse return -1;
        @memcpy(sink.buffer[sink.length..][0..length], @as([*]const u8, @ptrCast(source))[0..length]);
    }
    sink.length = needed;
    return @intCast(length);
}

fn sinkClose(_: ?*c.struct_archive, _: ?*anyopaque) callconv(.c) c_int {
    return archive_ok;
}

const Names = struct {
    bytes: [*]u8,
    length: usize,
};

fn copyNames(entries: []const Entry) Exception!?Names {
    var total: usize = 0;
    for (entries) |entry| {
        if (entry.name.len == 0) return error.CallException;
        if (std.mem.findScalar(u8, entry.name, 0) != null) return error.CallException;
        if (bounds.isAbsoluteOrTraversal(entry.name)) return error.CallException;
        const stored_length = if (model.isDirectory(entry)) entry.name.len - 1 else entry.name.len;
        total = try bounds.addUsize(total, try bounds.addUsize(stored_length, 1));
    }
    if (total == 0) return null;
    const bytes = try external.allocate(total);
    var cursor: usize = 0;
    for (entries) |entry| {
        const stored_length = if (model.isDirectory(entry)) entry.name.len - 1 else entry.name.len;
        @memcpy(bytes[cursor..][0..stored_length], entry.name[0..stored_length]);
        cursor += stored_length;
        bytes[cursor] = 0;
        cursor += 1;
    }
    return .{ .bytes = bytes, .length = total };
}

fn writeArchive(entries: []const Entry, header: HeaderOptions, sink: *WriteSink) Exception!void {
    _ = header;
    const names = try copyNames(entries);
    defer if (names) |value| external.release(value.bytes);
    const archive = c.archive_write_new() orelse return error.CapacityException;
    _ = c.archive_write_set_bytes_in_last_block(archive, 1);
    var open = false;
    defer {
        if (open) _ = c.archive_write_close(archive);
        _ = c.archive_write_free(archive);
    }
    if (c.archive_write_set_format_7zip(archive) != archive_ok) return error.UnsupportedException;
    const option = "compression=copy";
    if (c.archive_write_set_options(archive, option.ptr) != archive_ok) return error.UnsupportedException;
    if (c.archive_write_open(archive, sink, &sinkOpen, &sinkWrite, &sinkClose) != archive_ok) {
        return if (sink.failed) error.CapacityException else mapArchive(archive);
    }
    open = true;
    var name_cursor: usize = 0;
    for (entries) |entry| {
        const directory = model.isDirectory(entry);
        const stored_length = if (directory) entry.name.len - 1 else entry.name.len;
        const entry_handle = c.archive_entry_new() orelse return error.CapacityException;
        defer c.archive_entry_free(entry_handle);
        c.archive_entry_set_pathname(entry_handle, @ptrCast(names.?.bytes + name_cursor));
        name_cursor += stored_length + 1;
        if (directory) {
            c.archive_entry_set_filetype(entry_handle, 0o40000);
            c.archive_entry_set_perm(entry_handle, 0o755);
            c.archive_entry_set_size(entry_handle, 0);
        } else {
            c.archive_entry_set_filetype(entry_handle, 0o100000);
            c.archive_entry_set_perm(entry_handle, 0o644);
            c.archive_entry_set_size(entry_handle, @intCast(entry.data.len));
        }
        if (c.archive_write_header(archive, entry_handle) != archive_ok) {
            return if (sink.failed) error.CapacityException else mapArchive(archive);
        }
        if (!directory and entry.data.len != 0) {
            const written = c.archive_write_data(archive, entry.data.ptr, entry.data.len);
            if (written != @as(@TypeOf(written), @intCast(entry.data.len))) {
                return if (sink.failed) error.CapacityException else mapArchive(archive);
            }
        }
        if (c.archive_write_finish_entry(archive) != archive_ok) {
            return if (sink.failed) error.CapacityException else mapArchive(archive);
        }
    }
    if (c.archive_write_close(archive) != archive_ok) {
        open = false;
        return if (sink.failed) error.CapacityException else mapArchive(archive);
    }
    open = false;
}

pub fn requiredSize(entries: []const Entry, header: HeaderOptions) Exception!usize {
    try model.validateWriteEntries(entries);
    if (writeUnsupported(entries, header) != null) return error.UnsupportedException;
    var sink = WriteSink{ .grow = true, .capacity = 4096 };
    const initial = try external.allocate(sink.capacity);
    sink.buffer = initial[0..sink.capacity];
    defer external.release(@ptrCast(sink.buffer.ptr));
    try writeArchive(entries, header, &sink);
    return sink.length;
}

pub fn encode(entries: []const Entry, header: HeaderOptions, output: []u8) Exception!usize {
    try model.validateWriteEntries(entries);
    if (writeUnsupported(entries, header) != null) return error.UnsupportedException;
    const required = try requiredSize(entries, header);
    if (required > output.len) return error.CapacityException;
    if (required == 0) return 0;
    const staging = try external.allocate(required);
    defer external.release(staging);
    var sink = WriteSink{ .buffer = staging[0..required], .capacity = required };
    try writeArchive(entries, header, &sink);
    if (sink.length != required) return error.InternalException;
    @memcpy(output[0..required], staging[0..required]);
    return required;
}
