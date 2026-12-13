const std = @import("std");

const c = @import("vendor_c_sevenzip");

const entry_prim = @import("../../../common/entry.zig");
const bounds = @import("../../../common/primitive/bounds.zig");
const crypto = @import("../../../common/primitive/crypto.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const io = @import("../../../common/primitive/io.zig");
const limits_prim = @import("../../../common/primitive/limits.zig");
const external = @import("external.zig");
const method = @import("method.zig");
const model = @import("model.zig");

const writer_ok: c_int = c.STDK7Z_WRITER_OK;
const Exception = exception_prim.Exception;
const Workspace = io.Workspace;
const Limits = limits_prim.Limits;
const Coder = model.Coder;
const Entry = model.Entry;
const HeaderOptions = model.HeaderOptions;
const Options = model.Options;

fn bridgeError(code: c_int) Exception {
    return switch (code) {
        c.STDK7Z_OK => error.InternalException,
        c.STDK7Z_MEMORY, c.STDK7Z_CAPACITY => error.CapacityException,
        c.STDK7Z_UNSUPPORTED => error.UnsupportedException,
        c.STDK7Z_CRC => error.IntegrityException,
        else => error.DataException,
    };
}

fn writerError(code: c_int) Exception {
    return switch (code) {
        c.STDK7Z_WRITER_MEMORY, c.STDK7Z_WRITER_CAPACITY => error.CapacityException,
        c.STDK7Z_WRITER_UNSUPPORTED => error.UnsupportedException,
        c.STDK7Z_WRITER_DATA => error.DataException,
        c.STDK7Z_WRITER_ABORTED => error.InternalException,
        else => error.InternalException,
    };
}

const Backend = struct {
    const Handle = *c.Stdk7zArchive;

    pub fn open(archive: []const u8, limits: Limits) Exception!Handle {
        if (archive.len > limits.encoded_bytes) return error.ResourceException;
        var code: c_int = 0;
        const handle = c.stdk_vendor_sevenzip_Stdk7zOpen(
            if (archive.len == 0) null else archive.ptr,
            archive.len,
            &code,
        ) orelse return bridgeError(code);
        return handle;
    }

    pub fn close(handle: Handle) void {
        c.stdk_vendor_sevenzip_Stdk7zClose(handle);
    }

    pub fn count(handle: Handle, limits: Limits) Exception!u64 {
        _ = limits;
        return c.stdk_vendor_sevenzip_Stdk7zNumFiles(handle);
    }

    pub fn locate(handle: Handle, ordinal: u64, workspace: *Workspace, limits: Limits) Exception!external.View {
        const file_count = c.stdk_vendor_sevenzip_Stdk7zNumFiles(handle);
        if (file_count > limits.entries) return error.ResourceException;
        if (ordinal >= file_count) return error.DataException;
        var raw: c.Stdk7zFileInfo = std.mem.zeroes(c.Stdk7zFileInfo);
        var needed: usize = 0;
        const result = c.stdk_vendor_sevenzip_Stdk7zEntry(handle, @intCast(ordinal), &raw, null, 0, &needed);
        if (result != c.STDK7Z_OK) return bridgeError(result);
        const name = try workspace.take(u8, needed);
        if (needed != 0) {
            var written: usize = 0;
            const copied = c.stdk_vendor_sevenzip_Stdk7zEntry(handle, @intCast(ordinal), &raw, name.ptr, name.len, &written);
            if (copied != c.STDK7Z_OK) return bridgeError(copied);
            if (written != needed) return error.DataException;
        }
        try entry_prim.validateImageName(name);
        const size = std.math.cast(u64, raw.size) orelse return error.ResourceException;
        return .{
            .info = .{
                .name = name,
                .size = size,
                .is_directory = raw.is_directory != 0,
                .crc = if (raw.crc_defined != 0) raw.crc else null,
                .coder = method.fromVendorId(raw.method) orelse .copy,
                .encrypted = raw.encrypted != 0,
            },
            .supported = raw.supported != 0,
        };
    }

    pub fn extract(handle: Handle, ordinal: u64, output: []u8) Exception!void {
        var produced: usize = 0;
        const result = c.stdk_vendor_sevenzip_Stdk7zExtract(handle, @intCast(ordinal), output.ptr, output.len, &produced);
        if (result != c.STDK7Z_OK) return bridgeError(result);
        if (produced != output.len) return error.DataException;
    }
};

const reader = external.Reader(Backend);

pub const inspectCount = reader.inspectCount;
pub const inspectOrdinal = reader.inspectOrdinal;
pub const decodeOrdinal = reader.decodeOrdinal;

fn filterMethod(coder: Coder) c_uint {
    return switch (coder) {
        .arm64 => 0x0A,
        .riscv => 0x0B,
        else => if (method.isFilter(coder)) method.vendorId(coder) else 0,
    };
}

fn writableMethod(coder: Coder) bool {
    return switch (coder) {
        .copy, .lzma, .lzma2, .ppmd => true,
        else => false,
    };
}

const WritePlan = struct {
    method: c_uint,
    filter: c_uint,
};

pub fn writeUnsupported(entries: []const Entry, header: HeaderOptions) ?[]const u8 {
    if (header.encrypt) return "the 7-Zip writer emits no encrypted header";
    if (header.password.len != 0) return "the 7-Zip writer emits no header encryption";
    var selected_method: ?Coder = null;
    var selected_filter: ?Coder = null;
    for (entries) |entry| {
        if (entry.name.len == 0) return "the entry name is empty";
        if (std.mem.findScalar(u8, entry.name, 0) != null) return "the entry name carries an interior NUL byte";
        if (bounds.isAbsoluteOrTraversal(entry.name)) return "the entry name escapes the archive root";
        if (model.isDirectory(entry)) continue;
        if (entry.seal != null) return "the 7-Zip writer emits no encryption";
        if (method.isFilter(entry.coder)) return "the 7-Zip writer takes a filter from the entry filter chain, not from the method";
        if (!writableMethod(entry.coder)) return "the 7-Zip writer registers no coder for this method";
        if (selected_method) |current| {
            if (current != entry.coder) return "the 7-Zip writer applies one method per archive";
        } else {
            selected_method = entry.coder;
        }
        if (entry.filters.len > 1) return "the 7-Zip writer applies one filter per archive";
        if (entry.filters.len == 1) {
            const declared = entry.filters[0];
            if (!method.isFilter(declared)) return "the 7-Zip writer registers no coder for this filter";
            if (entry.coder == .copy) return "the 7-Zip writer applies a filter only before a compressing method";
            if (selected_filter) |current| {
                if (current != declared) return "the 7-Zip writer applies one filter per archive";
            } else {
                selected_filter = declared;
            }
        }
    }
    return null;
}

fn planWrite(entries: []const Entry, header: HeaderOptions) Exception!WritePlan {
    if (writeUnsupported(entries, header) != null) return error.UnsupportedException;
    var selected_method: Coder = .copy;
    var selected_filter: Coder = .copy;
    for (entries) |entry| {
        if (model.isDirectory(entry)) continue;
        selected_method = entry.coder;
        if (entry.filters.len == 1) selected_filter = entry.filters[0];
        break;
    }
    const method_id: c_uint = switch (selected_method) {
        .copy => c.STDK7Z_WRITER_METHOD_COPY,
        .lzma => c.STDK7Z_WRITER_METHOD_LZMA,
        .lzma2 => c.STDK7Z_WRITER_METHOD_LZMA2,
        .ppmd => c.STDK7Z_WRITER_METHOD_PPMD,
        else => return error.UnsupportedException,
    };
    return .{ .method = method_id, .filter = if (selected_filter == .copy) 0 else filterMethod(selected_filter) };
}

fn writerLevel(plan: WritePlan) c_uint {
    return if (plan.method == c.STDK7Z_WRITER_METHOD_COPY) 0 else 5;
}

fn createWriter(plan: WritePlan, header: HeaderOptions) Exception!*c.Stdk7zWriter {
    var options = std.mem.zeroes(c.Stdk7zWriterOptions);
    options.method = plan.method;
    options.level = writerLevel(plan);
    options.algorithm = 0xFFFFFFFF;
    options.filter = plan.filter;
    options.block_size = 0;
    options.compress_header = if (header.compress) 1 else 0;
    var code: c_int = writer_ok;
    const writer = c.stdk_vendor_sevenzip_Stdk7zWriterCreate(&options, &code) orelse return writerError(code);
    return writer;
}

fn addEntries(writer: *c.Stdk7zWriter, entries: []const Entry) Exception!void {
    for (entries) |entry| {
        const directory = model.isDirectory(entry);
        const name = if (directory) entry.name[0 .. entry.name.len - 1] else entry.name;
        var raw = std.mem.zeroes(c.Stdk7zWriterEntry);
        raw.name = name.ptr;
        raw.name_length = name.len;
        raw.data = if (entry.data.len == 0) null else entry.data.ptr;
        raw.size = entry.data.len;
        raw.is_directory = if (directory) 1 else 0;
        const result = c.stdk_vendor_sevenzip_Stdk7zWriterAdd(writer, &raw);
        if (result != writer_ok) return writerError(result);
    }
}

pub fn requiredSize(entries: []const Entry, header: HeaderOptions) Exception!usize {
    const plan = try planWrite(entries, header);
    const writer = try createWriter(plan, header);
    defer c.stdk_vendor_sevenzip_Stdk7zWriterDestroy(writer);
    try addEntries(writer, entries);
    var code: c_int = writer_ok;
    const measured = c.stdk_vendor_sevenzip_Stdk7zWriterRequiredSize(writer, &code);
    if (measured == 0) return writerError(code);
    return measured;
}

pub fn encode(entries: []const Entry, header: HeaderOptions, output: []u8) Exception!usize {
    const plan = try planWrite(entries, header);
    const writer = try createWriter(plan, header);
    defer c.stdk_vendor_sevenzip_Stdk7zWriterDestroy(writer);
    try addEntries(writer, entries);
    var code: c_int = writer_ok;
    const required = c.stdk_vendor_sevenzip_Stdk7zWriterRequiredSize(writer, &code);
    if (required == 0) return writerError(code);
    if (required > output.len) return error.CapacityException;
    const staging = try external.allocate(required);
    defer external.release(staging);
    const written = c.stdk_vendor_sevenzip_Stdk7zWriterEncode(writer, staging, required, &code);
    if (written == 0) return writerError(code);
    if (written != required) return error.InternalException;
    @memcpy(output[0..required], staging[0..required]);
    return required;
}

fn findOrdinal(archive: []const u8, workspace: *Workspace, limits: Limits, needle: []const u8, load: *const Options) !u64 {
    const count = try inspectCount(archive, workspace, limits, load);
    var ordinal: u64 = 0;
    while (ordinal < count) : (ordinal += 1) {
        const info = try inspectOrdinal(archive, workspace, limits, ordinal, load);
        if (std.mem.eql(u8, info.name, needle)) return ordinal;
    }
    return error.TestUnexpectedResult;
}
