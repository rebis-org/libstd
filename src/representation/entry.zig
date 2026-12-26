const std = @import("std");

const bounds = @import("substrate").primitive.bounds;
const exception_prim = @import("substrate").primitive.exception;

const Exception = exception_prim.Exception;

pub const Method = enum {
    store,
    shrink,
    implode,
    deflate,
    deflate64,
    bzip2,
    lzma,
    lzma2,
    xz,
    zstd,
    lz4,
    lzo,
    ppmd,
    rar,
    xpress,
    lzx,
    lzms,
    jpeg,
    wavpack,
};

pub const NameEncoding = enum { utf8, cp437, bytes };

pub fn nameEncoding(name: []const u8) NameEncoding {
    return if (std.unicode.utf8ValidateSlice(name)) .utf8 else .bytes;
}

pub const Flags = struct {
    name: bool = false,
    data: bool = false,
    link_name: bool = false,
    uid: bool = false,
    gid: bool = false,
    mode: bool = false,
    size: bool = false,
    mtime: bool = false,
    typeflag: bool = false,
    method: bool = false,
    filter: bool = false,
    encrypted: bool = false,
    devmajor: bool = false,
    devminor: bool = false,
    rdevmajor: bool = false,
    rdevminor: bool = false,
    ino: bool = false,
    nlink: bool = false,
    encoding: bool = false,

    pub fn bits(self: Flags) u32 {
        var value: u32 = 0;
        if (self.name) value |= 1 << 0;
        if (self.data) value |= 1 << 1;
        if (self.link_name) value |= 1 << 2;
        if (self.uid) value |= 1 << 3;
        if (self.gid) value |= 1 << 4;
        if (self.mode) value |= 1 << 5;
        if (self.size) value |= 1 << 6;
        if (self.mtime) value |= 1 << 7;
        if (self.typeflag) value |= 1 << 8;
        if (self.method) value |= 1 << 9;
        if (self.filter) value |= 1 << 10;
        if (self.encrypted) value |= 1 << 11;
        if (self.devmajor) value |= 1 << 12;
        if (self.devminor) value |= 1 << 13;
        if (self.rdevmajor) value |= 1 << 14;
        if (self.rdevminor) value |= 1 << 15;
        if (self.ino) value |= 1 << 16;
        if (self.nlink) value |= 1 << 17;
        if (self.encoding) value |= 1 << 18;
        return value;
    }
};

pub const Manifest = struct {
    flags: Flags = .{},
    name: []const u8 = &.{},
    data: []const u8 = &.{},
    link_name: []const u8 = &.{},
    uid: u64 = 0,
    gid: u64 = 0,
    mode: u64 = 0,
    size: u64 = 0,
    mtime: u64 = 0,
    typeflag: u64 = 0,
    method: u64 = 0,
    filter: u64 = 0,
    encrypted: bool = false,
    encoding: u64 = 0,
    devmajor: u64 = 0,
    devminor: u64 = 0,
    rdevmajor: u64 = 0,
    rdevminor: u64 = 0,
    ino: u64 = 0,
    nlink: u64 = 0,
};

pub const Span = struct { offset: u64, len: u64 };

pub const Info = struct {
    size: u64,
    name: ?[]const u8 = null,
    data: ?[]const u8 = null,
    link_name: ?[]const u8 = null,
    uid: ?u64 = null,
    gid: ?u64 = null,
    mode: ?u64 = null,
    mtime: ?u64 = null,
    typeflag: ?u64 = null,
    method: ?Method = null,
    filter: ?u64 = null,
    encrypted: ?bool = null,
    encoding: ?NameEncoding = null,
    devmajor: ?u64 = null,
    devminor: ?u64 = null,
    rdevmajor: ?u64 = null,
    rdevminor: ?u64 = null,
    ino: ?u64 = null,
    nlink: ?u64 = null,
    ready: ?Span = null,
};

pub const typeflag_regular: u8 = '0';

pub fn named(name: []const u8) Manifest {
    return .{ .flags = .{ .name = true }, .name = name };
}

pub fn namedData(name: []const u8, data: []const u8) Manifest {
    return .{ .flags = .{ .name = true, .data = true }, .name = name, .data = data };
}

pub fn isSafeComponent(name: []const u8) bool {
    if (name.len == 0) return false;
    if (std.mem.findScalar(u8, name, 0) != null) return false;
    if (std.mem.findScalar(u8, name, '/') != null) return false;
    if (std.mem.eql(u8, name, ".")) return false;
    return !bounds.isAbsoluteOrTraversal(name);
}

pub fn leafName(name: []const u8) ?[]const u8 {
    var index: usize = name.len;
    while (index > 0) {
        index -= 1;
        if (name[index] == '/') return if (index + 1 < name.len) name[index + 1 ..] else null;
    }
    return name;
}

pub fn validateName(name: []const u8) Exception!void {
    if (std.mem.findScalar(u8, name, 0) != null) return error.CallException;
    if (bounds.isAbsoluteOrTraversal(name)) return error.CallException;
}

pub fn validateImageName(name: []const u8) Exception!void {
    if (std.mem.findScalar(u8, name, 0) != null or bounds.isAbsoluteOrTraversal(name)) return error.DataException;
}

pub fn narrow(comptime T: type, value: u64) Exception!T {
    return std.math.cast(T, value) orelse error.CallException;
}

comptime {
    for (@typeInfo(Manifest).@"struct".field_names) |manifest_field| {
        if (std.mem.eql(u8, manifest_field, "flags")) continue;
        if (!@hasField(Info, manifest_field)) @compileError("Info lacks the Manifest field " ++ manifest_field);
    }
    for (@typeInfo(Info).@"struct".field_names) |info_field| {
        if (std.mem.eql(u8, info_field, "ready")) continue;
        if (!@hasField(Manifest, info_field)) @compileError("Manifest lacks the Info field " ++ info_field);
    }
}
