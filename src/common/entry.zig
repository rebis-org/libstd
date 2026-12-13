const std = @import("std");

const bounds = @import("primitive/bounds.zig");
const exception_prim = @import("primitive/exception.zig");

const Exception = exception_prim.Exception;

pub const Entry = struct {
    name: []const u8,
    data: []const u8 = &.{},
    link_name: []const u8 = &.{},
    mode: u32 = 0o644,
    uid: u32 = 0,
    gid: u32 = 0,
    modification_time: u64 = 0,
    typeflag: u8 = '0',
    devmajor: u32 = 0,
    devminor: u32 = 0,
    rdevmajor: u32 = 0,
    rdevminor: u32 = 0,
    ino: u32 = 0,
    nlink: u32 = 1,
};

pub const Sized = struct {
    size: u64,
    ordinal: u64,
};

pub fn isSafeComponent(name: []const u8) bool {
    if (name.len == 0) return false;
    if (std.mem.findScalar(u8, name, 0) != null) return false;
    if (std.mem.findScalar(u8, name, '/') != null) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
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
