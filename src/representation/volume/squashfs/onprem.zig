const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const read = @import("read.zig");
const workspace = @import("workspace.zig");
const write = @import("write.zig");

pub const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;
pub const EntryInfo = read.EntryInfo;
const InodeView = read.InodeView;
pub const scratch_size: usize = workspace.scratch_size;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    return read.inspectCount(archive, scratch);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    return read.inspectOrdinal(archive, ordinal, scratch);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return read.decodeOrdinal(archive, ordinal, output, scratch);
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    const storage = try workspace.writer(scratch);
    const prepared = try write.prepare(entries, storage);
    return prepared.total;
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    const storage = try workspace.writer(scratch);
    const prepared = try write.prepare(entries, storage);
    return write.emit(&prepared, output, storage);
}
