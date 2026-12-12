const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const read = @import("read.zig");
const wire = @import("wire.zig");
const write = @import("write.zig");

pub const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;
pub const EntryInfo = read.EntryInfo;
const sector_size = wire.sector_size;
const dir_lba = write.dir_lba;

pub const scratch_size: usize = 0;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    _ = scratch;
    return read.count(archive);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    _ = scratch;
    return read.info(archive, ordinal);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    _ = scratch;
    return read.decode(archive, ordinal, output);
}

pub fn archiveSize(entries: []const Entry) Exception!u64 {
    return write.archiveSize(entries);
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    _ = scratch;
    return write.encode(entries, output);
}
