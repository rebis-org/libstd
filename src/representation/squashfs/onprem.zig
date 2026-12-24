const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const read = @import("read.zig");
const workspace = @import("workspace.zig");
const write = @import("write.zig");

const Exception = exception_prim.Exception;
pub const scratch_size: usize = workspace.scratch_size;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    return read.inspectCount(archive, scratch);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
    return read.inspectOrdinal(archive, ordinal, scratch);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    return read.decodeOrdinal(archive, ordinal, output, scratch);
}

pub fn archiveSize(entries: []const entry_mod.Manifest, scratch: []u8) Exception!u64 {
    const storage = try workspace.writer(scratch);
    const prepared = try write.prepare(entries, storage);
    return prepared.total;
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8) Exception!usize {
    const storage = try workspace.writer(scratch);
    return write.encode(entries, output, storage);
}
