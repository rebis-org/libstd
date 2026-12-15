const std = @import("std");

const entry_prim = @import("../../../common/entry.zig");
const exception_prim = @import("../../../common/primitive/exception.zig");
const image = @import("image.zig");
const read_mod = @import("read.zig");
const write_mod = @import("write.zig");

pub const Entry = entry_prim.Entry;
const Exception = exception_prim.Exception;
pub const EntryInfo = read_mod.Info;
pub const scratch_size = read_mod.scratch_size;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    if (scratch.len < scratch_size) return error.CapacityException;
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    var session: read_mod.Session = undefined;
    try session.open(archive, arena_state.allocator());
    return session.count();
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!EntryInfo {
    if (scratch.len < scratch_size) return error.CapacityException;
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    var session: read_mod.Session = undefined;
    try session.open(archive, arena_state.allocator());
    return session.locate(ordinal);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    if (scratch.len < scratch_size) return error.CapacityException;
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    var session: read_mod.Session = undefined;
    try session.open(archive, arena_state.allocator());
    return session.decode(ordinal, output);
}

pub fn archiveSize(entries: []const Entry, scratch: []u8) Exception!u64 {
    if (scratch.len < scratch_size) return error.CapacityException;
    return write_mod.archiveSize(entries, scratch);
}

pub fn encode(entries: []const Entry, output: []u8, scratch: []u8) Exception!usize {
    if (scratch.len < scratch_size) return error.CapacityException;
    return write_mod.encode(entries, output, scratch);
}
