const std = @import("std");

const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const read_mod = @import("read.zig");
const write_mod = @import("write.zig");

const Exception = exception_prim.Exception;
pub const scratch_size = read_mod.scratch_size;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    if (scratch.len < scratch_size) return error.CapacityException;
    var arena_state = std.heap.FixedBufferAllocator.init(scratch);
    var session: read_mod.Session = undefined;
    try session.open(archive, arena_state.allocator());
    return session.count();
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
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

pub fn archiveSize(entries: []const entry_mod.Manifest, scratch: []u8) Exception!u64 {
    if (scratch.len < scratch_size) return error.CapacityException;
    return write_mod.archiveSize(entries, scratch);
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8) Exception!usize {
    if (scratch.len < scratch_size) return error.CapacityException;
    return write_mod.encode(entries, output, scratch);
}
