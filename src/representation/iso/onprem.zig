const exception_prim = @import("substrate").primitive.exception;

const entry_mod = @import("../entry.zig");
const read = @import("read.zig");
const write = @import("write.zig");

const Exception = exception_prim.Exception;

pub const scratch_size: usize = 0;

pub fn inspectCount(archive: []const u8, scratch: []u8) Exception!u64 {
    _ = scratch;
    return read.count(archive);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) Exception!entry_mod.Info {
    _ = scratch;
    return read.info(archive, ordinal);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) Exception!usize {
    _ = scratch;
    return read.decode(archive, ordinal, output);
}

pub fn archiveSize(entries: []const entry_mod.Manifest) Exception!u64 {
    return write.archiveSize(entries);
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8) Exception!usize {
    _ = scratch;
    return write.encode(entries, output);
}
