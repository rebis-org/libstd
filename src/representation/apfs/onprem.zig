const entry_mod = @import("../entry.zig");
const read = @import("read.zig");
const workspace = @import("workspace.zig");
const write = @import("write.zig");

pub const scratch_size = workspace.size;

pub fn inspectCount(archive: []const u8, scratch: []u8) read.Exception!u64 {
    return read.count(archive, scratch);
}

pub fn inspectOrdinal(archive: []const u8, ordinal: u64, scratch: []u8) read.Exception!entry_mod.Info {
    return read.ordinal(archive, ordinal, scratch);
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8, scratch: []u8) read.Exception!usize {
    return read.decode(archive, ordinal, output, scratch);
}

pub fn archiveSize(entries: []const entry_mod.Manifest, scratch: []u8) read.Exception!u64 {
    return write.size(entries, scratch);
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8, scratch: []u8) read.Exception!usize {
    return write.encode(entries, output, scratch);
}
