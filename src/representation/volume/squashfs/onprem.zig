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

fn readInodeViews(archive: []const u8, scratch: []u8, out: []InodeView) !usize {
    const wire = @import("wire.zig");
    const codec = @import("codec.zig");
    const super = try wire.Super.parse(archive);
    const storage = try workspace.reader(scratch);
    var raw: [wire.metadata_size]u8 = undefined;
    const block = try codec.inflateMeta(
        super.compression,
        archive,
        super.inode_table_start,
        &raw,
        workspace.history(storage),
        workspace.aux(storage),
    );
    return read.decodeInodeViews(raw[0..block.len], super.block_size, out);
}

fn directoryByNumber(views: []const InodeView, number: u32) ?InodeView {
    for (views) |view| {
        if (view.number == number) return view;
    }
    return null;
}
