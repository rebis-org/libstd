const std = @import("std");

pub const Exception = @import("substrate").primitive.exception.Exception;

const entry_mod = @import("../entry.zig");
const onprem = @import("onprem.zig");

const std_tar = std.tar;
pub const EntryInfo = onprem.EntryInfo;

fn mapError(err: anyerror) Exception {
    return switch (err) {
        error.UnexpectedEndOfStream, error.TarInsufficientBuffer => error.DataException,
        error.NameTooLong => error.UnsupportedException,
        error.WriteFailed => error.CapacityException,
        error.OctalOverflow => error.UnsupportedException,
        else => error.DataException,
    };
}

pub fn inspectCount(archive: []const u8) Exception!u64 {
    var reader = std.Io.Reader.fixed(archive);
    var name_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var it = std_tar.Iterator.init(&reader, .{ .file_name_buffer = &name_buffer, .link_name_buffer = &link_buffer });
    var count: u64 = 0;
    while (true) {
        const maybe = it.next() catch |err| return mapError(err);
        if (maybe == null) break;
        count = std.math.add(u64, count, 1) catch return error.ResourceException;
    }
    return count;
}

pub fn decodeOrdinal(archive: []const u8, ordinal: u64, output: []u8) Exception!usize {
    var reader = std.Io.Reader.fixed(archive);
    var name_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var it = std_tar.Iterator.init(&reader, .{ .file_name_buffer = &name_buffer, .link_name_buffer = &link_buffer });
    var index: u64 = 0;
    while (true) {
        const maybe = it.next() catch |err| return mapError(err);
        const file = maybe orelse break;
        if (index == ordinal) {
            const size: usize = std.math.cast(usize, file.size) orelse return error.ResourceException;
            if (output.len < size) return error.CapacityException;
            var sink = std.Io.Writer.fixed(output[0..size]);
            it.streamRemaining(file, &sink) catch |err| return mapError(err);
            return size;
        }
        index += 1;
    }
    return error.DataException;
}

pub fn archiveSize(entries: []const entry_mod.Manifest) Exception!u64 {
    const measurement = @import("substrate").primitive.measurement;
    var counter = measurement.Counter.init(null);
    try encodeTo(entries, &counter.writer);
    return try counter.written();
}

pub fn encode(entries: []const entry_mod.Manifest, output: []u8) Exception!usize {
    var sink = std.Io.Writer.fixed(output);
    try encodeTo(entries, &sink);
    return sink.end;
}

fn encodeTo(entries: []const entry_mod.Manifest, writer: *std.Io.Writer) Exception!void {
    var tar_writer: std_tar.Writer = .{ .underlying_writer = writer };
    for (entries) |entry| {
        const name = if (entry.flags.name) entry.name else &.{};
        const data = if (entry.flags.data) entry.data else &.{};
        const link_name = if (entry.flags.link_name) entry.link_name else &.{};
        const typeflag: u8 = if (entry.flags.typeflag) try entry_mod.narrow(u8, entry.typeflag) else onprem.typeflag_regular;
        const mode: u32 = if (entry.flags.mode) try entry_mod.narrow(u32, entry.mode) else 0o644;
        const uid: u32 = if (entry.flags.uid) try entry_mod.narrow(u32, entry.uid) else 0;
        const gid: u32 = if (entry.flags.gid) try entry_mod.narrow(u32, entry.gid) else 0;
        const mtime: u64 = if (entry.flags.mtime) entry.mtime else 0;
        if (uid != 0 or gid != 0) return error.UnsupportedException;
        if (name.len > 100) return error.UnsupportedException;
        if (link_name.len > 100) return error.UnsupportedException;
        const options: std_tar.Writer.Options = .{ .mode = mode, .mtime = mtime };
        switch (typeflag) {
            0, onprem.typeflag_regular, '7' => tar_writer.writeFileBytes(name, data, options) catch |err| return mapError(err),
            '5' => tar_writer.writeDir(name, options) catch |err| return mapError(err),
            '2' => tar_writer.writeLink(name, link_name, options) catch |err| return mapError(err),
            else => return error.UnsupportedException,
        }
    }
    tar_writer.finishPedantically() catch |err| return mapError(err);
}
