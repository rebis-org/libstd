const std = @import("std");

const onprem = @import("onprem.zig");
pub const Exception = @import("../../../common/primitive/exception.zig").Exception;

const std_tar = std.tar;
pub const Entry = onprem.Entry;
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

pub fn archiveSize(entries: []const Entry) Exception!u64 {
    const measurement = @import("../../../common/primitive/measurement.zig");
    var counter = measurement.Counter.init(null);
    try encodeTo(entries, &counter.writer);
    return try counter.written();
}

pub fn encode(entries: []const Entry, output: []u8) Exception!usize {
    var sink = std.Io.Writer.fixed(output);
    try encodeTo(entries, &sink);
    return sink.end;
}

fn encodeTo(entries: []const Entry, writer: *std.Io.Writer) Exception!void {
    var tar_writer: std_tar.Writer = .{ .underlying_writer = writer };
    for (entries) |entry| {
        if (entry.uid != 0 or entry.gid != 0) return error.UnsupportedException;
        if (entry.name.len > 100) return error.UnsupportedException;
        if (entry.link_name.len > 100) return error.UnsupportedException;
        const options: std_tar.Writer.Options = .{ .mode = entry.mode, .mtime = entry.modification_time };
        switch (entry.typeflag) {
            0, onprem.typeflag_regular, '7' => tar_writer.writeFileBytes(entry.name, entry.data, options) catch |err| return mapError(err),
            '5' => tar_writer.writeDir(entry.name, options) catch |err| return mapError(err),
            '2' => tar_writer.writeLink(entry.name, entry.link_name, options) catch |err| return mapError(err),
            else => return error.UnsupportedException,
        }
    }
    tar_writer.finishPedantically() catch |err| return mapError(err);
}
