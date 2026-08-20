const std = @import("std");

const archive = @import("system_libarchive");

pub fn main() !void {
    _ = archive.archive_version_number();
}
