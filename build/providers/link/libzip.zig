const std = @import("std");

const zip = @import("system_libzip");

pub fn main() !void {
    _ = zip.zip_libzip_version();
}
