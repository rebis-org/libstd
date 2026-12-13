const std = @import("std");

const zlib = @import("system_zlib");

extern fn link_identity(linked_system_adler32: c_ulong) c_int;

pub fn main() !void {
    const code = link_identity(@intFromPtr(&zlib.adler32));
    if (code == 0) return;
    if (code == 2) return;
    return error.LinkIdentityFailed;
}
