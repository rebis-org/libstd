const std = @import("std");

extern fn link_identity(linked_system_crc32: c_ulong) c_int;

pub fn main() !void {
    const code = link_identity(0);
    if (code == 0) return;
    if (code == 2) return;
    return error.LinkIdentityFailed;
}
