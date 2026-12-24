const builtin = @import("builtin");
const std = @import("std");

const Exception = @import("../exception.zig").Exception;

extern "bcrypt" fn BCryptGenRandom(
    h_algorithm: ?*anyopaque,
    buffer: [*]u8,
    buffer_len: c_ulong,
    flags: c_ulong,
) callconv(.winapi) std.os.windows.NTSTATUS;
const bcrypt_use_system_preferred_rng: c_ulong = 0x00000002;

pub fn fill(bytes: []u8) Exception!void {
    if (comptime @hasDecl(std.posix.system, "arc4random_buf") and
        @TypeOf(std.posix.system.arc4random_buf) != void)
    {
        std.posix.system.arc4random_buf(bytes.ptr, bytes.len);
        return;
    }
    if (comptime builtin.os.tag == .linux) {
        var filled: usize = 0;
        while (filled < bytes.len) {
            const count = std.os.linux.getrandom(bytes.ptr + filled, bytes.len - filled, 0);
            switch (std.os.linux.errno(count)) {
                .INTR => continue,
                .SUCCESS => if (count == 0) {
                    return error.InternalException;
                },
                else => return error.InternalException,
            }
            filled += count;
        }
        return;
    }
    if (comptime builtin.os.tag == .windows) {
        if (bytes.len == 0) return;
        const status = BCryptGenRandom(null, bytes.ptr, @intCast(bytes.len), bcrypt_use_system_preferred_rng);
        if (status != .SUCCESS) return error.InternalException;
        return;
    }
    return error.UnsupportedException;
}
