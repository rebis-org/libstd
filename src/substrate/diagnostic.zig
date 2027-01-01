const builtin = @import("builtin");
const std = @import("std");

pub const has_libc: bool = builtin.os.tag != .freestanding and builtin.link_libc and switch (builtin.target.abi) {
    .android, .androideabi, .ohos, .ohoseabi, .msvc, .itanium => false,
    else => true,
};

extern "kernel32" fn GetStdHandle(n_std_handle: c_ulong) callconv(.winapi) std.os.windows.HANDLE;
extern "kernel32" fn WriteFile(
    file: std.os.windows.HANDLE,
    buffer: [*]const u8,
    bytes_to_write: u32,
    bytes_written: ?*u32,
    overlapped: ?*anyopaque,
) callconv(.winapi) std.os.windows.BOOL;

const std_error_handle: c_ulong = @bitCast(@as(i32, -12));

pub fn writeStderr(bytes: []const u8) void {
    if (comptime builtin.target.os.tag == .windows) {
        const handle = GetStdHandle(std_error_handle);
        if (handle == std.os.windows.INVALID_HANDLE_VALUE) return;
        _ = WriteFile(handle, bytes.ptr, @intCast(bytes.len), null, null);
        return;
    }
    if (comptime has_libc) {
        _ = std.c.write(2, bytes.ptr, bytes.len);
        return;
    }
    if (comptime builtin.os.tag == .linux) {
        _ = std.os.linux.write(2, bytes.ptr, bytes.len);
    }
}

pub fn terminate() noreturn {
    if (comptime has_libc and builtin.target.os.tag != .windows) {
        std.posix.raise(std.posix.SIG.TRAP) catch {};
    }
    @trap();
}
