const std = @import("std");

fn Checksum(comptime c: type, comptime initial: c.uLong, comptime updateFn: anytype) type {
    return struct {
        state: c.uLong = initial,

        pub const digest_length = 4;
        pub const mac_length = 0;

        pub fn init() @This() {
            return .{};
        }

        pub fn update(self: *@This(), input: []const u8) void {
            var rest = input;
            while (rest.len != 0) {
                const take: usize = @min(rest.len, std.math.maxInt(c.uInt));
                self.state = updateFn(self.state, rest.ptr, @intCast(take));
                rest = rest[take..];
            }
        }

        pub fn final(self: *const @This()) u32 {
            return @truncate(self.state);
        }
    };
}

pub fn Adler32(comptime c: type, comptime updateFn: anytype) type {
    return Checksum(c, 1, updateFn);
}

pub fn Crc32(comptime c: type, comptime updateFn: anytype) type {
    return Checksum(c, 0, updateFn);
}
