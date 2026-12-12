const std = @import("std");

const seam = @import("seam");
const c = @import("vendor_c_bzip2");

pub const Bzip2Crc32 = struct {
    state: u32 = 0xFFFF_FFFF,

    pub const digest_length = 4;
    pub const mac_length = 0;

    pub fn init() @This() {
        return .{};
    }

    pub fn update(self: *@This(), input: []const u8) void {
        if (input.len == 0) return;
        self.state = c.stdk_vendor_bzip2_StdkBzip2Crc32Update(self.state, input.ptr, input.len);
    }

    pub fn final(self: *const @This()) u32 {
        return ~self.state;
    }
};
