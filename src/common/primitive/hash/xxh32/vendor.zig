const std = @import("std");

const c = @import("vendor_c_zstd");

pub const XxHash32 = struct {
    state: c.XXH32_state_t,

    pub const digest_length = 4;
    pub const mac_length = 0;

    pub fn init(seed: u32) @This() {
        var self: @This() = undefined;
        _ = c.stdk_vendor_zstd_ZSTD_XXH32_reset(&self.state, seed);
        return self;
    }

    pub fn update(self: *@This(), input: []const u8) void {
        if (input.len == 0) return;
        _ = c.stdk_vendor_zstd_ZSTD_XXH32_update(&self.state, input.ptr, input.len);
    }

    pub fn final(self: *const @This()) u32 {
        return @truncate(c.stdk_vendor_zstd_ZSTD_XXH32_digest(&self.state));
    }
};
