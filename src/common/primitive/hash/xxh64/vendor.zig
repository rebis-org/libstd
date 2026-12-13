const std = @import("std");

const c = @import("vendor_c_zstd");

pub const XxHash64 = struct {
    state: c.XXH64_state_t,

    pub const digest_length = 8;
    pub const mac_length = 0;

    pub fn init(seed: u64) @This() {
        var self: @This() = undefined;
        _ = c.stdk_vendor_zstd_ZSTD_XXH64_reset(&self.state, seed);
        return self;
    }

    pub fn update(self: *@This(), input: []const u8) void {
        if (input.len == 0) return;
        _ = c.stdk_vendor_zstd_ZSTD_XXH64_update(&self.state, input.ptr, input.len);
    }

    pub fn final(self: *const @This()) u64 {
        return c.stdk_vendor_zstd_ZSTD_XXH64_digest(&self.state);
    }
};
