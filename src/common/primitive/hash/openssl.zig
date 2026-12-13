const std = @import("std");

pub fn DigestWith(
    comptime Context: type,
    comptime digest_bytes: usize,
    comptime block_bytes: usize,
    comptime initFn: anytype,
    comptime updateFn: anytype,
    comptime finalFn: anytype,
) type {
    return struct {
        ctx: Context,

        pub const block_length = block_bytes;
        pub const digest_length = digest_bytes;
        pub const Options = struct {};

        pub fn init(_: Options) @This() {
            var self: @This() = undefined;
            _ = initFn(&self.ctx);
            return self;
        }

        pub fn update(self: *@This(), input: []const u8) void {
            if (input.len == 0) return;
            _ = updateFn(&self.ctx, input.ptr, input.len);
        }

        pub fn final(self: *@This(), out: *[digest_bytes]u8) void {
            _ = finalFn(out, &self.ctx);
        }

        pub fn finalResult(self: *@This()) [digest_bytes]u8 {
            var copy = self.*;
            var out: [digest_bytes]u8 = undefined;
            copy.final(&out);
            return out;
        }
    };
}

pub fn Sha1(comptime c: type) type {
    return DigestWith(c.SHA_CTX, 20, 64, c.SHA1_Init, c.SHA1_Update, c.SHA1_Final);
}

pub fn Sha256(comptime c: type) type {
    return DigestWith(c.SHA256_CTX, 32, 64, c.SHA256_Init, c.SHA256_Update, c.SHA256_Final);
}
