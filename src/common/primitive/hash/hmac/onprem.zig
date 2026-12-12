const std = @import("std");

pub fn Hmac(comptime H: type) type {
    return struct {
        const Self = @This();

        pub const mac_length = H.digest_length;

        inner: H,
        outer: H,

        pub fn init(key: []const u8) Self {
            var key_block: [H.block_length]u8 = @splat(0);
            if (key.len > H.block_length) {
                var hashed = H.init(.{});
                hashed.update(key);
                const digest = hashed.finalResult();
                @memcpy(key_block[0..digest.len], &digest);
            } else {
                @memcpy(key_block[0..key.len], key);
            }
            var inner_pad: [H.block_length]u8 = undefined;
            var outer_pad: [H.block_length]u8 = undefined;
            for (key_block, 0..) |byte, index| {
                inner_pad[index] = byte ^ 0x36;
                outer_pad[index] = byte ^ 0x5c;
            }
            var inner = H.init(.{});
            inner.update(&inner_pad);
            var outer = H.init(.{});
            outer.update(&outer_pad);
            return .{ .inner = inner, .outer = outer };
        }

        pub fn update(self: *Self, input: []const u8) void {
            self.inner.update(input);
        }

        pub fn final(self: *Self, out: *[mac_length]u8) void {
            var digest: [H.digest_length]u8 = undefined;
            self.inner.final(&digest);
            self.outer.update(&digest);
            self.outer.final(out);
        }

        pub fn finalResult(self: *Self) [mac_length]u8 {
            var out: [mac_length]u8 = undefined;
            self.final(&out);
            return out;
        }
    };
}
