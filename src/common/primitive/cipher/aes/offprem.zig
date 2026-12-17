const std = @import("std");

const onprem = @import("onprem.zig");

const std_aes = std.crypto.core.aes;

const StdDirection = enum { encrypt, decrypt };

fn StdCtx(comptime Params: type, comptime direction: StdDirection) type {
    const Ctx = switch (direction) {
        .encrypt => std_aes.AesEncryptCtx(Params),
        .decrypt => std_aes.AesDecryptCtx(Params),
    };
    return struct {
        inner: Ctx,

        pub fn init(key: [Params.key_bits / 8]u8) @This() {
            return .{ .inner = switch (direction) {
                .encrypt => Params.initEnc(key),
                .decrypt => Params.initDec(key),
            } };
        }

        pub fn encrypt(self: @This(), dst: *[16]u8, src: *const [16]u8) void {
            if (direction != .encrypt) @compileError("a decrypt context cannot encrypt.");
            self.inner.encrypt(dst, src);
        }

        pub fn encryptWide4(self: @This(), dst: *[64]u8, src: *const [64]u8) void {
            if (direction != .encrypt) @compileError("a decrypt context cannot encrypt.");
            self.inner.encryptWide(4, dst, src);
        }

        pub fn decrypt(self: @This(), dst: *[16]u8, src: *const [16]u8) void {
            if (direction != .decrypt) @compileError("an encrypt context cannot decrypt.");
            self.inner.decrypt(dst, src);
        }

        pub fn decryptWide4(self: @This(), dst: *[64]u8, src: *const [64]u8) void {
            if (direction != .decrypt) @compileError("an encrypt context cannot decrypt.");
            self.inner.decryptWide(4, dst, src);
        }
    };
}

pub const Suite = struct {
    pub const Enc128 = StdCtx(std_aes.Aes128, .encrypt);
    pub const Dec128 = StdCtx(std_aes.Aes128, .decrypt);
    pub const Enc256 = StdCtx(std_aes.Aes256, .encrypt);
    pub const Dec256 = StdCtx(std_aes.Aes256, .decrypt);
    pub const Enc192 = onprem.Aes192Enc;
    pub const Dec192 = onprem.Aes192Dec;
};
