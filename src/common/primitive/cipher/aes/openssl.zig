const std = @import("std");

pub fn SuiteWith(comptime c: type, comptime names: anytype) type {
    return struct {
        pub const block_length = 16;

        fn Context(comptime bits: u16, comptime direction: enum { encrypt, decrypt }) type {
            return struct {
                key: c.AES_KEY,

                pub fn init(key_bytes: [bits / 8]u8) @This() {
                    var self: @This() = undefined;
                    const code = switch (direction) {
                        .encrypt => names.set_encrypt_key(&key_bytes, bits, &self.key),
                        .decrypt => names.set_decrypt_key(&key_bytes, bits, &self.key),
                    };
                    std.debug.assert(code == 0);
                    return self;
                }

                pub fn encrypt(self: @This(), dst: *[block_length]u8, src: *const [block_length]u8) void {
                    if (direction != .encrypt) @compileError("a decrypt context cannot encrypt.");
                    var key = self.key;
                    names.encrypt(src, dst, &key);
                }

                pub fn decrypt(self: @This(), dst: *[block_length]u8, src: *const [block_length]u8) void {
                    if (direction != .decrypt) @compileError("an encrypt context cannot decrypt.");
                    var key = self.key;
                    names.decrypt(src, dst, &key);
                }
            };
        }

        pub const Enc128 = Context(128, .encrypt);
        pub const Dec128 = Context(128, .decrypt);
        pub const Enc256 = Context(256, .encrypt);
        pub const Dec256 = Context(256, .decrypt);

        pub const Aes192 = struct {
            key: c.AES_KEY,
            decrypting: bool,

            pub fn initEnc(key_bytes: [24]u8) Aes192 {
                var self: Aes192 = undefined;
                const code = names.set_encrypt_key(&key_bytes, 192, &self.key);
                std.debug.assert(code == 0);
                self.decrypting = false;
                return self;
            }

            pub fn initDec(key_bytes: [24]u8) Aes192 {
                var self: Aes192 = undefined;
                const code = names.set_decrypt_key(&key_bytes, 192, &self.key);
                std.debug.assert(code == 0);
                self.decrypting = true;
                return self;
            }

            pub fn encrypt(self: Aes192, dst: *[block_length]u8, src: *const [block_length]u8) void {
                std.debug.assert(!self.decrypting);
                var key = self.key;
                names.encrypt(src, dst, &key);
            }

            pub fn decrypt(self: Aes192, dst: *[block_length]u8, src: *const [block_length]u8) void {
                std.debug.assert(self.decrypting);
                var key = self.key;
                names.decrypt(src, dst, &key);
            }
        };
    };
}

pub fn Suite(comptime c: type) type {
    return SuiteWith(c, .{
        .set_encrypt_key = c.AES_set_encrypt_key,
        .set_decrypt_key = c.AES_set_decrypt_key,
        .encrypt = c.AES_encrypt,
        .decrypt = c.AES_decrypt,
    });
}
