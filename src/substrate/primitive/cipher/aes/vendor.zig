const c = @import("vendor_c_openssl");

const impl = @import("openssl.zig").SuiteWith(c, .{
    .set_encrypt_key = c.stdk_vendor_openssl_AES_set_encrypt_key,
    .set_decrypt_key = c.stdk_vendor_openssl_AES_set_decrypt_key,
    .encrypt = c.stdk_vendor_openssl_AES_encrypt,
    .decrypt = c.stdk_vendor_openssl_AES_decrypt,
});

pub const block_length = impl.block_length;
pub const Suite = impl;
pub const Enc128 = impl.Enc128;
pub const Dec128 = impl.Dec128;
pub const Enc192 = impl.Enc192;
pub const Dec192 = impl.Dec192;
pub const Enc256 = impl.Enc256;
pub const Dec256 = impl.Dec256;
