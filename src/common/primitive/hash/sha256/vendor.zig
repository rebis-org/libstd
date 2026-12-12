const std = @import("std");

const seam = @import("seam");
const c = @import("vendor_c_openssl");

const generic = @import("../openssl.zig");

pub const Sha256 = generic.DigestWith(c.SHA256_CTX, 32, 64, c.stdk_vendor_openssl_SHA256_Init, c.stdk_vendor_openssl_SHA256_Update, c.stdk_vendor_openssl_SHA256_Final);
