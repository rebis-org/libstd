const std = @import("std");

const seam = @import("seam");
const c = @import("vendor_c_openssl");

const generic = @import("../openssl.zig");

pub const Sha1 = generic.DigestWith(c.SHA_CTX, 20, 64, c.stdk_vendor_openssl_SHA1_Init, c.stdk_vendor_openssl_SHA1_Update, c.stdk_vendor_openssl_SHA1_Final);
