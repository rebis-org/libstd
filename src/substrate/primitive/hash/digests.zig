const std = @import("std");

const options = @import("options");
const seam = @import("seam");

const hmac_onprem = @import("hmac/onprem.zig");
const sha1_onprem = @import("sha1/onprem.zig");
const sha256_onprem = @import("sha256/onprem.zig");

pub const Sha1Offprem = std.crypto.hash.Sha1;
pub const Sha256Offprem = std.crypto.hash.sha2.Sha256;
pub const Sha1Onprem = sha1_onprem.Sha1;
pub const Sha256Onprem = sha256_onprem.Sha256;

const sha1_vendor = if (seam.isExternal(options.sha1_impl)) @import("sha1/vendor.zig") else struct {};
const sha256_vendor = if (seam.isExternal(options.sha256_impl)) @import("sha256/vendor.zig") else struct {};

const hmac_vendor = seam.isExternal(options.hmac_impl);
const hmac_sha1_vendor = if (hmac_vendor) @import("sha1/vendor.zig") else struct {};
const hmac_sha256_vendor = if (hmac_vendor) @import("sha256/vendor.zig") else struct {};

const sha1_system: ?type = if (seam.isSystem(options.sha1_impl, options.system_openssl))
    @import("sha1/system.zig").Sha1
else
    null;
const sha256_system: ?type = if (seam.isSystem(options.sha256_impl, options.system_openssl))
    @import("sha256/system.zig").Sha256
else
    null;

const hmac_system = seam.isSystem(options.hmac_impl, options.system_openssl);
const hmac_sha1_system = if (hmac_system) @import("sha1/system.zig") else struct {};
const hmac_sha256_system = if (hmac_system) @import("sha256/system.zig") else struct {};

pub const Sha1 = seam.DigestWith(
    options.sha1_impl,
    sha1_onprem.Sha1,
    std.crypto.hash.Sha1,
    if (seam.isExternal(options.sha1_impl)) sha1_vendor.Sha1 else struct {},
    sha1_system,
);
pub const Sha256 = seam.DigestWith(
    options.sha256_impl,
    sha256_onprem.Sha256,
    std.crypto.hash.sha2.Sha256,
    if (seam.isExternal(options.sha256_impl)) sha256_vendor.Sha256 else struct {},
    sha256_system,
);

pub const HmacSha1Onprem = hmac_onprem.Hmac(sha1_onprem.Sha1);
pub const HmacSha1Offprem = std.crypto.auth.hmac.Hmac(std.crypto.hash.Sha1);
pub const HmacSha1Vendor = if (hmac_vendor) hmac_onprem.Hmac(hmac_sha1_vendor.Sha1) else struct {};
pub const HmacSha1System: ?type = if (hmac_system) hmac_onprem.Hmac(hmac_sha1_system.Sha1) else null;
pub const HmacSha256Onprem = hmac_onprem.Hmac(sha256_onprem.Sha256);
pub const HmacSha256Offprem = std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256);
pub const HmacSha256Vendor = if (hmac_vendor) hmac_onprem.Hmac(hmac_sha256_vendor.Sha256) else struct {};
pub const HmacSha256System: ?type = if (hmac_system) hmac_onprem.Hmac(hmac_sha256_system.Sha256) else null;
pub const HmacSha1 = seam.MacWith(options.hmac_impl, HmacSha1Onprem, HmacSha1Offprem, HmacSha1Vendor, HmacSha1System);
pub const HmacSha256 = seam.MacWith(options.hmac_impl, HmacSha256Onprem, HmacSha256Offprem, HmacSha256Vendor, HmacSha256System);

pub const Sha1Vendor = if (seam.isExternal(options.sha1_impl)) sha1_vendor.Sha1 else struct {};
pub const Sha256Vendor = if (seam.isExternal(options.sha256_impl)) sha256_vendor.Sha256 else struct {};
pub const Sha1System = sha1_system;
pub const Sha256System = sha256_system;
